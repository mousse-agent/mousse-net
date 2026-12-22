//! Mousse's servers are gone, and nothing that was linked is cut off
//! (docs/account-trust-design.md §5.3): two real computers on one Mousse
//! ID, each with a profile of its own on real sockets, restarted in the
//! middle. The last signed device list is kept on disk, counts past its
//! time for whoever it already let in, and travels between the computers.

#[path = "common/account_device.rs"]
mod account_device;
mod common;
#[path = "common/desk.rs"]
mod desk;
#[path = "common/hosted.rs"]
mod hosted;
#[path = "common/relay.rs"]
mod relay;
#[path = "../../mousse-relay-plus/tests/support/test_issuer_standin.rs"]
mod test_issuer_standin;

use std::path::Path;
use std::time::Duration;

use account_device::{device, Device};
use common::plus_standin::STANDIN_ACCOUNT;
use common::App;
use desk::*;
use hosted::Fleet;
use mousse_net_core::account::{pair_secret, AccountKind, SignedMember};
use serde_json::json;

const LISTS: &str = "/v1/account/devices";

/// Whether `app` works on the last list, whose time is over.
fn past_its_time(app: &mut App) -> bool {
    let status = app.call("account.status", json!({}));
    let now = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs();
    status["state"] == "kept" && status["notAfter"].as_u64().unwrap() < now
}

/// Journey: two computers linked by the Mousse ID alone, and a phone let in
/// at one of them. Mousse's servers and its relay go away for longer than
/// the signed list lasts, and both computers restart. Each still lists the
/// other, they connect directly, and the phone keeps its access; when the
/// servers are back, all goes on as before.
#[test]
fn linked_computers_work_directly_through_an_outage_and_a_restart() {
    let mut fleet = Fleet::start(1);
    // The list's day, in seconds.
    fleet.plus.set_account_list_secs(6);
    let desks = Desk::pair("outage");
    let (mut a, mut b) = (desks[0].start(&fleet), desks[1].start(&fleet));
    sign_in(&mut a, &fleet);
    sign_in(&mut b, &fleet);
    let (a_id, b_id) = (a.identity.clone(), b.identity.clone());
    let phone = device(&fleet.plus, AccountKind::ClientApp);
    allow(&mut a, &phone.identity);
    until("each lets the other in", || {
        lets_in(&mut a, &b_id) && lets_in(&mut b, &a_id)
    });
    reach_directly(&mut a, &mut b);
    let lists = |a: &mut App, b: &mut App| {
        let sides = [(entries(a), peers(a)), (entries(b), peers(b))];
        assert!(sides[0].1.contains(&b_id) && sides[1].1.contains(&a_id));
        sides
    };
    let before = lists(&mut a, &mut b);

    fleet.plus.refuse_all(Some("internal"));
    fleet.stop_relay(0);
    until("the list's time is over at both", || {
        past_its_time(&mut a) && past_its_time(&mut b)
    });
    assert_eq!(lists(&mut a, &mut b), before);
    reach_directly(&mut a, &mut b);

    a.kill();
    b.kill();
    // Neither sees the other on the LAN any more: the address each last
    // reached the other at is still known.
    for desk in &desks {
        std::fs::write(desk.end.dir.join("browse.txt"), "").unwrap();
    }
    (a, b) = (desks[0].start(&fleet), desks[1].start(&fleet));
    // Controls `account-list-not-kept` and `account-let-in-not-kept`.
    assert_eq!(lists(&mut a, &mut b), before);
    assert_eq!(state_of(&mut a), "kept");
    reach_directly(&mut a, &mut b);

    fleet.plus.refuse_all(None);
    until("the servers are back", || {
        state_of(&mut a) == "active" && state_of(&mut b) == "active"
    });
    assert_eq!(lists(&mut a, &mut b), before);
    reach_directly(&mut a, &mut b);
}

/// Journey: one computer cannot reach Mousse's servers, the other can. The
/// first hears from the second that a phone left and another joined. Put
/// back to its files from before that and restarted, still without the
/// servers, it hears it again: the newer list wins on both sides, and the
/// older one brings nothing back.
#[test]
fn a_computer_without_plus_hears_who_left_and_joined_from_the_other() {
    let fleet = Fleet::start(1);
    let desks = Desk::pair("tell");
    let (mut a, mut b) = (desks[0].start(&fleet), desks[1].start(&fleet));
    sign_in(&mut a, &fleet);
    let b_ep = sign_in(&mut b, &fleet);
    let (a_id, b_id) = (a.identity.clone(), b.identity.clone());
    let phone = device(&fleet.plus, AccountKind::ClientApp);
    allow(&mut a, &phone.identity);
    allow(&mut b, &phone.identity);
    reach_directly(&mut a, &mut b);
    let old: Vec<(&str, Vec<u8>)> = ["account.json", "grants.json"]
        .into_iter()
        .map(|f| (f, std::fs::read(desks[1].end.dir.join(f)).unwrap()))
        .collect();

    fleet.plus.refuse_path_for(b_ep, LISTS, Some("internal"));
    // A list request held at the servers since before is answered yet.
    let joined = device(&fleet.plus, AccountKind::ClientApp);
    until("the held request is over", || {
        card(&mut b, &joined.identity).is_some()
    });
    let asked = fleet.plus.request_count(LISTS);
    until("B asks and is refused", || {
        fleet.plus.request_count(LISTS) > asked + 2
    });
    fleet.plus.unlink_endpoint(phone.endpoint);
    let late = device(&fleet.plus, AccountKind::ClientApp);
    until("B hears that the phone left", || {
        !lets_in(&mut b, &phone.identity)
    });
    until("B hears that another joined", || {
        card(&mut b, &late.identity).is_some()
    });
    until("A heard it from the servers", || {
        !lets_in(&mut a, &phone.identity)
    });

    b.kill();
    for (file, bytes) in old {
        std::fs::write(desks[1].end.dir.join(file), bytes).unwrap();
    }
    b = desks[1].start(&fleet);
    until("B hears it again", || !lets_in(&mut b, &phone.identity));
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(entries(&mut a), [(b_id, "account".to_owned())]);
    assert_eq!(entries(&mut b), [(a_id, "account".to_owned())]);
    let order = |d: &Desk| d.state()["checkpoint"]["sequence"].clone();
    assert_eq!(order(&desks[0]), order(&desks[1]));
}

/// The helper dies while a list without a phone is being taken: before it
/// is saved, the next start still has the old list and takes the new one as
/// soon as the servers answer; after, the phone is out from the start.
#[test]
fn a_crash_while_a_list_is_taken_ends_in_the_old_or_the_new_one() {
    let points = ["account-list-checked", "account-list-saved"];
    std::thread::scope(|s| {
        for point in points {
            s.spawn(move || crash_at(point));
        }
    });
}

fn crash_at(point: &str) {
    let fleet = Fleet::start(1);
    let [desk, _] = Desk::pair(point);
    let mut app = desk.start(&fleet);
    sign_in(&mut app, &fleet);
    let phone = device(&fleet.plus, AccountKind::ClientApp);
    let stays = device(&fleet.plus, AccountKind::ClientApp);
    allow(&mut app, &phone.identity);
    allow(&mut app, &stays.identity);
    let held = desk.state()["checkpoint"]["sequence"].clone();
    app.kill();
    fleet.plus.unlink_endpoint(phone.endpoint);
    let mut app = desk.end.app_raw(
        desk.name,
        &[
            ("PLUS_URL", fleet.plus.url().as_str()),
            ("PLUS_RETRY_FIRST_MS", "100"),
            ("PLUS_ACCOUNT_POLL_SECS", "1"),
            ("ACCOUNT_ACCESS", "1"),
        ],
        desk.port,
        &[("MOUSSE_HELPER_TEST_CRASH", Path::new(point))],
    );
    assert!(app.exit_within(WAIT).is_some(), "{point}: still running");
    let saved = desk.state()["checkpoint"]["sequence"] != held;
    assert_eq!(saved, point == "account-list-saved");

    fleet.plus.refuse_path(LISTS, Some("internal"));
    let mut app = desk.start(&fleet);
    assert_eq!(lets_in(&mut app, &phone.identity), !saved, "{point}");
    assert!(lets_in(&mut app, &stays.identity), "{point}");
    fleet.plus.refuse_path(LISTS, None);
    until("the phone is out", || !lets_in(&mut app, &phone.identity));
    assert!(lets_in(&mut app, &stays.identity), "{point}");
}

/// The phone's directory slot with the computer of the account.
fn slot_of(fleet: &Fleet, phone: &Device) -> [u8; 32] {
    let mut computer = None;
    until("the computer posts its statement", || {
        let all = fleet.plus.account_statements(STANDIN_ACCOUNT);
        let mut all = all.iter().filter_map(|e| SignedMember::decode(e).ok());
        computer = all.find(|m| m.statement().kind == AccountKind::Computer);
        computer.is_some()
    });
    let computer = computer.unwrap();
    let secret = pair_secret(&phone.agreement, &phone.statement, computer.statement());
    secret.unwrap().slot_id()
}

/// On the list kept on disk a computer still tells the listed devices how
/// to reach it, but takes nothing away: deleting a slot is for good, so it
/// waits for a list from the servers.
#[test]
fn a_kept_list_writes_slots_and_deletes_none() {
    let fleet = Fleet::start(1);
    let [desk, _] = Desk::pair("slots");
    let mut app = desk.start(&fleet);
    sign_in(&mut app, &fleet);
    let (left, stays) = (
        device(&fleet.plus, AccountKind::ClientApp),
        device(&fleet.plus, AccountKind::ClientApp),
    );
    let (gone, kept) = (slot_of(&fleet, &left), slot_of(&fleet, &stays));
    until("both slots are written", || {
        let has = |slot| fleet.plus.slot_ciphertext(slot).is_some();
        has(gone) && has(kept)
    });
    // One phone leaves while the directory answers nothing: its slot's
    // deletion is still to do at the next start.
    fleet.plus.refuse_path("/v1/dir/delete", Some("internal"));
    fleet.plus.unlink_endpoint(left.endpoint);
    until("the deletion is under way", || {
        let state = desk.state();
        let mut slots = state["slots"].as_array().unwrap().iter();
        slots.any(|s| s["deleting"] == true)
    });
    // Its request was refused, so none is left that the servers read late.
    until("the deletion was refused", || {
        fleet.plus.request_count("/v1/dir/delete") > 0
    });
    app.kill();
    fleet.plus.refuse_path(LISTS, Some("internal"));
    fleet.plus.refuse_path("/v1/dir/delete", None);
    let was = fleet.plus.slot_ciphertext(kept);
    let mut app = desk.start(&fleet);
    // A restart signs a new manifest: the phone that stays gets it.
    until("the slot is written on the kept list", || {
        fleet.plus.slot_ciphertext(kept) != was
    });
    assert_eq!(state_of(&mut app), "kept");
    std::thread::sleep(Duration::from_secs(2));
    // Control `account-kept-list-deletes`.
    assert!(
        fleet.plus.slot_ciphertext(gone).is_some(),
        "deleted on the kept list"
    );
    fleet.plus.refuse_path(LISTS, None);
    until("deleted on a list from the servers", || {
        fleet.plus.slot_ciphertext(gone).is_none()
    });
}
