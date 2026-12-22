//! The end of a Mousse ID link reaches every computer it linked: signing
//! out, and a device taken off the Mousse ID (`plus.device.remove`,
//! `crates/mousse-helper/src/app/ending.rs`).
//!
//! Every test runs two or three real computers on one Mousse ID, each with
//! a profile of its own on real sockets, restarts them in the middle, and
//! ends by reading what all of them list.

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

use account_device::device;
use common::{pair_apps, App};
use desk::*;
use hosted::Fleet;
use mousse_net_core::account::AccountKind;
use serde_json::{json, Value};

/// `app` lists no computer and lets none in.
fn lists_nothing(app: &mut App) -> bool {
    peers(app).is_empty() && entries(app).is_empty()
}

/// Each of `apps` lists every other one, once, and lets it in by the Mousse
/// ID, also when the two are paired by hand.
fn all_linked(apps: &mut [&mut App]) -> bool {
    let mut ids: Vec<String> = apps.iter().map(|a| a.identity.clone()).collect();
    ids.sort();
    apps.iter_mut().all(|app| {
        let others: Vec<&String> = ids.iter().filter(|i| **i != app.identity).collect();
        let lets_in = entries(app);
        let by_account = lets_in.iter().filter(|(_, source)| source == "account");
        peers(app).iter().eq(others.iter().copied()) && by_account.map(|(id, _)| id).eq(others)
    })
}

/// What `app` took off the Mousse ID and the servers have not confirmed.
fn removing(app: &mut App) -> Vec<String> {
    let devices = app.call("account.devices", json!({}));
    let all = devices["removing"].as_array().unwrap().iter();
    all.map(|r| r["identity"].as_str().unwrap().to_owned())
        .collect()
}

fn sign_out(app: &mut App) {
    app.call("plus.unlink", json!({}));
}

/// Journey: two computers linked by the Mousse ID alone, and Mousse's
/// servers are gone. One signs out: the other drops it at once, though the
/// list it works on still names it. It stays so when both start again. When
/// the servers are back they hear of the sign-out too.
#[test]
fn signing_out_ends_the_link_at_the_other_computer_without_the_servers() {
    let fleet = Fleet::start(1);
    let desks = Desk::pair("out");
    let (mut a, mut b) = (desks[0].start(&fleet), desks[1].start(&fleet));
    let a_ep = sign_in(&mut a, &fleet);
    let b_ep = sign_in(&mut b, &fleet);
    until("linked", || all_linked(&mut [&mut a, &mut b]));
    reach_directly(&mut a, &mut b);

    fleet.plus.refuse_all(Some("internal"));
    sign_out(&mut a);
    // Controls `sign-out-not-told` and `left-still-listed`.
    until("the other computer drops it", || lists_nothing(&mut b));
    assert!(lists_nothing(&mut a));

    a.kill();
    b.kill();
    (a, b) = (desks[0].start(&fleet), desks[1].start(&fleet));
    assert!(lists_nothing(&mut a) && lists_nothing(&mut b));
    assert!(fleet.plus.linked_endpoints().contains(&a_ep));

    fleet.plus.refuse_all(None);
    // Control `sign-out-not-kept`.
    until("the servers know that it signed out", || {
        fleet.plus.linked_endpoints() == [b_ep]
    });
    until("the other computer is still signed in", || {
        state_of(&mut b) == "active"
    });
    assert!(lists_nothing(&mut a) && lists_nothing(&mut b));

    // Signed in again: each lists the other once more, one entry each.
    sign_in(&mut a, &fleet);
    until("linked again", || all_linked(&mut [&mut a, &mut b]));
}

/// Journey: the same, the other computer off at the time. It is told when
/// it starts and the two meet, still without the servers.
#[test]
fn a_computer_that_was_off_hears_of_a_sign_out_when_the_two_meet() {
    let fleet = Fleet::start(1);
    let desks = Desk::pair("off");
    let (mut a, mut b) = (desks[0].start(&fleet), desks[1].start(&fleet));
    sign_in(&mut a, &fleet);
    sign_in(&mut b, &fleet);
    until("linked", || all_linked(&mut [&mut a, &mut b]));
    reach_directly(&mut a, &mut b);
    b.kill();
    fleet.plus.refuse_all(Some("internal"));
    sign_out(&mut a);
    a.kill();
    a = desks[0].start(&fleet);
    b = desks[1].start(&fleet);
    until("it hears of it", || lists_nothing(&mut b));
    assert!(lists_nothing(&mut a));
}

/// Journey: three computers on one Mousse ID, two of them paired by hand
/// too, and a phone. One removes the other: its pairing and its place on the
/// Mousse ID go in one step, on all three. Then the phone, the same way.
#[test]
fn a_removed_device_is_gone_from_every_computer() {
    let fleet = Fleet::start(1);
    let desks = Desk::group("every", ["left", "middle", "right"]);
    let [mut a, mut b, mut c] = [0, 1, 2].map(|i: usize| desks[i].start(&fleet));
    pair_apps(&mut a, &mut b);
    pair_apps(&mut b, &mut a);
    let a_ep = sign_in(&mut a, &fleet);
    sign_in(&mut b, &fleet);
    let c_ep = sign_in(&mut c, &fleet);
    until("linked", || all_linked(&mut [&mut a, &mut b, &mut c]));
    let phone = device(&fleet.plus, AccountKind::ClientApp);
    allow(&mut a, &phone.identity);
    allow(&mut c, &phone.identity);

    let b_id = b.identity.clone();
    let removed = a.call("plus.device.remove", json!({"identity": b_id}));
    assert_eq!(removed["removed"], true, "{removed}");
    assert_eq!(
        (&removed["state"], &removed["device"], &removed["account"]),
        (&json!("done"), &json!("done"), &json!("done")),
        "{removed}"
    );
    until("the removed computer lists nothing", || {
        lists_nothing(&mut b)
    });
    let phone_id = phone.identity.clone();
    let gone = |a: &mut App, c: &mut App, ids: &[&String]| {
        [a, c].into_iter().all(|app| {
            let all = (peers(app), entries(app));
            ids.iter()
                .all(|id| !all.0.contains(id) && !all.1.iter().any(|(i, _)| i == *id))
        })
    };
    until("gone from the third computer too", || {
        gone(&mut a, &mut c, &[&b_id])
    });
    assert!(lets_in(&mut a, &phone_id) && lets_in(&mut c, &phone_id));

    let removed = a.call("plus.device.remove", json!({"identity": phone_id}));
    assert_eq!(removed["account"], "done", "{removed}");
    until("the phone is gone too", || {
        gone(&mut a, &mut c, &[&b_id, &phone_id])
    });
    let mut left = fleet.plus.linked_endpoints();
    left.sort_unstable();
    let mut want = [a_ep, c_ep];
    want.sort_unstable();
    assert_eq!(left, want);

    let (a_id, c_id) = (a.identity.clone(), c.identity.clone());
    for app in [&mut a, &mut b, &mut c] {
        app.kill();
    }
    let [mut a, mut b, mut c] = [0, 1, 2].map(|i: usize| desks[i].start(&fleet));
    until("the two that stay are linked", || {
        all_linked(&mut [&mut a, &mut c])
    });
    assert!(lists_nothing(&mut b));
    assert_eq!((peers(&mut a), peers(&mut c)), (vec![c_id], vec![a_id]));
    let own = a.request("plus.device.remove", json!({"identity": a.identity}));
    assert_eq!(own["error"], "own_device", "{own}");
}

/// Journey: a computer that is off is removed while Mousse's servers cannot
/// be reached. It is gone here at once and stays gone over a restart; the
/// answer says that it still has to hear of it. The servers are told once
/// they are back, and so is the computer.
#[test]
fn a_removal_waits_for_the_servers_and_the_device() {
    let fleet = Fleet::start(1);
    let desks = Desk::pair("waits");
    let (mut a, mut b) = (desks[0].start(&fleet), desks[1].start(&fleet));
    pair_apps(&mut a, &mut b);
    pair_apps(&mut b, &mut a);
    let a_ep = sign_in(&mut a, &fleet);
    sign_in(&mut b, &fleet);
    until("linked", || all_linked(&mut [&mut a, &mut b]));
    b.kill();
    fleet.plus.refuse_all(Some("internal"));
    let b_id = b.identity.clone();
    let removed = a.call("plus.device.remove", json!({"identity": b_id}));
    assert_eq!(removed["removed"], true, "{removed}");
    assert_eq!(
        (&removed["state"], &removed["device"], &removed["account"]),
        (&json!("waiting"), &json!("waiting"), &json!("waiting")),
        "{removed}"
    );
    for restarted in [false, true] {
        if restarted {
            a.kill();
            a = desks[0].start(&fleet);
        }
        assert!(lists_nothing(&mut a), "restarted: {restarted}");
        assert_eq!(removing(&mut a), std::slice::from_ref(&b_id));
    }
    fleet.plus.refuse_all(None);
    a.event("account.removed", |m| m["identity"] == b_id.as_str());
    assert_eq!(removing(&mut a), Vec::<String>::new());
    assert_eq!(fleet.plus.linked_endpoints(), [a_ep]);

    b = desks[1].start(&fleet);
    until("the removed computer hears of it", || lists_nothing(&mut b));
    let told = |a: &mut App| a.call("peers.list", json!({}))["ended"] == json!([]);
    until("nothing is left to tell", || told(&mut a));
    assert!(lists_nothing(&mut a));
}

/// The helper dies once the removal is written down: the next start ends
/// the pairing as well and tells the servers and the device.
#[test]
fn a_crash_while_a_device_is_removed_ends_with_it_gone() {
    let fleet = Fleet::start(1);
    let desks = Desk::pair("crash");
    let (mut a, mut b) = (desks[0].start(&fleet), desks[1].start(&fleet));
    pair_apps(&mut a, &mut b);
    pair_apps(&mut b, &mut a);
    let a_ep = sign_in(&mut a, &fleet);
    sign_in(&mut b, &fleet);
    until("linked", || all_linked(&mut [&mut a, &mut b]));
    a.kill();
    let crash = [("MOUSSE_HELPER_TEST_CRASH", Path::new("device-taken-off"))];
    a = desks[0].start_with(&fleet, &crash);
    until("linked again", || all_linked(&mut [&mut a, &mut b]));
    a.start("plus.device.remove", json!({"identity": b.identity}));
    assert_eq!(a.exit_within(WAIT), Some(86), "{}", a.err());
    a = desks[0].start(&fleet);
    until("gone on both sides", || {
        lists_nothing(&mut a) && lists_nothing(&mut b)
    });
    until("the servers know", || {
        fleet.plus.linked_endpoints() == [a_ep]
    });
    assert_eq!(removing(&mut a), Vec::<String>::new());
}

/// A device removed and paired again by hand before the servers heard of
/// the removal: the pairing stays when they do.
#[test]
fn a_pairing_made_while_the_removal_waits_stands() {
    let fleet = Fleet::start(1);
    let desks = Desk::pair("again");
    let (mut a, mut b) = (desks[0].start(&fleet), desks[1].start(&fleet));
    sign_in(&mut a, &fleet);
    sign_in(&mut b, &fleet);
    until("linked", || all_linked(&mut [&mut a, &mut b]));
    fleet
        .plus
        .refuse_path("/v1/account/unlink", Some("internal"));
    let (a_id, b_id) = (a.identity.clone(), b.identity.clone());
    let removed = a.call("plus.device.remove", json!({"identity": b_id}));
    assert_eq!(removed["account"], "waiting", "{removed}");
    pair_apps(&mut a, &mut b);
    pair_apps(&mut b, &mut a);
    a.kill();
    a = desks[0].start(&fleet);
    fleet.plus.refuse_path("/v1/account/unlink", None);
    a.event("account.removed", |m| m["identity"] == b_id.as_str());
    let by_hand = |id: &String| [(id.clone(), "local".to_owned())];
    until("only the pairing links them", || {
        entries(&mut a) == by_hand(&b_id) && entries(&mut b) == by_hand(&a_id)
    });
    let ids: [Value; 2] = [json!(peers(&mut a)), json!(peers(&mut b))];
    assert_eq!(ids, [json!([b_id]), json!([a_id])]);
}
