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
use common::{pair_apps, set_ways, App};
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

/// The same, and the computer quits before its device records followed the
/// sign-out. When it starts again nothing is left to end, and the other one
/// is told all the same.
#[test]
fn a_sign_out_cut_short_by_a_quit_still_reaches_the_other_computer() {
    let fleet = Fleet::start(1);
    let desks = Desk::pair("cut");
    let (mut a, mut b) = (desks[0].start(&fleet), desks[1].start(&fleet));
    sign_in(&mut a, &fleet);
    sign_in(&mut b, &fleet);
    until("linked", || all_linked(&mut [&mut a, &mut b]));
    b.kill();
    a.kill();
    fleet.plus.refuse_all(Some("internal"));

    let held = desks[0].end.dir.join("held");
    let hold = format!("records-follow={}", held.display());
    a = desks[0].start_with(&fleet, &[("MOUSSE_HELPER_TEST_HOLD", Path::new(&hold))]);
    sign_out(&mut a);
    until("the sign-out waits for its records", || held.exists());
    let read = |name: &str| std::fs::read_to_string(desks[0].end.dir.join(name)).unwrap();
    until("the grant is gone", || {
        !read("grants.json").contains(&b.identity)
    });
    a.kill();
    let peers: Value = serde_json::from_str(&read("peers.json")).unwrap();
    let row = peers["peers"].as_array().unwrap().iter();
    let row = row.clone().find(|p| p["identity"] == b.identity.as_str());
    assert_eq!(
        row.unwrap()["account"],
        true,
        "the records followed already"
    );

    // `a` is asked nothing: a list it reads would bring its records in line.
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

/// What `app` still has to tell computers it removed.
fn untold(app: &mut App) -> Vec<String> {
    let list = app.call("peers.list", json!({}));
    let all = list["ended"].as_array().unwrap().iter();
    all.map(|r| r["identity"].as_str().unwrap().to_owned())
        .collect()
}

/// Journey: two computers linked by the Mousse ID alone. One is off and the
/// servers cannot be reached; the other removes it. The answer says that
/// nobody was told. The two meet again, still without the servers, after a
/// restart of the first: the removed one drops it then.
#[test]
fn a_computer_linked_only_by_the_account_hears_of_its_removal() {
    let fleet = Fleet::start(1);
    let desks = Desk::pair("only");
    let (mut a, mut b) = (desks[0].start(&fleet), desks[1].start(&fleet));
    let a_ep = sign_in(&mut a, &fleet);
    sign_in(&mut b, &fleet);
    until("linked", || all_linked(&mut [&mut a, &mut b]));
    b.kill();
    fleet.plus.refuse_all(Some("internal"));
    let b_id = b.identity.clone();
    let removed = a.call("plus.device.remove", json!({"identity": b_id}));
    assert_eq!(
        (&removed["state"], &removed["device"], &removed["account"]),
        (&json!("waiting"), &json!("waiting"), &json!("waiting")),
        "{removed}"
    );
    a.kill();
    a = desks[0].start(&fleet);
    assert!(lists_nothing(&mut a));
    assert_eq!(untold(&mut a), std::slice::from_ref(&b_id));

    b = desks[1].start(&fleet);
    // Control `taken-off-untold`.
    until("the removed computer hears of it", || lists_nothing(&mut b));
    until("nothing is left to tell", || untold(&mut a).is_empty());
    assert_eq!(removing(&mut a), std::slice::from_ref(&b_id));

    fleet.plus.refuse_all(None);
    until("the servers know too", || {
        fleet.plus.linked_endpoints() == [a_ep]
    });
    assert!(lists_nothing(&mut a) && lists_nothing(&mut b));
}

/// The same with the two away from each other: only the relay is between
/// them, and the servers say nothing of the account.
#[test]
fn a_removed_computer_away_from_home_hears_of_it_through_the_relay() {
    let fleet = Fleet::start(1);
    let desks = Desk::pair("away");
    for desk in &desks {
        std::fs::write(desk.end.dir.join("browse.txt"), "").unwrap();
    }
    let (mut a, mut b) = (desks[0].start(&fleet), desks[1].start(&fleet));
    sign_in(&mut a, &fleet);
    sign_in(&mut b, &fleet);
    until("linked", || all_linked(&mut [&mut a, &mut b]));
    for (app, other) in [(&a, &b), (&b, &a)] {
        app.event("conn.up", |m| {
            m["dir"] == "out" && m["identity"] == other.identity && m["route"]["kind"] == "relay"
        });
    }
    b.kill();
    for path in ["/v1/account/devices", "/v1/account/unlink"] {
        fleet.plus.refuse_path(path, Some("internal"));
    }
    let removed = a.call("plus.device.remove", json!({"identity": b.identity}));
    assert_eq!(removed["device"], "waiting", "{removed}");
    b = desks[1].start(&fleet);
    until("the removed computer hears of it", || lists_nothing(&mut b));
    until("nothing is left to tell", || untold(&mut a).is_empty());
}

/// The removed computer is on a slow line, so what it answers takes a while
/// to get to the relay. It takes the other one off the relay as well, which
/// must not cut its answer off: that computer would go on telling it, and be
/// refused each time, until the servers are back.
#[test]
fn a_removed_computer_on_a_slow_line_gets_its_answer_through_the_relay() {
    let mut fleet = Fleet::start(1);
    fleet.front(0, &[0]);
    let desks = Desk::pair("slowly");
    for desk in &desks {
        std::fs::write(desk.end.dir.join("browse.txt"), "").unwrap();
    }
    let (mut a, mut b) = (desks[0].start(&fleet), desks[1].start(&fleet));
    sign_in(&mut a, &fleet);
    sign_in(&mut b, &fleet);
    until("linked", || all_linked(&mut [&mut a, &mut b]));
    for (app, other) in [(&a, &b), (&b, &a)] {
        app.event("conn.up", |m| {
            m["dir"] == "out" && m["identity"] == other.identity && m["route"]["kind"] == "relay"
        });
    }
    b.kill();
    for path in ["/v1/account/devices", "/v1/account/unlink"] {
        fleet.plus.refuse_path(path, Some("internal"));
    }
    let removed = a.call("plus.device.remove", json!({"identity": b.identity}));
    assert_eq!(removed["device"], "waiting", "{removed}");
    a.kill();
    b = desks[1].start(&fleet);
    b.event("plus.relay", |m| m["interactive"]["state"] == "funded");
    // Its calls take their time from now on; what it tells the relay itself
    // goes over the line it has open already.
    fleet.slow_new(std::time::Duration::from_millis(150));
    a = desks[0].start(&fleet);
    until("the removed computer hears of it", || lists_nothing(&mut b));
    until("nothing is left to tell", || untold(&mut a).is_empty());
}

/// The servers tell the removed computer as well: once they confirmed the
/// removal there is nothing left for this one to say, though the other is
/// still off.
#[test]
fn a_confirmed_removal_leaves_nothing_to_tell() {
    let fleet = Fleet::start(1);
    let desks = Desk::pair("servers");
    let (mut a, mut b) = (desks[0].start(&fleet), desks[1].start(&fleet));
    sign_in(&mut a, &fleet);
    sign_in(&mut b, &fleet);
    until("linked", || all_linked(&mut [&mut a, &mut b]));
    b.kill();
    let removed = a.call("plus.device.remove", json!({"identity": b.identity}));
    assert_eq!(removed["state"], "done", "{removed}");
    assert_eq!(untold(&mut a), Vec::<String>::new());
    b = desks[1].start(&fleet);
    until("the removed computer hears of it", || lists_nothing(&mut b));
}

/// A computer is removed while it is off and signs in again before it hears
/// of that. What the other one then says is about the membership before: the
/// new link stays.
#[test]
fn word_of_an_old_removal_leaves_a_new_link_alone() {
    let fleet = Fleet::start(1);
    let desks = Desk::pair("anew");
    let (mut a, mut b) = (desks[0].start(&fleet), desks[1].start(&fleet));
    let a_ep = sign_in(&mut a, &fleet);
    sign_in(&mut b, &fleet);
    until("linked", || all_linked(&mut [&mut a, &mut b]));
    b.kill();
    fleet.plus.refuse_all(Some("internal"));
    let (a_id, b_id) = (a.identity.clone(), b.identity.clone());
    a.call("plus.device.remove", json!({"identity": b_id}));
    a.kill();
    fleet.plus.refuse_all(None);
    for path in ["/v1/account/devices", "/v1/account/unlink"] {
        fleet.plus.refuse_path_for(a_ep, path, Some("internal"));
    }
    b = desks[1].start(&fleet);
    sign_out(&mut b);
    sign_in(&mut b, &fleet);
    let lists_a = |b: &mut App| peers(b) == std::slice::from_ref(&a_id);
    until("signed in again", || lists_a(&mut b));

    a = desks[0].start(&fleet);
    until("it was told of the removal", || untold(&mut a).is_empty());
    // Control `old-removal-ends-new-link`.
    assert!(lists_a(&mut b));
    assert_eq!(removing(&mut a), std::slice::from_ref(&b_id));

    for path in ["/v1/account/devices", "/v1/account/unlink"] {
        fleet.plus.refuse_path_for(a_ep, path, None);
    }
    until("linked anew", || all_linked(&mut [&mut a, &mut b]));
    until("the old removal is confirmed", || {
        removing(&mut a).is_empty()
    });
    assert!(all_linked(&mut [&mut a, &mut b]));
}

/// A computer signs out, and signs in again before the other one has read
/// what it said: that was about the membership before. The two are paired
/// by hand as well, so their connection carries it.
#[test]
fn an_old_sign_out_read_late_leaves_the_new_link_alone() {
    let fleet = Fleet::start(1);
    let desks = Desk::pair("late");
    let once = desks[1].end.dir.join("once");
    std::fs::create_dir(&once).unwrap();
    let held = once.join("held");
    let hold = format!("sign-out-read={}", held.display());
    let mut a = desks[0].start(&fleet);
    let mut b = desks[1].start_with(&fleet, &[("MOUSSE_HELPER_TEST_HOLD", Path::new(&hold))]);
    pair_apps(&mut a, &mut b);
    pair_apps(&mut b, &mut a);
    sign_in(&mut a, &fleet);
    let b_ep = sign_in(&mut b, &fleet);
    until("linked", || all_linked(&mut [&mut a, &mut b]));
    reach_directly(&mut a, &mut b);
    // The servers do not get there first.
    let list = "/v1/account/devices";
    fleet.plus.refuse_path_for(b_ep, list, Some("internal"));
    sign_out(&mut a);
    until("the sign-out is being read", || held.exists());
    fleet.plus.refuse_path_for(b_ep, list, None);
    sign_in(&mut a, &fleet);
    until("linked anew", || all_linked(&mut [&mut a, &mut b]));
    let done = desks[1].end.dir.join("once").join("held.done");
    std::fs::remove_file(&held).unwrap();
    until("the old word was read", || done.exists());
    // Control `old-sign-out-ends-new-link`.
    assert!(all_linked(&mut [&mut a, &mut b]));
}

/// The same the other way round: a computer reads that it was taken off the
/// Mousse ID, and is signed out and in again before it acts on that. The two
/// stay linked, also after both start again.
#[test]
fn an_old_removal_read_late_leaves_the_new_link_alone() {
    let fleet = Fleet::start(1);
    let desks = Desk::pair("slow");
    let once = desks[1].end.dir.join("once");
    std::fs::create_dir(&once).unwrap();
    let held = once.join("held");
    let hold = format!("taken-off-heard={}", held.display());
    let mut a = desks[0].start(&fleet);
    let mut b = desks[1].start_with(&fleet, &[("MOUSSE_HELPER_TEST_HOLD", Path::new(&hold))]);
    sign_in(&mut a, &fleet);
    sign_in(&mut b, &fleet);
    until("linked", || all_linked(&mut [&mut a, &mut b]));
    reach_directly(&mut a, &mut b);
    fleet
        .plus
        .refuse_path("/v1/account/unlink", Some("internal"));
    let b_id = b.identity.clone();
    a.call("plus.device.remove", json!({"identity": b_id}));
    until("the removal is being heard", || held.exists());
    sign_out(&mut b);
    sign_in(&mut b, &fleet);
    until("linked anew", || all_linked(&mut [&mut a, &mut b]));
    let done = once.join("held.done");
    std::fs::remove_file(&held).unwrap();
    until("the old word was acted on", || done.exists());
    // Control `old-removal-ends-new-link`.
    assert!(all_linked(&mut [&mut a, &mut b]));
    a.kill();
    b.kill();
    a = desks[0].start(&fleet);
    b = desks[1].start(&fleet);
    until("linked after a restart", || {
        all_linked(&mut [&mut a, &mut b])
    });
}

/// A removal from one Mousse ID still waits for the servers when both
/// computers are on another one, and the same computer is taken off that
/// too. The servers confirm this one: the answer says so.
#[test]
fn a_removal_waiting_on_one_mousse_id_says_nothing_of_another() {
    let fleet = Fleet::start(1);
    let desks = Desk::pair("other");
    let (mut a, mut b) = (desks[0].start(&fleet), desks[1].start(&fleet));
    sign_in(&mut a, &fleet);
    sign_in(&mut b, &fleet);
    until("linked", || all_linked(&mut [&mut a, &mut b]));
    let unlink = "/v1/account/unlink";
    fleet.plus.refuse_path(unlink, Some("internal"));
    let b_id = b.identity.clone();
    let removed = a.call("plus.device.remove", json!({"identity": b_id}));
    assert_eq!(removed["account"], "waiting", "{removed}");
    sign_out(&mut a);
    sign_out(&mut b);
    fleet.plus.sign_in_to([0xbd; 16]);
    sign_in(&mut a, &fleet);
    sign_in(&mut b, &fleet);
    until("linked on the other Mousse ID", || {
        all_linked(&mut [&mut a, &mut b])
    });
    a.kill();
    a = desks[0].start(&fleet);
    until("linked after a restart", || {
        all_linked(&mut [&mut a, &mut b])
    });
    fleet.plus.refuse_path(unlink, None);
    let removed = a.call("plus.device.remove", json!({"identity": b_id}));
    // Control `any-removal-waits`.
    assert_eq!(
        (&removed["state"], &removed["account"]),
        (&json!("done"), &json!("done")),
        "{removed}"
    );
    // Control `removal-any-account`: the first Mousse ID is still to hear of
    // its own.
    assert_eq!(removing(&mut a), std::slice::from_ref(&b_id));
    let again = a.call("plus.device.remove", json!({"identity": b_id}));
    assert_eq!(again["state"], "done", "{again}");
    until("the removed computer hears of it", || lists_nothing(&mut b));
}

/// A computer signs out and refuses the other one, and has not looked at
/// that yet when it signs in again and removes it. The refusal was about the
/// link before: the removal is still to be told, also after a restart.
#[test]
fn a_refusal_from_before_does_not_tell_of_a_later_removal() {
    let fleet = Fleet::start(1);
    let desks = Desk::pair("refusal");
    let once = desks[0].end.dir.join("once");
    std::fs::create_dir(&once).unwrap();
    let held = once.join("held");
    let hold = format!("refusal-heard={}", held.display());
    let hold = [("MOUSSE_HELPER_TEST_HOLD", Path::new(&hold))];
    let mut a = desks[0].start_with(&fleet, &hold);
    let mut b = desks[1].start(&fleet);
    sign_in(&mut a, &fleet);
    let b_ep = sign_in(&mut b, &fleet);
    until("linked", || all_linked(&mut [&mut a, &mut b]));
    b.kill();
    fleet
        .plus
        .refuse_path_for(b_ep, "/v1/account/devices", Some("internal"));
    sign_out(&mut a);
    b = desks[1].start(&fleet);
    until("the refusal is about to be looked at", || held.exists());
    until("the other computer hears of the sign-out", || {
        lists_nothing(&mut b)
    });
    b.kill();

    sign_in(&mut a, &fleet);
    let b_id = b.identity.clone();
    until("it is listed again", || {
        peers(&mut a) == std::slice::from_ref(&b_id)
    });
    fleet
        .plus
        .refuse_path("/v1/account/unlink", Some("internal"));
    let removed = a.call("plus.device.remove", json!({"identity": b_id}));
    assert_eq!(removed["device"], "waiting", "{removed}");
    let done = once.join("held.done");
    std::fs::remove_file(&held).unwrap();
    until("the old refusal was looked at", || done.exists());
    // Control `stale-refusal-counts`.
    assert_eq!(untold(&mut a), std::slice::from_ref(&b_id));
    a.kill();
    a = desks[0].start(&fleet);
    assert_eq!(untold(&mut a), std::slice::from_ref(&b_id));

    // Still on the Mousse ID for the servers, it hears of it when they meet.
    fleet
        .plus
        .refuse_path_for(b_ep, "/v1/account/devices", None);
    b = desks[1].start(&fleet);
    until("the removed computer hears of it", || {
        untold(&mut a).is_empty() && lists_nothing(&mut b)
    });
}

/// Journey: a device is removed while the servers cannot be reached, and
/// this computer signs out before they are back. The app still sees that the
/// removal waits; the next sign-in to the same Mousse ID finishes it, and
/// the removed device is back on no computer.
#[test]
fn a_removal_outlives_a_sign_out() {
    let fleet = Fleet::start(1);
    let desks = Desk::group("outlives", ["left", "middle", "right"]);
    let [mut a, mut b, mut c] = [0, 1, 2].map(|i: usize| desks[i].start(&fleet));
    sign_in(&mut a, &fleet);
    let b_ep = sign_in(&mut b, &fleet);
    let c_ep = sign_in(&mut c, &fleet);
    until("linked", || all_linked(&mut [&mut a, &mut b, &mut c]));
    b.kill();
    let unlink = "/v1/account/unlink";
    fleet.plus.refuse_path(unlink, Some("internal"));
    let b_id = b.identity.clone();
    let removed = a.call("plus.device.remove", json!({"identity": b_id}));
    assert_eq!(removed["account"], "waiting", "{removed}");
    let waits = |a: &mut App| {
        let status = a.call("account.status", json!({}));
        let all = status["removing"].as_array().unwrap().clone();
        assert!(all.iter().all(|r| r["name"].is_string()), "{status}");
        all.len() == 1 && all[0]["identity"] == b_id.as_str()
    };
    assert!(waits(&mut a));
    sign_out(&mut a);
    // Control `sign-out-drops-removals`.
    assert!(waits(&mut a));
    a.kill();
    a = desks[0].start(&fleet);
    assert!(waits(&mut a) && lists_nothing(&mut a));
    assert!(peers(&mut c).contains(&b_id));

    let a_ep = sign_in(&mut a, &fleet);
    let c_id = c.identity.clone();
    until("signed in again", || peers(&mut a).contains(&c_id));
    assert!(waits(&mut a) && !peers(&mut a).contains(&b_id));
    assert!(fleet.plus.linked_endpoints().contains(&b_ep));
    fleet.plus.refuse_path(unlink, None);
    until("gone from the third computer too", || {
        all_linked(&mut [&mut a, &mut c])
    });
    assert_eq!(removing(&mut a), Vec::<String>::new());
    let mut left = fleet.plus.linked_endpoints();
    left.sort_unstable();
    let mut want = [a_ep, c_ep];
    want.sort_unstable();
    assert_eq!(left, want);
}

/// Journey: two computers paired by hand and linked by the Mousse ID too.
/// Both owners end the pairing in the same moment, with and without a block.
/// Both answers say that it is done, though the Mousse ID still links the
/// two, neither has anything left to tell, also after a restart, and a new
/// pairing by hand stays.
#[test]
fn two_ends_at_once_settle_each_other_on_one_mousse_id() {
    for block in [false, true] {
        let fleet = Fleet::start(1);
        let desks = Desk::pair(if block { "crossb" } else { "cross" });
        // What is settled was settled by the first try.
        let once = [("MOUSSE_NET_END_RETRY_FIRST_MS", Path::new("60000"))];
        let start = |i: usize| desks[i].start_with(&fleet, &once);
        let (mut a, mut b) = (start(0), start(1));
        pair_apps(&mut a, &mut b);
        pair_apps(&mut b, &mut a);
        sign_in(&mut a, &fleet);
        sign_in(&mut b, &fleet);
        until("linked", || all_linked(&mut [&mut a, &mut b]));
        reach_directly(&mut a, &mut b);
        let (a_id, b_id) = (a.identity.clone(), b.identity.clone());

        let of = |other: &String| json!({"identity": other, "block": block});
        let ids = [
            a.start("peer.unpair", of(&b_id)),
            b.start("peer.unpair", of(&a_id)),
        ];
        // Control `crossed-ends-wait`.
        for done in [a.reply(ids[0]), b.reply(ids[1])] {
            assert_eq!(done["unpaired"], true, "block: {block}: {done}");
            assert_eq!(done["state"], "done", "block: {block}: {done}");
        }
        let by_hand = |app: &mut App| entries(app).iter().any(|(_, source)| source == "local");
        for restarted in [false, true] {
            if restarted {
                a.kill();
                b.kill();
                (a, b) = (start(0), start(1));
            }
            for app in [&mut a, &mut b] {
                assert_eq!(untold(app), Vec::<String>::new(), "block: {block}");
                assert!(!by_hand(app), "block: {block}");
            }
            if !block {
                until("the Mousse ID links them", || {
                    all_linked(&mut [&mut a, &mut b])
                });
            }
        }

        // An invitation lifts the blocks of an earlier second.
        std::thread::sleep(std::time::Duration::from_millis(1100));
        pair_apps(&mut a, &mut b);
        pair_apps(&mut b, &mut a);
        for restarted in [false, true] {
            if restarted {
                a.kill();
                b.kill();
                (a, b) = (start(0), start(1));
            }
            until("linked again", || all_linked(&mut [&mut a, &mut b]));
            reach_directly(&mut a, &mut b);
            assert!(by_hand(&mut a) && by_hand(&mut b), "block: {block}");
        }
    }
}

/// Both computers blocked each other, and pair again by hand. The first list
/// that has the pairing has the Mousse ID's link as well, on both sides,
/// also while the servers are gone. So a removal right after it, with a block
/// or not, is not undone, also after a restart.
#[test]
fn pairing_again_after_a_block_brings_the_mousse_id_link_back_at_once() {
    for block in [false, true] {
        let fleet = Fleet::start(1);
        let desks = Desk::pair(if block { "gapb" } else { "gap" });
        let (mut a, mut b) = (desks[0].start(&fleet), desks[1].start(&fleet));
        pair_apps(&mut a, &mut b);
        pair_apps(&mut b, &mut a);
        sign_in(&mut a, &fleet);
        sign_in(&mut b, &fleet);
        until("linked", || all_linked(&mut [&mut a, &mut b]));
        reach_directly(&mut a, &mut b);
        let (a_id, b_id) = (a.identity.clone(), b.identity.clone());
        a.call("peer.unpair", json!({"identity": b_id, "block": true}));
        b.call("peer.unpair", json!({"identity": a_id, "block": true}));
        assert!(lists_nothing(&mut a) && lists_nothing(&mut b));

        // No list can come in between.
        fleet.plus.refuse_all(Some("internal"));
        std::thread::sleep(std::time::Duration::from_millis(1100));
        pair_apps(&mut a, &mut b);
        pair_apps(&mut b, &mut a);
        // Control `unblock-waits-for-list`.
        assert!(all_linked(&mut [&mut a, &mut b]), "block: {block}");

        a.call("peer.unpair", json!({"identity": b_id, "block": block}));
        let by_hand = |app: &mut App| entries(app).iter().any(|(_, source)| source == "local");
        for restarted in [false, true] {
            if restarted {
                a.kill();
                b.kill();
                (a, b) = (desks[0].start(&fleet), desks[1].start(&fleet));
            }
            until("the pairing is over on both sides", || {
                !by_hand(&mut a) && !by_hand(&mut b)
            });
            if block {
                // Control `kept-out-not-told`.
                until("gone on both sides", || {
                    lists_nothing(&mut a) && lists_nothing(&mut b)
                });
            } else {
                until("the Mousse ID links them", || {
                    all_linked(&mut [&mut a, &mut b])
                });
            }
        }
    }
}

/// Two computers that only the Mousse ID links: one keeps the other out. The
/// other one hears it and lists it no more, also after a restart, until the
/// two pair again.
#[test]
fn a_computer_that_is_kept_out_lists_the_other_no_more() {
    let fleet = Fleet::start(1);
    let desks = Desk::pair("keptout");
    let (mut a, mut b) = (desks[0].start(&fleet), desks[1].start(&fleet));
    sign_in(&mut a, &fleet);
    sign_in(&mut b, &fleet);
    until("linked", || all_linked(&mut [&mut a, &mut b]));
    reach_directly(&mut a, &mut b);
    let b_id = b.identity.clone();
    a.call("peer.unpair", json!({"identity": b_id, "block": true}));
    // Controls `kept-out-not-told` and `kept-out-stays-listed`.
    until("the other one drops it", || lists_nothing(&mut b));
    a.kill();
    b.kill();
    (a, b) = (desks[0].start(&fleet), desks[1].start(&fleet));
    assert!(lists_nothing(&mut a) && lists_nothing(&mut b));
    // An invitation lifts the blocks of an earlier second.
    std::thread::sleep(std::time::Duration::from_millis(1100));
    pair_apps(&mut a, &mut b);
    pair_apps(&mut b, &mut a);
    until("linked again", || all_linked(&mut [&mut a, &mut b]));
}

/// Journey: a computer that is paired by hand too is off, and this one may
/// not call it. It is taken off the Mousse ID: the servers know at once. It
/// starts again, calls and hears that the pairing ended, and then there is
/// nothing left to tell.
#[test]
fn a_removed_computer_that_is_never_called_leaves_nothing_to_tell() {
    let fleet = Fleet::start(1);
    let desks = Desk::pair("uncalled");
    let (mut a, mut b) = (desks[0].start(&fleet), desks[1].start(&fleet));
    pair_apps(&mut a, &mut b);
    sign_in(&mut a, &fleet);
    sign_in(&mut b, &fleet);
    until("linked", || all_linked(&mut [&mut a, &mut b]));
    let b_id = b.identity.clone();
    b.kill();
    set_ways(&mut a, &b_id, &[]);
    let removed = a.call("plus.device.remove", json!({"identity": b_id}));
    assert_eq!(removed["account"], "done", "{removed}");
    assert_eq!(removed["device"], "waiting", "{removed}");
    assert_eq!(untold(&mut a), std::slice::from_ref(&b_id));
    b = desks[1].start(&fleet);
    until("the removed computer drops it", || lists_nothing(&mut b));
    // Control `half-told-waits`.
    until("nothing is left to tell", || untold(&mut a).is_empty());
}
