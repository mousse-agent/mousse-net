//! What a computer says of a device it can't reach, and what it does about
//! it (`crates/mousse-helper/src/app/failures.rs`, `recheck.rs`).
//!
//! Every test runs two real helpers, each with its own profile and sockets,
//! and the journeys restart both in the middle and end by reading what both
//! sides list.

mod common;
#[path = "common/computer.rs"]
mod computer;

use std::io::ErrorKind;
use std::net::TcpListener;
use std::path::Path;
use std::time::Duration;

use common::*;
use computer::*;
use serde_json::{json, Value};

/// Long enough for several automatic tries.
const A_WHILE: Duration = Duration::from_millis(900);

/// B is paired with A and calls it; A only lets it in.
fn one_way(tag: &str) -> (Computer, Computer) {
    let mut a = Computer::new(tag, "hostA");
    let mut b = Computer::new(tag, "peerB");
    pair_apps(&mut a.app, &mut b.app);
    (a, b)
}

fn dial_state(at: &mut Computer, other: &str) -> Value {
    at.only(other)["dial_state"].clone()
}

fn route_at(at: &mut Computer, other: &str, destination: &str) -> Value {
    let row = at.only(other);
    let routes = row["routes"].as_array().unwrap();
    let found = routes.iter().find(|r| r["destination"] == destination);
    found.cloned().unwrap_or_else(|| panic!("{row}"))
}

/// Every refusal the app reads has a sentence beside its code.
fn assert_told(value: &Value, code: &str) {
    assert_eq!(value["why"], code, "{value}");
    let words = value["reason"].as_str().unwrap_or_default();
    assert!(words.contains(' ') && !words.contains("()"), "{value}");
}

/// The connections made to `at` so far.
fn callers(at: &TcpListener) -> usize {
    let mut n = 0;
    loop {
        match at.accept() {
            Ok(_) => n += 1,
            Err(e) if e.kind() == ErrorKind::WouldBlock => return n,
            Err(e) => panic!("{e}"),
        }
    }
}

/// Journey: another computer has the address B knew A by. B says so, also
/// after a restart, and calls there no more. Once A is back at its address
/// the owner's Connect is all it takes, and both list each other as before.
#[test]
fn another_computer_at_the_address_is_named_and_not_called_again() {
    let (mut a, mut b) = one_way("other");
    let (a_id, b_id) = (a.id(), b.id());
    until("B is connected", || b.connected_to(&a_id));
    a.app.kill();
    let other_end = Endpoint::init("dev-other-x");
    let mut other = Computer::start(&other_end, "hostX", a.port, &[]);

    until("B says that another computer answers", || {
        dial_state(&mut b, &a_id)["why"] == "pin_mismatch"
    });
    let failed = b.app.event("dial.failed", |m| m["why"] == "pin_mismatch");
    assert_told(&failed, "pin_mismatch");
    assert_eq!(failed["retry_ms"], Value::Null, "{failed}");
    other.kill();
    // Whoever is there now, B does not call.
    let there = TcpListener::bind(("127.0.0.1", a.port)).unwrap();
    there.set_nonblocking(true).unwrap();
    for restarted in [false, true] {
        if restarted {
            b.restart();
        }
        std::thread::sleep(A_WHILE);
        assert_eq!(callers(&there), 0, "called again (restarted: {restarted})");
        let state = dial_state(&mut b, &a_id);
        assert_eq!(state["state"], "parked", "{state}");
        assert_told(&state, "pin_mismatch");
        assert!(
            state["reason"].as_str().unwrap().contains(&a.route()),
            "which address: {state}"
        );
        let route = route_at(&mut b, &a_id, &a.route());
        assert_eq!(route["last_error"]["code"], "pin_mismatch", "{route}");
    }
    // The owner's Connect tries once. No answer is no news about the key.
    let refused = b.app.request("dial", json!({"identity": a_id}));
    assert_eq!(refused["error"], "unreachable", "{refused}");
    assert_eq!(callers(&there), 1, "{refused}");
    let route = route_at(&mut b, &a_id, &a.route());
    assert_eq!(route["last_error"]["code"], "pin_mismatch", "{route}");
    drop(there);

    a.restart();
    std::thread::sleep(A_WHILE);
    assert!(!b.connected_to(&a_id));
    b.app.call("dial", json!({"identity": a_id}));
    b.restart();
    a.restart();
    until("B is connected again", || b.connected_to(&a_id));
    let route = route_at(&mut b, &a_id, &a.route());
    assert_eq!(route["last_error"], Value::Null, "{route}");
    assert_eq!(b.only(&a_id)["paired"], true);
    let row = a.only(&b_id);
    assert_eq!(row["sources"], json!(["local"]), "{row}");
}

/// Journey: A stops letting B in, while A still calls B. B says that A
/// refuses it for as long as that is so: A calling in changes nothing, nor
/// does a restart of both. Let in again, B's own call is all it takes.
#[test]
fn a_refusal_is_shown_until_the_device_takes_us_again() {
    let (mut a, mut b) = pair("refuse");
    let (a_id, b_id) = (a.id(), b.id());
    both_connected(&mut a, &mut b);
    let grant = a.only(&b_id)["grant"].clone();
    a.app.call("grant.remove", json!({"grant": grant}));
    until("B is refused", || {
        dial_state(&mut b, &a_id)["why"] == "not_authorized"
    });
    let first = dial_state(&mut b, &a_id);
    assert_eq!(first["state"], "parked", "{first}");
    assert_told(&first, "not_authorized");
    assert!(first["since"].as_u64().unwrap() > 0, "{first}");

    for _ in 0..2 {
        a.restart();
        b.restart();
        until("A calls B", || a.connected_to(&b_id));
        until("B lists the connection A made", || {
            b.only(&a_id)["active"]["in"]["way"] == "lan"
        });
        // Said all along, also while B asks once more after its start.
        until("B tried once and stopped", || {
            let now = dial_state(&mut b, &a_id);
            assert_told(&now, "not_authorized");
            now["state"] == "parked"
        });
        // A Connect that is refused again still says so.
        let refused = b.app.request("dial", json!({"identity": a_id}));
        assert_told(&refused, "not_authorized");
    }

    a.app
        .call("grant.add", json!({"identity": b_id, "name": "peerB"}));
    b.app.call("dial", json!({"identity": a_id}));
    let now = dial_state(&mut b, &a_id);
    assert_eq!(
        (&now["state"], &now["why"]),
        (&json!("connected"), &Value::Null),
        "{now}"
    );
    a.restart();
    b.restart();
    both_connected(&mut a, &mut b);
    assert_eq!(a.only(&b_id)["paired"], true);
    assert_eq!(b.only(&a_id)["paired"], true);
}

/// A refusal that arrives after the two paired again was about the pairing
/// before: the call that got it goes on and connects.
#[test]
fn a_refusal_of_the_pairing_before_does_not_count() {
    let (mut a, mut b) = one_way("late");
    let (a_id, b_id) = (a.id(), b.id());
    also_knows(&mut a.app, &b_id);
    let grant = a.only(&b_id)["grant"].clone();
    a.app.call("grant.remove", json!({"grant": grant}));
    let hold = b.end.dir.join("held");
    let hook = format!("dial-failed={}", hold.display());
    b.restart_with(&[("MOUSSE_HELPER_TEST_HOLD", Path::new(&hook))]);
    until("A refused B, and B has not looked yet", || hold.exists());
    std::fs::remove_file(&hold).unwrap();
    until("B stopped trying", || {
        dial_state(&mut b, &a_id)["state"] == "parked"
    });
    let call = b.app.start("dial", json!({"identity": a_id}));
    until("the owner's call was refused too", || hold.exists());
    pair_apps(&mut a.app, &mut b.app);
    std::fs::remove_file(&hold).unwrap();
    let reply = b.app.reply(call);
    assert!(reply["conn"].is_u64(), "{reply}");
    let state = dial_state(&mut b, &a_id);
    assert_eq!(state["state"], "connected", "{state}");
    assert_eq!(state["why"], Value::Null, "{state}");
}

/// The owner's Connect goes by the routes there are now: a call that was
/// out before a route was added does not answer for it.
#[test]
fn a_connect_takes_the_route_added_while_a_call_was_out() {
    let (mut a, mut b) = one_way("added");
    let a_id = a.id();
    until("B is connected", || b.connected_to(&a_id));
    a.port = free_port();
    a.restart();
    let hold = b.end.dir.join("held");
    let hook = format!("dial-failed={}", hold.display());
    b.restart_with(&[("MOUSSE_HELPER_TEST_HOLD", Path::new(&hook))]);
    until("B's call to the old address failed", || hold.exists());
    let added = json!({"identity": a_id, "name": "hostA", "routes": [a.route()]});
    b.app.call("peer.add", added);
    let call = b.app.start("dial", json!({"identity": a_id}));
    // The Connect waits its turn behind that call.
    std::thread::sleep(A_WHILE);
    std::fs::remove_file(&hold).unwrap();
    let reply = b.app.reply(call);
    assert!(reply["conn"].is_u64(), "{reply}");
}

/// Journey: A lets B in and knows no address of it. A says what is missing.
/// The owner adds B's address, though this device came from a grant alone,
/// and from then on A calls B as well, also after a restart of both.
#[test]
fn a_device_that_was_only_let_in_gets_a_route_and_is_called() {
    let (mut a, mut b) = one_way("letin");
    let (a_id, b_id) = (a.id(), b.id());
    let row = a.only(&b_id);
    assert_eq!(row["paired"], false, "{row}");
    assert_eq!(row["ways"], json!(ALL_WAYS), "{row}");
    // B is not one that takes A: the address answers, and says so.
    let refused = ask_route(&mut a.app, &b_id, json!(b.route()), false);
    assert_eq!(refused["error"], "not_authorized", "{refused}");
    b.app
        .call("grant.add", json!({"identity": a_id, "name": "hostA"}));
    let added = ask_route(&mut a.app, &b_id, json!(b.route()), false);
    assert_eq!(added["way"], "lan", "{added}");
    both_connected(&mut a, &mut b);
    a.restart();
    b.restart();
    both_connected(&mut a, &mut b);
    for (at, other) in [(&mut a, &b_id), (&mut b, &a_id)] {
        let row = at.only(other);
        assert_eq!(row["paired"], true, "{row}");
        assert_eq!(row["ways"], json!(ALL_WAYS), "{row}");
        assert_eq!(row["active"]["out"]["way"], "lan", "{row}");
        assert_eq!(row["active"]["in"]["way"], "lan", "{row}");
    }

    // Without any address there is nothing to try, and it says so.
    let gone = json!({"identity": b_id, "destination": b.route()});
    a.app.call("peer.route.remove", gone);
    let refused = a.app.request("dial", json!({"identity": b_id}));
    assert_eq!(refused["error"], "unreachable", "{refused}");
    assert_told(&refused, "no_routes");
    assert_eq!(
        refused["missing"],
        json!(["lan_off", "no_manifest"]),
        "{refused}"
    );
}

/// Journey: B turns the way A uses off, and later on again. A shows on that
/// route that B doesn't allow it, and a call from B is enough for A to look
/// again and drop it, long before A's own next try.
#[test]
fn a_way_the_other_side_turned_off_is_shown_and_looked_at_again() {
    let slow = [
        ("MOUSSE_NET_KEEP_RETRY_FIRST_MS", Path::new("1000")),
        ("MOUSSE_NET_KEEP_RETRY_MAX_MS", Path::new("120000")),
    ];
    let (mut a, mut b) = pair("offthere");
    let (a_id, b_id) = (a.id(), b.id());
    both_connected(&mut a, &mut b);
    ways(&mut b, &a_id, &["relay"]);
    a.restart_with(&slow);
    b.restart();
    let refused = |a: &mut Computer, b: &Computer| {
        route_at(a, &b_id, &b.route())["last_error"]["code"] == "route_not_allowed"
    };
    until("A shows what B refused", || refused(&mut a, &b));
    let state = dial_state(&mut a, &b_id);
    assert_told(&state, "route_not_allowed");
    // A's own next try is minutes away by now, as after a long time off.
    let gone = json!({"identity": b_id, "ways": ["lan"]});
    a.app.call("peer.set_ways", gone);
    ways(&mut b, &a_id, &ALL_WAYS);
    until("A dropped it", || !refused(&mut a, &b));
    a.restart();
    b.restart();
    both_connected(&mut a, &mut b);
    assert!(!refused(&mut a, &b));
    assert_eq!(a.only(&b_id)["paired"], true);
    assert_eq!(b.only(&a_id)["paired"], true);
}

/// Journey: the home network, with each computer's own LAN route off on the
/// one that calls. A's address changes while B is off. B looks for A on the
/// LAN and finds it, though B itself can't be reached there.
#[test]
fn a_computer_with_its_own_lan_route_off_still_finds_the_others() {
    let (mut a, mut b) = one_way("home");
    let (a_id, b_id) = (a.id(), b.id());
    until("B is connected", || b.connected_to(&a_id));
    std::fs::write(
        b.end.dir.join("routes.json"),
        r#"{"lan": false, "tailnet": false}"#,
    )
    .unwrap();
    a.port = free_port();
    a.restart();
    let found = b.end.dir.join("found.txt");
    std::fs::write(&found, format!("127.0.0.1:{}\n", a.port)).unwrap();
    let browse = [("MOUSSE_HELPER_BROWSE_FILE", found.as_path())];
    for _ in 0..2 {
        b.restart_with(&browse);
        let hello = b.app.hello();
        assert_eq!(hello["routes"], json!([]), "B can't be reached: {hello}");
        until("B found A", || b.connected_to(&a_id));
    }
    let row = b.only(&a_id);
    assert_eq!(row["active"]["out"]["address"], a.route().as_str(), "{row}");
    let row = a.only(&b_id);
    assert_eq!(row["active"]["in"]["way"], "lan", "{row}");
}

/// Journey: the owner turns a way off while a call over it is just coming
/// up. In the one step that call never opens, what was open closes, and
/// neither side is back on it, also after a restart.
#[test]
fn a_call_under_way_does_not_outlive_its_way() {
    let (mut a, mut b) = pair("underway");
    let (a_id, b_id) = (a.id(), b.id());
    both_connected(&mut a, &mut b);
    let hold = a.end.dir.join("held");
    let hook = format!("dial-publish={}", hold.display());
    a.restart_with(&[("MOUSSE_HELPER_TEST_HOLD", Path::new(&hook))]);
    until("A's call to B is about to open", || hold.exists());
    until("B is in", || a.only(&b_id)["active"]["in"]["way"] == "lan");
    let off = ways(&mut a, &b_id, &["relay"]);
    assert_eq!(off["changed"], true, "{off}");
    assert_eq!(a.only(&b_id)["active"], json!({}));
    std::fs::remove_file(&hold).unwrap();
    std::thread::sleep(A_WHILE);
    assert_eq!(outbound_ups(&a.app, &b_id), 0, "the call opened");
    assert_eq!(
        (a.live(&b_id), a.only(&b_id)["active"].clone()),
        (0, json!({}))
    );
    a.restart();
    b.restart();
    std::thread::sleep(A_WHILE);
    assert_eq!((a.live(&b_id), b.live(&a_id)), (0, 0));
    assert_eq!(a.only(&b_id)["ways"], json!(["relay"]));
    assert_eq!(b.only(&a_id)["active"], json!({}));
}

/// `peers.list` says which connection each direction is on, and
/// `peer.active.select` which one the app uses: its own, or the one the
/// device opened. Each change is told.
#[test]
fn the_list_says_what_is_in_use_and_the_app_picks_it() {
    let (mut a, mut b) = pair("active");
    let (a_id, b_id) = (a.id(), b.id());
    both_connected(&mut a, &mut b);
    until("B is in", || a.only(&b_id)["active"]["in"].is_object());
    let active = a.only(&b_id)["active"].clone();
    let (out, into) = (active["out"].clone(), active["in"].clone());
    assert_eq!(
        (
            &out["way"],
            &out["address"],
            &out["selected"],
            &out["reversed"]
        ),
        (
            &json!("lan"),
            &json!(b.route()),
            &json!(false),
            &json!(false)
        ),
        "{active}"
    );
    assert_eq!(into["way"], "lan", "{active}");
    assert_ne!(into["conn"], out["conn"]);
    for (conn, reversed) in [(&into["conn"], true), (&out["conn"], false)] {
        let told = a.app.events("peer.routes.changed").len();
        let reply = a.app.call(
            "peer.active.select",
            json!({"identity": b_id, "conn": conn}),
        );
        let shown = &reply["active"]["out"];
        assert_eq!(
            (&shown["conn"], &shown["selected"], &shown["reversed"]),
            (conn, &json!(true), &json!(reversed)),
            "{reply}"
        );
        assert_eq!(a.only(&b_id)["active"], reply["active"]);
        assert!(a.app.events("peer.routes.changed").len() > told);
    }
    for (fields, code) in [
        (json!({"identity": b_id, "conn": 9999}), "no_conn"),
        (json!({"identity": b_id}), "bad_request"),
        (json!({"identity": a_id, "conn": out["conn"]}), "no_peer"),
    ] {
        let refused = a.app.request("peer.active.select", fields.clone());
        assert_eq!(refused["error"], code, "{fields}: {refused}");
    }
    let measured = a.app.call(
        "peer.routes.refresh",
        json!({"identity": b_id, "asked": true}),
    );
    assert_eq!(measured["routes"], json!([b.route()]), "{measured}");
    until("the route has a round trip", || {
        route_at(&mut a, &b_id, &b.route())["ms"].is_u64()
    });
}
