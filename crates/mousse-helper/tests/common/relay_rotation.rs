//! E-R4 cases: manifests, stale-manifest dialling and manual key rotation
//! through the app channel, against a real `mousse-relay` (Phase 3 §B.4
//! and §B.11). `app_relay_rotation.rs` runs them against a relay on
//! loopback (`phase3.relay-rotation`), `app_relay_remote.rs` against a
//! relay on another machine (`phase3.relay-rotation-cross`). The including
//! test file names the relay fixture `relay_fixture`.

use std::path::Path;
use std::time::{Duration, Instant};

use crate::common::*;
use crate::relay_fixture::TestRelay as Relay;
use serde_json::{json, Value};

/// These tests pin relay-route behaviour (which route a session uses, its
/// bulk companion, what closes on removal or rotation). Direct QUIC is on
/// by default and on loopback would move the session off the relay, so
/// its kill switch is set here; QUIC paths are tested in `app_quic`.
const FAST: [(&str, &str); 5] = [
    ("VIA_RELAY_RETRY_FIRST_MS", "100"),
    ("VIA_RELAY_CHECK_MS", "100"),
    ("KEEP_RETRY_FIRST_MS", "100"),
    ("KEEP_RETRY_MAX_MS", "500"),
    ("QUIC", "0"),
];

fn manual_clock() -> [(&'static str, &'static Path); 1] {
    [("MOUSSE_HELPER_MANUAL_CLOCK", Path::new("1"))]
}

fn enroll(app: &mut App, relay: &Relay) -> String {
    let reply = app.call("relay.enroll", json!({"link": relay.link()}));
    assert_eq!(reply["relay"]["state"], "registered", "{reply}");
    reply["relay"]["id"].as_str().unwrap().to_owned()
}

fn wait_listed(host: &mut App, identity: &str) {
    let start = Instant::now();
    loop {
        let list = host.call("grants.list", json!({}));
        if list["grants"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["identity"] == identity && g["relay"] == "listed")
        {
            return;
        }
        assert!(start.elapsed() < WAIT, "{identity} never listed");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn wait_registered(app: &mut App) {
    let start = Instant::now();
    loop {
        let list = app.call("relay.list", json!({}));
        if list["relays"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["state"] == "registered")
        {
            return;
        }
        assert!(start.elapsed() < WAIT, "never registered again: {list}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// `relay.rotate`, sent once the relay registration is up. The helper
/// refuses a rotation with `not_registered` while its registration is
/// reconnecting ("try again once it is"), and a registration can end and
/// come back at any time, so the caller retries on exactly that refusal.
fn rotate(app: &mut App, id: &str) -> Value {
    let start = Instant::now();
    loop {
        wait_registered(app);
        let reply = app.request("relay.rotate", json!({"relay": id}));
        if reply["error"] != "not_registered" {
            assert!(reply.get("error").is_none(), "{reply}");
            return reply;
        }
        assert!(
            start.elapsed() < WAIT,
            "never registered to rotate: {reply}"
        );
    }
}

/// Wait until the relay took the new key: it is current, the old one in
/// its overlap.
fn wait_rotated(app: &mut App) {
    let start = Instant::now();
    loop {
        let list = app.call("relay.list", json!({}));
        let r = &list["relays"][0];
        if r["new_key_pending"] == false && r["rotating_until"].is_u64() {
            return;
        }
        assert!(
            start.elapsed() < WAIT,
            "the new key never registered: {list}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn dial_up(from: &mut App, to: &str) -> Value {
    let start = Instant::now();
    loop {
        let reply = from.request("dial", json!({"identity": to}));
        if let Some(conn) = reply["conn"].as_u64() {
            return from.event("conn.up", |m| m["conn"] == conn);
        }
        assert!(start.elapsed() < WAIT, "dial never worked: {reply}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// The manifest sequence `app` keeps for `host` (0: none).
fn sequence(app: &mut App, host: &str) -> u64 {
    peer_of(app, host)["relay"]["manifest"]["sequence"]
        .as_u64()
        .unwrap_or(0)
}

fn wait_sequence_above(app: &mut App, host: &str, above: u64) -> u64 {
    let start = Instant::now();
    loop {
        let now = sequence(app, host);
        if now > above {
            return now;
        }
        assert!(start.elapsed() < WAIT, "no manifest above {above}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The relays among the listed `routes`.
fn relays(routes: &Value) -> Vec<Value> {
    let of = |r: &&Value| r["way"] == "relay";
    routes
        .as_array()
        .unwrap()
        .iter()
        .filter(of)
        .cloned()
        .collect()
}

/// Pair `peer` with `a` and enroll its caller key: `peer` then uses `a`'s
/// relay.
fn pair_and_allow(a: &mut App, peer: &mut App, relay: &Relay) -> u64 {
    pair_apps(a, peer);
    // The peer comes in through the relay as well as on the LAN.
    set_ways(a, &peer.identity.clone(), &["lan", "relay"]);
    wait_listed(a, &peer.identity.clone());
    let host = a.identity.clone();
    let seq = wait_sequence_above(peer, &host, 0);
    wait_relay_route(peer, &host, &relay.destination());
    seq
}

pub fn a_manual_rotation_asks_nothing_and_an_offline_caller_comes_back_through_the_old_route() {
    let relay = Relay::start();
    let a_end = Endpoint::init("rta");
    let b_end = Endpoint::init("rtb");
    let c_end = Endpoint::init("rtc");
    let mut a = a_end.app("hostA", &FAST);
    a.hello();
    let id = enroll(&mut a, &relay);
    let mut b = b_end.app("peerB", &FAST);
    b.hello();
    let mut c = c_end.app("peerC", &FAST);
    c.hello();
    let host = a.identity.clone();
    let seq_b = pair_and_allow(&mut a, &mut b, &relay);
    let seq_c = pair_and_allow(&mut a, &mut c, &relay);
    // C is offline through the rotation.
    c.kill();

    let routes = peer_of(&mut b, &host)["routes"].clone();
    let rotated = rotate(&mut a, &id);
    assert_eq!(rotated["relay"]["new_key_pending"], true, "{rotated}");
    wait_rotated(&mut a);
    relay.wait_live(2);
    // B, online, gets the new manifest at once. Its routes stay: the
    // destination is the same.
    wait_sequence_above(&mut b, &host, seq_b);
    assert_eq!(relays(&peer_of(&mut b, &host)["routes"]), relays(&routes));

    // A reachable only by relay; both keys register again.
    a.kill();
    let mut a = a_end.app("hostA", &FAST);
    a.hello();
    wait_registered(&mut a);
    let up = dial_up(&mut b, &host);
    assert_eq!(up["route"]["kind"], "relay");

    // C comes back with only the old manifest: the old route still works
    // and brings the new manifest.
    let mut c = c_end.app("peerC", &FAST);
    c.hello();
    assert_eq!(sequence(&mut c, &host), seq_c);
    let c_up = dial_up(&mut c, &host);
    assert_eq!(c_up["route"]["kind"], "relay");
    wait_sequence_above(&mut c, &host, seq_c);

    // Removal holds across the rotation.
    let c_grant = a.call("grants.list", json!({}))["grants"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["identity"] == c.identity.as_str())
        .unwrap()["grant"]
        .clone();
    a.call("grant.remove", json!({"grant": c_grant}));
    c.event("conn.down", |m| m["conn"] == c_up["conn"]);
    let again = c.request("dial", json!({"identity": host}));
    assert_eq!(again["error"], "unreachable", "{again}");
    let b_conn = up["conn"].clone();
    assert!(!b.events("conn.down").iter().any(|m| m["conn"] == b_conn));
}

pub fn a_stale_manifest_s_routes_are_still_dialled() {
    let relay = Relay::start();
    let a_end = Endpoint::init("rsa");
    let b_end = Endpoint::init("rsb");
    let mut a = a_end.app_raw("hostA", &FAST, 0, &manual_clock());
    a.hello();
    enroll(&mut a, &relay);
    let mut b = b_end.app_raw("peerB", &FAST, 0, &manual_clock());
    b.hello();
    let host = a.identity.clone();
    pair_and_allow(&mut a, &mut b, &relay);
    a.kill();
    let mut a = a_end.app_raw("hostA", &FAST, 0, &manual_clock());
    a.hello();
    wait_registered(&mut a);
    // Past the manifest's lifetime on both clocks.
    let past = 2_592_000 + 86_400;
    a.call("test.clock", json!({"advance_secs": past}));
    b.call("test.clock", json!({"advance_secs": past}));
    assert_eq!(peer_of(&mut b, &host)["relay"]["manifest"]["stale"], true);
    let up = dial_up(&mut b, &host);
    assert_eq!(up["route"]["kind"], "relay");
}

pub fn the_old_key_leaves_after_the_overlap() {
    let relay = Relay::start();
    let a_end = Endpoint::init("roa");
    let mut a = a_end.app_raw("hostA", &FAST, 0, &manual_clock());
    a.hello();
    let id = enroll(&mut a, &relay);
    relay.wait_live(1);
    rotate(&mut a, &id);
    relay.wait_live(2);
    a.call("test.clock", json!({"advance_secs": 604_800 + 1}));
    relay.wait_live(1);
    let list = a.call("relay.list", json!({}));
    assert!(list["relays"][0]["rotating_until"].is_null(), "{list}");
}

/// Every case, by name, for a runner that runs them one by one
/// (`app_relay_remote.rs`).
#[allow(dead_code)]
pub const CASES: &[(&str, fn())] = &[
    (
        "a_manual_rotation_asks_nothing_and_an_offline_caller_comes_back_through_the_old_route",
        a_manual_rotation_asks_nothing_and_an_offline_caller_comes_back_through_the_old_route,
    ),
    (
        "a_stale_manifest_s_routes_are_still_dialled",
        a_stale_manifest_s_routes_are_still_dialled,
    ),
    (
        "the_old_key_leaves_after_the_overlap",
        the_old_key_leaves_after_the_overlap,
    ),
];
