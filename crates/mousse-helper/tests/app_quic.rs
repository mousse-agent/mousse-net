//! Direct QUIC (Phase 7 §5.3): a host reached through a relay is punched
//! to, and the QUIC path takes over through `path.reopen`, with streams
//! carried across the switch and bulk off the relay. With
//! `MOUSSE_NET_QUIC=0` nothing changes.
//!
//! Both helpers run on loopback, which stands in for the LAN in test
//! builds. B's only TCP route to A goes nowhere, so the relay carries the
//! session until the punch.

mod common;
#[path = "common/relay.rs"]
mod relay_fixture;

use std::time::{Duration, Instant};

use common::*;
use relay_fixture::TestRelay as Relay;
use serde_json::{json, Value};

/// Fast re-registration and redials.
const FAST: [(&str, &str); 3] = [
    ("VIA_RELAY_RETRY_FIRST_MS", "100"),
    ("KEEP_RETRY_FIRST_MS", "100"),
    ("KEEP_RETRY_MAX_MS", "500"),
];

struct Fx {
    relay: Relay,
    _a_end: Endpoint,
    _b_end: Endpoint,
    a: App,
    b: App,
}

/// Paired A (host, on a relay) and B (caller, the relay route approved),
/// with B's own route to A dead. Both run with `MOUSSE_NET_QUIC=quic`.
fn setup(tag: &str, quic: &'static str) -> Fx {
    let mut env = FAST.to_vec();
    env.push(("QUIC", quic));
    let relay = Relay::start();
    let a_end = Endpoint::init(&format!("{tag}a"));
    let b_end = Endpoint::init(&format!("{tag}b"));
    let mut a = a_end.app("hostA", &env);
    a.hello();
    let enrolled = a.call("relay.enroll", json!({"link": relay.link()}));
    assert_eq!(enrolled["relay"]["state"], "registered", "{enrolled}");
    let mut b = b_end.app("peerB", &env);
    b.hello();
    pair_apps(&mut a, &mut b);
    let b_id = b.identity.clone();
    wait_until("A lists B's caller key", || {
        let list = a.call("grants.list", json!({}));
        list["grants"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["identity"] == b_id.as_str() && g["relay"] == "listed")
    });
    b.event("peer.manifest", |m| m["identity"] == a.identity.as_str());
    b.call(
        "peer.relay.allow",
        json!({"identity": a.identity, "destination": relay.destination()}),
    );
    // A again, on a new port: B's stored route stops answering.
    a.kill();
    a = a_end.app("hostA", &env);
    a.hello();
    wait_until("A registered again", || {
        let list = a.call("relay.list", json!({}));
        list["relays"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["state"] == "registered")
    });
    // A port nothing listens on.
    let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let route = format!("tcp://{}", dead.local_addr().unwrap());
    drop(dead);
    b.call(
        "peer.addresses.set",
        json!({"identity": a.identity, "routes": [route]}),
    );
    b.kill();
    b = b_end.app("peerB", &env);
    b.hello();
    Fx {
        relay,
        _a_end: a_end,
        _b_end: b_end,
        a,
        b,
    }
}

fn wait_until(what: &str, mut f: impl FnMut() -> bool) {
    let start = Instant::now();
    while !f() {
        assert!(start.elapsed() < WAIT, "never: {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The `n`th (from 0) outbound `conn.up` on `app`.
fn nth_up(app: &App, n: usize) -> Value {
    app.wait(&format!("outbound conn.up #{n}"), WAIT, |st| {
        st.messages
            .iter()
            .filter(|m| m["ev"] == "conn.up" && m["dir"] == "out")
            .nth(n)
            .cloned()
    })
}

/// Send `bytes` from `from` on a new `class` stream on `conn` and read them
/// on `to`.
fn carry(from: &mut App, conn: u64, to: &mut App, label: &str, class: &str, bytes: &[u8]) {
    let before = to.events("stream.incoming").len();
    let handle = from.open(conn, label, class);
    from.send(handle, bytes, true);
    let incoming = to.wait("the incoming stream", WAIT, |st| {
        st.messages
            .iter()
            .filter(|m| m["ev"] == "stream.incoming")
            .nth(before)
            .cloned()
    });
    let h = incoming["handle"].as_u64().unwrap() as u32;
    to.accept(h);
    to.credit(h, 1 << 24);
    assert_eq!(to.until_fin(h, WAIT), bytes);
}

/// The session starts relayed and moves to QUIC: the relayed path keeps
/// carrying streams until the app reopens (fails under
/// `punch-switch-before-reopen`), then closes with `PATH_REPLACED`; the
/// QUIC path carries streams, and bulk no longer goes through the relay
/// (fails under `punch-bulk-stays-on-relay`).
#[test]
fn a_relayed_session_moves_to_quic_with_streams_intact() {
    let mut fx = setup("q1", "1");
    let relayed = nth_up(&fx.b, 0);
    assert_eq!(relayed["route"]["kind"], "relay", "{relayed}");
    let relayed = relayed["conn"].as_u64().unwrap();
    let reopen = fx.b.event("path.reopen", |m| m["from"] == relayed);
    let quic = reopen["conn"].as_u64().unwrap();
    let up = fx.b.event("conn.up", |m| m["conn"] == quic);
    assert_eq!(up["route"]["kind"], "quic", "{up}");
    // A served it as an inbound QUIC path.
    fx.a.event("conn.up", |m| {
        m["dir"] == "in" && m["route"]["kind"] == "quic"
    });
    // Not moved yet: the relayed path is still up and carries a stream.
    std::thread::sleep(Duration::from_millis(300));
    assert!(
        fx.b.events("conn.down")
            .iter()
            .all(|m| m["conn"] != relayed),
        "the relayed path closed before the app reopened: {:?}",
        fx.b.events("conn.down")
    );
    carry(
        &mut fx.b,
        relayed,
        &mut fx.a,
        "mousse.rpc",
        "interactive",
        b"before the move",
    );
    let reply = fx.b.call("path.reopened", json!({"conn": quic}));
    assert!(reply.get("error").is_none(), "{reply}");
    let down = fx.b.event("conn.down", |m| m["conn"] == relayed);
    assert_eq!(down["reason"], "path_replaced", "{down}");
    carry(
        &mut fx.b,
        quic,
        &mut fx.a,
        "mousse.rpc",
        "interactive",
        b"after the move",
    );
    // Bulk rides the QUIC path: the relay carries next to nothing of it.
    std::thread::sleep(Duration::from_millis(300));
    let before = fx.relay.bytes();
    let blob = pattern(2 << 20, 7);
    carry(&mut fx.b, quic, &mut fx.a, "mousse.blob", "bulk", &blob);
    let grew = fx.relay.bytes() - before;
    assert!(
        grew < 256 * 1024,
        "bulk went through the relay: it carried {grew} bytes"
    );
}

/// With the switch off nothing changes: the session stays on the relay.
/// Fails under `punch-ignores-kill-switch`.
#[test]
fn with_quic_off_the_session_stays_relayed() {
    let mut fx = setup("q2", "0");
    let relayed = nth_up(&fx.b, 0);
    assert_eq!(relayed["route"]["kind"], "relay", "{relayed}");
    let relayed = relayed["conn"].as_u64().unwrap();
    carry(
        &mut fx.b,
        relayed,
        &mut fx.a,
        "mousse.rpc",
        "interactive",
        b"relayed",
    );
    std::thread::sleep(Duration::from_millis(3_000));
    assert!(
        fx.b.events("path.reopen").is_empty(),
        "{:?}",
        fx.b.events("path.reopen")
    );
    let outs: Vec<Value> =
        fx.b.events("conn.up")
            .into_iter()
            .filter(|m| m["dir"] == "out")
            .collect();
    assert_eq!(outs.len(), 1, "{outs:?}");
    assert!(fx
        .a
        .events("conn.up")
        .iter()
        .all(|m| m["route"]["kind"] != "quic"));
}
