//! Direct QUIC over a hosted relay (Phase 7 §5.3 on Plus, plan §13 "Phase 7
//! on hosted"): the host is linked to Plus and registered on a hosted
//! `mousse-relay` (`--hosted`, its UDP observation port on) with an
//! admission token and lease blocks; the caller reaches it only through
//! that relay, is punched to, and the QUIC path takes over. When the QUIC
//! path dies the hosted relay carries the session again; a grant that is
//! not the owner's never punches; with `MOUSSE_NET_QUIC=0` nothing changes.
//!
//! Plus is the test stand-ins (`common/hosted.rs`): in-memory by default,
//! a live `plus-server` testkit when `MOUSSE_NET_TEST_PLUS_URL` is set
//! (`checks/phase7-live.toml`, docs/phase4-live-test-api.md). With
//! `MOUSSE_NET_TEST_PLUS_REQUIRED=1` and no URL the stand-ins panic.
//!
//! As in `app_quic.rs`, both helpers run on loopback, which stands in for
//! the LAN in test builds; the hosted relay carries the relayed session,
//! the punch offer and answer, and hands the host's leg an observe token.

mod common;
#[path = "common/hosted.rs"]
mod hosted;
use common::plus_standin::live_http;
#[path = "../../mousse-relay-plus/tests/support/test_issuer_standin.rs"]
mod test_issuer_standin;

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use common::*;
use hosted::Fleet;
use serde_json::{json, Value};

/// Fast re-registration, redials and Plus retries.
const FAST: [(&str, &str); 5] = [
    ("VIA_RELAY_RETRY_FIRST_MS", "100"),
    ("VIA_RELAY_CHECK_MS", "100"),
    ("KEEP_RETRY_FIRST_MS", "100"),
    ("KEEP_RETRY_MAX_MS", "500"),
    ("PLUS_RETRY_FIRST_MS", "100"),
];

struct Fx {
    a_end: Endpoint,
    _b_end: Endpoint,
    a: App,
    b: App,
    /// While this file exists, B's QUIC socket drops every send.
    cut: PathBuf,
    /// Last, so it drops after the helpers.
    fleet: Fleet,
}

/// The helper environment: fast timers, Plus at `url`, `MOUSSE_NET_QUIC`.
fn env<'a>(url: &'a str, quic: &'a str) -> Vec<(&'a str, &'a str)> {
    let mut env = FAST.to_vec();
    env.push(("PLUS_URL", url));
    env.push(("QUIC", quic));
    env
}

/// A (host, linked to Plus, funded on the hosted relay) and B (caller,
/// paired with `role`, default owner, the hosted relay approved), with B's
/// own route to A dead: only the hosted relay reaches A.
fn setup(tag: &str, quic: &str, role: Option<&str>) -> Fx {
    let fleet = Fleet::start_udp(1);
    let url = fleet.plus.url();
    let env = env(&url, quic);
    let a_end = Endpoint::init(&format!("{tag}a"));
    let b_end = Endpoint::init(&format!("{tag}b"));
    let mut a = a_end.app("hostA", &env);
    a.hello();
    link(&mut a, &fleet);
    // Registered with an admission token, and funded: a block of each
    // class on the relay.
    fleet.until("a handle admitted on the hosted relay", |f| {
        f.handles_on(0).len() == 1
    });
    fleet.until("blocks of both classes", |f| {
        let l = f.leases_on(0);
        l.iter().any(|x| x.2 == 0) && l.iter().any(|x| x.2 == 1)
    });
    let cut = b_end.dir.join("udp-cut");
    let raw = [("MOUSSE_HELPER_TEST_UDP_CUT_FILE", cut.as_path())];
    let mut b = b_end.app_raw("peerB", &env, 0, &raw);
    b.hello();
    pair_as(&mut a, &mut b, role);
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
        json!({"identity": a.identity, "destination": fleet.destination(0)}),
    );
    // A again, on a new port: B's stored route stops answering.
    a.kill();
    a = a_end.app("hostA", &env);
    a.hello();
    // A port nothing listens on.
    let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let route = format!("tcp://{}", dead.local_addr().unwrap());
    drop(dead);
    b.call(
        "peer.addresses.set",
        json!({"identity": a.identity, "routes": [route]}),
    );
    b.kill();
    b = b_end.app_raw("peerB", &env, 0, &raw);
    b.hello();
    Fx {
        fleet,
        a_end,
        _b_end: b_end,
        a,
        b,
        cut,
    }
}

/// Sign `app` in to Plus: the code is typed on the website (the stand-in
/// approves it).
fn link(app: &mut App, fleet: &Fleet) {
    let started = app.call("plus.link.start", json!({}));
    // A return link is approved through its page, a typed one by code.
    let approval = started["browser_url"]
        .as_str()
        .or(started["user_code"].as_str())
        .unwrap()
        .to_owned();
    assert!(fleet.plus.approve(&approval).is_some());
    app.event("plus.link", |m| m["state"] == "approved");
}

/// Pair B with A, granted `role` if given.
fn pair_as(a: &mut App, b: &mut App, role: Option<&str>) {
    let fields = role.map_or(json!({}), |role| json!({"role": role}));
    let invite = a.call("invite.create", fields);
    let invitation = invite["invitation"].as_str().unwrap().to_owned();
    let join_id = b.start("join", json!({"ticket": invite["uri"], "pinned": true}));
    let approval = a.event("approval", |m| m["invitation"] == invitation.as_str());
    a.call(
        "approval.answer",
        json!({"request": approval["request"], "yes": true}),
    );
    let join = b.reply(join_id);
    assert!(join.get("error").is_none(), "join: {join}");
    if let Some(role) = role {
        assert_eq!(join["role"], role, "{join}");
    }
}

fn wait_until(what: &str, mut f: impl FnMut() -> bool) {
    let start = Instant::now();
    while !f() {
        assert!(start.elapsed() < WAIT * 2, "never: {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The `n`th (from 0) outbound `conn.up` on `app`.
fn nth_up(app: &App, n: usize) -> Value {
    app.wait(&format!("outbound conn.up #{n}"), WAIT * 2, |st| {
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

fn log_of(dir: &Path) -> String {
    std::fs::read_to_string(dir.join("helper.log")).unwrap_or_default()
}

/// The session starts on the hosted relay (A's leg there holds an observe
/// token from its UDP port) and moves to QUIC: the relayed path keeps
/// carrying streams until the app reopens (fails under
/// `punch-switch-before-reopen`), then closes with `PATH_REPLACED`; bulk
/// on the QUIC path no longer goes through the hosted relay (fails under
/// `punch-bulk-stays-on-relay`).
#[test]
fn plus_hosted_relayed_session_moves_to_quic_with_streams_intact() {
    let mut fx = setup("hq1", "1", None);
    let relayed = nth_up(&fx.b, 0);
    assert_eq!(relayed["route"]["kind"], "relay", "{relayed}");
    let relayed = relayed["conn"].as_u64().unwrap();
    wait_until("A's hosted relay leg holds an observe token", || {
        fx.a_end.log().contains("came with an observe token")
    });
    let reopen = fx.b.event("path.reopen", |m| m["from"] == relayed);
    let quic = reopen["conn"].as_u64().unwrap();
    let up = fx.b.event("conn.up", |m| m["conn"] == quic);
    assert_eq!(up["route"]["kind"], "quic", "{up}");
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
    // Bulk rides the QUIC path: the hosted relay carries next to nothing.
    std::thread::sleep(Duration::from_millis(300));
    let before = fx.fleet.bytes(0);
    let blob = pattern(2 << 20, 7);
    carry(&mut fx.b, quic, &mut fx.a, "mousse.blob", "bulk", &blob);
    let grew = fx.fleet.bytes(0) - before;
    assert!(
        grew < 256 * 1024,
        "bulk went through the hosted relay: it carried {grew} bytes"
    );
}

/// UDP cut mid-transfer: B's QUIC path is found dead by the dead-path
/// watchdog and the session is back on the hosted relay, funded by A's
/// blocks, well under 5 s. Fails under `quic-no-dead-path`.
#[test]
fn plus_hosted_quic_path_cut_falls_back_to_the_hosted_relay() {
    let mut fx = setup("hq2", "1", None);
    let relayed = nth_up(&fx.b, 0)["conn"].as_u64().unwrap();
    let reopen = fx.b.event("path.reopen", |m| m["from"] == relayed);
    let quic = reopen["conn"].as_u64().unwrap();
    let reply = fx.b.call("path.reopened", json!({"conn": quic}));
    assert!(reply.get("error").is_none(), "{reply}");
    fx.b.event("conn.down", |m| m["conn"] == relayed);
    // A transfer in flight on the QUIC path.
    let before = fx.a.events("stream.incoming").len();
    let h = fx.b.open(quic, "mousse.blob", "bulk");
    fx.b.send(h, &pattern(256 << 10, 7), false);
    let incoming = fx.a.wait("the incoming stream", WAIT, |st| {
        st.messages
            .iter()
            .filter(|m| m["ev"] == "stream.incoming")
            .nth(before)
            .cloned()
    });
    let ah = incoming["handle"].as_u64().unwrap() as u32;
    fx.a.accept(ah);
    fx.a.credit(ah, 1 << 24);
    // Cut, while more is sent.
    let cut_at = Instant::now();
    std::fs::write(&fx.cut, b"").unwrap();
    let b_dir = fx.b.dir.clone();
    wait_until("B's UDP cut", || {
        log_of(&b_dir).contains("test: UDP cut on")
    });
    fx.b.send(h, &pattern(1 << 20, 8), false);
    let down = fx.b.event("conn.down", |m| m["conn"] == quic);
    let detected = cut_at.elapsed();
    let again = nth_up(&fx.b, 2);
    let back = cut_at.elapsed();
    eprintln!(
        "hosted QUIC cut: down after {detected:?} ({}), relay up after {back:?}",
        down["reason"]
    );
    assert!(
        ["unresponsive", "idle_timeout", "io_error"]
            .contains(&down["reason"].as_str().unwrap_or("")),
        "{down}"
    );
    assert_eq!(again["route"]["kind"], "relay", "{again}");
    assert!(
        detected < Duration::from_millis(3_800),
        "dead after {detected:?}"
    );
    assert!(
        back < Duration::from_millis(4_500),
        "hosted relay back after {back:?}"
    );
    carry(
        &mut fx.b,
        again["conn"].as_u64().unwrap(),
        &mut fx.a,
        "mousse.rpc",
        "interactive",
        b"relayed again",
    );
}

/// The owner-only rule on a hosted relay: a grant that is not the owner's
/// gets no QUIC path. B makes no attempt and the session stays on the
/// hosted relay.
#[test]
fn plus_hosted_non_owner_grant_gets_no_quic_path() {
    let fx = setup("hq3", "1", Some("member"));
    let relayed = nth_up(&fx.b, 0);
    assert_eq!(relayed["route"]["kind"], "relay", "{relayed}");
    let relayed = relayed["conn"].as_u64().unwrap();
    std::thread::sleep(Duration::from_millis(3_000));
    assert!(fx.b.events("path.reopen").is_empty());
    assert!(fx
        .a
        .events("conn.up")
        .iter()
        .all(|m| m["route"]["kind"] != "quic"));
    // No attempt was made: the host never saw an offer. Only what the
    // switch and the interfaces offer is logged (at start and after a
    // network change), nothing about an attempt.
    let log = log_of(&fx.b.dir);
    let tried = log.lines().any(|l| {
        l.contains("QUIC")
            && !l.contains("direct QUIC on;")
            && !l.contains("direct QUIC after the change:")
    });
    assert!(!tried, "B tried to punch: {log}");
    assert!(
        !log_of(&fx.a.dir).contains("direct QUIC attempt"),
        "an offer reached A"
    );
    // Still on the hosted relay.
    assert!(
        fx.b.events("conn.down")
            .iter()
            .all(|m| m["conn"] != relayed),
        "{:?}",
        fx.b.events("conn.down")
    );
}

/// With the switch off nothing changes on a hosted relay either: the
/// session stays relayed. Fails under `punch-ignores-kill-switch`.
#[test]
fn plus_hosted_with_quic_off_the_session_stays_relayed() {
    let mut fx = setup("hq4", "0", None);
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
