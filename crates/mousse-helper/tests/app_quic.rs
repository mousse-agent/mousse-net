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
use mousse_net_core::pairing::Ticket;
use mousse_net_core::relay_endpoint::RelayRoute;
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
    a_end: Endpoint,
    _b_end: Endpoint,
    a: App,
    b: App,
    /// While this file exists, B's QUIC socket drops every send.
    cut: std::path::PathBuf,
    /// Set to stop A's interface list flapping.
    flapping: Option<Flapper>,
}

/// Paired A (host, on a relay) and B (caller, the relay route approved),
/// with B's own route to A dead. Both run with `MOUSSE_NET_QUIC=quic`.
fn setup(tag: &str, quic: &'static str) -> Fx {
    setup_as(tag, quic, None)
}

/// [`setup`], B paired with `role` (default: owner).
fn setup_as(tag: &str, quic: &'static str, role: Option<&str>) -> Fx {
    setup_with(tag, quic, role, false, &[])
}

/// [`setup_with`], with B's UDP cut from the moment it starts for the
/// last time: every punch and observation datagram B sends is dropped
/// silently, as a firewall in its way would.
fn setup_cut(tag: &str, extra: &[(&'static str, &'static str)]) -> Fx {
    setup_full(tag, "1", None, false, extra, true, false, false)
}

/// [`setup_as`]; with `enroll_late`, A pairs, restarts, and only then
/// enrolls the relay while running, so its accept leg is the one
/// `relay.enroll` made (not one re-registered at start-up).
fn setup_with(
    tag: &str,
    quic: &'static str,
    role: Option<&str>,
    enroll_late: bool,
    extra: &[(&'static str, &'static str)],
) -> Fx {
    setup_full(tag, quic, role, enroll_late, extra, false, false, false)
}

/// [`setup_with`]; with `cut_from_start`, see [`setup_cut`]; with
/// `a_ifaces`, A's last start reads its interface list from
/// `<A's dir>/ifaces` (`MOUSSE_HELPER_INTERFACES_FILE`, debug builds),
/// empty until the test writes it. With `hold_publish`, B pauses before
/// publishing a successful punch.
#[allow(clippy::too_many_arguments)]
fn setup_full(
    tag: &str,
    quic: &'static str,
    role: Option<&str>,
    enroll_late: bool,
    extra: &[(&'static str, &'static str)],
    cut_from_start: bool,
    a_ifaces: bool,
    hold_publish: bool,
) -> Fx {
    let restart_a = !enroll_late;
    // The no-path case disables LAN and relay observation. Keep the
    // runner's global IPv6 addresses out of that fixture as well.
    let no_interfaces = extra.contains(&("QUIC_LAN", "0"));
    let mut env = FAST.to_vec();
    // An empty `quic` leaves the variable unset: the default build.
    if !quic.is_empty() {
        env.push(("QUIC", quic));
    }
    env.extend_from_slice(extra);
    let relay = if enroll_late {
        Relay::start_udp()
    } else {
        Relay::start()
    };
    let a_end = Endpoint::init(&format!("{tag}a"));
    let b_end = Endpoint::init(&format!("{tag}b"));
    let mut a = a_end.app("hostA", &env);
    a.hello();
    if !enroll_late {
        let enrolled = a.call("relay.enroll", json!({"link": relay.link()}));
        assert_eq!(enrolled["relay"]["state"], "registered", "{enrolled}");
    }
    let cut = b_end.dir.join("udp-cut");
    let b_ifaces = b_end.dir.join("ifaces");
    let mut raw = vec![("MOUSSE_HELPER_TEST_UDP_CUT_FILE", cut.as_path())];
    if no_interfaces {
        std::fs::write(&b_ifaces, b"").unwrap();
        raw.push(("MOUSSE_HELPER_INTERFACES_FILE", b_ifaces.as_path()));
    }
    let mut b = b_end.app_raw("peerB", &env, 0, &raw);
    b.hello();
    pair_as(&mut a, &mut b, role);
    // B comes in through the relay and over punched QUIC as well.
    set_ways(&mut a, &b.identity.clone(), &["lan", "quic", "relay"]);
    if enroll_late {
        // A again, on a new port (B's stored route stops answering), then
        // the relay enrolled into the running helper.
        a.kill();
        a = a_end.app("hostA", &env);
        a.hello();
        let enrolled = a.call("relay.enroll", json!({"link": relay.link()}));
        assert_eq!(enrolled["relay"]["state"], "registered", "{enrolled}");
        // B finds A at its new route, so A lists B's caller key at the
        // relay and B learns the relay from A's manifest.
        let route = route_of(&mut a);
        b.call(
            "peer.addresses.set",
            json!({"identity": a.identity, "routes": [route]}),
        );
    }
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
    if restart_a {
        a.kill();
        let ifaces = a_end.dir.join("ifaces");
        a = if a_ifaces || no_interfaces {
            std::fs::write(&ifaces, b"").unwrap();
            a_end.app_raw(
                "hostA",
                &env,
                0,
                &[("MOUSSE_HELPER_INTERFACES_FILE", ifaces.as_path())],
            )
        } else {
            a_end.app("hostA", &env)
        };
        a.hello();
    }
    wait_until("A registered again", || {
        let list = a.call("relay.list", json!({}));
        list["relays"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["state"] == "registered")
    });
    if enroll_late {
        // A kept its port: B removes that route, so A is reached through
        // the relay (its own route would be cheaper).
        let live = route_of(&mut a);
        let removed = b.call(
            "peer.route.remove",
            json!({"identity": a.identity, "destination": live}),
        );
        assert!(removed.get("error").is_none(), "{removed}");
    }
    // A port nothing listens on.
    let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let route = format!("tcp://{}", dead.local_addr().unwrap());
    drop(dead);
    // Direct QUIC is a way the owner adds (the hosts here are not Plus).
    b.call(
        "peer.addresses.set",
        json!({"identity": a.identity, "routes": [route, "quic"]}),
    );
    let b_log = b.dir.join("helper.log");
    b.kill();
    // The tests read the restarted B's log: lines from the setup (an
    // attempt before any cut, say) must not be taken for its own.
    let _ = std::fs::remove_file(&b_log);
    if cut_from_start {
        std::fs::write(&cut, b"").unwrap();
    }
    // With `a_ifaces`, A's list flaps from before B's first punch.
    let flapping = a_ifaces.then(|| flap(a_end.dir.join("ifaces")));
    let hold = format!("quic-publish={}", b_end.dir.join("quic-publish").display());
    if hold_publish {
        raw.push(("MOUSSE_HELPER_TEST_HOLD", std::path::Path::new(&hold)));
    }
    b = b_end.app_raw("peerB", &env, 0, &raw);
    b.hello();
    Fx {
        flapping,
        cut,
        relay,
        a_end,
        _b_end: b_end,
        a,
        b,
    }
}

/// The first session after pairing over a relay goes direct by itself. It
/// joined the relay with the invitation, and a relay tells such a circuit no
/// public address, so the punch is set up on a leg of its own and both sides
/// learn theirs. (Loopback stands in for the LAN and would do without, so
/// the logs show it.)
#[test]
fn the_first_session_after_pairing_over_a_relay_goes_direct() {
    let relay = Relay::start_udp();
    let a_end = Endpoint::init("qja");
    let b_end = Endpoint::init("qjb");
    let mut a = a_end.app("hostA", &FAST);
    a.hello();
    let enrolled = a.call("relay.enroll", json!({"link": relay.link()}));
    assert_eq!(enrolled["relay"]["state"], "registered", "{enrolled}");
    let mut b = b_end.app("peerB", &FAST);
    b.hello();
    let invite = a.call("invite.create", json!({"way": "relay"}));
    let mut ticket = Ticket::from_fragment(invite["uri"].as_str().unwrap()).unwrap();
    ticket
        .routes
        .retain(|r| RelayRoute::parse_hint(r).is_some());
    let join = b.start(
        "join",
        json!({"ticket": ticket.to_fragment(), "pinned": true, "approved": [relay.destination()]}),
    );
    let approval = a.event("approval", |m| m["identity"] == b.identity.as_str());
    a.call(
        "approval.answer",
        json!({"request": approval["request"], "yes": true}),
    );
    let join = b.reply(join);
    assert!(join.get("error").is_none(), "join: {join}");
    let first = join["conn"].as_u64().unwrap();
    set_ways(&mut a, &b.identity.clone(), &["quic", "relay"]);
    b.call(
        "peer.addresses.set",
        json!({"identity": a.identity, "routes": ["quic"]}),
    );
    // The same session moves: it was not dropped and dialled again.
    let reopen = b.event("path.reopen", |m| m["from"] == first);
    let up = b.event("conn.up", |m| m["conn"] == reopen["conn"]);
    assert_eq!(up["route"]["kind"], "quic", "{up}");
    for app in [&a, &b] {
        wait_until("a punch with this side's public address", || {
            log_of(app)
                .lines()
                .any(|l| l.contains(": won;") && l.contains("observed yes"))
        });
    }
}

/// Pair B with A, granted `role` if given.
fn pair_as(a: &mut App, b: &mut App, role: Option<&str>) {
    let fields = role.map_or(
        json!({"way": "lan"}),
        |role| json!({"way": "lan", "role": role}),
    );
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

#[test]
fn changing_route_preference_discards_a_punch_awaiting_publication() {
    let mut fx = setup_full("qp", "1", None, false, &[], false, false, true);
    let relayed = nth_up(&fx.b, 0);
    assert_eq!(relayed["route"]["kind"], "relay", "{relayed}");
    let hold = fx.b.dir.join("quic-publish");
    let done = hold.with_extension("done");
    let a_id = fx.a.identity.clone();
    let manual = json!({"way": "relay", "destination": fx.relay.destination()});
    let check_edit = |b: &mut App, preference: Value| {
        wait_until("the won QUIC punch is held before publication", || {
            hold.exists()
        });
        let reply = b.call(
            "path.preference",
            json!({"identity": a_id, "preference": preference}),
        );
        assert_eq!(reply["preference"], preference, "{reply}");
        std::fs::remove_file(&hold).unwrap();
        wait_until("the held QUIC attempt returned", || done.exists());

        let rtt = b.call("conn.rtt", json!({"conn": relayed["conn"]}));
        assert!(rtt["ms"].is_u64(), "{rtt}");
        let ups = b.events("conn.up");
        assert!(
            !ups.iter().any(|ev| ev["route"]["kind"] == "quic"),
            "{ups:?}"
        );
        let reopens = b.events("path.reopen");
        assert!(reopens.is_empty(), "{reopens:?}");
        std::fs::remove_file(&done).unwrap();
    };
    check_edit(&mut fx.b, manual);

    // With a preferred LAN route unavailable, the next climb may punch
    // in fallback. Clearing that preference must also fence its result.
    fx.b.call(
        "path.preference",
        json!({"identity": a_id, "preference": {"way": "lan"}}),
    );
    check_edit(&mut fx.b, Value::Null);
}

/// A relay enrolled into a running helper asks for observe tokens on its
/// accept legs, as a relay registered at start-up does: without one the
/// host has no public address to offer and answers punches `NoUdp`.
#[test]
fn a_relay_enrolled_at_runtime_gives_observe_tokens() {
    let fx = setup_with("q7", "1", None, true, &[]);
    let relayed = nth_up(&fx.b, 0);
    assert_eq!(relayed["route"]["kind"], "relay", "{relayed}");
    wait_until("A's relay leg holds an observe token", || {
        fx.a_end.log().contains("came with an observe token")
    });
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
    // The kill switch: neither side opens a UDP socket or tries a punch.
    for app in [&fx.a, &fx.b] {
        let log = std::fs::read_to_string(app.dir.join("helper.log")).unwrap_or_default();
        assert!(log.contains("direct QUIC off: MOUSSE_NET_QUIC=0"), "{log}");
        assert!(!log.contains("punch"), "{log}");
    }
}

/// Direct QUIC is on by default: with `MOUSSE_NET_QUIC` unset on both
/// sides the relayed session moves to a punched QUIC path.
#[test]
fn the_default_build_punches() {
    let fx = setup("q0", "");
    let relayed = nth_up(&fx.b, 0);
    assert_eq!(relayed["route"]["kind"], "relay", "{relayed}");
    let relayed = relayed["conn"].as_u64().unwrap();
    let reopen = fx.b.event("path.reopen", |m| m["from"] == relayed);
    let quic = reopen["conn"].as_u64().unwrap();
    let up = fx.b.event("conn.up", |m| m["conn"] == quic);
    assert_eq!(up["route"]["kind"], "quic", "{up}");
}

/// Moved to QUIC: returns (relayed, quic) after `path.reopened`.
fn move_to_quic(fx: &mut Fx) -> (u64, u64) {
    let relayed = nth_up(&fx.b, 0)["conn"].as_u64().unwrap();
    let reopen = fx.b.event("path.reopen", |m| m["from"] == relayed);
    let quic = reopen["conn"].as_u64().unwrap();
    (relayed, quic)
}

/// A bulk transfer opened on the QUIC path before the app reopened on it
/// keeps going across the switch and arrives whole.
#[test]
fn a_transfer_in_flight_crosses_the_handoff() {
    let mut fx = setup("q3", "1");
    let (relayed, quic) = move_to_quic(&mut fx);
    let blob = pattern(1 << 20, 3);
    let (head, tail) = blob.split_at(blob.len() / 2);
    let before = fx.a.events("stream.incoming").len();
    let h = fx.b.open(quic, "mousse.blob", "bulk");
    fx.b.send(h, head, false);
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
    let reply = fx.b.call("path.reopened", json!({"conn": quic}));
    assert!(reply.get("error").is_none(), "{reply}");
    fx.b.event("conn.down", |m| m["conn"] == relayed);
    fx.b.send(h, tail, true);
    assert_eq!(fx.a.until_fin(ah, WAIT), blob);
}

/// When the QUIC path dies the keeper redials relay first, and streams
/// work again.
#[test]
fn the_relay_carries_the_host_again_when_the_quic_path_dies() {
    let mut fx = setup("q4", "1");
    let (_relayed, quic) = move_to_quic(&mut fx);
    fx.b.call("path.reopened", json!({"conn": quic}));
    // A goes away and comes back: the QUIC path dies with it.
    fx.a.kill();
    let mut env = FAST.to_vec();
    env.push(("QUIC", "1"));
    fx.a = fx.a_end.app("hostA", &env);
    fx.a.hello();
    fx.b.event("conn.down", |m| m["conn"] == quic);
    let again = nth_up(&fx.b, 2);
    assert_eq!(again["route"]["kind"], "relay", "{again}");
    carry(
        &mut fx.b,
        again["conn"].as_u64().unwrap(),
        &mut fx.a,
        "mousse.rpc",
        "interactive",
        b"relayed again",
    );
}

/// A work grant without `quic` in its allowed ways gets no QUIC path:
/// the host refuses the punch before the caller sends any candidates, says
/// why in its log, and the session stays relayed.
#[test]
fn a_work_grant_without_quic_way_gets_no_punch_and_keeps_relay() {
    let mut fx = setup_self_hosted("qw0", "work", &["lan", "relay"], true, false, false, &[]);
    let relayed = nth_up(&fx.b, 0);
    assert_eq!(relayed["route"]["kind"], "relay", "{relayed}");
    let relayed = relayed["conn"].as_u64().unwrap();
    let why = fx.b.event("path.direct", |m| m["kind"] == "quic");
    assert_eq!(why["conn"], relayed, "{why}");
    assert_eq!(why["why"], "host_off", "{why}");
    wait_until("A logs why it refused the punch", || {
        log_of(&fx.a).contains("refused direct QUIC from")
    });
    let refused = line_with(&log_of(&fx.a), "refused direct QUIC from");
    assert!(
        refused.contains(": way_off (the peer has no live grant here whose ways include quic)"),
        "{refused}"
    );
    assert!(
        !log_of(&fx.a).contains("direct QUIC attempt from"),
        "A armed a punch for a grant without quic"
    );
    assert!(fx.b.events("path.reopen").is_empty());
    assert!(fx
        .a
        .events("conn.up")
        .iter()
        .all(|m| m["route"]["kind"] != "quic"));
    carry(
        &mut fx.b,
        relayed,
        &mut fx.a,
        "mousse.rpc",
        "interactive",
        b"still relayed",
    );
}

/// A self-hosted relay (not Plus) with a `work` grant and no manual
/// `quic://direct` route automatically attempts and upgrades to QUIC.
#[test]
fn a_work_grant_on_self_hosted_relay_punches_without_manual_quic_route() {
    let mut fx = setup_self_hosted(
        "qw1",
        "work",
        &["lan", "quic", "relay"],
        true,
        false,
        false,
        &[],
    );
    let relayed = nth_up(&fx.b, 0);
    assert_eq!(relayed["route"]["kind"], "relay", "{relayed}");
    let relayed = relayed["conn"].as_u64().unwrap();
    let reopen = fx.b.event("path.reopen", |m| m["from"] == relayed);
    let quic = reopen["conn"].as_u64().unwrap();
    let up = fx.b.event("conn.up", |m| m["conn"] == quic);
    assert_eq!(up["route"]["kind"], "quic", "{up}");
    fx.a.event("conn.up", |m| {
        m["dir"] == "in" && m["route"]["kind"] == "quic"
    });
    let reply = fx.b.call("path.reopened", json!({"conn": quic}));
    assert!(reply.get("error").is_none(), "{reply}");
    fx.b.event("conn.down", |m| m["conn"] == relayed);
    carry(
        &mut fx.b,
        quic,
        &mut fx.a,
        "mousse.rpc",
        "interactive",
        b"over quic",
    );
}

/// A self-hosted relay (not Plus) with a `work` grant and a manually added
/// `quic://direct` route punches and upgrades to QUIC.
#[test]
fn a_work_grant_with_manual_quic_route_on_self_hosted_relay_punches() {
    let mut fx = setup_self_hosted(
        "qw4",
        "work",
        &["lan", "quic", "relay"],
        true,
        true,
        false,
        &[],
    );
    let relayed = nth_up(&fx.b, 0);
    assert_eq!(relayed["route"]["kind"], "relay", "{relayed}");
    let relayed = relayed["conn"].as_u64().unwrap();
    let reopen = fx.b.event("path.reopen", |m| m["from"] == relayed);
    let quic = reopen["conn"].as_u64().unwrap();
    let up = fx.b.event("conn.up", |m| m["conn"] == quic);
    assert_eq!(up["route"]["kind"], "quic", "{up}");
    fx.a.event("conn.up", |m| {
        m["dir"] == "in" && m["route"]["kind"] == "quic"
    });
    let reply = fx.b.call("path.reopened", json!({"conn": quic}));
    assert!(reply.get("error").is_none(), "{reply}");
    fx.b.event("conn.down", |m| m["conn"] == relayed);
    carry(
        &mut fx.b,
        quic,
        &mut fx.a,
        "mousse.rpc",
        "interactive",
        b"over manual quic",
    );
}

/// A direct path that closes right after it came up is tried again: a role
/// change closes every path of the grant, and B, on the relay again, goes
/// direct once more. Fails when B records the closed path as still live.
#[test]
fn a_device_goes_direct_again_after_its_role_changed() {
    let mut fx = setup_self_hosted(
        "q5r",
        "work",
        &["lan", "quic", "relay"],
        true,
        false,
        false,
        &[],
    );
    let (_, quic) = move_to_quic(&mut fx);
    fx.b.call("path.reopened", json!({"conn": quic}));
    let b_id = fx.b.identity.clone();
    let row = grant_row(&mut fx.a, &b_id);
    fx.a.call(
        "grant.set_role",
        json!({"grant": row["grant"], "expected_revision": row["revision"], "role": "view"}),
    );
    fx.b.event("conn.down", |m| m["conn"] == quic);
    fx.b.wait("B direct again", WAIT, |st| {
        st.messages
            .iter()
            .filter(|m| m["ev"] == "conn.up" && m["dir"] == "out" && m["route"]["kind"] == "quic")
            .nth(1)
            .cloned()
    });
    assert_eq!(grant_row(&mut fx.a, &b_id)["role"], "view");
}

/// Removing `quic://direct` keeps a self-hosted relay peer on the relay
/// and does not punch.
#[test]
fn a_removed_quic_route_stays_on_relay_for_self_hosted_relay() {
    let mut fx = setup_self_hosted(
        "qw2",
        "work",
        &["lan", "quic", "relay"],
        true,
        false,
        true,
        &[],
    );
    let relayed = nth_up(&fx.b, 0);
    assert_eq!(relayed["route"]["kind"], "relay", "{relayed}");
    let relayed = relayed["conn"].as_u64().unwrap();
    std::thread::sleep(Duration::from_millis(2_000));
    assert!(fx.b.events("path.reopen").is_empty());
    assert!(fx
        .a
        .events("conn.up")
        .iter()
        .all(|m| m["route"]["kind"] != "quic"));
    let log = log_of(&fx.b);
    let skipped = line_with(&log, "skipping direct QUIC to");
    assert!(
        skipped.contains(": route_removed (quic://direct was removed for this peer here)"),
        "{skipped}"
    );
    assert_eq!(
        log.matches("skipping direct QUIC to").count(),
        1,
        "the reason is logged once, not on every round: {log}"
    );
    let tried = log.lines().any(|l| {
        l.contains("QUIC")
            && !l.contains("direct QUIC on;")
            && !l.contains("direct QUIC after the change:")
            && !l.contains("skipping direct QUIC to")
    });
    assert!(!tried, "B tried to punch after removing quic: {log}");
    carry(
        &mut fx.b,
        relayed,
        &mut fx.a,
        "mousse.rpc",
        "interactive",
        b"still relayed",
    );
}

/// On a v1 self-hosted relay (no observe token) with LAN punching off,
/// the punch attempt backs off cleanly with `no_path` while the relay
/// stays up.
#[test]
fn a_v1_self_hosted_relay_without_lan_backs_off_cleanly() {
    let mut fx = setup_self_hosted(
        "qw3",
        "work",
        &["lan", "quic", "relay"],
        false,
        false,
        false,
        &[("QUIC_LAN", "0")],
    );
    let relayed = nth_up(&fx.b, 0);
    assert_eq!(relayed["route"]["kind"], "relay", "{relayed}");
    let relayed = relayed["conn"].as_u64().unwrap();
    let why = fx.b.event("path.direct", |m| m["kind"] == "quic");
    assert_eq!(why["conn"], relayed, "{why}");
    assert_eq!(why["why"], "no_path", "{why}");
    assert!(fx.b.events("path.reopen").is_empty());
    carry(
        &mut fx.b,
        relayed,
        &mut fx.a,
        "mousse.rpc",
        "interactive",
        b"still relayed",
    );
}

fn hello_grant_roles(app: &mut App, name: &str) {
    let reply = app.call(
        "hello",
        json!({"proto": [1, 2], "name": name, "features": ["grant-roles"]}),
    );
    assert!(reply.get("error").is_none(), "hello: {reply}");
    app.identity = reply["identity"].as_str().unwrap().to_owned();
}

#[allow(clippy::too_many_arguments)]
fn setup_self_hosted(
    tag: &str,
    role: &str,
    host_ways: &[&str],
    udp_relay: bool,
    manual_quic: bool,
    remove_quic: bool,
    extra: &[(&'static str, &'static str)],
) -> Fx {
    setup_self_hosted_raw(
        tag,
        role,
        host_ways,
        (udp_relay, manual_quic, remove_quic),
        extra,
        &[],
        (&[], &[]),
    )
}

/// Raw variables (the debug-build test hooks) for a helper start.
type Raw<'a> = &'a [(&'static str, &'a std::path::Path)];

/// [`setup_self_hosted`], with raw variables for every start of A
/// (`a_raw`), and for B's starts during the setup and its last start (the
/// one the test talks to).
fn setup_self_hosted_raw(
    tag: &str,
    role: &str,
    host_ways: &[&str],
    (udp_relay, manual_quic, remove_quic): (bool, bool, bool),
    extra: &[(&'static str, &'static str)],
    a_raw: Raw,
    (b_early_raw, b_last_raw): (Raw, Raw),
) -> Fx {
    let no_interfaces = extra.contains(&("QUIC_LAN", "0"));
    let mut env = FAST.to_vec();
    env.push(("QUIC", "1"));
    env.extend_from_slice(extra);
    let relay = if udp_relay {
        Relay::start_udp()
    } else {
        Relay::start()
    };
    let a_end = Endpoint::init(&format!("{tag}a"));
    let b_end = Endpoint::init(&format!("{tag}b"));
    let mut a = a_end.app_raw("hostA", &env, 0, a_raw);
    hello_grant_roles(&mut a, "hostA");
    let enrolled = a.call("relay.enroll", json!({"link": relay.link()}));
    assert_eq!(enrolled["relay"]["state"], "registered", "{enrolled}");
    let cut = b_end.dir.join("udp-cut");
    let b_ifaces = b_end.dir.join("ifaces");
    let mut raw = vec![("MOUSSE_HELPER_TEST_UDP_CUT_FILE", cut.as_path())];
    if no_interfaces {
        std::fs::write(&b_ifaces, b"").unwrap();
        raw.push(("MOUSSE_HELPER_INTERFACES_FILE", b_ifaces.as_path()));
    }
    let mut early = raw.clone();
    early.extend_from_slice(b_early_raw);
    raw.extend_from_slice(b_last_raw);
    let mut b = b_end.app_raw("peerB", &env, 0, &early);
    hello_grant_roles(&mut b, "peerB");
    pair_as(&mut a, &mut b, Some(role));
    set_ways(&mut a, &b.identity.clone(), host_ways);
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
    a.kill();
    let a_ifaces = a_end.dir.join("ifaces");
    let mut a_raw = a_raw.to_vec();
    if no_interfaces {
        std::fs::write(&a_ifaces, b"").unwrap();
        a_raw.push(("MOUSSE_HELPER_INTERFACES_FILE", a_ifaces.as_path()));
    }
    a = a_end.app_raw("hostA", &env, 0, &a_raw);
    hello_grant_roles(&mut a, "hostA");
    wait_until("A registered again", || {
        let list = a.call("relay.list", json!({}));
        list["relays"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["state"] == "registered")
    });
    let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let route = format!("tcp://{}", dead.local_addr().unwrap());
    drop(dead);
    let mut routes = vec![route];
    if manual_quic {
        routes.push("quic".into());
    }
    b.call(
        "peer.addresses.set",
        json!({"identity": a.identity, "routes": routes}),
    );
    if remove_quic {
        let removed = b.call(
            "peer.route.remove",
            json!({"identity": a.identity, "destination": "quic://direct"}),
        );
        assert!(removed.get("error").is_none(), "{removed}");
    }
    let b_log = b.dir.join("helper.log");
    b.kill();
    let _ = std::fs::remove_file(&b_log);
    b = b_end.app_raw("peerB", &env, 0, &raw);
    hello_grant_roles(&mut b, "peerB");
    Fx {
        flapping: None,
        cut,
        relay,
        a_end,
        _b_end: b_end,
        a,
        b,
    }
}

/// Removing `quic://direct` on the host side stops the host from answering
/// inbound punches from that peer too, even though the caller still allows
/// QUIC and both grants include `quic` in `ways`.
#[test]
fn a_host_that_removed_quic_route_refuses_inbound_punch() {
    let env = {
        let mut e = FAST.to_vec();
        e.push(("QUIC", "1"));
        e
    };
    let relay = Relay::start_udp();
    let a_end = Endpoint::init("qw5a");
    let b_end = Endpoint::init("qw5b");
    let mut a = a_end.app("hostA", &env);
    hello_grant_roles(&mut a, "hostA");
    let enrolled = a.call("relay.enroll", json!({"link": relay.link()}));
    assert_eq!(enrolled["relay"]["state"], "registered", "{enrolled}");
    let mut b = b_end.app("peerB", &env);
    hello_grant_roles(&mut b, "peerB");
    // Pair both ways so A has B in its peer list and can remove quic://direct.
    pair_as(&mut a, &mut b, Some("work"));
    pair_as(&mut b, &mut a, Some("work"));
    set_ways(&mut a, &b.identity.clone(), &["lan", "quic", "relay"]);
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
    // Remove quic://direct on A (the host) for B (the caller).
    let removed = a.call(
        "peer.route.remove",
        json!({"identity": b.identity, "destination": "quic://direct"}),
    );
    assert!(removed.get("error").is_none(), "{removed}");
    // Restart A to verify the block persists across restart, and B to connect cleanly.
    a.kill();
    a = a_end.app("hostA", &env);
    hello_grant_roles(&mut a, "hostA");
    wait_until("A registered again", || {
        let list = a.call("relay.list", json!({}));
        list["relays"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["state"] == "registered")
    });
    let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let route = format!("tcp://{}", dead.local_addr().unwrap());
    drop(dead);
    b.call(
        "peer.addresses.set",
        json!({"identity": a.identity, "routes": [route]}),
    );
    b.kill();
    b = b_end.app("peerB", &env);
    hello_grant_roles(&mut b, "peerB");
    let relayed = nth_up(&b, 0);
    assert_eq!(relayed["route"]["kind"], "relay", "{relayed}");
    let relayed = relayed["conn"].as_u64().unwrap();
    let why = b.event("path.direct", |m| m["kind"] == "quic");
    assert_eq!(why["conn"], relayed, "{why}");
    assert_eq!(why["why"], "host_off", "{why}");
    assert!(b.events("path.reopen").is_empty());
    assert!(a
        .events("conn.up")
        .iter()
        .all(|m| m["route"]["kind"] != "quic"));
    let refused = line_with(&log_of(&a), "refused direct QUIC from");
    assert!(
        refused.contains(": route_removed (quic://direct was removed for this peer here)"),
        "{refused}"
    );
    carry(
        &mut b,
        relayed,
        &mut a,
        "mousse.rpc",
        "interactive",
        b"still relayed",
    );
}

/// A session that agreed wire minor 6 (both helpers lowered to it with the
/// helper's version override, as a minor-6 peer makes any session it is
/// on) never punches: punching needs the ready step of minor 7. B logs why
/// and opens no `mousse-punch` stream, so A is never asked and the relay
/// keeps carrying the session.
#[test]
fn a_minor_6_session_gets_no_punch_and_the_host_reads_no_offer() {
    let minor6 = [("MOUSSE_NET_TEST_HELLO_MINOR", std::path::Path::new("6"))];
    let mut fx = setup_self_hosted_raw(
        "qm6",
        "work",
        &["lan", "quic", "relay"],
        (true, false, false),
        &[],
        &minor6,
        (&minor6, &minor6),
    );
    let relayed = nth_up(&fx.b, 0);
    assert_eq!(relayed["route"]["kind"], "relay", "{relayed}");
    let relayed = relayed["conn"].as_u64().unwrap();
    let why = fx.b.event("path.direct", |m| m["kind"] == "quic");
    assert_eq!(why["conn"], relayed, "{why}");
    assert_eq!(why["why"], "peer_minor_too_old", "{why}");
    let skipped = line_with(&log_of(&fx.b), "skipping direct QUIC to");
    assert!(
        skipped.contains(
            ": peer_minor_too_old (feature=direct_quic state=off reason=minor_below_required agreed_minor=6 required_minor=7)"
        ),
        "{skipped}"
    );
    std::thread::sleep(Duration::from_millis(1_500));
    let a_log = log_of(&fx.a);
    assert!(
        !a_log.contains("refused direct QUIC from") && !a_log.contains("direct QUIC attempt from"),
        "B asked A for a punch on a minor-6 session: {a_log}"
    );
    assert!(fx.b.events("path.reopen").is_empty());
    assert!(fx
        .a
        .events("conn.up")
        .iter()
        .all(|m| m["route"]["kind"] != "quic"));
    carry(
        &mut fx.b,
        relayed,
        &mut fx.a,
        "mousse.rpc",
        "interactive",
        b"still relayed on minor 6",
    );
}

/// One helper at minor 7 and the other lowered to minor 6 with the version
/// override, `host_old` saying which: they connect over the relay at
/// agreed minor 6, nobody punches, both say why (`peer_minor_too_old`),
/// and the relay keeps carrying the session.
fn minor_7_meets_minor_6(tag: &str, host_old: bool) {
    let minor6 = [("MOUSSE_NET_TEST_HELLO_MINOR", std::path::Path::new("6"))];
    let none: [(&str, &std::path::Path); 0] = [];
    let (a_raw, b_raw): (Raw, Raw) = if host_old {
        (&minor6, &none)
    } else {
        (&none, &minor6)
    };
    let mut fx = setup_self_hosted_raw(
        tag,
        "work",
        &["lan", "quic", "relay"],
        (true, false, false),
        &[],
        a_raw,
        (b_raw, b_raw),
    );
    let relayed = nth_up(&fx.b, 0);
    assert_eq!(relayed["route"]["kind"], "relay", "{relayed}");
    let relayed = relayed["conn"].as_u64().unwrap();
    let gate = "peer_minor_too_old (feature=direct_quic state=off reason=minor_below_required agreed_minor=6 required_minor=7)";
    let why = fx.b.event("path.direct", |m| m["kind"] == "quic");
    assert_eq!(why["conn"], relayed, "{why}");
    assert_eq!(why["why"], "peer_minor_too_old", "{why}");
    let skipped = line_with(&log_of(&fx.b), "skipping direct QUIC to");
    assert!(skipped.contains(gate), "{skipped}");
    wait_until("A says direct QUIC is off", || {
        log_of(&fx.a).contains("is off: peer_minor_too_old")
    });
    let off = line_with(&log_of(&fx.a), "is off: peer_minor_too_old");
    assert!(off.contains(gate), "{off}");
    std::thread::sleep(Duration::from_millis(1_500));
    let a_log = log_of(&fx.a);
    assert!(
        !a_log.contains("refused direct QUIC from") && !a_log.contains("direct QUIC attempt from"),
        "a punch was tried at minor 6: {a_log}"
    );
    assert!(fx.b.events("path.reopen").is_empty());
    for app in [&fx.a, &fx.b] {
        assert!(app
            .events("conn.up")
            .iter()
            .all(|m| m["route"]["kind"] != "quic"));
    }
    carry(
        &mut fx.b,
        relayed,
        &mut fx.a,
        "mousse.rpc",
        "interactive",
        b"relayed at minor 6",
    );
}

/// A minor-7 caller and a minor-6 host (see [`minor_7_meets_minor_6`]).
#[test]
fn a_minor_7_caller_and_a_minor_6_host_stay_on_the_relay() {
    minor_7_meets_minor_6("q76", true);
}

/// A minor-6 caller and a minor-7 host (see [`minor_7_meets_minor_6`]).
#[test]
fn a_minor_6_caller_and_a_minor_7_host_stay_on_the_relay() {
    minor_7_meets_minor_6("q67", false);
}

/// A wins B's punch, and while that QUIC path waits to be published A
/// removes `quic://direct` for B: the path is closed, never published,
/// with the reason in A's log. Fails if publishing skips the peer's QUIC
/// policy.
#[test]
fn a_route_removed_while_a_punch_is_claimed_publishes_no_quic_path() {
    let env = {
        let mut e = FAST.to_vec();
        e.push(("QUIC", "1"));
        e
    };
    let relay = Relay::start_udp();
    let a_end = Endpoint::init("qrca");
    let b_end = Endpoint::init("qrcb");
    let mut a = a_end.app("hostA", &env);
    hello_grant_roles(&mut a, "hostA");
    let enrolled = a.call("relay.enroll", json!({"link": relay.link()}));
    assert_eq!(enrolled["relay"]["state"], "registered", "{enrolled}");
    let mut b = b_end.app("peerB", &env);
    hello_grant_roles(&mut b, "peerB");
    // Both ways, so B is one of A's peers and A can remove its route.
    pair_as(&mut a, &mut b, Some("work"));
    pair_as(&mut b, &mut a, Some("work"));
    set_ways(&mut a, &b.identity.clone(), &["lan", "quic", "relay"]);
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
    let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let route = format!("tcp://{}", dead.local_addr().unwrap());
    drop(dead);
    b.call(
        "peer.addresses.set",
        json!({"identity": a.identity, "routes": [route]}),
    );
    b.kill();
    // A again, on a new port, holding each won QUIC path before it is
    // published.
    let held = a_end.dir.join("quic-inbound");
    let hold = format!("quic-inbound={}", held.display());
    a.kill();
    a = a_end.app_raw(
        "hostA",
        &env,
        0,
        &[("MOUSSE_HELPER_TEST_HOLD", std::path::Path::new(&hold))],
    );
    hello_grant_roles(&mut a, "hostA");
    wait_until("A registered again", || {
        let list = a.call("relay.list", json!({}));
        list["relays"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["state"] == "registered")
    });
    b = b_end.app("peerB", &env);
    hello_grant_roles(&mut b, "peerB");
    let relayed = nth_up(&b, 0);
    assert_eq!(relayed["route"]["kind"], "relay", "{relayed}");
    wait_until("A holds B's won QUIC path", || held.exists());
    let removed = a.call(
        "peer.route.remove",
        json!({"identity": b.identity, "destination": "quic://direct"}),
    );
    assert!(removed.get("error").is_none(), "{removed}");
    std::fs::remove_file(&held).unwrap();
    wait_until("A is done with the held path", || {
        a_end.dir.join("quic-inbound.done").exists()
    });
    std::thread::sleep(Duration::from_millis(500));
    assert!(
        a.events("conn.up")
            .iter()
            .all(|m| m["route"]["kind"] != "quic"),
        "A published a QUIC path after removing quic://direct: {:?}",
        a.events("conn.up")
    );
    let closed = line_with(&log_of(&a), "closed a new direct QUIC path with");
    assert!(closed.contains(": route_removed ("), "{closed}");
}

/// A removes `quic://direct` for B, and the removal is saved in the
/// approvals but saving `peers.json` after it fails (the request reports
/// `store_failed`). The saved removal still holds: B's later punch is
/// refused as `route_removed` and no QUIC path comes up. Fails if the QUIC
/// policy is updated only after every write succeeded.
#[test]
fn a_saved_quic_removal_holds_when_a_later_write_fails() {
    let env = {
        let mut e = FAST.to_vec();
        e.push(("QUIC", "1"));
        e
    };
    let relay = Relay::start_udp();
    let a_end = Endpoint::init("qpwa");
    let b_end = Endpoint::init("qpwb");
    let mut a = a_end.app("hostA", &env);
    hello_grant_roles(&mut a, "hostA");
    let enrolled = a.call("relay.enroll", json!({"link": relay.link()}));
    assert_eq!(enrolled["relay"]["state"], "registered", "{enrolled}");
    let mut b = b_end.app("peerB", &env);
    hello_grant_roles(&mut b, "peerB");
    pair_as(&mut a, &mut b, Some("work"));
    pair_as(&mut b, &mut a, Some("work"));
    set_ways(&mut a, &b.identity.clone(), &["lan", "quic", "relay"]);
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
    let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let route = format!("tcp://{}", dead.local_addr().unwrap());
    drop(dead);
    b.call(
        "peer.addresses.set",
        json!({"identity": a.identity, "routes": [route]}),
    );
    b.kill();
    let fails = a_end.dir.join("peers-save-fails");
    a.kill();
    a = a_end.app_raw(
        "hostA",
        &env,
        0,
        &[("MOUSSE_HELPER_TEST_PEERS_SAVE_FAILS", fails.as_path())],
    );
    hello_grant_roles(&mut a, "hostA");
    wait_until("A registered again", || {
        let list = a.call("relay.list", json!({}));
        list["relays"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["state"] == "registered")
    });
    std::fs::write(&fails, b"").unwrap();
    let removed = a.request(
        "peer.route.remove",
        json!({"identity": b.identity, "destination": "quic://direct"}),
    );
    assert_eq!(removed["error"], "store_failed", "{removed}");
    std::fs::remove_file(&fails).unwrap();
    b = b_end.app("peerB", &env);
    hello_grant_roles(&mut b, "peerB");
    let relayed = nth_up(&b, 0);
    assert_eq!(relayed["route"]["kind"], "relay", "{relayed}");
    let relayed = relayed["conn"].as_u64().unwrap();
    let why = b.event("path.direct", |m| m["kind"] == "quic");
    assert_eq!(why["why"], "host_off", "{why}");
    assert!(b.events("path.reopen").is_empty());
    assert!(a
        .events("conn.up")
        .iter()
        .all(|m| m["route"]["kind"] != "quic"));
    let refused = line_with(&log_of(&a), "refused direct QUIC from");
    assert!(refused.contains(": route_removed ("), "{refused}");
    carry(
        &mut b,
        relayed,
        &mut a,
        "mousse.rpc",
        "interactive",
        b"still relayed",
    );
}

/// `ssh.forget` changes A's approvals (B has the forgotten SSH address)
/// and is paused between loading them and saving its change. A
/// `quic://direct` removal for B is asked for in that gap. Whatever order
/// they end in, the saved removal holds: B's later punch is refused as
/// `route_removed`. Fails if the forget can apply the approvals it loaded
/// before the removal after the removal applied its own.
#[test]
fn an_older_approvals_snapshot_never_undoes_a_quic_removal() {
    let env = {
        let mut e = FAST.to_vec();
        e.push(("QUIC", "1"));
        e
    };
    let relay = Relay::start_udp();
    let a_end = Endpoint::init("qsfa");
    let b_end = Endpoint::init("qsfb");
    let mut a = a_end.app("hostA", &env);
    hello_grant_roles(&mut a, "hostA");
    let enrolled = a.call("relay.enroll", json!({"link": relay.link()}));
    assert_eq!(enrolled["relay"]["state"], "registered", "{enrolled}");
    let mut b = b_end.app("peerB", &env);
    hello_grant_roles(&mut b, "peerB");
    pair_as(&mut a, &mut b, Some("work"));
    pair_as(&mut b, &mut a, Some("work"));
    set_ways(&mut a, &b.identity.clone(), &["lan", "quic", "relay"]);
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
    // B is one of the peers an `ssh.forget` of this route touches on A.
    let route_id = "0123456789abcdef01234567";
    let ssh = format!("ssh://mousse-{route_id}");
    let set = a.call(
        "peer.addresses.set",
        json!({"identity": b.identity, "routes": [ssh]}),
    );
    assert!(set.get("error").is_none(), "{set}");
    let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let route = format!("tcp://{}", dead.local_addr().unwrap());
    drop(dead);
    b.call(
        "peer.addresses.set",
        json!({"identity": a.identity, "routes": [route]}),
    );
    b.kill();
    let held = a_end.dir.join("ssh-forget-approvals");
    let hold = format!("ssh-forget-approvals={}", held.display());
    a.kill();
    a = a_end.app_raw(
        "hostA",
        &env,
        0,
        &[("MOUSSE_HELPER_TEST_HOLD", std::path::Path::new(&hold))],
    );
    hello_grant_roles(&mut a, "hostA");
    wait_until("A registered again", || {
        let list = a.call("relay.list", json!({}));
        list["relays"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["state"] == "registered")
    });
    let forget = a.start("ssh.forget", json!({"route_id": route_id}));
    wait_until("the forget is paused with its approvals loaded", || {
        held.exists()
    });
    let remove = a.start(
        "peer.route.remove",
        json!({"identity": b.identity, "destination": "quic://direct"}),
    );
    std::thread::sleep(Duration::from_millis(500));
    std::fs::remove_file(&held).unwrap();
    let removed = a.reply(remove);
    assert!(removed.get("error").is_none(), "{removed}");
    let forgot = a.reply(forget);
    assert!(forgot.get("error").is_none(), "{forgot}");
    b = b_end.app("peerB", &env);
    hello_grant_roles(&mut b, "peerB");
    let relayed = nth_up(&b, 0);
    assert_eq!(relayed["route"]["kind"], "relay", "{relayed}");
    let why = b.event("path.direct", |m| m["kind"] == "quic");
    assert_eq!(why["why"], "host_off", "{why}");
    assert!(b.events("path.reopen").is_empty());
    assert!(a
        .events("conn.up")
        .iter()
        .all(|m| m["route"]["kind"] != "quic"));
    let refused = line_with(&log_of(&a), "refused direct QUIC from");
    assert!(refused.contains(": route_removed ("), "{refused}");
}

/// A (host) and B (caller), each a peer of the other, B's own routes to A
/// dead: B reaches A through the relay and moves to direct QUIC. Returns
/// A's inbound QUIC path. With `relay_back`, B is on the relay too and A
/// approved it, so A may add direct QUIC for B.
struct QuicPair {
    _relay: Relay,
    env: Vec<(&'static str, &'static str)>,
    _a_end: Endpoint,
    b_end: Endpoint,
    a: App,
    b: App,
}

fn quic_pair(tag: &str, relay_back: bool) -> (QuicPair, u64) {
    let mut env = FAST.to_vec();
    env.push(("QUIC", "1"));
    let relay = Relay::start_udp();
    let a_end = Endpoint::init(&format!("{tag}a"));
    let b_end = Endpoint::init(&format!("{tag}b"));
    let mut a = a_end.app("hostA", &env);
    hello_grant_roles(&mut a, "hostA");
    let enrolled = a.call("relay.enroll", json!({"link": relay.link()}));
    assert_eq!(enrolled["relay"]["state"], "registered", "{enrolled}");
    let mut b = b_end.app("peerB", &env);
    hello_grant_roles(&mut b, "peerB");
    pair_as(&mut a, &mut b, Some("work"));
    pair_as(&mut b, &mut a, Some("work"));
    set_ways(&mut a, &b.identity.clone(), &["lan", "quic", "relay"]);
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
    if relay_back {
        let enrolled = b.call("relay.enroll", json!({"link": relay.link()}));
        assert_eq!(enrolled["relay"]["state"], "registered", "{enrolled}");
        set_ways(&mut b, &a.identity.clone(), &["lan", "quic", "relay"]);
        let a_id = a.identity.clone();
        wait_until("B lists A's caller key", || {
            let list = b.call("grants.list", json!({}));
            list["grants"]
                .as_array()
                .unwrap()
                .iter()
                .any(|g| g["identity"] == a_id.as_str() && g["relay"] == "listed")
        });
        a.event("peer.manifest", |m| m["identity"] == b.identity.as_str());
        a.call(
            "peer.relay.allow",
            json!({"identity": b.identity, "destination": relay.destination()}),
        );
    }
    let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let route = format!("tcp://{}", dead.local_addr().unwrap());
    drop(dead);
    b.call(
        "peer.addresses.set",
        json!({"identity": a.identity, "routes": [route]}),
    );
    b.kill();
    a.kill();
    a = a_end.app("hostA", &env);
    hello_grant_roles(&mut a, "hostA");
    wait_until("A registered again", || {
        let list = a.call("relay.list", json!({}));
        list["relays"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["state"] == "registered")
    });
    b = b_end.app("peerB", &env);
    hello_grant_roles(&mut b, "peerB");
    let up = a.event("conn.up", |m| {
        m["dir"] == "in" && m["route"]["kind"] == "quic"
    });
    let quic = up["conn"].as_u64().unwrap();
    let pair = QuicPair {
        _relay: relay,
        env,
        _a_end: a_end,
        b_end,
        a,
        b,
    };
    (pair, quic)
}

/// Once A's `quic://direct` removal for B has returned, B's inbound QUIC
/// path is already closing on A: a stream B opens on it then never reaches
/// A's app. Fails if the path is marked closing only some time after the
/// removal returned.
#[test]
fn a_quic_path_takes_no_stream_once_its_removal_returned() {
    let (mut p, quic) = quic_pair("qcs", false);
    let up = p.b.event("conn.up", |m| {
        m["dir"] == "out" && m["route"]["kind"] == "quic"
    });
    let b_quic = up["conn"].as_u64().unwrap();
    let removed = p.a.request(
        "peer.route.remove",
        json!({"identity": p.b.identity, "destination": "quic://direct"}),
    );
    assert!(removed.get("error").is_none(), "{removed}");
    let opened = p.b.request(
        "stream.open",
        json!({"conn": b_quic, "label": "mousse.rpc", "class": "interactive"}),
    );
    if let Some(handle) = opened["handle"].as_u64() {
        p.b.send(handle as u32, b"after the removal", true);
    }
    std::thread::sleep(Duration::from_millis(1_500));
    assert!(
        p.a.events("stream.incoming")
            .iter()
            .all(|m| m["conn"] != quic),
        "A took a stream on a QUIC path whose removal had returned: {:?}",
        p.a.events("stream.incoming")
    );
}

/// A stream B opened on its QUIC path before A removed `quic://direct`
/// for B carries nothing more once the removal returned: what B keeps
/// writing never reaches A's app.
#[test]
fn an_open_quic_stream_carries_nothing_once_its_removal_returned() {
    let (mut p, quic) = quic_pair("qco", false);
    let up = p.b.event("conn.up", |m| {
        m["dir"] == "out" && m["route"]["kind"] == "quic"
    });
    let b_quic = up["conn"].as_u64().unwrap();
    let hb = p.b.open(b_quic, "mousse.rpc", "interactive");
    p.b.send(hb, b"before", false);
    let incoming = p.a.event("stream.incoming", |m| m["conn"] == quic);
    let ha = incoming["handle"].as_u64().unwrap() as u32;
    p.a.accept(ha);
    p.a.credit(ha, 1 << 20);
    wait_until("A has what B sent before", || p.a.received(ha).0 == 6);
    let removed = p.a.request(
        "peer.route.remove",
        json!({"identity": p.b.identity, "destination": "quic://direct"}),
    );
    assert!(removed.get("error").is_none(), "{removed}");
    p.b.send(hb, b"after the removal", false);
    std::thread::sleep(Duration::from_millis(1_500));
    assert_eq!(
        p.a.received(ha).0,
        6,
        "A got bytes B sent after the removal returned"
    );
}

/// A removes `quic://direct` for B, B goes away, A adds it back, and B
/// punches again: the new QUIC path stays up. The removal touched only
/// the paths that were up when it was made. Fails if anything left over
/// from the removal closes the peer's paths by identity later.
#[test]
fn a_quic_path_after_a_re_enable_stays_up() {
    let (mut p, old) = quic_pair("qcr", true);
    let removed = p.a.request(
        "peer.route.remove",
        json!({"identity": p.b.identity, "destination": "quic://direct"}),
    );
    assert!(removed.get("error").is_none(), "{removed}");
    p.b.kill();
    p.a.event("conn.down", |m| m["conn"] == old);
    let routes = p.a.call(
        "peer.addresses.set",
        json!({"identity": p.b.identity, "routes": ["quic"]}),
    );
    assert!(routes.get("error").is_none(), "{routes}");
    p.b = p.b_end.app("peerB", &p.env);
    hello_grant_roles(&mut p.b, "peerB");
    let up = p.a.event("conn.up", |m| {
        m["dir"] == "in" && m["route"]["kind"] == "quic" && m["conn"] != old
    });
    let new = up["conn"].as_u64().unwrap();
    std::thread::sleep(Duration::from_millis(1_500));
    assert!(
        p.a.events("conn.down").iter().all(|m| m["conn"] != new),
        "the new QUIC path closed: {:?}",
        p.a.events("conn.down")
    );
}

/// B removes `quic://direct` with the app's own `peer.route.remove` while
/// its punch waits between A's ready message and its offer: B sends no
/// offer (so no candidates), logs why, and the session stays relayed. A
/// reads no offer and arms nothing.
#[test]
fn removing_quic_while_a_punch_is_set_up_sends_no_offer() {
    let dir = temp_dir("qrrhold");
    std::fs::create_dir_all(&dir).unwrap();
    let held = dir.join("punch-ready");
    let hold = format!("punch-ready={}", held.display());
    // B punches only once the setup is done (its earlier starts would
    // leave attempts in A's log), and its punch is held right after A's
    // ready message.
    let mut fx = setup_self_hosted_raw(
        "qrr",
        "work",
        &["lan", "quic", "relay"],
        (true, false, false),
        &[],
        &[],
        (
            &[("MOUSSE_NET_QUIC", std::path::Path::new("0"))],
            &[("MOUSSE_HELPER_TEST_HOLD", std::path::Path::new(&hold))],
        ),
    );
    let relayed = nth_up(&fx.b, 0);
    assert_eq!(relayed["route"]["kind"], "relay", "{relayed}");
    let relayed = relayed["conn"].as_u64().unwrap();
    wait_until("B's punch is held after A's ready message", || {
        held.exists()
    });
    let removed = fx.b.call(
        "peer.route.remove",
        json!({"identity": fx.a.identity, "destination": "quic://direct"}),
    );
    assert!(removed.get("error").is_none(), "{removed}");
    std::fs::remove_file(&held).unwrap();
    // An earlier attempt may have ended otherwise on a slow machine (no
    // ready message in time, say): this one ends with the way off.
    fx.b.event("path.direct", |m| {
        m["kind"] == "quic" && m["why"] == "route_removed"
    });
    let b_log = log_of(&fx.b);
    assert!(
        b_log.contains(
            "route_removed (quic://direct was removed for this peer here); it changed while the punch was set up, so no candidates were sent"
        ),
        "{b_log}"
    );
    wait_until("A logs that no offer came", || {
        log_of(&fx.a).contains("refused direct QUIC from")
    });
    let refused = line_with(&log_of(&fx.a), "refused direct QUIC from");
    assert!(refused.contains(": no_offer ("), "{refused}");
    std::thread::sleep(Duration::from_millis(1_500));
    let a_log = log_of(&fx.a);
    assert!(
        !a_log.contains("direct QUIC attempt from"),
        "A received an offer after B removed quic: {a_log}"
    );
    assert!(fx.b.events("path.reopen").is_empty());
    assert!(fx
        .a
        .events("conn.up")
        .iter()
        .all(|m| m["route"]["kind"] != "quic"));
    carry(
        &mut fx.b,
        relayed,
        &mut fx.a,
        "mousse.rpc",
        "interactive",
        b"still relayed",
    );
}

/// With `MOUSSE_NET_QUIC_LAN=0` on both sides and a relay that observes
/// nothing (a v1 relay: no UDP port), there is no path to punch: the
/// loopback stand-in for the LAN is off too, so no QUIC path comes up and
/// the session stays relayed. Fails when the switch is ignored in debug
/// builds.
#[test]
fn with_the_local_network_off_and_no_observation_the_session_stays_relayed() {
    let mut fx = setup_with("q8", "1", None, false, &[("QUIC_LAN", "0")]);
    let relayed = nth_up(&fx.b, 0);
    assert_eq!(relayed["route"]["kind"], "relay", "{relayed}");
    let relayed = relayed["conn"].as_u64().unwrap();
    std::thread::sleep(Duration::from_millis(3_000));
    assert!(
        fx.b.events("path.reopen").is_empty(),
        "{:?}",
        fx.b.events("path.reopen")
    );
    assert!(fx
        .a
        .events("conn.up")
        .iter()
        .all(|m| m["route"]["kind"] != "quic"));
    // The app hears why the punch found nothing (`direct-status`).
    let why = fx.b.event("path.direct", |m| m["kind"] == "quic");
    assert_eq!(why["conn"], relayed, "{why}");
    assert_eq!(why["why"], "no_path", "{why}");
    carry(
        &mut fx.b,
        relayed,
        &mut fx.a,
        "mousse.rpc",
        "interactive",
        b"still relayed",
    );
}

/// UDP cut mid-transfer: B's QUIC path is declared dead in about 3 s
/// (the dead-path watchdog, not the mux's own liveness plus its
/// stretchers) and the session is back on the relay well under 5 s.
/// Fails under `quic-no-dead-path`.
#[test]
fn a_quic_path_cut_mid_transfer_falls_back_to_the_relay_quickly() {
    let mut fx = setup("q7", "1");
    let (relayed, quic) = move_to_quic(&mut fx);
    let reply = fx.b.call("path.reopened", json!({"conn": quic}));
    assert!(reply.get("error").is_none(), "{reply}");
    fx.b.event("conn.down", |m| m["conn"] == relayed);
    // A transfer in flight on the QUIC path.
    let before = fx.a.events("stream.incoming").len();
    let h = fx.b.open(quic, "mousse.blob", "bulk");
    let first = 64 << 10;
    fx.b.send(h, &pattern(first, 7), false);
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
    wait_until("the start of the transfer arrives", || {
        fx.a.received(ah).0 == first
    });
    // Keep some initial wire credit available so the write after the cut
    // reaches QUIC even if no CREDIT frame gets back.

    let cut_at = Instant::now();
    std::fs::write(&fx.cut, b"").unwrap();
    let log = fx.b.dir.join("helper.log");
    wait_until("B's UDP cut", || {
        std::fs::read_to_string(&log)
            .unwrap_or_default()
            .contains("test: UDP cut on")
    });
    fx.b.send(h, &pattern(1 << 20, 8), false);
    let down = fx.b.event("conn.down", |m| m["conn"] == quic);
    let detected = cut_at.elapsed();
    let again = nth_up(&fx.b, 2);
    let back = cut_at.elapsed();
    eprintln!(
        "QUIC cut: down after {detected:?} ({}), relay up after {back:?}",
        down["reason"]
    );
    // Both ends' watchdogs fire; when A's fires first, B learns it from
    // A's GOAWAY (IDLE_TIMEOUT) or the QUIC close (an I/O error), so each
    // word is a dead-path verdict.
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
        "relay back after {back:?}"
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

/// The number right before `word` in a report line (`7 sent`).
fn count_before(line: &str, word: &str) -> usize {
    let at = line
        .find(word)
        .unwrap_or_else(|| panic!("no {word:?} in {line}"));
    line[..at]
        .trim_end()
        .rsplit(' ')
        .next()
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("no number before {word:?} in {line}"))
}

/// What `app`'s helper logged so far.
fn log_of(app: &App) -> String {
    std::fs::read_to_string(app.dir.join("helper.log")).unwrap_or_default()
}

/// The number right after `word` in a report line (`received 7`).
fn count_after(line: &str, word: &str) -> usize {
    let at = line
        .find(word)
        .unwrap_or_else(|| panic!("no {word:?} in {line}"));
    line[at + word.len()..]
        .split(|c: char| !c.is_ascii_digit())
        .next()
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("no number after {word:?} in {line}"))
}

/// The first line of `log` that contains `what`.
fn line_with(log: &str, what: &str) -> String {
    log.lines()
        .find(|l| l.contains(what))
        .unwrap_or_else(|| panic!("no {what:?} in {log}"))
        .to_owned()
}

/// The phone's "QUIC deadline" with nothing in the host's log, rebuilt:
/// B's UDP is cut, so A answers B's offer and pings, but no tuple proves
/// itself and B's attempt ends at its deadline while the session stays
/// relayed. Each side now logs the attempt with counts that tell where it
/// broke: B got A's pings but none of its own came back acked, A never
/// heard from B. Once the cut is lifted, a later attempt moves the session
/// to QUIC.
#[test]
fn a_failed_punch_is_explained_on_both_sides_and_a_later_one_recovers() {
    let fx = setup_cut("q9", &[]);
    let relayed = nth_up(&fx.b, 0);
    assert_eq!(relayed["route"]["kind"], "relay", "{relayed}");
    let relayed = relayed["conn"].as_u64().unwrap();
    wait_until("B's first attempt is logged", || {
        log_of(&fx.b).contains("direct QUIC attempt to ")
    });
    let line = line_with(&log_of(&fx.b), "direct QUIC attempt to ");
    // A pinged and got no answer: unanswered, not the neutral timeout.
    assert!(line.contains(": unanswered;"), "{line}");
    // This test relay observes nothing (no UDP port): no token.
    assert!(line.contains("observed no (no_token)"), "{line}");
    // A answered with candidates, B kept some and pinged them.
    assert!(count_before(&line, "kept") >= 1, "{line}");
    assert!(count_after(&line, "; pings ") >= 1, "{line}");
    assert_eq!(count_before(&line, "refused"), 0, "{line}");
    // A's pings reached B, B's never came back acked: the cut is on B's
    // side.
    assert!(count_after(&line, "received ") >= 1, "{line}");
    assert_eq!(count_before(&line, "acks;"), 0, "{line}");
    assert_eq!(count_before(&line, "working"), 0, "{line}");
    // B's next tries come while A still holds the grant's cooldown: those
    // are logged as `busy` at once, the first one once its armed lifetime
    // is over.
    wait_until("A's side of it is logged", || {
        log_of(&fx.a)
            .lines()
            .any(|l| l.contains("direct QUIC attempt from ") && l.contains(": expired;"))
    });
    let line = line_with(&log_of(&fx.a), ": expired;");
    assert!(count_after(&line, "; pings ") >= 1, "{line}");
    assert_eq!(count_after(&line, "received "), 0, "{line}");
    assert_eq!(count_before(&line, "acks;"), 0, "{line}");
    assert!(fx.b.events("path.reopen").is_empty());
    // Lifted: a later attempt goes through.
    std::fs::remove_file(&fx.cut).unwrap();
    let reopen = fx.b.event("path.reopen", |m| m["from"] == relayed);
    let quic = reopen["conn"].as_u64().unwrap();
    let up = fx.b.event("conn.up", |m| m["conn"] == quic);
    assert_eq!(up["route"]["kind"], "quic", "{up}");
    assert!(
        log_of(&fx.b).contains(": won;"),
        "the winning attempt is logged too"
    );
}

/// The interface list of a computer like the Mac in the field: Wi-Fi on
/// a private /24, a split VPN on a shared-space (100.64/10) address, and
/// IPv6 link-local addresses only. Neither IPv4 address is reachable from
/// here: B (on this computer's real interfaces) is on no such network, so
/// A's Wi-Fi address is off-link for B and never pinged, and the VPN
/// address is never a candidate.
const MAC_LIKE: &str =
    "utun4 100.101.2.3 up\nen0 192.168.77.20 up\nen0 fe80::a8 up\nutun4 fe80::b4 up\n";

/// Replace `file` with `text` at once (a rename), so a reader never sees
/// it half written.
fn write_whole(file: &std::path::Path, text: &str) {
    let next = file.with_extension("next");
    std::fs::write(&next, text).unwrap();
    std::fs::rename(&next, file).unwrap();
}

/// The thread writing a flapping interface list; stopped and joined when
/// dropped, so it never outlives its test, even one that fails.
struct Flapper {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Flapper {
    /// Stop writing and wait until the last write is done.
    fn stop(mut self) {
        self.halt();
    }

    fn halt(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for Flapper {
    fn drop(&mut self) {
        self.halt();
    }
}

/// Write [`MAC_LIKE`] to `file` with `awdl0`'s link-local address going
/// up and down every 30 ms (as macOS `awdl0` / `llw0` do), until stopped.
fn flap(file: std::path::PathBuf) -> Flapper {
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let done = stop.clone();
    let thread = std::thread::spawn(move || {
        let mut up = false;
        while !done.load(std::sync::atomic::Ordering::SeqCst) {
            up = !up;
            let state = if up { "up" } else { "down" };
            write_whole(&file, &format!("{MAC_LIKE}awdl0 fe80::c1 {state}\n"));
            std::thread::sleep(Duration::from_millis(30));
        }
    });
    Flapper {
        stop,
        thread: Some(thread),
    }
}

/// A host like the Mac in the field ([`MAC_LIKE`]) with an interface that
/// carries only a link-local IPv6 address flapping. Such an address
/// carries nothing here: it is never dialled, offered or advertised. Its
/// flapping counted as a network change, and every change cancels the
/// host's armed punch attempts, moves its UDP socket to a new port, pings
/// every connection and restarts every backoff. The watcher now leaves
/// link-local IPv6 out: B's punch goes through while it flaps, and a real
/// change (the VPN address going) still counts.
#[test]
fn a_flapping_link_local_only_interface_is_no_network_change() {
    let mut fx = setup_full(
        "qa",
        "1",
        None,
        false,
        &[("IFACE_POLL_MS", "100")],
        false,
        true,
        false,
    );
    let relayed = nth_up(&fx.b, 0);
    assert_eq!(relayed["route"]["kind"], "relay", "{relayed}");
    let relayed = relayed["conn"].as_u64().unwrap();
    let reopen = fx.b.event("path.reopen", |m| m["from"] == relayed);
    let quic = reopen["conn"].as_u64().unwrap();
    let up = fx.b.event("conn.up", |m| m["conn"] == quic);
    assert_eq!(up["route"]["kind"], "quic", "{up}");
    // Flapping for a while longer.
    std::thread::sleep(Duration::from_millis(1_000));
    let log = fx.a.dir.join("helper.log");
    let changes = || {
        std::fs::read_to_string(&log)
            .unwrap_or_default()
            .matches("network change: Interfaces")
            .count()
    };
    // The empty list filled in is one change; the flaps are none.
    let before = changes();
    assert!(before <= 1, "{before} changes, from link-local flaps");
    // Joined: no flapping write lands after this.
    fx.flapping.take().unwrap().stop();
    // A real change still counts: the VPN address goes.
    write_whole(
        &fx.a_end.dir.join("ifaces"),
        "en0 192.168.77.20 up\nen0 fe80::a8 up\n",
    );
    wait_until("the VPN address going is a change", || changes() > before);
}
