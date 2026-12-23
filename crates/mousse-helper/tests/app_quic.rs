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
    setup_full(tag, "1", None, false, extra, true, false, false, true)
}

/// [`setup_as`] with role `work`, and nobody added direct QUIC.
fn setup_unadded(tag: &str) -> Fx {
    setup_full(
        tag,
        "1",
        Some("work"),
        false,
        &[],
        false,
        false,
        false,
        false,
    )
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
    setup_full(
        tag,
        quic,
        role,
        enroll_late,
        extra,
        false,
        false,
        false,
        true,
    )
}

/// [`setup_with`]; with `cut_from_start`, see [`setup_cut`]; with
/// `a_ifaces`, A's last start reads its interface list from
/// `<A's dir>/ifaces` (`MOUSSE_HELPER_INTERFACES_FILE`, debug builds),
/// empty until the test writes it. With `hold_publish`, B pauses before
/// publishing a successful punch. With `add_quic`, B's owner adds direct
/// QUIC by hand.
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
    add_quic: bool,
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
    hello_as(&mut a, role);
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
        hello_as(&mut a, role);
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
        hello_as(&mut a, role);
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
    let mut routes = vec![route];
    if add_quic {
        routes.push("quic".into());
    }
    b.call(
        "peer.addresses.set",
        json!({"identity": a.identity, "routes": routes}),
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

/// `hello`; an app whose devices have a `role` takes `grant-roles`, or its
/// helper would hold their traffic back from it.
fn hello_as(app: &mut App, role: Option<&str>) {
    if role.is_none() {
        app.hello();
        return;
    }
    let reply = app.call(
        "hello",
        json!({"proto": [1, 2], "name": "hostA", "features": ["grant-roles"]}),
    );
    app.identity = reply["identity"].as_str().unwrap().to_owned();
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
    let mut fx = setup_full("qp", "1", None, false, &[], false, false, true, true);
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

/// Direct QUIC follows the grant's ways, not its role (the app grants
/// `work` or `view`, never `owner`): B goes from the relay to QUIC.
#[test]
fn a_work_device_goes_direct() {
    goes_direct_and_loses_it_with_its_way("q5w", "work");
}

/// The same for a device that may only look.
#[test]
fn a_view_device_goes_direct() {
    goes_direct_and_loses_it_with_its_way("q5v", "view");
}

/// Nobody added direct QUIC, and the relay is the owner's own: B tries it
/// by itself. Once B's owner removes it, B stays on the relay.
#[test]
fn a_device_goes_direct_without_anyone_adding_it() {
    let mut fx = setup_unadded("q5d");
    let (_, quic) = move_to_quic(&mut fx);
    fx.b.call("path.reopened", json!({"conn": quic}));
    let removed = fx.b.call(
        "peer.route.remove",
        json!({"identity": fx.a.identity, "destination": "quic://direct"}),
    );
    assert!(removed.get("error").is_none(), "{removed}");
    let back = fx.b.event("path.reopen", |m| m["from"] == quic);
    let up = fx.b.event("conn.up", |m| m["conn"] == back["conn"]);
    assert_eq!(up["route"]["kind"], "relay", "{up}");
    fx.b.call("path.reopened", json!({"conn": back["conn"]}));
    fx.b.event("conn.down", |m| m["conn"] == quic);
    std::thread::sleep(Duration::from_secs(3));
    let direct = fx.b.events("conn.up");
    let direct = direct.iter().filter(|m| m["route"]["kind"] == "quic");
    assert_eq!(direct.count(), 1);
}

/// B, granted `role`, moves from the relay to QUIC. Once `quic` is taken
/// out of its ways the QUIC path closes, and B stays on the relay.
fn goes_direct_and_loses_it_with_its_way(tag: &str, role: &str) {
    let mut fx = setup_as(tag, "1", Some(role));
    let first = nth_up(&fx.b, 0);
    assert_eq!(first["route"]["kind"], "relay", "{first}");
    let (_, quic) = move_to_quic(&mut fx);
    let up = fx.b.event("conn.up", |m| m["conn"] == quic);
    assert_eq!(up["route"]["kind"], "quic", "{up}");
    fx.b.call("path.reopened", json!({"conn": quic}));
    let b_id = fx.b.identity.clone();
    assert_eq!(grant_row(&mut fx.a, &b_id)["role"], role);
    carry(&mut fx.b, quic, &mut fx.a, "mousse.rpc", "bulk", b"direct");

    let ups = fx.b.events("conn.up").len();
    set_ways(&mut fx.a, &b_id, &["lan", "relay"]);
    fx.b.event("conn.down", |m| m["conn"] == quic);
    let again = fx.b.wait("B back on the relay", WAIT, |st| {
        st.messages
            .iter()
            .filter(|m| m["ev"] == "conn.up")
            .nth(ups)
            .cloned()
    });
    assert_eq!(again["route"]["kind"], "relay", "{again}");
    std::thread::sleep(Duration::from_millis(3_000));
    assert!(
        fx.b.events("conn.up")[ups..]
            .iter()
            .all(|m| m["route"]["kind"] != "quic"),
        "B went direct without the way"
    );
}

/// A grant without the `quic` way never goes direct, whatever its role: B
/// tries by itself, and A refuses.
#[test]
fn a_work_device_without_the_quic_way_stays_relayed() {
    let mut fx = setup_unadded("q5n");
    let b_id = fx.b.identity.clone();
    // Before B's first punch could end: the grant decides when it arms.
    fx.b.kill();
    set_ways(&mut fx.a, &b_id, &["lan", "relay"]);
    let mut env = FAST.to_vec();
    env.push(("QUIC", "1"));
    fx.b = fx._b_end.app("peerB", &env);
    fx.b.hello();
    let relayed = nth_up(&fx.b, 0);
    assert_eq!(relayed["route"]["kind"], "relay", "{relayed}");
    // B asked, and A refused it.
    wait_until("B's refused try", || {
        log_of(&fx.b).contains("direct QUIC")
            && fx
                .b
                .events("path.direct")
                .iter()
                .any(|m| m["why"] == "host_off")
    });
    assert!(fx.b.events("path.reopen").is_empty());
    let conn = relayed["conn"].as_u64().unwrap();
    carry(
        &mut fx.b,
        conn,
        &mut fx.a,
        "mousse.rpc",
        "interactive",
        b"still relayed",
    );
}

/// An edit of the role takes no direct path away. It closes every path of
/// the grant, the relayed one too, since each was let in under the old
/// role; B comes back and goes direct again.
#[test]
fn a_device_goes_direct_again_after_its_role_changed() {
    let mut fx = setup_as("q5r", "1", Some("work"));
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
        true,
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
