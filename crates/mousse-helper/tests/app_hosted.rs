//! Phase 4 end to end: a real helper with `MOUSSE_NET_PLUS_URL` on real
//! hosted `mousse-relay`s, with the Plus test stand-ins (test fixtures, on
//! loopback; no real account). The helper reads the fleet, registers its
//! handle with an admission token, presents and prefetches lease blocks as
//! `LEASE_STATUS` says, rotates its handle with an overlap and releases the
//! old one, moves to another relay releasing the old relay's blocks before
//! the new relay is funded, and a caller that was offline through a
//! rotation finds the new route in its directory slot.
//!
//! The check cell `phase4.helper-plus` runs these with the rest of the
//! Plus client's tests (`cargo test -p mousse-helper plus`).

mod common;
#[path = "common/hosted.rs"]
mod hosted;
use common::plus_standin::live_http;
#[path = "../../mousse-relay-plus/tests/support/test_issuer_standin.rs"]
mod test_issuer_standin;

use std::path::Path;
use std::time::{Duration, Instant};

use common::*;
use hosted::Fleet;
use serde_json::{json, Value};

/// These tests pin relay-route behaviour (which route a session uses, its
/// bulk companion, what closes on removal or rotation). Direct QUIC is on
/// by default and on loopback would move the session off the relay, so
/// its kill switch is set here; QUIC paths are tested in `app_quic`.
const FAST: [(&str, &str); 7] = [
    ("VIA_RELAY_RETRY_FIRST_MS", "100"),
    ("VIA_RELAY_CHECK_MS", "100"),
    ("KEEP_RETRY_FIRST_MS", "100"),
    ("KEEP_RETRY_MAX_MS", "500"),
    ("PLUS_RETRY_FIRST_MS", "100"),
    ("PLUS_SLOT_READ_SECS", "10"),
    ("QUIC", "0"),
];

const INTERACTIVE: u64 = 0;

fn manual_clock() -> [(&'static str, &'static Path); 1] {
    [("MOUSSE_HELPER_MANUAL_CLOCK", Path::new("1"))]
}

/// A helper on `end` with Plus at `url` (and the manual clock if asked).
fn app(end: &Endpoint, name: &str, url: &str, clock: bool, extra: &[(&str, &str)]) -> App {
    let raw: &[(&str, &Path)] = if clock { &manual_clock() } else { &[] };
    app_raw(end, name, url, raw, extra)
}

fn app_raw(
    end: &Endpoint,
    name: &str,
    url: &str,
    raw: &[(&str, &Path)],
    extra: &[(&str, &str)],
) -> App {
    let mut env: Vec<(&str, &str)> = FAST.to_vec();
    env.push(("PLUS_URL", url));
    env.extend_from_slice(extra);
    let mut a = end.app_raw(name, &env, 0, raw);
    a.hello();
    a
}

/// A linked host on `a_end`, funded on relay 0.
fn funded_host(
    fleet: &Fleet,
    a_end: &Endpoint,
    raw: &[(&str, &Path)],
    extra: &[(&str, &str)],
) -> App {
    let mut a = app_raw(a_end, "hostA", &fleet.plus.url(), raw, extra);
    link(&mut a, fleet);
    fleet.until("a handle admitted on relay 0", |f| {
        f.handles_on(0).len() == 1
    });
    fleet.until("blocks of both classes", |f| {
        let l = f.leases_on(0);
        l.iter().any(|x| x.2 == 0) && l.iter().any(|x| x.2 == 1)
    });
    // ...and the helper holds both (it keeps them on disk as they come).
    a.event("plus.relay", |m| {
        m["interactive"]["state"] == "funded" && m["bulk"]["state"] == "funded"
    });
    a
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
        // A busy machine can take a while to bring the session back.
        assert!(start.elapsed() < WAIT * 3, "no manifest above {above}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Pair `peer` with `host`, wait for its caller key and the host's
/// manifest, and approve the destinations given.
fn pair_and_allow(host: &mut App, peer: &mut App, destinations: &[String]) -> u64 {
    pair_apps(host, peer);
    wait_listed(host, &peer.identity.clone());
    let h = host.identity.clone();
    let seq = wait_sequence_above(peer, &h, 0);
    for d in destinations {
        peer.call("peer.relay.allow", json!({"identity": h, "destination": d}));
    }
    seq
}

fn dial_up(from: &mut App, to: &str) -> Value {
    let start = Instant::now();
    loop {
        let reply = from.request("dial", json!({"identity": to}));
        if let Some(conn) = reply["conn"].as_u64() {
            return from.event("conn.up", |m| m["conn"] == conn);
        }
        // Each try waits out the local routes first; a busy machine needs
        // several, and a slot is read at most every PLUS_SLOT_READ_SECS.
        assert!(start.elapsed() < WAIT * 3, "dial never worked: {reply}");
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// Send `bytes` on a new stream from `from` and read them on `to`.
fn carry(from: &mut App, conn: u64, to: &mut App, bytes: &[u8]) {
    let before = to.events("stream.incoming").len();
    let handle = from.open(conn, "mousse.rpc", "interactive");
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
    to.credit(h, 1 << 20);
    assert_eq!(to.until_fin(h, WAIT), bytes);
}

/// A linked host funded on relay 0, and a caller paired with it that
/// approved `destinations`.
fn funded_pair(
    fleet: &Fleet,
    tag: &str,
    clock: bool,
    extra: &[(&str, &str)],
    destinations: &[String],
) -> (Endpoint, App, Endpoint, App, u64) {
    let a_end = Endpoint::init(&format!("{tag}a"));
    let b_end = Endpoint::init(&format!("{tag}b"));
    let url = fleet.plus.url();
    let mut a = app(&a_end, "hostA", &url, clock, extra);
    link(&mut a, fleet);
    // Registered with an admission token, and funded: a block of each
    // class asked for on the relay's boot.
    fleet.until("a handle admitted on relay 0", |f| {
        f.handles_on(0).len() == 1
    });
    fleet.until("blocks of both classes", |f| {
        let l = f.leases_on(0);
        l.iter().any(|x| x.2 == 0) && l.iter().any(|x| x.2 == 1)
    });
    let mut b = app(&b_end, "peerB", &url, false, &[]);
    let seq = pair_and_allow(&mut a, &mut b, destinations);
    (a_end, a, b_end, b, seq)
}

#[test]
fn plus_hosted_relay_calls_go_through_funded_and_prefetched_leases() {
    let fleet = Fleet::start(1);
    fleet.plus.set_block_bytes(65_536);
    let (a_end, mut a, _b_end, mut b, _) =
        funded_pair(&fleet, "hfa", false, &[], &[fleet.destination(0)]);
    let host = a.identity.clone();
    // A moves to a port B does not know: only the hosted relay reaches it.
    a.kill();
    let mut a = app(&a_end, "hostA", &fleet.plus.url(), false, &[]);
    let up = dial_up(&mut b, &host);
    assert_eq!(up["route"]["kind"], "relay", "{up}");
    // A relay forwards only on a presented, usable block (§B.10): the
    // call itself shows the blocks reached the relay. The relay still
    // holds A's block from before the restart, and A presented a second
    // one (current and pending); once the first is spent and the second
    // passes the threshold of its 64 KiB, LEASE_STATUS brings a third.
    let interactive_before = fleet
        .leases_on(0)
        .iter()
        .filter(|l| l.2 == INTERACTIVE)
        .count();
    carry(
        &mut b,
        up["conn"].as_u64().unwrap(),
        &mut a,
        &pattern(112 * 1024, 7),
    );
    fleet.until("the next interactive block, prefetched", |f| {
        f.leases_on(0).iter().filter(|l| l.2 == INTERACTIVE).count() > interactive_before
    });
}

#[test]
fn plus_hosted_handles_rotate_with_an_overlap_and_the_old_handle_releases_its_blocks() {
    let fleet = Fleet::start(1);
    let overlap = [
        ("HANDLE_ROTATE_SECS", "172800"),
        ("MANIFEST_OVERLAP_SECS", "86400"),
    ];
    let (_a_end, mut a, _b_end, mut b, seq) =
        funded_pair(&fleet, "hro", true, &overlap, &[fleet.destination(0)]);
    let host = a.identity.clone();
    let old = fleet.handles_on(0)[0];
    a.call("test.clock", json!({"advance_secs": 172_800}));
    // A new handle with its own token; new blocks go only to it.
    fleet.until("a second handle admitted", |f| f.handles_on(0).len() == 2);
    let new = *fleet.handles_on(0).iter().find(|h| **h != old).unwrap();
    fleet.until("blocks for the new handle", |f| {
        f.leases_on(0).iter().any(|l| l.1 == new)
    });
    // Both routes in a new manifest, sent at once to the online caller.
    let both = wait_sequence_above(&mut b, &host, seq);
    // The old handle kept its blocks through the overlap...
    assert!(fleet.leases_on(0).iter().any(|l| l.1 == old && !l.3));
    // ...and at its end releases them and leaves the manifest.
    a.call("test.clock", json!({"advance_secs": 86_400}));
    fleet.until("the old handle's blocks final", |f| {
        f.leases_on(0).iter().filter(|l| l.1 == old).all(|l| l.3)
    });
    wait_sequence_above(&mut b, &host, both);
    assert!(fleet.leases_on(0).iter().any(|l| l.1 == new && !l.3));
}

#[test]
fn plus_hosted_a_move_releases_the_old_relay_before_the_new_one_is_funded() {
    let fleet = Fleet::start(2);
    let stage = [("VIA_RELAY_MOVE_STAGE_SECS", "0")];
    let (a_end, mut a, _b_end, mut b, seq) = funded_pair(
        &fleet,
        "hmv",
        true,
        &stage,
        &[fleet.destination(0), fleet.destination(1)],
    );
    let host = a.identity.clone();
    // Plus lists only relay 1 now; A reads the fleet again within the hour.
    fleet.list(&[1]);
    a.call("test.clock", json!({"advance_secs": 3_600}));
    fleet.until("a handle admitted on relay 1", |f| {
        f.handles_on(1).len() == 1
    });
    // The cutover: relay 0's blocks are released (final at the relay, then
    // at Plus), and only then does relay 1 get blocks.
    fleet.until("relay 0's blocks final", |f| {
        f.leases_on(0).iter().all(|l| l.3)
    });
    fleet.until("blocks on relay 1", |f| !f.leases_on(1).is_empty());
    let first_new = fleet.leases_on(1).len();
    assert!(first_new >= 1);
    // The old route left the manifest; the caller reaches A through relay 1.
    wait_sequence_above(&mut b, &host, seq);
    a.kill();
    let mut _a = app(&a_end, "hostA", &fleet.plus.url(), true, &stage);
    let up = dial_up(&mut b, &host);
    assert_eq!(up["route"]["kind"], "relay", "{up}");
    assert_eq!(
        up["route"]["destination"].as_str().unwrap_or_default(),
        fleet.destination(1),
        "{up}"
    );
}

#[test]
fn mailbox_an_offline_caller_finds_the_rotated_route_in_its_directory_slot() {
    let fleet = Fleet::start(1);
    let overlap = [
        ("HANDLE_ROTATE_SECS", "172800"),
        ("MANIFEST_OVERLAP_SECS", "86400"),
    ];
    let (a_end, mut a, b_end, mut b, seq) =
        funded_pair(&fleet, "hsl", true, &overlap, &[fleet.destination(0)]);
    let host = a.identity.clone();
    // B is offline through the rotation and the whole overlap: its
    // manifest names only the old handle.
    b.kill();
    let first = fleet.handles_on(0)[0];
    a.call("test.clock", json!({"advance_secs": 172_800}));
    fleet.until("a second handle admitted", |f| f.handles_on(0).len() == 2);
    a.call("test.clock", json!({"advance_secs": 86_400}));
    fleet.until("the old handle released", |f| {
        f.leases_on(0).iter().filter(|l| l.1 == first).all(|l| l.3)
    });
    // A on a port B does not know: the old route answers UNREACHABLE, no
    // other route works, and B reads its slot.
    std::thread::sleep(Duration::from_millis(500));
    a.kill();
    let mut _a = app(&a_end, "hostA", &fleet.plus.url(), true, &overlap);
    let mut b = app(&b_end, "peerB", &fleet.plus.url(), false, &[]);
    assert_eq!(sequence(&mut b, &host), seq, "B kept the old manifest");
    let up = dial_up(&mut b, &host);
    assert_eq!(up["route"]["kind"], "relay", "{up}");
    assert!(
        sequence(&mut b, &host) > seq,
        "the slot's manifest was kept"
    );
}

#[test]
fn plus_hosted_a_restart_within_the_stage_still_cuts_over() {
    let fleet = Fleet::start(2);
    let stage = [("VIA_RELAY_MOVE_STAGE_SECS", "86400")];
    let a_end = Endpoint::init("hrsa");
    let mut a = funded_host(&fleet, &a_end, &manual_clock(), &stage);
    // One idle host, both classes full. Count attempts too: Plus can
    // refuse a premature request without issuing a block.
    let before = fleet.plus.lease_request_ids();
    // Relay 0 leaves the fleet: relay 1 is staged.
    fleet.list(&[1]);
    a.call("test.clock", json!({"advance_secs": 3_600}));
    fleet.until("relay 1 staged", |f| f.handles_on(1).len() == 1);
    assert!(
        fleet.leases_on(1).is_empty(),
        "a staged relay is not funded"
    );
    // A restart within the stage window (the clock starts again from now).
    a.kill();
    let mut a = app_raw(&a_end, "hostA", &fleet.plus.url(), &manual_clock(), &stage);
    // Still within the stage: no cutover. Relay 0 keeps its blocks and
    // relay 1 is not funded.
    a.call("test.clock", json!({"advance_secs": 7_200}));
    let until = Instant::now() + Duration::from_secs(3);
    while Instant::now() < until {
        assert!(
            fleet.leases_on(0).iter().any(|l| !l.3),
            "relay 0 released within the stage"
        );
        assert!(
            fleet.leases_on(1).is_empty(),
            "relay 1 funded within the stage"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(
        fleet.plus.lease_request_ids(),
        before,
        "a lease was requested during staging"
    );
    // The stage ends.
    a.call("test.clock", json!({"advance_secs": 86_400}));
    // The cutover still comes: relay 0's blocks, from before the restart,
    // are released, and then relay 1 is funded.
    fleet.until("relay 0's blocks final", |f| {
        f.leases_on(0).iter().all(|l| l.3)
    });
    fleet.until("blocks on relay 1", |f| !f.leases_on(1).is_empty());
}

// The exit hook is in debug builds only.
#[cfg(debug_assertions)]
#[test]
fn plus_hosted_a_crash_just_after_the_cutover_still_releases_the_old_relay_first() {
    let fleet = Fleet::start(2);
    let stage = [("VIA_RELAY_MOVE_STAGE_SECS", "0")];
    let a_end = Endpoint::init("hcca");
    let hooked = [
        ("MOUSSE_HELPER_MANUAL_CLOCK", Path::new("1")),
        ("MOUSSE_HELPER_TEST_EXIT_AT_CUTOVER", Path::new("1")),
    ];
    let mut a = funded_host(&fleet, &a_end, &hooked, &stage);
    fleet.list(&[1]);
    a.call("test.clock", json!({"advance_secs": 3_600}));
    // The helper stops right after the cutover is on disk, before any
    // RELEASE: relay 0 still holds its blocks.
    assert!(a.exit_within(WAIT).is_some(), "the cutover never came");
    std::thread::sleep(Duration::from_millis(500));
    assert!(fleet.leases_on(0).iter().any(|l| !l.3));
    assert!(fleet.leases_on(1).is_empty());
    // After the restart the old relay's blocks are released first; only
    // then is relay 1 funded.
    let _a = app_raw(&a_end, "hostA", &fleet.plus.url(), &manual_clock(), &stage);
    fleet.until("relay 0's blocks final", |f| {
        f.leases_on(0).iter().all(|l| l.3)
    });
    fleet.until("blocks on relay 1", |f| !f.leases_on(1).is_empty());
}

#[test]
fn plus_hosted_after_a_restart_the_overlap_end_releases_the_old_handle_s_blocks() {
    let fleet = Fleet::start(1);
    let overlap = [
        ("HANDLE_ROTATE_SECS", "172800"),
        ("MANIFEST_OVERLAP_SECS", "86400"),
    ];
    let a_end = Endpoint::init("hroa");
    let mut a = funded_host(&fleet, &a_end, &manual_clock(), &overlap);
    let first = fleet.handles_on(0)[0];
    a.call("test.clock", json!({"advance_secs": 172_800}));
    fleet.until("a second handle admitted", |f| f.handles_on(0).len() == 2);
    let new = *fleet.handles_on(0).iter().find(|h| **h != first).unwrap();
    fleet.until("blocks for the new handle", |f| {
        f.leases_on(0).iter().any(|l| l.1 == new)
    });
    // A restart in the overlap: the old handle's blocks are on disk.
    a.kill();
    let mut a = app_raw(
        &a_end,
        "hostA",
        &fleet.plus.url(),
        &manual_clock(),
        &overlap,
    );
    a.call("test.clock", json!({"advance_secs": 172_800 + 86_400 + 60}));
    fleet.until("the old handle's blocks final", |f| {
        f.leases_on(0).iter().filter(|l| l.1 == first).all(|l| l.3)
    });
    assert!(fleet.leases_on(0).iter().any(|l| l.1 == new && !l.3));
}

/// Whether `app` takes `destination` as approved for `host`, and the
/// approval's source.
fn route_approval(app: &mut App, host: &str, destination: &str) -> (bool, Value) {
    let peer = peer_of(app, host);
    let route = peer["relay"]["routes"]
        .as_array()
        .and_then(|r| r.iter().find(|r| r["destination"] == destination).cloned())
        .unwrap_or_else(|| panic!("no route to {destination}: {peer}"));
    (route["approved"] == true, route["source"].clone())
}

/// A host funded on relay 0 and a caller linked to the same Plus, paired
/// after the caller read the fleet: N6 approves the host's hosted relay.
fn fleet_pair(
    fleet: &Fleet,
    tag: &str,
    extra: &[(&str, &str)],
) -> ([Endpoint; 2], App, App, String, u64) {
    let a_end = Endpoint::init(&format!("{tag}a"));
    let b_end = Endpoint::init(&format!("{tag}b"));
    let mut a = funded_host(fleet, &a_end, &manual_clock(), extra);
    let mut b = app(&b_end, "peerB", &fleet.plus.url(), false, &[]);
    link(&mut b, fleet);
    // B registered on relay 0 too, so it has read the fleet.
    fleet.until("B admitted on relay 0", |f| f.handles_on(0).len() == 2);
    let seq = pair_and_allow(&mut a, &mut b, &[]);
    let host = a.identity.clone();
    let d = fleet.destination(0);
    // The sequence is kept just before N6's approval is written.
    let start = Instant::now();
    loop {
        let (ok, source) = route_approval(&mut b, &host, &d);
        if ok && source == "plus_fleet" {
            break;
        }
        assert!(start.elapsed() < WAIT, "N6 never approved it: {source}");
        std::thread::sleep(Duration::from_millis(50));
    }
    ([a_end, b_end], a, b, host, seq)
}

#[test]
fn plus_fleet_a_disallowed_relay_stays_disallowed_through_a_newer_manifest() {
    let fleet = Fleet::start(1);
    let overlap = [
        ("HANDLE_ROTATE_SECS", "172800"),
        ("MANIFEST_OVERLAP_SECS", "86400"),
    ];
    let (_ends, mut a, mut b, host, seq) = fleet_pair(&fleet, "n6d", &overlap);
    let d = fleet.destination(0);
    b.call(
        "peer.relay.disallow",
        json!({"identity": host, "destination": d}),
    );
    assert!(!route_approval(&mut b, &host, &d).0);
    // The host republishes the same relay (a rotated handle) at a newer
    // sequence: the owner's denial still wins.
    a.call("test.clock", json!({"advance_secs": 172_800}));
    let newer = wait_sequence_above(&mut b, &host, seq);
    // Its approvals are settled once the manifest's event is out.
    b.event("peer.manifest", |m| {
        m["identity"] == host.as_str() && m["manifest"]["sequence"] == newer
    });
    let (ok, source) = route_approval(&mut b, &host, &d);
    assert!(!ok, "re-approved from {source}");
    // An explicit allow lifts the denial.
    b.call(
        "peer.relay.allow",
        json!({"identity": host, "destination": d}),
    );
    assert!(route_approval(&mut b, &host, &d).0);
}

#[test]
fn plus_fleet_an_approval_from_the_fleet_ends_with_the_plus_link() {
    let fleet = Fleet::start(1);
    let (_ends, _a, mut b, host, _) = fleet_pair(&fleet, "n6u", &[]);
    let d = fleet.destination(0);
    b.call("plus.unlink", json!({}));
    let (ok, source) = route_approval(&mut b, &host, &d);
    assert!(!ok, "still approved from {source} after the unlink");
}

#[test]
fn plus_fleet_an_owner_allow_makes_a_fleet_approval_the_owners_own() {
    let fleet = Fleet::start(1);
    let (_ends, _a, mut b, host, _) = fleet_pair(&fleet, "n6p", &[]);
    let d = fleet.destination(0);
    b.call(
        "peer.relay.allow",
        json!({"identity": host, "destination": d}),
    );
    let (ok, source) = route_approval(&mut b, &host, &d);
    assert!(ok && source == "manifest", "not promoted: {source}");
    // It no longer depends on the fleet: it outlives the unlink, and the
    // owner is not asked again.
    let before = offers(&b, &host, &d);
    b.call("plus.unlink", json!({}));
    std::thread::sleep(Duration::from_millis(1500));
    let (ok, source) = route_approval(&mut b, &host, &d);
    assert!(ok, "the owner's approval ended with the unlink: {source}");
    assert_eq!(source, "manifest");
    assert_eq!(
        offers(&b, &host, &d),
        before,
        "offered a route the owner approved"
    );
}

/// How many times `app` offered `destination` of `host` to the owner.
fn offers(app: &App, host: &str, destination: &str) -> usize {
    app.events("peer.relay.offered")
        .iter()
        .filter(|e| e["identity"] == host && e["destination"] == destination)
        .count()
}

#[test]
fn plus_fleet_an_unlink_offers_a_still_advertised_route_once() {
    let fleet = Fleet::start(1);
    let (_ends, _a, mut b, host, _) = fleet_pair(&fleet, "n6o", &[]);
    let d = fleet.destination(0);
    let before = offers(&b, &host, &d);
    // No newer manifest: the host does not republish.
    b.call("plus.unlink", json!({}));
    b.event("peer.relay.offered", |e| {
        e["identity"] == host.as_str() && e["destination"] == d.as_str()
    });
    // Once, not per tick.
    std::thread::sleep(Duration::from_millis(1500));
    assert_eq!(offers(&b, &host, &d), before + 1);
    let (ok, source) = route_approval(&mut b, &host, &d);
    assert!(!ok && source.is_null(), "still approved from {source}");
    // The owner's answer is the normal one.
    b.call(
        "peer.relay.allow",
        json!({"identity": host, "destination": d}),
    );
    let (ok, source) = route_approval(&mut b, &host, &d);
    assert!(ok && source == "manifest", "{source}");
}

#[test]
fn plus_fleet_an_unlink_does_not_offer_a_disallowed_route() {
    let fleet = Fleet::start(1);
    let (_ends, _a, mut b, host, _) = fleet_pair(&fleet, "n6x", &[]);
    let d = fleet.destination(0);
    let result = b.call(
        "peer.relay.disallow",
        json!({"identity": host, "destination": d}),
    );
    assert_eq!(result["changed"], true);
    let before = offers(&b, &host, &d);
    b.call("plus.unlink", json!({}));
    std::thread::sleep(Duration::from_millis(1500));
    assert_eq!(offers(&b, &host, &d), before, "offered a disallowed route");
    assert!(!route_approval(&mut b, &host, &d).0);
}

// ---------------------------------------------------------------- re-homing

/// A re-home check and a fleet read every minute (checks jittered to 30
/// to 60 s), the shortest cooldown, and the cutover at once.
const REHOME: [(&str, &str); 4] = [
    ("PLUS_REHOME_CHECK_SECS", "60"),
    ("PLUS_FLEET_REFRESH_SECS", "60"),
    ("PLUS_REHOME_COOLDOWN_SECS", "3600"),
    ("VIA_RELAY_MOVE_STAGE_SECS", "0"),
];

/// Move the helper's clock on by `secs` and give it a moment to act.
fn advance(a: &mut App, secs: u64) {
    a.call("test.clock", json!({"advance_secs": secs}));
    std::thread::sleep(Duration::from_millis(700));
}

/// No handle is admitted on relay `i` for a while.
fn stays_unstaged(fleet: &Fleet, i: usize, what: &str) {
    let until = Instant::now() + Duration::from_secs(2);
    while Instant::now() < until {
        assert!(fleet.handles_on(i).is_empty(), "{what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The new relay is funded only after every block of the old one is final.
fn cut_over_releasing_first(fleet: &Fleet, from: usize, to: usize) {
    fleet.until("blocks on the new relay", |f| {
        let funded = !f.leases_on(to).is_empty();
        if funded {
            assert!(
                f.leases_on(from).iter().all(|l| l.3),
                "the new relay was funded while the old one held blocks"
            );
        }
        funded
    });
}

/// A connect-time file for the test hook: `{"host:port": ms}`.
fn rtt_file(name: &str, fleet: &Fleet, ms: &[u64]) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!("mousse-rtt-{name}-{}.json", std::process::id()));
    write_rtts(&path, fleet, ms);
    path
}

fn write_rtts(path: &Path, fleet: &Fleet, ms: &[u64]) {
    let map: serde_json::Map<String, Value> = ms
        .iter()
        .enumerate()
        .map(|(i, m)| (fleet.addr(i), json!(m)))
        .collect();
    std::fs::write(path, serde_json::to_vec(&Value::Object(map)).unwrap()).unwrap();
}

#[test]
fn plus_hosted_an_overloaded_home_re_homes_through_the_staged_move() {
    let fleet = Fleet::start(2);
    // Start with only relay 0 so loopback timing cannot choose the home.
    let a_end = Endpoint::init("hrho");
    let mut a = funded_host(&fleet, &a_end, &manual_clock(), &REHOME);
    // Plus says relay 0 is full and asks this host to move off it.
    fleet.list_hinted(&[(1, 0, false), (0, 2, true)]);
    // Within the cooldown since the first pick (and before the fleet is
    // read again): nothing moves.
    advance(&mut a, 120);
    stays_unstaged(&fleet, 1, "re-homed within the cooldown");
    // Past the cooldown, with the fleet read again: the staged move.
    advance(&mut a, 3_600);
    let ev = a.event("plus.relay.rehoming", |m| m["reason"] == "overload");
    assert_eq!(
        ev["to"],
        mousse_net_io::store::hex(&fleet.relays[1].id.0),
        "{ev}"
    );
    fleet.until("a handle admitted on relay 1", |f| {
        f.handles_on(1).len() == 1
    });
    cut_over_releasing_first(&fleet, 0, 1);
    // The new home is flagged too, but the cooldown starts again.
    fleet.list_hinted(&[(0, 0, false), (1, 2, true)]);
    advance(&mut a, 3_000);
    let until = Instant::now() + Duration::from_secs(2);
    while Instant::now() < until {
        assert_eq!(
            fleet.handles_on(0).len(),
            1,
            "moved again within the cooldown"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[cfg(debug_assertions)]
#[test]
fn plus_hosted_a_clearly_nearer_relay_takes_the_home_but_a_marginal_one_does_not() {
    let fleet = Fleet::start(2);
    fleet.list(&[0, 1]);
    // Relay 1 is 15 ms nearer: within the first pick's band (25 + 15), so
    // Plus's order wins (relay 0), and later not a clear gain (> 20 ms).
    let rtt = rtt_file("hrhn", &fleet, &[40, 25]);
    let raw = [
        ("MOUSSE_HELPER_MANUAL_CLOCK", Path::new("1")),
        ("MOUSSE_HELPER_TEST_RTT_FILE", rtt.as_path()),
    ];
    let a_end = Endpoint::init("hrhn");
    let mut a = funded_host(&fleet, &a_end, &raw, &REHOME);
    // An older Plus: no hints at all. Past the cooldown, many checks.
    advance(&mut a, 3_700);
    for _ in 0..4 {
        advance(&mut a, 61);
    }
    stays_unstaged(&fleet, 1, "re-homed for a 15 ms gain");
    assert!(a.events("plus.relay.rehoming").is_empty());
    // Relay 1 now 35 ms nearer: more than max(20 ms, 30 %). The first
    // check sees it, the next one in a row moves.
    write_rtts(&rtt, &fleet, &[40, 5]);
    advance(&mut a, 61);
    advance(&mut a, 61);
    let ev = a.event("plus.relay.rehoming", |m| m["reason"] == "nearer");
    assert_eq!(
        ev["to"],
        mousse_net_io::store::hex(&fleet.relays[1].id.0),
        "{ev}"
    );
    fleet.until("a handle admitted on relay 1", |f| {
        f.handles_on(1).len() == 1
    });
    cut_over_releasing_first(&fleet, 0, 1);
    let _ = std::fs::remove_file(&rtt);
}

#[test]
fn plus_hosted_a_first_pick_skips_a_full_relay() {
    let fleet = Fleet::start(2);
    // Relay 0 first, but full: a new home goes to relay 1. Relay 0 stays
    // listed (it is not drained).
    fleet.list_hinted(&[(0, 2, false), (1, 0, false)]);
    let a_end = Endpoint::init("hrhf");
    let mut a = app_raw(&a_end, "hostA", &fleet.plus.url(), &manual_clock(), &[]);
    link(&mut a, &fleet);
    fleet.until("a handle admitted on relay 1", |f| {
        f.handles_on(1).len() == 1
    });
    assert!(fleet.handles_on(0).is_empty());
}

/// Every relay full: no home is taken (a full relay takes no new homes),
/// also over a later fleet read; once a read lists a relay with room, that
/// one becomes the home.
#[test]
fn plus_hosted_no_first_home_while_every_relay_is_full() {
    let fleet = Fleet::start(2);
    fleet.list_hinted(&[(0, 2, false), (1, 2, false)]);
    let a_end = Endpoint::init("hrhn");
    let mut a = app_raw(
        &a_end,
        "hostA",
        &fleet.plus.url(),
        &manual_clock(),
        &[("PLUS_FLEET_REFRESH_SECS", "60")],
    );
    link(&mut a, &fleet);
    let reads = |f: &Fleet| f.plus.request_count("/v1/relays");
    fleet.until("the first fleet read", |f| reads(f) >= 1);
    advance(&mut a, 61);
    fleet.until("a second fleet read", |f| reads(f) >= 2);
    stays_unstaged(&fleet, 0, "a home on a full relay");
    stays_unstaged(&fleet, 1, "a home on a full relay");
    assert_eq!(fleet.plus.request_count("/v1/relay-admission"), 0);
    // Relay 1 has room again: the next read makes it the home.
    fleet.list_hinted(&[(0, 2, false), (1, 0, false)]);
    advance(&mut a, 61);
    fleet.until("a handle admitted on relay 1", |f| {
        f.handles_on(1).len() == 1
    });
    assert!(fleet.handles_on(0).is_empty());
}

/// [`REHOME`] with the default day-long stage.
const REHOME_STAGED: [(&str, &str); 4] = [
    ("PLUS_REHOME_CHECK_SECS", "60"),
    ("PLUS_FLEET_REFRESH_SECS", "60"),
    ("PLUS_REHOME_COOLDOWN_SECS", "3600"),
    ("VIA_RELAY_MOVE_STAGE_SECS", "86400"),
];

/// For a while: relay `home` still holds a block it has not released, and
/// relay `other` got none.
fn home_kept(fleet: &Fleet, home: usize, other: usize, what: &str) {
    let until = Instant::now() + Duration::from_secs(3);
    while Instant::now() < until {
        assert!(
            fleet.leases_on(home).iter().any(|l| !l.3),
            "{what}: the home relay was released"
        );
        assert!(
            fleet.leases_on(other).is_empty(),
            "{what}: the failed target was funded"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn plus_hosted_a_re_home_target_that_leaves_the_fleet_is_not_cut_over_to() {
    let fleet = Fleet::start(3);
    // Start with only relay 0 so loopback timing cannot choose the home.
    let a_end = Endpoint::init("hrhx");
    let mut a = funded_host(&fleet, &a_end, &manual_clock(), &REHOME_STAGED);
    // Relay 0 full and asking this host to move: relay 1 is staged.
    fleet.list_hinted(&[(1, 0, false), (0, 2, true)]);
    advance(&mut a, 3_700);
    // The first pass may only have scheduled the jittered check.
    advance(&mut a, 61);
    a.event("plus.relay.rehoming", |m| m["reason"] == "overload");
    fleet.until("relay 1 staged", |f| f.handles_on(1).len() == 1);
    // Relay 1 leaves the fleet within the stage; the stage then ends.
    fleet.list_hinted(&[(0, 2, true)]);
    advance(&mut a, 120);
    advance(&mut a, 86_400);
    home_kept(&fleet, 0, 1, "a target gone from the fleet");
    a.event("plus.relay.move_cancelled", |m| {
        m["to"] == mousse_net_io::store::hex(&fleet.relays[1].id.0)
    });
    // A good relay appears: the next check stages it, and the cutover
    // releases relay 0 first.
    fleet.list_hinted(&[(2, 0, false), (0, 2, true)]);
    advance(&mut a, 120);
    fleet.until("relay 2 staged", |f| f.handles_on(2).len() == 1);
    advance(&mut a, 86_400);
    cut_over_releasing_first(&fleet, 0, 2);
    assert!(fleet.leases_on(1).is_empty(), "relay 1 was funded");
}

#[test]
fn plus_hosted_a_drain_target_that_goes_down_is_replaced_before_the_cutover() {
    let mut fleet = Fleet::start(3);
    let stage = [("VIA_RELAY_MOVE_STAGE_SECS", "86400")];
    let a_end = Endpoint::init("hrhd");
    let mut a = funded_host(&fleet, &a_end, &manual_clock(), &stage);
    // Relay 0 is drained: relay 1 is staged.
    fleet.list(&[1]);
    a.call("test.clock", json!({"advance_secs": 3_600}));
    fleet.until("relay 1 staged", |f| f.handles_on(1).len() == 1);
    // Relay 1 goes down, still listed: its registration is not live, so
    // the end of the stage does not cut over to it.
    fleet.stop_relay(1);
    std::thread::sleep(Duration::from_millis(500));
    a.call("test.clock", json!({"advance_secs": 86_400}));
    std::thread::sleep(Duration::from_millis(700));
    home_kept(&fleet, 0, 1, "a target that is down");
    // Plus drops it and lists relay 2: the move goes there instead.
    fleet.list(&[2]);
    a.call("test.clock", json!({"advance_secs": 3_600}));
    fleet.until("relay 2 staged", |f| f.handles_on(2).len() == 1);
    a.call("test.clock", json!({"advance_secs": 86_400}));
    cut_over_releasing_first(&fleet, 0, 2);
    assert!(fleet.leases_on(1).is_empty(), "relay 1 was funded");
}

#[test]
fn plus_hosted_settled_blocks_on_a_gone_relay_do_not_delay_the_new_home() {
    let mut fleet = Fleet::start(2);
    let stage = [
        ("VIA_RELAY_MOVE_STAGE_SECS", "0"),
        ("HANDLE_ROTATE_SECS", "172800"),
        ("MANIFEST_OVERLAP_SECS", "86400"),
    ];
    let a_end = Endpoint::init("hgone");
    let mut a = funded_host(&fleet, &a_end, &manual_clock(), &stage);
    // Relay 0 stops and Plus settles its blocks early (a verified stop).
    // The helper still holds them on disk, valid for a day by its clock.
    fleet.stop_relay(0);
    for l in fleet.leases_on(0) {
        fleet.plus.finalize_lease(l.0);
    }
    assert!(a.events("plus.relay.moved").is_empty());
    // Plus lists only relay 1: the move cuts over, and relay 1 is funded
    // well before the old blocks would expire locally.
    fleet.list(&[1]);
    a.call("test.clock", json!({"advance_secs": 3_600}));
    cut_over_releasing_first(&fleet, 0, 1);
    a.event("plus.relay.moved", |_| true);
    // Said once, also as the old handle keeps retrying its release and
    // when a rotated handle on relay 1 gets its first blocks.
    advance(&mut a, 600);
    advance(&mut a, 172_800);
    fleet.until("a rotated handle funded on relay 1", |f| {
        let handles: std::collections::HashSet<_> = f.leases_on(1).iter().map(|l| l.1).collect();
        handles.len() >= 2
    });
    advance(&mut a, 600);
    assert_eq!(a.events("plus.relay.moved").len(), 1);
}

#[cfg(debug_assertions)]
#[test]
fn plus_hosted_a_move_waits_until_hosted_json_is_written() {
    let fleet = Fleet::start(2);
    let stage = [("VIA_RELAY_MOVE_STAGE_SECS", "0")];
    let a_end = Endpoint::init("hjrn");
    let mut a = funded_host(&fleet, &a_end, &manual_clock(), &stage);
    assert!(a_end.dir.join("hosted.json").exists());
    // The journal cannot be written: Plus drops relay 0, yet nothing is
    // staged, registered or announced, and relay 0 stays funded.
    let hook = a_end.dir.join("hosted.save-fails");
    std::fs::write(&hook, b"").unwrap();
    fleet.list(&[1]);
    a.call("test.clock", json!({"advance_secs": 3_600}));
    stays_unstaged(&fleet, 1, "staged without a journal write");
    assert!(a.events("plus.relay.moved").is_empty());
    assert!(fleet.leases_on(1).is_empty());
    // Written again: the move goes on and is said once.
    std::fs::remove_file(&hook).unwrap();
    advance(&mut a, 60);
    cut_over_releasing_first(&fleet, 0, 1);
    a.event("plus.relay.moved", |_| true);
    advance(&mut a, 600);
    assert_eq!(a.events("plus.relay.moved").len(), 1);
}

#[cfg(debug_assertions)]
#[test]
fn plus_hosted_a_rename_whose_sync_fails_is_not_acted_on() {
    let fleet = Fleet::start(2);
    let stage = [("VIA_RELAY_MOVE_STAGE_SECS", "0")];
    let a_end = Endpoint::init("hjip");
    let mut a = funded_host(&fleet, &a_end, &manual_clock(), &stage);
    // The rename is made, so the disk shows the staged move, but its sync
    // fails: no role, route or event may follow it.
    let hook = a_end.dir.join("hosted.save-fails");
    std::fs::write(&hook, b"in-place").unwrap();
    fleet.list(&[1]);
    a.call("test.clock", json!({"advance_secs": 3_600}));
    // The rename was made: the file on disk names relay 1 as staged.
    let target = fleet.addr(1);
    let path = a_end.dir.join("hosted.json");
    let until = Instant::now() + Duration::from_secs(20);
    loop {
        let file: Value = std::fs::read(&path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        let staged = file["staged"]["endpoints"]
            .as_array()
            .is_some_and(|e| e.iter().any(|e| e == target.as_str()));
        if staged {
            break;
        }
        assert!(
            Instant::now() < until,
            "relay 1 never staged on disk: {file}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    stays_unstaged(&fleet, 1, "acted on a write not made durable");
    assert!(a.events("plus.relay.moved").is_empty());
    assert!(fleet.leases_on(1).is_empty());
    std::fs::remove_file(&hook).unwrap();
    advance(&mut a, 60);
    cut_over_releasing_first(&fleet, 0, 1);
    a.event("plus.relay.moved", |_| true);
    advance(&mut a, 600);
    assert_eq!(a.events("plus.relay.moved").len(), 1);
}

#[test]
fn plus_hosted_a_moved_marker_left_by_a_crash_is_said_after_the_restart() {
    let fleet = Fleet::start(2);
    let stage = [("VIA_RELAY_MOVE_STAGE_SECS", "0")];
    let a_end = Endpoint::init("hjrs");
    let mut a = funded_host(&fleet, &a_end, &manual_clock(), &stage);
    fleet.list(&[1]);
    a.call("test.clock", json!({"advance_secs": 3_600}));
    cut_over_releasing_first(&fleet, 0, 1);
    a.event("plus.relay.moved", |_| true);
    // The pass after the event clears the marker on disk.
    advance(&mut a, 60);
    let path = a_end.dir.join("hosted.json");
    let mut file: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert!(file["moved_for"].is_null(), "marker kept after the event");
    // An ordinary restart says nothing again.
    a.kill();
    let mut a = app_raw(&a_end, "hostA", &fleet.plus.url(), &manual_clock(), &stage);
    advance(&mut a, 60);
    std::thread::sleep(Duration::from_secs(2));
    assert!(a.events("plus.relay.moved").is_empty(), "said again");
    // A crash after the block was kept and before the event: the marker is
    // still on disk, so the restart says it once.
    a.kill();
    file["moved_for"] = file["home"]["salt"].clone();
    std::fs::write(&path, serde_json::to_vec(&file).unwrap()).unwrap();
    let mut a = app_raw(&a_end, "hostA", &fleet.plus.url(), &manual_clock(), &stage);
    a.event("plus.relay.moved", |_| true);
    advance(&mut a, 600);
    assert_eq!(a.events("plus.relay.moved").len(), 1);
}

/// Put a folder where `file` is in `dir`, so reading and saving it fail;
/// the returned closure puts the file back.
fn block(dir: &std::path::Path, file: &str) -> impl FnOnce() {
    let path = dir.join(file);
    let aside = dir.join(format!("{file}.aside"));
    let had = path.exists();
    if had {
        std::fs::rename(&path, &aside).unwrap();
    }
    std::fs::create_dir(&path).unwrap();
    move || {
        std::fs::remove_dir(&path).unwrap();
        if had {
            std::fs::rename(&aside, &path).unwrap();
        }
    }
}

#[test]
fn plus_fleet_a_failed_owner_allow_keeps_the_fleet_approval() {
    let fleet = Fleet::start(1);
    let (ends, _a, mut b, host, _) = fleet_pair(&fleet, "n6f", &[]);
    let d = fleet.destination(0);
    let unblock = block(&ends[1].dir, "approvals.json");
    let reply = b.request(
        "peer.relay.allow",
        json!({"identity": host, "destination": d}),
    );
    assert_eq!(reply["error"], "store_failed", "{reply}");
    unblock();
    let (ok, source) = route_approval(&mut b, &host, &d);
    assert!(
        ok && source == "plus_fleet",
        "lost by a failed allow: {source}"
    );
    // The retry promotes it.
    b.call(
        "peer.relay.allow",
        json!({"identity": host, "destination": d}),
    );
    let (ok, source) = route_approval(&mut b, &host, &d);
    assert!(ok && source == "manifest", "{source}");
}

/// The explicit approval is the allow's commit: once it is saved, a
/// failure tidying the host's relay entry still answers success, and the
/// owner's own row approves the route.
#[test]
fn plus_fleet_an_owner_allow_saved_before_a_failed_entry_write_succeeds() {
    let fleet = Fleet::start(1);
    let (ends, _a, mut b, host, _) = fleet_pair(&fleet, "n6g", &[]);
    let d = fleet.destination(0);
    let unblock = block(&ends[1].dir, "relay-peers.json");
    let reply = b.request(
        "peer.relay.allow",
        json!({"identity": host, "destination": d}),
    );
    assert!(reply.get("error").is_none(), "{reply}");
    assert_eq!(reply["changed"], true, "{reply}");
    unblock();
    let (ok, source) = route_approval(&mut b, &host, &d);
    assert!(ok && source == "manifest", "{source}");
}

/// After an unlink while `file` cannot be read or saved, the offer comes
/// once the file is back, without a newer manifest or fleet read.
fn an_unlink_offers_after_the_store_recovers(tag: &str, file: &str) {
    let fleet = Fleet::start(1);
    let (ends, _a, mut b, host, seq) = fleet_pair(&fleet, tag, &[]);
    let d = fleet.destination(0);
    let before = offers(&b, &host, &d);
    let unblock = block(&ends[1].dir, file);
    b.call("plus.unlink", json!({}));
    std::thread::sleep(Duration::from_millis(1500));
    assert_eq!(offers(&b, &host, &d), before, "offered while {file} failed");
    unblock();
    b.event("peer.relay.offered", |e| {
        e["identity"] == host.as_str() && e["destination"] == d.as_str()
    });
    std::thread::sleep(Duration::from_millis(1500));
    assert_eq!(offers(&b, &host, &d), before + 1, "not offered once");
    // No newer manifest brought it; unlinked, no fleet is read either.
    assert_eq!(sequence(&mut b, &host), seq, "a newer manifest");
    let (ok, source) = route_approval(&mut b, &host, &d);
    assert!(!ok && source.is_null(), "still approved from {source}");
}

/// After an unlink whose relay peers save is renamed in but not made
/// durable, the still-advertised route is offered once: the approval is
/// gone from what every reader sees, so no later pass would find it.
#[cfg(debug_assertions)]
#[test]
fn plus_fleet_an_unlink_offers_when_the_relay_peers_sync_fails() {
    let fleet = Fleet::start(1);
    let (ends, _a, mut b, host, _) = fleet_pair(&fleet, "n6ip", &[]);
    let d = fleet.destination(0);
    let before = offers(&b, &host, &d);
    let hook = ends[1].dir.join("relay-peers.json.save-fails");
    std::fs::write(&hook, b"in-place").unwrap();
    b.call("plus.unlink", json!({}));
    b.event("peer.relay.offered", |e| {
        e["identity"] == host.as_str() && e["destination"] == d.as_str()
    });
    std::thread::sleep(Duration::from_millis(1500));
    assert_eq!(offers(&b, &host, &d), before + 1, "not offered once");
    std::fs::remove_file(&hook).unwrap();
    std::thread::sleep(Duration::from_millis(1500));
    assert_eq!(offers(&b, &host, &d), before + 1, "offered again");
    let (ok, source) = route_approval(&mut b, &host, &d);
    assert!(!ok && source.is_null(), "still approved from {source}");
}

#[test]
fn plus_fleet_an_unlink_offers_after_the_relay_peers_file_recovers() {
    an_unlink_offers_after_the_store_recovers("n6rp", "relay-peers.json");
}

#[test]
fn plus_fleet_an_unlink_offers_after_the_approvals_file_recovers() {
    an_unlink_offers_after_the_store_recovers("n6ra", "approvals.json");
}
