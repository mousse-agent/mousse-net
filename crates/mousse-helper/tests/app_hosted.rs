//! Phase 4 end to end: a real helper with `MOUSSE_NET_PLUS_URL` on real
//! hosted `mousse-relay`s, with the Plus test stand-ins (test fixtures, on
//! loopback; no real account). The helper reads the fleet, takes the less
//! loaded of two equally near relays as primary and the other as backup,
//! registers its handles with admission tokens, presents and prefetches
//! lease blocks as `LEASE_STATUS` says, hands over to the backup at once
//! when the primary stops, rotates its handle with an overlap and releases
//! the old one, and a caller that was offline through a rotation finds the
//! new route in its directory slot.
//!
//! The check cell `phase4.helper-plus` runs these with the rest of the
//! Plus client's tests (`cargo test -p mousse-helper plus`).

mod common;
#[path = "common/hosted.rs"]
mod hosted;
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
    // The peer comes in through the relays as well as on the LAN.
    set_ways(host, &peer.identity.clone(), &["lan", "relay"]);
    wait_listed(host, &peer.identity.clone());
    let h = host.identity.clone();
    let seq = wait_sequence_above(peer, &h, 0);
    for d in destinations {
        peer.call("peer.relay.allow", json!({"identity": h, "destination": d}));
    }
    seq
}

fn dial_up(from: &mut App, to: &str) -> Value {
    dial_up_or(from, to, String::new)
}

/// [`dial_up`], with `report` added to the failure.
fn dial_up_or(from: &mut App, to: &str, report: impl Fn() -> String) -> Value {
    let start = Instant::now();
    loop {
        let reply = from.request("dial", json!({"identity": to}));
        if let Some(conn) = reply["conn"].as_u64() {
            return from.event("conn.up", |m| m["conn"] == conn);
        }
        // Each try waits out the local routes first; a busy machine needs
        // several, and a slot is read at most every PLUS_SLOT_READ_SECS.
        assert!(
            start.elapsed() < WAIT * 3,
            "dial never worked: {reply}\n{}",
            report()
        );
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

/// The host's `hosted.json`: its primary and backup relays.
fn hosted_file(end: &Endpoint) -> Value {
    std::fs::read(end.dir.join("hosted.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or(Value::Null)
}

fn relay_hex(fleet: &Fleet, i: usize) -> String {
    fleet.relays[i]
        .id
        .0
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Plus lists two equally near relays: relay 0 at 90% load and relay 1 at
/// 10%. Relay 1 is primary and relay 0 the backup, both admitted, funded
/// and in the manifest a caller gets. When relay 1 stops, relay 0 takes
/// over at once, still funded, and the caller reaches the host through it.
#[test]
fn plus_hosted_the_less_loaded_relay_is_primary_and_the_backup_takes_over_when_it_stops() {
    let mut fleet = Fleet::start(2);
    fleet.list_loaded(&[(1, 10), (0, 90)]);
    let a_end = Endpoint::init("hpba");
    let b_end = Endpoint::init("hpbb");
    let url = fleet.plus.url();
    let mut a = app(&a_end, "hostA", &url, false, &[]);
    link(&mut a, &fleet);
    fleet.until("a handle admitted on each relay", |f| {
        f.handles_on(0).len() == 1 && f.handles_on(1).len() == 1
    });
    fleet.until("blocks of both classes on each relay", |f| {
        (0..2).all(|i| {
            let l = f.leases_on(i);
            l.iter().any(|x| x.2 == 0) && l.iter().any(|x| x.2 == 1)
        })
    });
    let hosted = hosted_file(&a_end);
    assert_eq!(hosted["primary"]["relay"], relay_hex(&fleet, 1), "{hosted}");
    assert_eq!(hosted["backup"]["relay"], relay_hex(&fleet, 0), "{hosted}");
    // Both relays are in the manifest the caller gets.
    let mut b = app(&b_end, "peerB", &url, false, &[]);
    let host = a.identity.clone();
    pair_and_allow(
        &mut a,
        &mut b,
        &[fleet.destination(0), fleet.destination(1)],
    );
    let routes = peer_of(&mut b, &host)["relay"]["routes"].clone();
    for i in 0..2 {
        assert!(
            routes
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["relay"] == relay_hex(&fleet, i) && r["from"] == "manifest"),
            "relay {i} not in the manifest: {routes}"
        );
    }
    // Relay 1 stops: relay 0 is primary at once.
    fleet.stop_relay(1);
    let start = Instant::now();
    while hosted_file(&a_end)["primary"]["relay"] != relay_hex(&fleet, 0) {
        assert!(start.elapsed() < WAIT, "the backup never took over");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        fleet.leases_on(0).iter().any(|l| !l.3),
        "relay 0 still funded"
    );
    // A moves to a port B does not know: the caller reaches it on relay 0.
    a.kill();
    let _a = app(&a_end, "hostA", &url, false, &[]);
    let up = dial_up(&mut b, &host);
    assert_eq!(up["route"]["kind"], "relay", "{up}");
    assert_eq!(up["route"]["relay"], relay_hex(&fleet, 0), "{up}");
}

/// Both computers are linked: the host's hosted relay is a Mousse relay to
/// the caller too. Its routes, approvals and paths show only the relay's
/// opaque key, never an address, and the caller's relay ops take the key.
#[test]
fn plus_hosted_mousse_relay_routes_show_no_address_and_ops_take_the_key() {
    let fleet = Fleet::start(1);
    let a_end = Endpoint::init("hmka");
    let b_end = Endpoint::init("hmkb");
    let url = fleet.plus.url();
    let mut a = app(&a_end, "hostA", &url, false, &[]);
    link(&mut a, &fleet);
    fleet.until("a handle admitted on relay 0", |f| {
        !f.handles_on(0).is_empty()
    });
    let mut b = app(&b_end, "peerB", &url, false, &[]);
    link(&mut b, &fleet);
    let key = format!("mousse-relay:{}", relay_hex(&fleet, 0));
    let address = fleet.relays[0].addr.to_string();
    let host = a.identity.clone();
    pair_and_allow(&mut a, &mut b, std::slice::from_ref(&key));
    let peer = peer_of(&mut b, &host);
    let routes = peer["relay"]["routes"].as_array().unwrap().clone();
    let mine: Vec<&Value> = routes
        .iter()
        .filter(|r| r["destination"] == key.as_str())
        .collect();
    assert_eq!(mine.len(), 1, "{peer}");
    assert_eq!(mine[0]["relay_kind"], "mousse", "{peer}");
    assert_eq!(mine[0]["approved"], true, "{peer}");
    assert!(!peer.to_string().contains(&address), "{peer}");
    let approvals = b.call("approvals.list", json!({"identity": host}));
    assert!(!approvals.to_string().contains(&address), "{approvals}");
    // Through the relay: both sides name it by its key.
    a.kill();
    let a = app(&a_end, "hostA", &url, false, &[]);
    let up = dial_up(&mut b, &host);
    assert_eq!(up["route"]["relay_kind"], "mousse", "{up}");
    assert_eq!(up["route"]["destination"], key.as_str(), "{up}");
    let inbound = a.event("conn.up", |m| {
        m["dir"] == "in" && m["route"]["kind"] == "relay"
    });
    assert_eq!(inbound["route"]["relay_kind"], "mousse", "{inbound}");
    assert_eq!(inbound["route"]["destination"], key.as_str(), "{inbound}");
    // The caller's ops take the key.
    let off = b.call(
        "peer.relay.disallow",
        json!({"identity": host, "destination": key}),
    );
    assert_eq!(off["changed"], true, "{off}");
    let peer = peer_of(&mut b, &host);
    assert!(peer["relay"]["routes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["destination"] == key.as_str() && r["approved"] == false));
    let on = b.call(
        "peer.relay.allow",
        json!({"identity": host, "destination": key}),
    );
    assert_eq!(on["changed"], true, "{on}");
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

/// Signed out and back in: Plus makes a new endpoint, which owns no handle
/// yet, and has dropped the old one's inbox. The computer starts its
/// hosted state and its mailbox over for the new link: a new handle
/// admitted for the new endpoint and funded, a new inbox, and a caller
/// reaches it through the hosted relay. (Keeping the old handle and token
/// left the new endpoint with no handle and no blocks, and its inbox
/// fetch answered 404, also after a restart.)
/// i451, cause (a): a peer that was away while the host restarted on a
/// port it does not know reaches it through the hosted relay once the host
/// registers again. Nothing about the host's link changed, so the peer's
/// copy of the host's routes is still right. Expected to pass: the host's
/// registration after a restart is not what fails.
#[test]
fn plus_hosted_a_peer_away_across_the_hosts_restart_reaches_it_through_the_relay() {
    let fleet = Fleet::start(1);
    let (a_end, mut a, b_end, mut b, _) =
        funded_pair(&fleet, "hro", false, &[], &[fleet.destination(0)]);
    let host = a.identity.clone();
    b.kill();
    a.kill();
    let _a = app(&a_end, "hostA", &fleet.plus.url(), false, &[]);
    let mut b = app(&b_end, "peerB", &fleet.plus.url(), false, &[]);
    let up = dial_up(&mut b, &host);
    assert_eq!(up["route"]["kind"], "relay", "{up}");
}

/// i451, cause (b): a peer that was away while the host linked again holds
/// the host's old routes (the old link's hosted handle, now released). The
/// design's way back is the host's directory slot: after a refused relay
/// dial the peer reads it and takes the newer manifest. The slot id comes
/// from the pairing alone, and unlinking deleted it at Plus, which never
/// serves or takes a deleted id again, so the relinked host cannot write
/// it. Expected to fail with `relay_refused` until the time runs out: the
/// intermittent failure of the relink test is this path, taken when the
/// peer misses the host's new manifest before the host is killed.
#[test]
fn plus_hosted_a_peer_away_across_the_hosts_relink_still_reaches_it() {
    let fleet = Fleet::start(1);
    let (a_end, mut a, b_end, mut b, _) =
        funded_pair(&fleet, "hrm", false, &[], &[fleet.destination(0)]);
    let host = a.identity.clone();
    let old = fleet.plus.linked_endpoints()[0];
    // B is away while A links again: it never hears A's new routes live.
    b.kill();
    a.call("plus.unlink", json!({}));
    a.event("plus.link", |m| m["state"] == "unlinked");
    link(&mut a, &fleet);
    fleet.until("the host linked again", |f| {
        let linked = f.plus.linked_endpoints();
        linked.len() == 1 && linked[0] != old
    });
    let new = fleet.plus.linked_endpoints()[0];
    fleet.until("a handle admitted for the new endpoint", |f| {
        f.plus.handle_owners().iter().any(|(_, ep)| *ep == new)
    });
    fleet.until("the new link's inbox", |f| {
        f.plus.inbox_owners().contains(&new)
    });
    // A moves to a port B does not know; B comes back and can only find it
    // through Plus (A's directory slot) and the new hosted handle.
    a.kill();
    let _a = app(&a_end, "hostA", &fleet.plus.url(), false, &[]);
    let mut b = app(&b_end, "peerB", &fleet.plus.url(), false, &[]);
    let up = dial_up(&mut b, &host);
    assert_eq!(up["route"]["kind"], "relay", "{up}");
}

/// Sign `a` out and back in as a new endpoint: returns the new one. The
/// stand-in's state is the signal (an app's past events match again).
fn relink_host(a: &mut App, fleet: &Fleet) -> [u8; 16] {
    let old = fleet.plus.linked_endpoints();
    a.call("plus.unlink", json!({}));
    fleet.until("the host signed out", |f| {
        f.plus.linked_endpoints().iter().all(|e| !old.contains(e))
    });
    link(a, fleet);
    fleet.until("the host linked again", |f| {
        f.plus.linked_endpoints().iter().any(|e| !old.contains(e))
    });
    fleet
        .plus
        .linked_endpoints()
        .into_iter()
        .find(|e| !old.contains(e))
        .unwrap()
}

/// i451 R1c: a peer away while the host signs out and back in three times,
/// then restarts on a port the peer does not know, finds the host's routes
/// in its pairing slot (taken back after every link) and dials it through
/// the hosted relay, reading the slot no more often than its cadence.
#[test]
fn plus_hosted_dir_reclaim_a_peer_away_across_three_relinks_reaches_the_host() {
    let fleet = Fleet::start(1);
    let (a_end, mut a, b_end, mut b, _) =
        funded_pair(&fleet, "hr3", false, &[], &[fleet.destination(0)]);
    let host = a.identity.clone();
    fleet.until("the pairing slot written and enrolled", |f| {
        f.plus.enrolled_slots().len() == 1
    });
    b.kill();
    for n in 1..=3 {
        let new = relink_host(&mut a, &fleet);
        fleet.until("the pairing slot taken back", |f| f.plus.reclaims() >= n);
        fleet.until("a handle admitted for the new endpoint", |f| {
            f.plus.handle_owners().iter().any(|(_, ep)| *ep == new)
        });
    }
    a.kill();
    let _a = app(&a_end, "hostA", &fleet.plus.url(), false, &[]);
    let reads = fleet.plus.request_count("/v1/dir/get");
    let started = Instant::now();
    let mut b = app(&b_end, "peerB", &fleet.plus.url(), false, &[]);
    let up = dial_up(&mut b, &host);
    assert_eq!(up["route"]["kind"], "relay", "{up}");
    // At most one slot read per PLUS_SLOT_READ_SECS (10 s here), plus the
    // first.
    let read = fleet.plus.request_count("/v1/dir/get") - reads;
    let bound = started.elapsed().as_secs() / 10 + 2;
    assert!(read as u64 <= bound, "{read} slot reads, at most {bound}");
}

/// i451 R1c: the host removes the peer's pairing while it is signed out.
/// Its next link deletes the reserved slot for good with a proof (a
/// tombstone), never takes it back, and the peer's dial is refused.
#[test]
fn plus_hosted_dir_reclaim_a_pairing_removed_while_signed_out_is_deleted_for_good() {
    let fleet = Fleet::start(1);
    let (_a_end, mut a, _b_end, mut b, _) =
        funded_pair(&fleet, "hru", false, &[], &[fleet.destination(0)]);
    let host = a.identity.clone();
    let peer = b.identity.clone();
    fleet.until("the pairing slot written and enrolled", |f| {
        f.plus.enrolled_slots().len() == 1
    });
    let old = fleet.plus.linked_endpoints();
    a.call("plus.unlink", json!({}));
    fleet.until("the host signed out", |f| {
        f.plus.linked_endpoints().iter().all(|e| !old.contains(e))
    });
    fleet.until("its pairing slot reserved", |f| {
        f.plus.reserved_slots().len() == 1
    });
    let slot = fleet.plus.reserved_slots()[0];
    // The pairing goes while the host is signed out.
    let grants = a.call("grants.list", json!({}));
    let grant = grants["grants"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["identity"] == peer.as_str())
        .unwrap()["grant"]
        .clone();
    a.call("grant.remove", json!({"grant": grant}));
    link(&mut a, &fleet);
    fleet.until("the slot deleted for good", |f| {
        f.plus.slot_tombstoned(slot)
    });
    assert!(fleet.plus.reserved_slots().is_empty());
    assert_eq!(fleet.plus.reclaims(), 0, "never taken back");
    assert!(fleet.plus.slot_ciphertext(slot).is_none());
    let reply = b.request("dial", json!({"identity": host}));
    assert!(reply["conn"].is_null(), "the peer is refused: {reply}");
}

#[test]
fn plus_hosted_a_new_link_gets_its_own_handle_blocks_and_mailbox() {
    let fleet = Fleet::start(1);
    let (a_end, mut a, _b_end, mut b, _) =
        funded_pair(&fleet, "hrl", false, &[], &[fleet.destination(0)]);
    let host = a.identity.clone();
    let linked = fleet.plus.linked_endpoints();
    assert_eq!(linked.len(), 1, "only the host is linked");
    let old = linked[0];
    fleet.until("the first link's inbox", |f| {
        f.plus.inbox_owners().contains(&old)
    });

    a.call("plus.unlink", json!({}));
    a.event("plus.link", |m| m["state"] == "unlinked");
    link(&mut a, &fleet);
    // (The approved event `link` waits for may be the first link's.)
    fleet.until("the host linked again", |f| {
        f.plus.linked_endpoints().len() == 1
    });
    let new = fleet.plus.linked_endpoints()[0];
    assert_ne!(new, old, "a new link is a new endpoint");

    fleet.until("a handle admitted for the new endpoint", |f| {
        f.plus.handle_owners().iter().any(|(_, ep)| *ep == new)
    });
    let new_handles: Vec<[u8; 32]> = fleet
        .plus
        .handle_owners()
        .into_iter()
        .filter(|(_, ep)| *ep == new)
        .map(|(h, _)| h)
        .collect();
    fleet.until("blocks of both classes for the new handle", |f| {
        let l = f.leases_on(0);
        let mine = |class: u64| l.iter().any(|x| x.2 == class && new_handles.contains(&x.1));
        mine(0) && mine(1)
    });
    fleet.until("the new link's inbox", |f| {
        f.plus.inbox_owners().contains(&new)
    });

    // A moves to a port B does not know: only the new hosted handle
    // reaches it (the old one released what it held and ended).
    a.kill();
    let a2 = app(&a_end, "hostA", &fleet.plus.url(), false, &[]);
    let up = dial_up_or(&mut b, &host, || storm_report(&fleet, &a2));
    assert_eq!(up["route"]["kind"], "relay", "{up}");
    // The account round never spins: relinking and restarting cost a few
    // dozen device list requests, not thousands.
    let devices = fleet.plus.request_count("/v1/account/devices");
    assert!(
        devices < DEVICES_REQUESTS_MAX,
        "{devices} device list requests\n{}",
        storm_report(&fleet, &a2)
    );
}

/// Far above the few dozen device list requests a relink and a restart
/// take, far below a spinning account round.
const DEVICES_REQUESTS_MAX: usize = 1_000;

/// What a failure needs to explain an account round that spun: the device
/// list requests by API minor, and the restarted helper's account lines,
/// without anything that looks like a credential.
fn storm_report(fleet: &Fleet, a: &App) -> String {
    let minors = fleet.plus.request_minors("/v1/account/devices");
    let at = |m: u64| minors.iter().filter(|x| **x == m).count();
    let lines: Vec<String> = a
        .err()
        .lines()
        .filter(|l| {
            let lo = l.to_ascii_lowercase();
            ["account", "plus", "list", "hosted", "mailbox", "relay"]
                .iter()
                .any(|w| lo.contains(w))
                && !["token", "bearer", "secret", "key="]
                    .iter()
                    .any(|w| lo.contains(w))
        })
        .take(120)
        .map(str::to_owned)
        .collect();
    format!(
        "devices requests: {} (1.1: {}, 1.2: {}); member: {}; dir/get: {}\nhostA account lines:\n{}",
        minors.len(),
        at(1),
        at(2),
        fleet.plus.request_count("/v1/account/member"),
        fleet.plus.request_count("/v1/dir/get"),
        lines.join("\n")
    )
}
