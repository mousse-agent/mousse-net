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

#[path = "common/account_device.rs"]
mod account_device;
mod common;
#[path = "common/hosted.rs"]
mod hosted;
#[path = "../../mousse-relay-plus/tests/support/test_issuer_standin.rs"]
mod test_issuer_standin;

use std::path::Path;
use std::time::{Duration, Instant};

use account_device::device;
use common::*;
use hosted::Fleet;
use mousse_net_core::account::AccountKind;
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
/// manifest, and for the destinations given among its relays.
fn pair_and_allow(host: &mut App, peer: &mut App, destinations: &[String]) -> u64 {
    pair_apps(host, peer);
    // The peer comes in through the relays as well as on the LAN.
    set_ways(host, &peer.identity.clone(), &["lan", "relay"]);
    wait_listed(host, &peer.identity.clone());
    let h = host.identity.clone();
    let seq = wait_sequence_above(peer, &h, 0);
    for d in destinations {
        wait_relay_route(peer, &h, d);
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
    let routes = routes_in_use(&mut b, &host);
    for i in 0..2 {
        assert!(
            routes
                .iter()
                .any(|r| r["destination"] == fleet.destination(i) && r["source"] == "device"),
            "relay {i} is not one of the host's: {routes:?}"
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
/// the caller too. Its routes and paths show only the relay's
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
    let routes = peer["routes"].as_array().unwrap().clone();
    let mine: Vec<&Value> = routes
        .iter()
        .filter(|r| r["destination"] == key.as_str())
        .collect();
    assert_eq!(mine.len(), 1, "{peer}");
    assert_eq!(mine[0]["relay_kind"], "mousse", "{peer}");
    assert_eq!(mine[0]["status"], "active", "{peer}");
    assert!(!peer.to_string().contains(&address), "{peer}");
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
        "peer.route.remove",
        json!({"identity": host, "destination": key}),
    );
    assert_eq!(off["removed"], true, "{off}");
    let peer = peer_of(&mut b, &host);
    assert!(peer["routes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["destination"] == key.as_str() && r["status"] == "removed"));
    assert!(!peer.to_string().contains(&address), "{peer}");
    let on = add_route(&mut b, &host, key.as_str());
    assert_eq!(on["destination"], key.as_str(), "{on}");
    wait_relay_route(&mut b, &host, &key);
}

/// A way to `target` on which everything arrives `delay` late.
fn far_away(target: &str, delay: Duration) -> String {
    use std::io::{Read, Write};
    use std::net::{Shutdown, TcpListener, TcpStream};
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let route = format!("tcp://{}", listener.local_addr().unwrap());
    let target = target.trim_start_matches("tcp://").to_owned();
    let pump = move |mut from: TcpStream, mut to: TcpStream| {
        let (late, due) = std::sync::mpsc::channel::<(Instant, Vec<u8>)>();
        std::thread::spawn(move || {
            for (at, bytes) in due {
                std::thread::sleep(at.saturating_duration_since(Instant::now()));
                if to.write_all(&bytes).is_err() {
                    break;
                }
            }
            let _ = to.shutdown(Shutdown::Both);
        });
        std::thread::spawn(move || {
            let mut buf = [0; 16_384];
            while let Ok(n) = from.read(&mut buf) {
                if n == 0
                    || late
                        .send((Instant::now() + delay, buf[..n].to_vec()))
                        .is_err()
                {
                    break;
                }
            }
        });
    };
    std::thread::spawn(move || {
        for near in listener.incoming().flatten() {
            let Ok(far) = TcpStream::connect(&target) else {
                continue;
            };
            pump(near.try_clone().unwrap(), far.try_clone().unwrap());
            pump(far, near);
        }
    });
    route
}

/// Two computers of one account that are paired as well have the most to
/// say when they connect: the caller key, the list of the account's devices
/// from each, the grants and the manifest. When a phone signs in just then and
/// the way is slow, all of it is out at once. None of it is refused: what is
/// refused is not said again.
#[test]
fn everything_said_as_two_computers_connect_gets_through_on_a_slow_way() {
    let fleet = Fleet::start(1);
    let (a_end, b_end) = (Endpoint::init("slowa"), Endpoint::init("slowb"));
    let mut a = funded_host(&fleet, &a_end, &[], &[]);
    let mut b = app(&b_end, "peerB", &fleet.plus.url(), false, &[]);
    link(&mut b, &fleet);
    let (a_id, b_id) = (a.identity.clone(), b.identity.clone());
    for (app, other) in [(&mut a, &b_id), (&mut b, &a_id)] {
        let start = Instant::now();
        loop {
            let list = app.call("account.devices", json!({}));
            let mut members = list["members"].as_array().into_iter().flatten();
            if members.any(|m| m["identity"] == *other) {
                break;
            }
            assert!(start.elapsed() < WAIT, "not on the other's list: {list}");
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    let way = far_away(&route_of(&mut a), Duration::from_millis(500));
    trust(&mut a, &mut b, &[&way]);
    b.event("conn.up", |m| m["dir"] == "out" && m["identity"] == a_id);
    device(&fleet.plus, AccountKind::ClientApp);
    wait_sequence_above(&mut b, &a_id, 0);
    std::thread::sleep(Duration::from_secs(2));
    for log in [a_end.log(), b_end.log()] {
        assert!(!log.contains("stream refused"), "{log}");
    }
}

/// Plus-hosted relays track separate interactive and bulk leases, so a
/// bulk stream still opens a dedicated `relay_bulk` companion connection.
#[test]
fn plus_hosted_relay_still_uses_bulk_companion() {
    let fleet = Fleet::start(1);
    let a_end = Endpoint::init("hbca");
    let b_end = Endpoint::init("hbcb");
    let url = fleet.plus.url();
    let mut a = funded_host(&fleet, &a_end, &[], &[]);
    let mut b = app(&b_end, "peerB", &url, false, &[]);
    link(&mut b, &fleet);
    let key = format!("mousse-relay:{}", relay_hex(&fleet, 0));
    pair_and_allow(&mut a, &mut b, std::slice::from_ref(&key));
    a.kill();
    let mut a = app(&a_end, "hostA", &url, false, &[]);
    let up = b.event("conn.up", |m| {
        m["dir"] == "out" && m["route"]["relay_kind"] == "mousse"
    });
    let b_conn = up["conn"].as_u64().unwrap();
    let inbound = a.event("conn.up", |m| {
        m["dir"] == "in" && m["route"]["kind"] == "relay"
    });
    let a_in = inbound["conn"].as_u64().unwrap();
    let bytes = pattern(64_000, 9);
    let before = a.events("stream.incoming").len();
    let handle = b.open(b_conn, "mousse.blob", "bulk");
    b.send(handle, &bytes, true);
    let incoming = a.wait("the incoming bulk stream", WAIT, |st| {
        st.messages
            .iter()
            .filter(|m| m["ev"] == "stream.incoming")
            .nth(before)
            .cloned()
    });
    let ah = incoming["handle"].as_u64().unwrap() as u32;
    let a_bulk = incoming["conn"].as_u64().unwrap();
    a.accept(ah);
    a.credit(ah, 1 << 20);
    assert_eq!(a.until_fin(ah, WAIT), bytes);
    assert_ne!(a_bulk, a_in, "Plus-hosted relay should open relay_bulk");
    let bulk_up = a.event("conn.up", |m| m["conn"] == a_bulk);
    assert_eq!(bulk_up["route"]["class"], "relay_bulk", "{bulk_up}");
    assert_eq!(bulk_up["route"]["relay_kind"], "mousse", "{bulk_up}");
}

/// Removing the grant closes the Plus-hosted main connection and its bulk
/// companion, and a later `stream.open` on the dead connection returns
/// `no_conn` without opening another `relay_bulk` connection.
#[test]
fn plus_hosted_bulk_companion_closes_and_a_later_open_gets_no_conn() {
    let fleet = Fleet::start(1);
    let a_end = Endpoint::init("hbda");
    let b_end = Endpoint::init("hbdb");
    let url = fleet.plus.url();
    let mut a = funded_host(&fleet, &a_end, &[], &[]);
    let mut b = app(&b_end, "peerB", &url, false, &[]);
    link(&mut b, &fleet);
    let key = format!("mousse-relay:{}", relay_hex(&fleet, 0));
    pair_and_allow(&mut a, &mut b, std::slice::from_ref(&key));
    a.kill();
    let mut a = app(&a_end, "hostA", &url, false, &[]);
    let up = b.event("conn.up", |m| {
        m["dir"] == "out" && m["route"]["relay_kind"] == "mousse"
    });
    let b_conn = up["conn"].as_u64().unwrap();
    let inbound = a.event("conn.up", |m| {
        m["dir"] == "in" && m["route"]["kind"] == "relay"
    });
    let a_in = inbound["conn"].as_u64().unwrap();
    let bytes = pattern(32_000, 11);
    let before = a.events("stream.incoming").len();
    let handle = b.open(b_conn, "mousse.blob", "bulk");
    b.send(handle, &bytes, true);
    let incoming = a.wait("the incoming bulk stream", WAIT, |st| {
        st.messages
            .iter()
            .filter(|m| m["ev"] == "stream.incoming")
            .nth(before)
            .cloned()
    });
    let ah = incoming["handle"].as_u64().unwrap() as u32;
    let a_bulk = incoming["conn"].as_u64().unwrap();
    assert_ne!(a_bulk, a_in);
    a.accept(ah);
    a.credit(ah, 1 << 20);
    assert_eq!(a.until_fin(ah, WAIT), bytes);

    // Tear down through production grant removal.
    let b_grant = a.call("grants.list", json!({}))["grants"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["identity"] == b.identity.as_str())
        .unwrap()["grant"]
        .clone();
    a.call("grant.remove", json!({"grant": b_grant}));
    a.event("conn.down", |m| m["conn"] == a_bulk);
    b.event("conn.down", |m| m["conn"] == b_conn);

    // A bulk stream.open on the closed connection fails with no_conn and opens no new relay_bulk.
    let open_id = b.start(
        "stream.open",
        json!({"conn": b_conn, "label": "mousse.blob", "class": "bulk"}),
    );
    let open_reply = b.reply(open_id);
    assert_eq!(open_reply["error"], "no_conn", "{open_reply}");
    std::thread::sleep(std::time::Duration::from_millis(200));
    let bulk_ups = a
        .events("conn.up")
        .into_iter()
        .filter(|m| m["route"]["class"] == "relay_bulk")
        .count();
    assert_eq!(
        bulk_ups, 1,
        "expected only the original relay_bulk connection"
    );
}

/// A bulk `stream.open` that already passed the request's connection
/// check, and is on its way to the bulk companion when the connection goes
/// down, fails with `no_conn`: it makes no new companion slot, so no
/// `relay_bulk` connection is dialed after the teardown and none is left
/// open.
#[test]
fn plus_hosted_bulk_open_in_flight_at_teardown_dials_no_companion() {
    let fleet = Fleet::start(1);
    let a_end = Endpoint::init("hbea");
    let b_end = Endpoint::init("hbeb");
    let url = fleet.plus.url();
    let marker = b_end.dir.with_extension("bulk-open-pause");
    let reached = b_end.dir.with_extension("bulk-open-pause.reached");
    let mut a = funded_host(&fleet, &a_end, &[], &[]);
    let raw = [("MOUSSE_HELPER_TEST_BULK_OPEN_PAUSE", marker.as_path())];
    let mut b = app_raw(&b_end, "peerB", &url, &raw, &[]);
    link(&mut b, &fleet);
    let key = format!("mousse-relay:{}", relay_hex(&fleet, 0));
    pair_and_allow(&mut a, &mut b, std::slice::from_ref(&key));
    a.kill();
    let a = app(&a_end, "hostA", &url, false, &[]);
    let up = b.event("conn.up", |m| {
        m["dir"] == "out" && m["route"]["relay_kind"] == "mousse"
    });
    let b_conn = up["conn"].as_u64().unwrap();
    a.event("conn.up", |m| {
        m["dir"] == "in" && m["route"]["kind"] == "relay"
    });

    // The open passes the request's check, then waits before the bulk
    // companion lookup.
    std::fs::write(&marker, b"").unwrap();
    let open_id = b.start(
        "stream.open",
        json!({"conn": b_conn, "label": "mousse.blob", "class": "bulk"}),
    );
    let start = Instant::now();
    while !reached.exists() {
        assert!(
            start.elapsed() < WAIT,
            "the bulk open never reached the pause"
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    // The connection goes down: B takes the relay away, which closes its
    // connection through it, then adds it again, so a bulk companion
    // dial for the dead connection would get through to A.
    b.call(
        "peer.route.remove",
        json!({"identity": a.identity, "destination": key}),
    );
    b.event("conn.down", |m| m["conn"] == b_conn);
    add_route(&mut b, &a.identity, key.as_str());
    std::fs::remove_file(&marker).unwrap();

    let open_reply = b.reply(open_id);
    assert_eq!(open_reply["error"], "no_conn", "{open_reply}");
    // Give a wrongly recreated slot time to dial its companion.
    std::thread::sleep(Duration::from_secs(2));
    let bulk_ups: Vec<Value> = a
        .events("conn.up")
        .into_iter()
        .filter(|m| m["route"]["class"] == "relay_bulk")
        .collect();
    assert!(
        bulk_ups.is_empty(),
        "a bulk companion was dialed after its connection closed: {bulk_ups:?}"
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
    let _a = app(&a_end, "hostA", &fleet.plus.url(), false, &[]);
    let up = dial_up(&mut b, &host);
    assert_eq!(up["route"]["kind"], "relay", "{up}");
}

/// The hosted relays' check runs every 30 s by default, so a link's end
/// reaches a registration's lease driver long before the check sees it.
/// 3 s keeps that order here.
const SLOW_CHECK: [(&str, &str); 1] = [("VIA_RELAY_CHECK_MS", "3000")];

/// How many admission requests named `handle` since `since`.
fn admissions_for(fleet: &Fleet, handle: [u8; 32], since: Instant) -> usize {
    fleet
        .plus
        .admission_requests()
        .iter()
        .filter(|(h, at)| *h == handle && *at >= since)
        .count()
}

/// Plus answers a renewal with `handle_taken` (the handle is another
/// endpoint's): asking again cannot help, so the registration asks once,
/// ends, and the relay gets a new handle. (It used to ask again about once
/// a second for as long as the helper ran.)
#[test]
fn plus_hosted_a_renewal_refused_with_handle_taken_is_not_asked_again() {
    let mut fleet = Fleet::start(1);
    fleet.front(0, &[0]);
    // Renewals come halfway through a token's window: after 2 s.
    fleet.plus.set_admission_secs(4);
    let a_end = Endpoint::init("hrta");
    let _a = funded_host(&fleet, &a_end, &[], &[]);
    let taken = fleet.handles_on(0)[0];
    let since = Instant::now();
    fleet.plus.give_handle(taken, [7; 16]);
    fleet.until("the renewal refused", |f| {
        admissions_for(f, taken, since) >= 1
    });
    // Retries came every PLUS_RETRY_FIRST_MS (100 ms here) before.
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(
        admissions_for(&fleet, taken, since),
        1,
        "the refused handle was asked for again"
    );
    fleet.until("a new handle admitted for the relay", |f| {
        f.handles_on(0).iter().any(|h| *h != taken)
    });
    // The refused registration's connection closed; the new one is open.
    fleet.until("one registration connection open", |f| f.open_on(0) == 1);
    let log = std::fs::read_to_string(a_end.dir.join("helper.log")).unwrap();
    assert_eq!(log.matches("ended for good").count(), 1, "{log}");
}

/// The computer is removed on the website. Its hosted registration ends
/// at once and closes its relay connection, well before its token's window
/// ends, and is not renewed. (It used to keep the connection until the
/// relay closed it at the end of the window, trying to renew once a second
/// with "this device is not signed in to Plus".)
#[test]
fn plus_hosted_removed_on_the_website_ends_the_registration_and_its_connections() {
    let mut fleet = Fleet::start(1);
    fleet.front(0, &[0]);
    // A 20 s window: the renewal is due 10 s after the token came, and the
    // relay keeps an unfunded registration until the window ends.
    fleet.plus.set_admission_secs(20);
    let a_end = Endpoint::init("hrsa");
    let a = funded_host(&fleet, &a_end, &[], &SLOW_CHECK);
    let funded = Instant::now();
    assert!(
        fleet.open_on(0) >= 1,
        "the registration goes through the front"
    );
    let linked = fleet.plus.linked_endpoints();
    assert_eq!(linked.len(), 1);
    fleet.plus.unlink_endpoint(linked[0]);
    a.event("plus.link", |m| m["state"] == "unlinked");
    let unlinked = Instant::now();
    while fleet.open_on(0) != 0 {
        assert!(
            unlinked.elapsed() < Duration::from_secs(8),
            "the relay connection stayed open after the sign-out"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    // Past the renewal time: no renewal tried, no connection back.
    std::thread::sleep(
        (funded + Duration::from_secs(12)).saturating_duration_since(Instant::now()),
    );
    assert_eq!(fleet.open_on(0), 0, "a relay connection came back");
    let log = std::fs::read_to_string(a_end.dir.join("helper.log")).unwrap();
    let renewals = log.matches("renewing the token failed").count();
    assert!(renewals <= 1, "{renewals} failed renewals:\n{log}");
}

/// A renewal that fails for a while (Plus answers `internal`) is retried
/// with a growing wait, not at a fixed one.
#[test]
fn plus_hosted_a_failing_renewal_backs_off() {
    let fleet = Fleet::start(1);
    fleet.plus.set_admission_secs(4);
    let a_end = Endpoint::init("hrba");
    let _a = funded_host(&fleet, &a_end, &[], &[]);
    let path = "/v1/relay-admission";
    let since = Instant::now();
    fleet.plus.refuse_path(path, Some("internal"));
    let tries = |f: &Fleet| -> Vec<Instant> {
        f.plus
            .request_times(path)
            .into_iter()
            .filter(|at| *at >= since)
            .collect()
    };
    fleet.until("the renewal failed", |f| !tries(f).is_empty());
    // From 100 ms (PLUS_RETRY_FIRST_MS here), doubling: about 6 tries in
    // 4 s, where a fixed 100 ms wait makes about 40.
    std::thread::sleep(Duration::from_secs(4));
    let times = tries(&fleet);
    assert!(
        times.len() >= 3,
        "too few retries to see a wait: {}",
        times.len()
    );
    assert!(times.len() <= 8, "{} renewals in about 4 s", times.len());
    let gaps: Vec<Duration> = times.windows(2).map(|w| w[1] - w[0]).collect();
    assert!(
        *gaps.last().unwrap() >= gaps[0] * 3,
        "the wait did not grow: {gaps:?}"
    );
}

/// Signed out and back in (a new endpoint): the old link's registration is
/// never renewed under the new link. (It stayed up, and once its renewal
/// was due Plus answered each try with `handle_taken`, about once a
/// second.)
#[test]
fn plus_hosted_after_signing_in_again_the_old_registration_is_not_renewed() {
    let fleet = Fleet::start(1);
    // The old token's renewal is due 10 s after it came.
    fleet.plus.set_admission_secs(20);
    let a_end = Endpoint::init("hrna");
    let mut a = funded_host(&fleet, &a_end, &[], &SLOW_CHECK);
    let funded = Instant::now();
    let old_handle = fleet.handles_on(0)[0];
    let old = fleet.plus.linked_endpoints()[0];
    a.call("plus.unlink", json!({}));
    a.event("plus.link", |m| m["state"] == "unlinked");
    let relinked = Instant::now();
    link(&mut a, &fleet);
    fleet.until("the host linked again", |f| {
        f.plus.linked_endpoints().len() == 1 && f.plus.linked_endpoints()[0] != old
    });
    let new = fleet.plus.linked_endpoints()[0];
    fleet.until("a handle admitted for the new endpoint", |f| {
        f.plus.handle_owners().iter().any(|(_, ep)| *ep == new)
    });
    // Past the old token's renewal time.
    std::thread::sleep(
        (funded + Duration::from_secs(13)).saturating_duration_since(Instant::now()),
    );
    assert_eq!(
        admissions_for(&fleet, old_handle, relinked),
        0,
        "the old link's handle was renewed under the new link"
    );
}

/// A renewal already on its way to Plus when the computer signs out and
/// back in is not sent under the new link: renewals are bound to the link
/// they were made under. (One went out for the old handle, under the new
/// endpoint's sign-in.)
#[test]
fn plus_hosted_a_renewal_in_flight_across_signing_in_again_is_not_sent() {
    let fleet = Fleet::start(1);
    // The renewal is due 2 s after the token came.
    fleet.plus.set_admission_secs(4);
    let a_end = Endpoint::init("hrfa");
    let marker = a_end.dir.with_extension("renew-pause");
    let reached = a_end.dir.with_extension("renew-pause.reached");
    let raw = [("MOUSSE_HELPER_TEST_RENEW_PAUSE", marker.as_path())];
    let mut a = funded_host(&fleet, &a_end, &raw, &[]);
    let old_handle = fleet.handles_on(0)[0];
    let old = fleet.plus.linked_endpoints()[0];
    std::fs::write(&marker, b"").unwrap();
    let start = Instant::now();
    while !reached.exists() {
        assert!(start.elapsed() < WAIT, "no renewal reached the pause");
        std::thread::sleep(Duration::from_millis(20));
    }
    // Signed out and back in while the renewal waits.
    a.call("plus.unlink", json!({}));
    a.event("plus.link", |m| m["state"] == "unlinked");
    link(&mut a, &fleet);
    fleet.until("the host linked again", |f| {
        f.plus.linked_endpoints().len() == 1 && f.plus.linked_endpoints()[0] != old
    });
    let resumed = Instant::now();
    std::fs::remove_file(&marker).unwrap();
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(
        admissions_for(&fleet, old_handle, resumed),
        0,
        "the old handle's renewal went out under the new link"
    );
}

/// Plus refuses the endpoint itself (`revoked`) while the computer still
/// thinks it is signed in: hosting stops until the link changes, with one
/// admission request, not a new handle asked for again and again. (A new
/// handle was asked for at every check: 13 requests in about 1.25 s.)
#[test]
fn plus_hosted_a_revoked_endpoint_stops_asking_for_handles() {
    let fleet = Fleet::start(1);
    fleet.plus.set_admission_secs(4);
    let a_end = Endpoint::init("hrva");
    let _a = funded_host(&fleet, &a_end, &[], &[]);
    let path = "/v1/relay-admission";
    let before = fleet.plus.request_count(path);
    fleet.plus.refuse_path(path, Some("revoked"));
    fleet.until("the renewal refused", |f| {
        f.plus.request_count(path) > before
    });
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(
        fleet.plus.request_count(path) - before,
        1,
        "admissions went on after Plus refused the endpoint"
    );
}

/// A refused handle is replaced at once, also at the default 30 s check
/// interval: the relay is not left without a registration until the next
/// check. (The replacement waited for it: about 25 s with no registration.)
#[test]
fn plus_hosted_a_refused_handle_is_replaced_without_waiting_for_the_check() {
    let fleet = Fleet::start(1);
    fleet.plus.set_admission_secs(4);
    let a_end = Endpoint::init("hrwa");
    let mut a = funded_host(&fleet, &a_end, &[], &[]);
    let taken = fleet.handles_on(0)[0];
    a.kill();
    fleet.plus.give_handle(taken, [7; 16]);
    let since = Instant::now();
    // Linked at start: its first check runs at once, the next in 30 s.
    let _a = app(
        &a_end,
        "hostA",
        &fleet.plus.url(),
        false,
        &[("VIA_RELAY_CHECK_MS", "30000")],
    );
    fleet.until("the taken handle refused", |f| {
        admissions_for(f, taken, since) >= 1
    });
    let refused = Instant::now();
    while !fleet.handles_on(0).iter().any(|h| *h != taken) {
        assert!(
            refused.elapsed() < Duration::from_secs(10),
            "no new handle 10 s after the refusal"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A hosted check that read the link just before the computer signed out
/// and back in pairs nothing of the old link with the new one: no
/// admission goes out for the old handle. (Reading the endpoint and the
/// generation apart, a check paused between the two reads paired the old
/// stored handle with the new link and asked Plus for it.)
#[test]
fn plus_hosted_a_check_across_signing_in_again_asks_nothing_for_the_old_handle() {
    let fleet = Fleet::start(1);
    fleet.plus.set_admission_secs(4);
    let a_end = Endpoint::init("hrca");
    let mut a = funded_host(&fleet, &a_end, &[], &[]);
    let funded = Instant::now();
    let old_handle = fleet.handles_on(0)[0];
    let old = fleet.plus.linked_endpoints()[0];
    // Restarted, its first check stops after reading the link: nothing of
    // the old link runs yet.
    a.kill();
    let marker = a_end.dir.with_extension("step-pause");
    let reached = a_end.dir.with_extension("step-pause.reached");
    std::fs::write(&marker, b"").unwrap();
    let raw = [("MOUSSE_HELPER_TEST_STEP_PAUSE", marker.as_path())];
    let mut a = app_raw(&a_end, "hostA", &fleet.plus.url(), &raw, &[]);
    let start = Instant::now();
    while !reached.exists() {
        assert!(start.elapsed() < WAIT, "no check reached the pause");
        std::thread::sleep(Duration::from_millis(20));
    }
    // Signed out and back in while the check waits.
    a.call("plus.unlink", json!({}));
    a.event("plus.link", |m| m["state"] == "unlinked");
    link(&mut a, &fleet);
    fleet.until("the host linked again", |f| {
        f.plus.linked_endpoints().len() == 1 && f.plus.linked_endpoints()[0] != old
    });
    let new = fleet.plus.linked_endpoints()[0];
    // The old handle's kept token has expired: a registration of it under
    // the new link would ask Plus for one at once.
    std::thread::sleep((funded + Duration::from_secs(5)).saturating_duration_since(Instant::now()));
    let resumed = Instant::now();
    std::fs::remove_file(&marker).unwrap();
    // Hosting goes on under the new link, with a handle of its own.
    fleet.until("a handle admitted for the new endpoint", |f| {
        f.plus.handle_owners().iter().any(|(_, ep)| *ep == new)
    });
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(
        admissions_for(&fleet, old_handle, resumed),
        0,
        "the old handle was asked for under the new link"
    );
}

/// A registration that took up the blocks it held before a restart, and
/// whose link ended before its lease driver started, gives those blocks
/// back at once: the relay frees them now, not when they expire. (The
/// driver ended without a word, and the relay kept them until expiry.)
#[test]
fn plus_hosted_blocks_taken_up_across_signing_in_again_are_released_at_once() {
    let fleet = Fleet::start(1);
    let a_end = Endpoint::init("hrla");
    let mut a = funded_host(&fleet, &a_end, &[], &[]);
    let old_handle = fleet.handles_on(0)[0];
    let old = fleet.plus.linked_endpoints()[0];
    // Restarted, the registration stops after taking up its blocks, before
    // its lease driver starts.
    a.kill();
    let marker = a_end.dir.with_extension("lease-pause");
    let reached = a_end.dir.with_extension("lease-pause.reached");
    std::fs::write(&marker, b"").unwrap();
    let raw = [("MOUSSE_HELPER_TEST_LEASE_PAUSE", marker.as_path())];
    let mut a = app_raw(&a_end, "hostA", &fleet.plus.url(), &raw, &[]);
    let start = Instant::now();
    while !reached.exists() {
        assert!(start.elapsed() < WAIT, "no registration reached the pause");
        std::thread::sleep(Duration::from_millis(20));
    }
    let open_old = |f: &Fleet| {
        f.leases_on(0)
            .iter()
            .filter(|l| l.1 == old_handle && !l.3)
            .count()
    };
    assert!(open_old(&fleet) > 0, "the old handle holds no blocks");
    // Signed out and back in while it waits.
    a.call("plus.unlink", json!({}));
    a.event("plus.link", |m| m["state"] == "unlinked");
    link(&mut a, &fleet);
    fleet.until("the host linked again", |f| {
        f.plus.linked_endpoints().len() == 1 && f.plus.linked_endpoints()[0] != old
    });
    let resumed = Instant::now();
    std::fs::remove_file(&marker).unwrap();
    while open_old(&fleet) > 0 {
        assert!(
            resumed.elapsed() < Duration::from_secs(10),
            "the old handle's blocks were not released: {} still open",
            open_old(&fleet)
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Both hosted files of the helper on `end`.
fn hosted_files(end: &Endpoint) -> [std::path::PathBuf; 2] {
    [
        end.dir.join("hosted.json"),
        end.dir.join("hosted-leases.json"),
    ]
}

fn hosted_files_left(end: &Endpoint) -> Vec<std::path::PathBuf> {
    hosted_files(end)
        .into_iter()
        .filter(|p| p.exists())
        .collect()
}

/// Wait up to `within` for `ok`.
fn within(what: &str, within: Duration, mut ok: impl FnMut() -> bool) {
    let start = Instant::now();
    while !ok() {
        assert!(start.elapsed() < within, "not within {within:?}: {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The handle `ep` was admitted for on relay 0.
fn handle_of(fleet: &Fleet, ep: [u8; 16]) -> [u8; 32] {
    fleet
        .plus
        .handle_owners()
        .into_iter()
        .find(|(_, owner)| *owner == ep)
        .map(|(h, _)| h)
        .unwrap()
}

/// Two computers on one Plus, each hosted on relay 0 through a forwarder
/// of its own, so each one's relay connections are counted apart. A
/// checks every 30 s, as by default (a link's end must not wait for it);
/// `a_raw` and `a_extra` go to A as well.
struct TwoHosts {
    a_end: Endpoint,
    a: App,
    a_front: usize,
    a_ep: [u8; 16],
    b_end: Endpoint,
    _b: App,
    b_front: usize,
    b_ep: [u8; 16],
}

fn two_hosts(
    fleet: &mut Fleet,
    tag: &str,
    a_raw: &[(&str, &Path)],
    a_extra: &[(&str, &str)],
) -> TwoHosts {
    let url = fleet.plus.url();
    let a_front = fleet.add_front(0);
    fleet.list_front(a_front);
    let a_end = Endpoint::init(&format!("{tag}a"));
    let mut a = app(&a_end, "hostA", &url, false, &[]);
    link(&mut a, fleet);
    a.event("plus.relay", |m| {
        m["interactive"]["state"] == "funded" && m["bulk"]["state"] == "funded"
    });
    // Restarted linked, with the default 30 s check: its first check runs
    // at once, the next in 30 s.
    a.kill();
    let mut extra = vec![("VIA_RELAY_CHECK_MS", "30000")];
    extra.extend_from_slice(a_extra);
    let a = app_raw(&a_end, "hostA", &url, a_raw, &extra);
    a.event("plus.relay", |m| {
        m["interactive"]["state"] == "funded" && m["bulk"]["state"] == "funded"
    });
    let a_ep = fleet.plus.linked_endpoints()[0];
    let b_front = fleet.add_front(0);
    fleet.list_front(b_front);
    let b_end = Endpoint::init(&format!("{tag}b"));
    let mut b = app(&b_end, "hostB", &url, false, &[]);
    link(&mut b, fleet);
    b.event("plus.relay", |m| {
        m["interactive"]["state"] == "funded" && m["bulk"]["state"] == "funded"
    });
    let b_ep = *fleet
        .plus
        .linked_endpoints()
        .iter()
        .find(|ep| **ep != a_ep)
        .unwrap();
    assert!(
        fleet.open_through(a_front) >= 1,
        "A registers through its front"
    );
    assert!(
        fleet.open_through(b_front) >= 1,
        "B registers through its front"
    );
    assert!(hosted_files_left(&a_end).len() == 2, "A keeps both files");
    TwoHosts {
        a_end,
        a,
        a_front,
        a_ep,
        b_end,
        _b: b,
        b_front,
        b_ep,
    }
}

/// After A's link ended: its relay connections closed, its blocks
/// released, both its files gone, and none of it comes back. B, still
/// signed in, keeps its registration, blocks and files.
fn a_torn_down_b_kept(fleet: &Fleet, h: &TwoHosts) {
    let a_handle = handle_of(fleet, h.a_ep);
    let b_handle = handle_of(fleet, h.b_ep);
    within(
        "A's relay connections closed",
        Duration::from_secs(5),
        || fleet.open_through(h.a_front) == 0,
    );
    within("A's hosted files removed", Duration::from_secs(5), || {
        hosted_files_left(&h.a_end).is_empty()
    });
    within("A's blocks released", Duration::from_secs(10), || {
        fleet
            .leases_on(0)
            .iter()
            .filter(|l| l.1 == a_handle)
            .all(|l| l.3)
    });
    let since = Instant::now();
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(
        fleet.open_through(h.a_front),
        0,
        "A reconnected to the relay"
    );
    assert_eq!(
        hosted_files_left(&h.a_end),
        Vec::<std::path::PathBuf>::new(),
        "a hosted file came back"
    );
    assert_eq!(
        admissions_for(fleet, a_handle, since),
        0,
        "A's handle asked for after the link ended"
    );
    assert!(
        fleet.open_through(h.b_front) >= 1,
        "B lost its registration"
    );
    assert_eq!(hosted_files_left(&h.b_end).len(), 2, "B lost a hosted file");
    assert!(
        fleet.leases_on(0).iter().any(|l| l.1 == b_handle && !l.3),
        "B's blocks were released"
    );
}

/// Signed out here: the computer's hosted registration is released and
/// closed and its hosted files removed at once, also with the default
/// 30 s check; the other computer keeps hosting. (The relay connection and
/// both files stayed.)
#[test]
fn plus_hosted_signing_out_tears_down_hosting_and_the_other_computer_keeps_its_own() {
    let mut fleet = Fleet::start(1);
    let mut h = two_hosts(&mut fleet, "hco", &[], &[]);
    h.a.call("plus.unlink", json!({}));
    h.a.event("plus.link", |m| m["state"] == "unlinked");
    a_torn_down_b_kept(&fleet, &h);
}

/// Removed on the website: once the computer learns it (the next Plus
/// answer says `unlinked`), its hosting is torn down as on a sign-out
/// here; the other computer keeps hosting. (Two relay connections stayed
/// open, and both files.)
#[test]
fn plus_hosted_removed_on_the_website_tears_down_hosting_and_the_other_computer_keeps_its_own() {
    let mut fleet = Fleet::start(1);
    // The renewal, due 10 s after the token came, finds it out at the
    // latest.
    fleet.plus.set_admission_secs(20);
    let h = two_hosts(&mut fleet, "hcw", &[], &[]);
    fleet.plus.unlink_endpoint(h.a_ep);
    h.a.event("plus.link", |m| m["state"] == "unlinked");
    a_torn_down_b_kept(&fleet, &h);
}

/// A renewal already on its way to Plus when the computer signs out
/// brings nothing back: no admission, no relay connection, no file.
#[test]
fn plus_hosted_a_renewal_in_flight_at_sign_out_brings_nothing_back() {
    let mut fleet = Fleet::start(1);
    // Renewals are due 2 s after a token came.
    fleet.plus.set_admission_secs(4);
    let probe = Endpoint::init("hcrp");
    let marker = probe.dir.with_extension("renew-pause");
    let reached = probe.dir.with_extension("renew-pause.reached");
    let raw = [("MOUSSE_HELPER_TEST_RENEW_PAUSE", marker.as_path())];
    let mut h = two_hosts(&mut fleet, "hcr", &raw, &[]);
    std::fs::write(&marker, b"").unwrap();
    within("a renewal reached the pause", WAIT, || reached.exists());
    h.a.call("plus.unlink", json!({}));
    h.a.event("plus.link", |m| m["state"] == "unlinked");
    within("A's hosted files removed", Duration::from_secs(5), || {
        hosted_files_left(&h.a_end).is_empty()
    });
    std::fs::remove_file(&marker).unwrap();
    a_torn_down_b_kept(&fleet, &h);
}

/// A peer's session through the computer's hosted relay ends with the
/// link: signing out closes it rather than leaving it on the relay. (The
/// relay keeps a circuit after its registration closes, so it stayed.)
#[test]
fn plus_hosted_signing_out_closes_sessions_through_the_hosted_relay() {
    let fleet = Fleet::start(1);
    let a_end = Endpoint::init("hcpa");
    let b_end = Endpoint::init("hcpb");
    let url = fleet.plus.url();
    let mut a = funded_host(&fleet, &a_end, &[], &[]);
    let mut b = app(&b_end, "peerB", &url, false, &[]);
    link(&mut b, &fleet);
    let key = format!("mousse-relay:{}", relay_hex(&fleet, 0));
    pair_and_allow(&mut a, &mut b, std::slice::from_ref(&key));
    // On a port B does not know: B reaches it through the hosted relay only.
    a.kill();
    let mut a = app(&a_end, "hostA", &url, false, &[]);
    b.event("conn.up", |m| {
        m["dir"] == "out" && m["route"]["relay_kind"] == "mousse"
    });
    let inbound = a.event("conn.up", |m| {
        m["dir"] == "in" && m["route"]["kind"] == "relay"
    });
    let a_in = inbound["conn"].as_u64().unwrap();
    a.call("plus.unlink", json!({}));
    a.event("plus.link", |m| m["state"] == "unlinked");
    a.wait(
        "the session through the hosted relay closed",
        Duration::from_secs(5),
        |st| {
            st.messages
                .iter()
                .find(|m| m["ev"] == "conn.down" && m["conn"] == a_in)
                .cloned()
        },
    );
}

/// A funded host on `a_end` (through forwarder `front`), stopped with its
/// blocks unreleased, then restarted with `extra` and its first hosted
/// check paused (`MOUSSE_HELPER_TEST_STEP_PAUSE`) right after it read the
/// link. Returns the helper, the pause marker, and A's handle.
fn paused_restart(
    fleet: &Fleet,
    a_end: &Endpoint,
    extra: &[(&str, &str)],
) -> (App, std::path::PathBuf, [u8; 32]) {
    let mut a = funded_host(fleet, a_end, &[], &[]);
    let handle = fleet.handles_on(0)[0];
    a.kill();
    let marker = a_end.dir.with_extension("step-pause");
    let reached = a_end.dir.with_extension("step-pause.reached");
    std::fs::write(&marker, b"").unwrap();
    let raw = [("MOUSSE_HELPER_TEST_STEP_PAUSE", marker.as_path())];
    let a = app_raw(a_end, "hostA", &fleet.plus.url(), &raw, extra);
    within("the first check reached the pause", WAIT, || {
        reached.exists()
    });
    (a, marker, handle)
}

/// Every block issued for `handle` is final at Plus: the relay gave it up.
fn all_final(fleet: &Fleet, handle: [u8; 32]) -> bool {
    fleet
        .leases_on(0)
        .iter()
        .filter(|l| l.1 == handle)
        .all(|l| l.3)
}

/// Signed out while a hosted check runs (here paused after it read the
/// link), with the default 30 s check: the teardown follows as soon as the
/// check ends, not at the next one. The blocks the stopped helper left
/// are released and both files go. (The files stayed until the next
/// check.)
#[test]
fn plus_hosted_signing_out_during_a_check_tears_down_when_it_ends() {
    let mut fleet = Fleet::start(1);
    let front = fleet.add_front(0);
    fleet.list_front(front);
    let a_end = Endpoint::init("hcda");
    let (mut a, marker, handle) =
        paused_restart(&fleet, &a_end, &[("VIA_RELAY_CHECK_MS", "30000")]);
    a.call("plus.unlink", json!({}));
    a.event("plus.link", |m| m["state"] == "unlinked");
    std::fs::remove_file(&marker).unwrap();
    within("the hosted files removed", Duration::from_secs(5), || {
        hosted_files_left(&a_end).is_empty()
    });
    within("the left blocks released", Duration::from_secs(10), || {
        all_final(&fleet, handle)
    });
    within(
        "the relay connections closed",
        Duration::from_secs(5),
        || fleet.open_through(front) == 0,
    );
}

/// Signed out and back in while a hosted check runs, with the default 30 s
/// check: the new link is hosted as soon as the check ends. (Its first
/// handle waited for the next check.)
#[test]
fn plus_hosted_signing_in_again_during_a_check_hosts_the_new_link_when_it_ends() {
    let fleet = Fleet::start(1);
    let a_end = Endpoint::init("hcna");
    let (mut a, marker, _) = paused_restart(&fleet, &a_end, &[("VIA_RELAY_CHECK_MS", "30000")]);
    let old = fleet.plus.linked_endpoints()[0];
    a.call("plus.unlink", json!({}));
    a.event("plus.link", |m| m["state"] == "unlinked");
    link(&mut a, &fleet);
    fleet.until("the host linked again", |f| {
        f.plus.linked_endpoints().len() == 1 && f.plus.linked_endpoints()[0] != old
    });
    let new = fleet.plus.linked_endpoints()[0];
    std::fs::remove_file(&marker).unwrap();
    within(
        "a handle admitted for the new link",
        Duration::from_secs(5),
        || fleet.plus.handle_owners().iter().any(|(_, ep)| *ep == new),
    );
}

/// Plus approves the computer again as the same endpoint: a new link all
/// the same, so the hosting starts over with a new handle. (The old
/// registration salt stayed on disk into the new link.)
#[test]
fn plus_hosted_approved_again_as_the_same_endpoint_starts_over() {
    let fleet = Fleet::start(1);
    let a_end = Endpoint::init("hcsa");
    let mut a = funded_host(&fleet, &a_end, &[], &[]);
    let ep = fleet.plus.linked_endpoints()[0];
    let old_salt = hosted_file(&a_end)["primary"]["salt"].clone();
    assert!(old_salt.is_string(), "no primary salt");
    let old_handle = fleet.handles_on(0)[0];
    link(&mut a, &fleet);
    fleet.until("approved again", |f| f.plus.linked_endpoints() == vec![ep]);
    within(
        "a new handle for the new link",
        Duration::from_secs(10),
        || fleet.handles_on(0).iter().any(|h| *h != old_handle),
    );
    assert_ne!(
        hosted_file(&a_end)["primary"]["salt"],
        old_salt,
        "the old link's salt carried into the new link"
    );
}

/// Stopped (here killed) after the link ended but before its cleanup ran,
/// with blocks still reserved on the relay: the restart, signed out,
/// starts no hosting, releases those blocks from their records over the
/// relay without asking Plus, and only then removes the files. (The
/// records went and the relay kept the blocks until they expired.)
#[test]
fn plus_hosted_a_signed_out_restart_after_a_crash_releases_before_removing() {
    let mut fleet = Fleet::start(1);
    let front = fleet.add_front(0);
    fleet.list_front(front);
    let a_end = Endpoint::init("hcka");
    let (mut a, marker, handle) = paused_restart(&fleet, &a_end, &[]);
    a.call("plus.unlink", json!({}));
    a.event("plus.link", |m| m["state"] == "unlinked");
    a.kill();
    std::fs::remove_file(&marker).unwrap();
    assert!(!all_final(&fleet, handle), "no block left reserved");
    assert_eq!(hosted_files_left(&a_end).len(), 2, "the files went early");
    let asked = fleet.plus.request_count("/v1/relay-admission");
    let _a = app(&a_end, "hostA", &fleet.plus.url(), false, &[]);
    within(
        "the reserved blocks released",
        Duration::from_secs(10),
        || all_final(&fleet, handle),
    );
    within("the hosted files removed", Duration::from_secs(5), || {
        hosted_files_left(&a_end).is_empty()
    });
    within(
        "the relay connections closed",
        Duration::from_secs(5),
        || fleet.open_through(front) == 0,
    );
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(
        fleet.open_through(front),
        0,
        "hosting started while signed out"
    );
    assert_eq!(fleet.plus.request_count("/v1/relay-admission"), asked);
}

/// Signed out, with the files of the ended link still there (their cleanup
/// is held): a computer paired now is told of no hosted relay. (It was sent
/// the manifest signed before, which still named one.) Control
/// `hosted-state-outlives-link` names it.
#[test]
fn plus_hosted_a_signed_out_computer_names_no_hosted_relay() {
    let mut fleet = Fleet::start(1);
    let front = fleet.add_front(0);
    fleet.list_front(front);
    let (a_end, b_end) = (Endpoint::init("hcna"), Endpoint::init("hcnb"));
    let (mut a, marker, _) = paused_restart(&fleet, &a_end, &[]);
    a.call("plus.unlink", json!({}));
    a.event("plus.link", |m| m["state"] == "unlinked");
    let mut b = app(&b_end, "peerB", &fleet.plus.url(), false, &[]);
    pair_apps(&mut a, &mut b);
    let mut manifest = Value::Null;
    within("A's manifest at B", WAIT, || {
        manifest = peer_of(&mut b, &a.identity)["relay"]["manifest"].clone();
        manifest.is_object()
    });
    assert_eq!(hosted_files_left(&a_end).len(), 2, "cleaned up already");
    let relays = routes_in_use(&mut b, &a.identity);
    let relays: Vec<_> = relays.iter().filter(|r| r["way"] == "relay").collect();
    assert!(relays.is_empty(), "{relays:?} from {manifest}");
    std::fs::remove_file(&marker).unwrap();
}

/// The hosted files' handles on `end`: `(salt, holds a token, blocks)`.
fn lease_entries(end: &Endpoint) -> Vec<(String, bool, usize)> {
    let Ok(bytes) = std::fs::read(end.dir.join("hosted-leases.json")) else {
        return Vec::new();
    };
    let file: Value = serde_json::from_slice(&bytes).unwrap();
    let handles = file["handles"].as_object().unwrap();
    handles
        .iter()
        .map(|(salt, e)| {
            let blocks = e["blocks"].as_array().unwrap().len();
            (salt.clone(), e["token"].is_string(), blocks)
        })
        .collect()
}

/// A handle that is only cleaned up lets nobody in: a paired peer that
/// could call it while it was hosted gets no session through it, though its
/// blocks would still pay for one. (The cleanup registered the handle as
/// an ordinary one, with every caller listed, and took its calls.)
#[test]
fn plus_hosted_a_handle_being_cleaned_up_lets_nobody_in() {
    let fleet = Fleet::start(1);
    let a_end = Endpoint::init("hcia");
    let b_end = Endpoint::init("hcib");
    let url = fleet.plus.url();
    let mut a = funded_host(&fleet, &a_end, &[], &[]);
    let handle = fleet.handles_on(0)[0];
    let mut b = app(&b_end, "peerB", &url, false, &[]);
    link(&mut b, &fleet);
    let key = format!("mousse-relay:{}", relay_hex(&fleet, 0));
    pair_and_allow(&mut a, &mut b, std::slice::from_ref(&key));
    // On a port B does not know: B reaches it through the hosted relay only.
    a.kill();
    let mut a = app(&a_end, "hostA", &url, false, &[]);
    a.event("conn.up", |m| {
        m["dir"] == "in" && m["route"]["kind"] == "relay"
    });
    // Signed out, stopped before the cleanup ran.
    a.kill();
    let step = a_end.dir.with_extension("step-pause");
    let step_reached = a_end.dir.with_extension("step-pause.reached");
    std::fs::write(&step, b"").unwrap();
    let raw = [("MOUSSE_HELPER_TEST_STEP_PAUSE", step.as_path())];
    let mut a = app_raw(&a_end, "hostA", &url, &raw, &[]);
    within("the first check reached the pause", WAIT, || {
        step_reached.exists()
    });
    a.call("plus.unlink", json!({}));
    a.event("plus.link", |m| m["state"] == "unlinked");
    a.kill();
    // The cleanup is registered and has not released yet.
    let release = a_end.dir.with_extension("release-pause");
    let release_reached = a_end.dir.with_extension("release-pause.reached");
    std::fs::write(&release, b"").unwrap();
    let raw = [("MOUSSE_HELPER_TEST_RELEASE_PAUSE", release.as_path())];
    let a = app_raw(&a_end, "hostA", &url, &raw, &[]);
    within("the cleanup reached the pause", WAIT, || {
        release_reached.exists()
    });
    assert!(
        !all_final(&fleet, handle),
        "no block left to pay for a call"
    );
    // B tries again every 500 ms at most.
    std::thread::sleep(Duration::from_secs(5));
    let came_in = |a: &App| {
        a.events("conn.up")
            .iter()
            .filter(|m| m["dir"] == "in" && m["route"]["kind"] == "relay")
            .count()
    };
    assert_eq!(came_in(&a), 0, "a peer came in through the cleanup");
    std::fs::remove_file(&release).unwrap();
    within("the blocks released", Duration::from_secs(10), || {
        all_final(&fleet, handle)
    });
    assert_eq!(came_in(&a), 0, "a peer came in through the cleanup");
}

/// A released handle's token goes with its blocks, not at a later pass and
/// not once every other handle is released too: here the other handle's
/// relay does not answer, so its record stays. (The token stayed on disk
/// with nothing left to release.)
#[test]
fn plus_hosted_a_released_handles_token_goes_with_its_blocks() {
    let mut fleet = Fleet::start(2);
    fleet.list(&[0, 1]);
    let a_end = Endpoint::init("hcta");
    let mut a = funded_host(&fleet, &a_end, &[], &[]);
    within("both relays hold blocks", WAIT, || {
        let held = lease_entries(&a_end);
        held.len() == 2 && held.iter().all(|(_, token, blocks)| *token && *blocks == 2)
    });
    a.kill();
    fleet.stop_relay(1);
    let marker = a_end.dir.with_extension("step-pause");
    let reached = a_end.dir.with_extension("step-pause.reached");
    std::fs::write(&marker, b"").unwrap();
    let raw = [("MOUSSE_HELPER_TEST_STEP_PAUSE", marker.as_path())];
    let mut a = app_raw(&a_end, "hostA", &fleet.plus.url(), &raw, &[]);
    within("the first check reached the pause", WAIT, || {
        reached.exists()
    });
    a.call("plus.unlink", json!({}));
    a.event("plus.link", |m| m["state"] == "unlinked");
    std::fs::remove_file(&marker).unwrap();
    // Until relay 0's handle is gone, no handle is kept without blocks.
    let start = Instant::now();
    loop {
        let entries = lease_entries(&a_end);
        assert!(
            entries.iter().all(|(_, _, blocks)| *blocks > 0),
            "a released handle's token is still on disk: {entries:?}"
        );
        if entries.len() == 1 {
            break;
        }
        assert!(start.elapsed() < WAIT, "relay 0's handle never released");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// A release counts once the relay confirmed it, not once it was sent: here
/// the connection hangs as the computer signs out, so the `RELEASE` never
/// arrives. The record stays, and the blocks are released when the relay
/// can be reached again. (The record went as soon as the bytes were
/// written, and the relay kept the blocks until they expired.)
#[test]
fn plus_hosted_a_release_that_never_arrived_is_sent_again() {
    let mut fleet = Fleet::start(1);
    let front = fleet.add_front(0);
    fleet.list_front(front);
    let a_end = Endpoint::init("hcua");
    let quick = [
        ("VIA_RELAY_DIAL_MS", "1000"),
        ("VIA_RELAY_RETRY_MAX_MS", "1000"),
    ];
    let mut a = funded_host(&fleet, &a_end, &[], &quick);
    let handle = fleet.handles_on(0)[0];
    fleet.hang_front(front, true);
    a.call("plus.unlink", json!({}));
    a.event("plus.link", |m| m["state"] == "unlinked");
    std::thread::sleep(Duration::from_secs(3));
    assert!(
        !all_final(&fleet, handle),
        "the hung front let a RELEASE by"
    );
    fleet.hang_front(front, false);
    within("the blocks released", Duration::from_secs(10), || {
        all_final(&fleet, handle)
    });
    within("the hosted files removed", Duration::from_secs(5), || {
        hosted_files_left(&a_end).is_empty()
    });
}

/// Plus approved the computer again as the same endpoint, and the helper
/// stopped before its hosted state started over: the restart still starts
/// it over. (Both files named the endpoint only, so the next process took
/// the old link's salt and token for its own.)
#[test]
fn plus_hosted_a_restart_after_a_same_endpoint_approval_starts_over() {
    let fleet = Fleet::start(1);
    let a_end = Endpoint::init("hcqa");
    let (mut a, marker, old_handle) = paused_restart(&fleet, &a_end, &[]);
    let ep = fleet.plus.linked_endpoints()[0];
    let old_salt = hosted_file(&a_end)["primary"]["salt"].clone();
    assert!(old_salt.is_string(), "no primary salt");
    link(&mut a, &fleet);
    assert_eq!(fleet.plus.linked_endpoints(), vec![ep], "the same endpoint");
    a.kill();
    assert_eq!(
        hosted_file(&a_end)["primary"]["salt"],
        old_salt,
        "the state started over before the stop"
    );
    std::fs::remove_file(&marker).unwrap();
    let _a = app(&a_end, "hostA", &fleet.plus.url(), false, &[]);
    within(
        "a new handle for the new link",
        Duration::from_secs(10),
        || fleet.handles_on(0).iter().any(|h| *h != old_handle),
    );
    assert_ne!(hosted_file(&a_end)["primary"]["salt"], old_salt);
    within("the old link's blocks released", WAIT, || {
        all_final(&fleet, old_handle)
    });
}

/// Plus refuses a renewal for good while the handle holds blocks: the
/// blocks are released all the same, whether Plus refused the handle or the
/// whole computer. (The registration closed without a `RELEASE` and its
/// record was deleted, so the relay kept the blocks until they expired.)
#[test]
fn plus_hosted_a_refused_renewal_still_releases_the_blocks() {
    for (tag, code) in [("hcxa", None), ("hcya", Some("revoked"))] {
        let fleet = Fleet::start(1);
        // The renewal is due 2 s after the token came.
        fleet.plus.set_admission_secs(4);
        let a_end = Endpoint::init(tag);
        let _a = funded_host(&fleet, &a_end, &[], &[]);
        let handle = fleet.handles_on(0)[0];
        assert!(!all_final(&fleet, handle), "no blocks held");
        match code {
            None => fleet.plus.give_handle(handle, [7; 16]),
            Some(_) => fleet.plus.refuse_path("/v1/relay-admission", code),
        }
        within("the refused handle's blocks released", WAIT, || {
            all_final(&fleet, handle)
        });
    }
}

/// The relay refuses the cleanup's token, past its window, for a reason of
/// its own (it does not know the issuer's key for a while) and still holds
/// the blocks: the record stays, and the blocks are released once the relay
/// takes the token. (Any such refusal of an old token was read as "nothing
/// left to release", and the record was deleted.)
#[test]
fn plus_hosted_a_relay_refusing_the_cleanup_does_not_end_it() {
    let mut fleet = Fleet::start(1);
    let front = fleet.add_front(0);
    fleet.list_front(front);
    fleet.plus.set_admission_secs(4);
    let a_end = Endpoint::init("hcza");
    let (mut a, marker, handle) = paused_restart(&fleet, &a_end, &[]);
    let paused = Instant::now();
    a.call("plus.unlink", json!({}));
    a.event("plus.link", |m| m["state"] == "unlinked");
    a.kill();
    std::fs::remove_file(&marker).unwrap();
    // Past the kept token's window.
    std::thread::sleep((paused + Duration::from_secs(6)).saturating_duration_since(Instant::now()));
    fleet.know_issuer(0, false);
    let _a = app(
        &a_end,
        "hostA",
        &fleet.plus.url(),
        false,
        &[("VIA_RELAY_RETRY_MAX_MS", "1000")],
    );
    let log = || std::fs::read_to_string(a_end.dir.join("helper.log")).unwrap();
    within("the cleanup refused", WAIT, || {
        log().contains("hosted relay registration failed: relay_not_authorized")
    });
    std::thread::sleep(Duration::from_secs(1));
    assert!(!all_final(&fleet, handle), "released while refused");
    fleet.know_issuer(0, true);
    within("the blocks released", Duration::from_secs(10), || {
        all_final(&fleet, handle)
    });
    within("the hosted files removed", Duration::from_secs(5), || {
        hosted_files_left(&a_end).is_empty()
    });
}
