//! A host with a relay route, in cost order: its own routes (LAN 1,
//! tailnet 1.5, ...) before the relay (3). The relay carries the host only
//! while its own routes fail, and the moment one of them turns healthy it
//! is proven and takes over (`path.reopen`), whatever the round trips. If
//! that path drops, the relay carries the host again.
//!
//! Host A is reached directly only through a loopback proxy this file
//! runs, which can add delay or cut every connection. Loopback counts as
//! the LAN in test builds, and a LAN path always takes over; the proxy's
//! port is labelled tailnet (`MOUSSE_NET_TEST_CLASS_MAP`) where the round
//! trip has to decide.
//!
//! A "Send link" pairing that can only go through a relay is reached
//! through it again after a crash at each point after its completion
//! record was saved (pairing-flow design §9, `pairing-relay-completion`):
//! the record holds the relay route, its approval and the sealed tag, and
//! a replay brings back no tag that was retired or expired.

mod common;
#[path = "common/relay.rs"]
mod relay_fixture;
#[path = "common/relay_link.rs"]
mod relay_link;
#[path = "common/tunnel.rs"]
mod tunnel;

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::*;
use relay_fixture::TestRelay as Relay;
use serde_json::{json, Value};

/// Fast re-registration and redials. These tests pin the TCP upgrade
/// from a relayed session; direct QUIC (on by default, and on loopback
/// it would win first) is switched off with its kill switch here and
/// tested in `app_quic`.
const FAST: [(&str, &str); 4] = [
    ("VIA_RELAY_RETRY_FIRST_MS", "100"),
    ("KEEP_RETRY_FIRST_MS", "100"),
    ("KEEP_RETRY_MAX_MS", "500"),
    ("QUIC", "0"),
];

/// A loopback proxy to `127.0.0.1:<port>` that delays each chunk by
/// `delay` in both directions, and can cut every connection.
struct Proxy {
    route: String,
    cut: Arc<AtomicBool>,
    socks: Arc<Mutex<Vec<TcpStream>>>,
    /// Connections made to it, those it cut at once included.
    tries: Arc<AtomicUsize>,
    /// The port it leads to.
    port: Arc<AtomicUsize>,
}

impl Proxy {
    fn to(port: u64, delay: Duration) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let route = format!("tcp://{}", listener.local_addr().unwrap());
        let cut = Arc::new(AtomicBool::new(false));
        let socks = Arc::new(Mutex::new(Vec::new()));
        let tries = Arc::new(AtomicUsize::new(0));
        let port = Arc::new(AtomicUsize::new(port as usize));
        let (gone, kept, count) = (cut.clone(), socks.clone(), tries.clone());
        let to = port.clone();
        std::thread::spawn(move || {
            for inbound in listener.incoming().flatten() {
                count.fetch_add(1, Ordering::SeqCst);
                if gone.load(Ordering::SeqCst) {
                    continue;
                }
                let Ok(outbound) =
                    TcpStream::connect(("127.0.0.1", to.load(Ordering::SeqCst) as u16))
                else {
                    continue;
                };
                let _ = inbound.set_nodelay(true);
                let _ = outbound.set_nodelay(true);
                let mut list = kept.lock().unwrap();
                list.push(inbound.try_clone().unwrap());
                list.push(outbound.try_clone().unwrap());
                drop(list);
                pump(
                    inbound.try_clone().unwrap(),
                    outbound.try_clone().unwrap(),
                    delay,
                );
                pump(outbound, inbound, delay);
            }
        });
        Self {
            route,
            cut,
            socks,
            tries,
            port,
        }
    }

    fn tries(&self) -> usize {
        self.tries.load(Ordering::SeqCst)
    }

    /// Pass connections again.
    fn restore(&self) {
        self.cut.store(false, Ordering::SeqCst);
    }

    /// Close every connection, and every later one at once.
    fn cut(&self) {
        self.cut.store(true, Ordering::SeqCst);
        for s in self.socks.lock().unwrap().drain(..) {
            let _ = s.shutdown(Shutdown::Both);
        }
    }
}

fn pump(mut from: TcpStream, mut to: TcpStream, delay: Duration) {
    std::thread::spawn(move || {
        let mut buf = [0u8; 16 * 1024];
        loop {
            let n = match from.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            if !delay.is_zero() {
                std::thread::sleep(delay);
            }
            if to.write_all(&buf[..n]).is_err() {
                break;
            }
        }
        let _ = to.shutdown(Shutdown::Write);
    });
}

/// Paired A (host, enrolled on a relay) and B (caller, the relay route
/// approved), with B's only working direct route to A through a proxy
/// with `delay`. B has just started again, so its first dial to A is the
/// one under test.
struct Fx {
    _tunnels: Option<tunnel::Tunnels>,
    _relay: Relay,
    _a_end: Endpoint,
    _b_end: Endpoint,
    a: App,
    b: App,
    proxy: Proxy,
    /// Connections the relay had taken before B started again.
    relay_before: usize,
    /// While this file exists, B cannot save its peers.
    peers_save_fails: std::path::PathBuf,
    /// The file that holds B's won QUIC paths back ([`Case::hold_quic`]).
    held: std::path::PathBuf,
    /// A helper of another major version, answering at A's direct route
    /// ([`Case::next_major_direct`]), with its endpoint.
    _next_major: Option<(App, Endpoint)>,
    /// How B was last started, to start it again.
    b_env: Vec<(&'static str, String)>,
    b_files: Vec<(&'static str, std::path::PathBuf)>,
}

impl Fx {
    /// B again, as it was started.
    fn restart_b(&mut self) {
        self.b.kill();
        let env: Vec<(&str, &str)> = self.b_env.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let files: Vec<(&str, &std::path::Path)> = self
            .b_files
            .iter()
            .map(|(k, v)| (*k, v.as_path()))
            .collect();
        self.b = self._b_end.app_raw("peerB", &env, 0, &files);
        self.b.hello();
    }
}

/// `class`: what B counts the proxy's route as, when not the LAN.
fn setup(tag: &str, delay: Duration, class: Option<&'static str>) -> Fx {
    setup_case(
        tag,
        Case {
            delay,
            class,
            ..Case::default()
        },
    )
}

/// How a case differs from the plain one.
#[derive(Default)]
struct Case {
    wss: bool,
    /// Added by the proxy to each chunk, both ways.
    delay: Duration,
    /// What B counts the proxy's route as, when not the LAN.
    class: Option<&'static str>,
    /// A's limits after its restart, on top of `FAST`.
    a_env: Vec<(&'static str, &'static str)>,
    /// B's limits after its restart, on top of `FAST`.
    b_env: Vec<(&'static str, &'static str)>,
    /// While B is down, the relay stops carrying anything: it takes B's
    /// circuits and never answers.
    relay_silent: bool,
    /// While B is down, A removes B's grant.
    remove_grant: bool,
    /// Before B starts again, the proxy stops passing anything: A can only
    /// be reached through the relay.
    direct_cut: bool,
    /// Both helpers can move their wall clocks to renewal.
    manual_clock: bool,
    /// B lists its interfaces from this file (`MOUSSE_HELPER_INTERFACES_FILE`),
    /// so a test can change B's network.
    interfaces: Option<std::path::PathBuf>,
    /// A's direct route in B's records leads to a helper of another major
    /// version (`MOUSSE_NET_TEST_ALPN_MAJOR`): every direct dial fails at
    /// the TLS ALPN.
    next_major_direct: bool,
    /// B stops at this point ([`Fx::held`]).
    hold_at: Option<&'static str>,
    /// B stops here each time it won a direct QUIC path, before it uses it,
    /// while the file [`Fx::held`] exists.
    hold_quic: bool,
}

fn setup_case(tag: &str, case: Case) -> Fx {
    let Case {
        wss,
        delay,
        class,
        a_env,
        b_env,
        relay_silent,
        remove_grant,
        direct_cut,
        manual_clock,
        interfaces,
        next_major_direct,
        hold_at,
        hold_quic,
    } = case;
    let relay = Relay::start();
    let a_end = Endpoint::init(&format!("{tag}a"));
    let b_end = Endpoint::init(&format!("{tag}b"));
    let mut a = a_end.app("hostA", &FAST);
    a.hello();
    let enrolled = a.call("relay.enroll", json!({"link": relay.link()}));
    assert_eq!(enrolled["relay"]["state"], "registered", "{enrolled}");
    let mut b = b_end.app("peerB", &FAST);
    b.hello();
    pair_apps(&mut a, &mut b);
    // These tests move B between every kind of path to A: its grant lets
    // it in on every way.
    set_ways(&mut a, &b.identity.clone(), &ALL_WAYS);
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
    wait_relay_route(&mut b, &a.identity, &relay.destination());
    // A again, on a new port: the route in B's ticket stops answering, and
    // the proxy is B's only way to A directly.
    a.kill();
    let mut env = FAST.to_vec();
    env.extend_from_slice(&a_env);
    let mut hooks = Vec::new();
    if manual_clock {
        hooks.push(("MOUSSE_HELPER_MANUAL_CLOCK", std::path::Path::new("1")));
    }
    a = a_end.app_raw("hostA", &env, 0, &hooks);
    let hello = a.hello();
    let port = hello["port"].as_u64().unwrap();
    wait_until("A registered again", || {
        let list = a.call("relay.list", json!({}));
        list["relays"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["state"] == "registered")
    });
    let proxy = Proxy::to(port, delay);
    let tunnels = wss.then(tunnel::Tunnels::new);
    let tunnel = tunnels.as_ref().map(|tunnels| {
        let pki = tunnel::Pki::new(tag);
        let root = pki.root_file(&b_end.dir);
        let port = hello["ws_port"].as_u64().unwrap() as u16;
        let route = tunnel::route(tunnels.stand_in(&pki, port));
        (root, route)
    });
    let next_major = next_major_direct.then(|| {
        let end = Endpoint::init(&format!("{tag}n"));
        let mut app = end.app_raw(
            "hostN",
            &FAST,
            0,
            &[("MOUSSE_NET_TEST_ALPN_MAJOR", std::path::Path::new("2"))],
        );
        let port = app.hello()["port"].as_u64().unwrap();
        (format!("tcp://127.0.0.1:{port}"), app, end)
    });
    let route = match &next_major {
        Some((route, _, _)) => route,
        None => tunnel.as_ref().map_or(&proxy.route, |(_, route)| route),
    };
    if next_major_direct {
        // Adding this route by hand tries it and is refused: it comes with
        // the device instead.
        b.call(
            "peer.add",
            json!({"identity": a.identity, "name": "hostA", "routes": [route]}),
        );
        for old in routes_in_use(&mut b, &a.identity) {
            let destination = old["destination"].as_str().unwrap();
            if destination.starts_with("tcp://") && destination != route.as_str() {
                b.call(
                    "peer.route.remove",
                    json!({"identity": a.identity, "destination": destination}),
                );
            }
        }
    } else {
        set_routes(&mut b, &a.identity, &[route]);
    }
    b.kill();
    let map = class.map(|class| {
        let port = proxy.route.rsplit(':').next().unwrap();
        format!("{port}={class}")
    });
    if remove_grant {
        also_knows(&mut a, &b_id);
        let list = a.call("grants.list", json!({}));
        let grant = list["grants"]
            .as_array()
            .unwrap()
            .iter()
            .find(|g| g["identity"] == b_id.as_str())
            .map(|g| g["grant"].clone())
            .unwrap();
        let removed = a.call("grant.remove", json!({"grant": grant}));
        assert!(removed.get("error").is_none(), "{removed}");
    }
    if relay_silent {
        relay.cut();
    }
    if direct_cut {
        proxy.cut();
    }
    let mut env = FAST.to_vec();
    if let Some(map) = &map {
        env.push(("TEST_CLASS_MAP", map));
    }
    env.extend_from_slice(&b_env);
    let mut files = hooks;
    if let Some(file) = &interfaces {
        env.push(("IFACE_POLL_MS", "100"));
        files.push(("MOUSSE_HELPER_INTERFACES_FILE", file.as_path()));
    }
    let hold_at = if hold_quic {
        Some("quic-publish")
    } else {
        hold_at
    };
    let held = b_end.dir.join("held");
    let hold = std::path::PathBuf::from(format!(
        "{}={}",
        hold_at.unwrap_or_default(),
        held.display()
    ));
    if hold_at.is_some() {
        files.push(("MOUSSE_HELPER_TEST_HOLD", hold.as_path()));
    }
    if let Some((root, _)) = &tunnel {
        files.push(("MOUSSE_NET_TEST_EXTRA_ROOT", root.as_path()));
    }
    let peers_save_fails = b_end.dir.join("peers-save-fails");
    files.push((
        "MOUSSE_HELPER_TEST_PEERS_SAVE_FAILS",
        peers_save_fails.as_path(),
    ));
    let relay_before = relay.connections();
    b = b_end.app_raw("peerB", &env, 0, &files);
    b.hello();
    let b_env = env.iter().map(|(k, v)| (*k, (*v).to_owned())).collect();
    let b_files = files.iter().map(|(k, v)| (*k, v.to_path_buf())).collect();
    Fx {
        b_env,
        b_files,
        _tunnels: tunnels,
        _relay: relay,
        _a_end: a_end,
        _b_end: b_end,
        a,
        b,
        proxy,
        relay_before,
        peers_save_fails,
        held,
        _next_major: next_major.map(|(_, app, end)| (app, end)),
    }
}

/// Another major version's ALPN at the host's direct route is not the
/// host's answer: it came before step 1, from whatever answered there. The
/// dial goes on to the relay, which carries the host.
#[test]
fn another_majors_alpn_on_a_direct_route_leaves_the_relay() {
    let fx = setup_case(
        "rfnm",
        Case {
            next_major_direct: true,
            ..Case::default()
        },
    );
    let first = nth_up(&fx.b, 0);
    assert_eq!(first["route"]["kind"], "relay", "{first}");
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

/// Send `bytes` from `from` on a new stream on `conn` and read them on `to`.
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

/// Relayed only when its own route fails: a host whose own route answers
/// is reached on it, never through the relay.
#[test]
fn the_relay_carries_a_host_only_while_its_own_routes_fail() {
    let fx = setup("rf1", Duration::ZERO, None);
    let first = nth_up(&fx.b, 0);
    assert_eq!(first["route"]["kind"], "tcp", "{first}");
    let fx = relayed_case("rf1r", Duration::ZERO, None);
    let first = nth_up(&fx.b, 0);
    assert_eq!(first["route"]["kind"], "relay", "{first}");
}

/// The host's own route cut until B is up on the relay.
fn relayed_case(tag: &str, delay: Duration, class: Option<&'static str>) -> Fx {
    setup_case(
        tag,
        Case {
            delay,
            class,
            direct_cut: true,
            ..Case::default()
        },
    )
}

/// The relayed path keeps carrying streams until the app moves them; once
/// it said `peer.active.select`, the relayed path closes with `PATH_REPLACED`
/// and the direct one carries them.
#[test]
fn a_direct_path_that_turns_healthy_takes_over_with_streams_intact() {
    let mut fx = relayed_case("rf2", Duration::ZERO, None);
    let relayed = nth_up(&fx.b, 0);
    assert_eq!(relayed["route"]["kind"], "relay", "{relayed}");
    fx.proxy.restore();
    let relayed = relayed["conn"].as_u64().unwrap();
    let reopen = fx.b.event("path.reopen", |m| m["from"] == relayed);
    let direct = reopen["conn"].as_u64().unwrap();
    let up = fx.b.event("conn.up", |m| m["conn"] == direct);
    assert_eq!(up["route"]["kind"], "tcp", "{up}");
    // Not moved yet: the relayed path still carries a stream.
    carry(&mut fx.b, relayed, &mut fx.a, b"before the move");
    assert!(fx
        .b
        .events("conn.down")
        .iter()
        .all(|m| m["conn"] != relayed));
    fx.b.call(
        "peer.active.select",
        json!({"identity": fx.a.identity, "conn": direct}),
    );
    let down = fx.b.event("conn.down", |m| m["conn"] == relayed);
    assert_eq!(down["reason"], "path_replaced", "{down}");
    carry(&mut fx.b, direct, &mut fx.a, b"after the move");
}

/// A healthy tunnel is what B uses first, with an approved relay and direct
/// QUIC both there to use. B starts moving to direct QUIC at once, so the
/// move is held at its last step, with the QUIC path won: until it is let
/// go, the tunnel is B's only path and carries its streams. Then QUIC takes
/// over from the tunnel, and the relay never carried B.
#[test]
fn a_healthy_wss_tunnel_is_used_before_relay_and_quic() {
    let mut fx = setup_case(
        "rf-wss",
        Case {
            wss: true,
            a_env: vec![("QUIC", "1")],
            b_env: vec![("QUIC", "1")],
            hold_quic: true,
            ..Case::default()
        },
    );
    let up = nth_up(&fx.b, 0);
    assert_eq!(up["route"]["class"], "tunnel", "{up}");
    assert!(up["route"]["address"]
        .as_str()
        .unwrap()
        .starts_with("wss://"));
    let tunnel = up["conn"].as_u64().unwrap();
    wait_until("B won a direct QUIC path", || fx.held.exists());
    assert!(fx.b.events("path.reopen").is_empty());
    carry(&mut fx.b, tunnel, &mut fx.a, b"through the explicit tunnel");
    assert_eq!(outs(&fx.b).len(), 1, "{:?}", outs(&fx.b));

    std::fs::remove_file(&fx.held).unwrap();
    let reopen = fx.b.event("path.reopen", |m| m["from"] == tunnel);
    let quic = reopen["conn"].as_u64().unwrap();
    fx.b.call(
        "peer.active.select",
        json!({"identity": fx.a.identity, "conn": quic}),
    );
    let down = fx.b.event("conn.down", |m| m["conn"] == tunnel);
    assert_eq!(down["reason"], "path_replaced", "{down}");
    carry(&mut fx.b, quic, &mut fx.a, b"over direct QUIC");
    let kinds: Vec<Value> = outs(&fx.b)
        .iter()
        .map(|m| m["route"]["kind"].clone())
        .collect();
    assert_eq!(kinds, [up["route"]["kind"].clone(), json!("quic")]);
}

/// A dial while the tunnel is healthy answers with the tunnel and opens
/// nothing else, with an approved relay there to use. Direct QUIC is off: a
/// dial made during a move to it waits for the move and gets the new path.
#[test]
fn a_dial_on_a_healthy_wss_tunnel_keeps_it() {
    let mut fx = setup_case(
        "rf-wssd",
        Case {
            wss: true,
            ..Case::default()
        },
    );
    let up = nth_up(&fx.b, 0);
    assert_eq!(up["route"]["class"], "tunnel", "{up}");
    let dialled = fx.b.call("dial", json!({"identity": fx.a.identity}));
    assert_eq!(dialled["conn"], up["conn"], "{dialled}");
    assert_eq!(dialled["already"], true);
    assert!(fx.b.events("path.reopen").is_empty());
    assert_eq!(outs(&fx.b).len(), 1, "{:?}", outs(&fx.b));
}

/// Tunnel only: the relay route the owner removed is never used again, not
/// after a restart that reads the host's manifest again; direct
/// QUIC, which nobody added, is never tried. The tunnel carries the host
/// whenever it answers.
#[test]
fn a_removed_relay_stays_removed_and_a_tunnel_link_never_tries_relay_or_quic() {
    let mut fx = setup_case(
        "rf-rm",
        Case {
            wss: true,
            a_env: vec![("QUIC", "1")],
            b_env: vec![("QUIC", "1")],
            ..Case::default()
        },
    );
    let a_id = fx.a.identity.clone();
    let up = nth_up(&fx.b, 0);
    assert_eq!(up["route"]["class"], "tunnel", "{up}");
    let removed = fx.b.call(
        "peer.route.remove",
        json!({"identity": a_id, "destination": fx._relay.destination()}),
    );
    assert!(removed.get("error").is_none(), "{removed}");
    // With the relay removed, adding direct QUIC is refused: it needs one.
    let quic = ask_route(&mut fx.b, &a_id, json!("quic"), true);
    assert_eq!(quic["error"], "needs_relay", "{quic}");
    let removed = |b: &mut App| {
        peer_of(b, &a_id)["routes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["status"] == "removed")
    };
    assert!(removed(&mut fx.b));
    // A restart of B, which reads the host's stored manifest again: the
    // tunnel again, never the relay.
    fx.restart_b();
    assert!(removed(&mut fx.b));
    let up = nth_up(&fx.b, 0);
    assert_eq!(up["route"]["class"], "tunnel", "{up}");
    std::thread::sleep(Duration::from_millis(1_500));
    let relayed: Vec<Value> = outs(&fx.b)
        .into_iter()
        .filter(|m| m["route"]["kind"] == "relay" || m["route"]["kind"] == "quic")
        .collect();
    assert!(relayed.is_empty(), "{relayed:?}");
    let log = std::fs::read_to_string(fx.b.dir.join("helper.log")).unwrap_or_default();
    assert!(!log.contains("direct QUIC attempt to"), "QUIC was tried");
}

#[test]
fn relay_list_keeps_distinct_verified_keys_with_the_same_endpoint() {
    use common::plus_standin::PlusStandIn;
    use mousse_net_core::{identity::SoftwareKey, relay::RelayId};
    use mousse_net_io::store::hex;

    let plus = PlusStandIn::start();
    let a = SoftwareKey::from_secret_bytes(&[1; 32])
        .unwrap()
        .public_key();
    let b = SoftwareKey::from_secret_bytes(&[2; 32])
        .unwrap()
        .public_key();
    let keys = [a, b];
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = listener.local_addr().unwrap().to_string();
    plus.set_relays(
        keys.iter()
            .map(|key| (*key.as_bytes(), "test".into(), vec![endpoint.clone()], 0))
            .collect(),
    );
    let end = Endpoint::init("relay-list-key");
    let url = plus.url();
    let mut host = end.app("relay-list-key", &[("PLUS_URL", &url)]);
    host.hello();
    let started = host.call("plus.link.start", json!({}));
    plus.approve(
        started["browser_url"]
            .as_str()
            .or(started["user_code"].as_str())
            .unwrap(),
    )
    .unwrap();
    host.event("plus.link", |m| m["state"] == "approved");
    wait_until("both identities are listed", || {
        let list = host.call("relay.list", json!({}));
        let rows = list["managed_relays"].as_array().unwrap();
        if rows.len() != 2 {
            return false;
        }
        for key in &keys {
            let row = rows
                .iter()
                .find(|row| row["id"] == hex(&RelayId::of(key).0))
                .unwrap();
            assert_eq!(row["relay_key"], hex(key.as_bytes()));
            assert_eq!(row["relay_kind"], "mousse");
            // No address of a Mousse relay leaves the helper.
            assert_eq!(
                row["destination"],
                format!("mousse-relay:{}", hex(&RelayId::of(key).0))
            );
            assert!(row.get("endpoints").is_none(), "{row}");
            assert!(!row.to_string().contains(&endpoint), "{row}");
        }
        assert_eq!(list["relays"], json!([]));
        true
    });
}

/// A cheaper path takes over even when its round trip is slower than the
/// relay's: cost decides, not a race of round trips.
#[test]
fn a_slower_cheaper_path_still_takes_over() {
    let mut fx = relayed_case("rf3", Duration::from_millis(100), Some("tailnet"));
    let relayed = nth_up(&fx.b, 0);
    assert_eq!(relayed["route"]["kind"], "relay", "{relayed}");
    let inbound = fx.a.event("conn.up", |event| {
        event["dir"] == "in" && event["route"]["kind"] == "relay"
    });
    assert_eq!(inbound["route"]["relay_kind"], "own", "{inbound}");
    assert_eq!(inbound["route"]["relay"], relayed["route"]["relay"]);
    let list = fx.a.call("relay.list", json!({}));
    assert!(
        list["relays"].as_array().unwrap().iter().any(|relay| {
            relay["id"] == relayed["route"]["relay"]
                && relay["relay_kind"] == "own"
                && relay["relay_key"].as_str().is_some()
        }),
        "{list}"
    );
    let relayed = relayed["conn"].as_u64().unwrap();
    // And can ask for the relayed path's round trip.
    let rtt = fx.b.call("conn.rtt", json!({"conn": relayed}));
    assert!(rtt["ms"].is_u64(), "{rtt}");
    let gone = fx.b.request("conn.rtt", json!({"conn": 9_999}));
    assert_eq!(gone["error"], "no_conn", "{gone}");
    let odd =
        fx.b.request("conn.rtt", json!({"conn": relayed, "bogus": true}));
    assert_eq!(odd["error"], "bad_request", "{odd}");
    fx.proxy.restore();
    let reopen = fx.b.event("path.reopen", |m| m["from"] == relayed);
    let up = fx.b.event("conn.up", |m| m["conn"] == reopen["conn"]);
    assert_eq!(up["route"]["class"], "tailnet", "{up}");
}

/// A host whose own routes do not answer stays on the relay, and each try
/// tells the app why (`path.direct`), and says so in the log. Fails if the
/// relay's upgrade drops the error unreported.
#[test]
fn a_direct_route_that_fails_is_reported_and_the_relay_kept() {
    let mut fx = setup_case(
        "rf6",
        Case {
            direct_cut: true,
            ..Case::default()
        },
    );
    let relayed = nth_up(&fx.b, 0);
    assert_eq!(relayed["route"]["kind"], "relay", "{relayed}");
    let relayed = relayed["conn"].as_u64().unwrap();
    let why = fx.b.event("path.direct", |m| m["conn"] == relayed);
    assert_eq!(why["kind"], "direct", "{why}");
    assert_eq!(why["identity"], fx.a.identity.as_str(), "{why}");
    assert!(
        why["why"]
            .as_str()
            .is_some_and(|w| !w.is_empty() && w != "slower"),
        "{why}"
    );
    assert!(
        why["reason"].as_str().is_some_and(|r| !r.is_empty()),
        "{why}"
    );
    assert!(why.get("direct_ms").is_none(), "{why}");
    // Nothing came up: the miss is about the search as a whole, so it names
    // no route the app could pin it on.
    assert!(why.get("route").is_none(), "{why}");
    let log = fx.b.dir.join("helper.log");
    wait_until("B logged why it stays on the relay", || {
        std::fs::read_to_string(&log).is_ok_and(|t| t.contains("no direct path to"))
    });
    assert!(fx.b.events("path.reopen").is_empty());
    carry(&mut fx.b, relayed, &mut fx.a, b"still relayed");
    // A's log names the route each inbound connection came over.
    wait_until("A logged the relayed inbound's route", || {
        fx._a_end.log().contains("(in) over relay relay")
    });
}

/// A network change tells the app that what direct tries found before no
/// longer holds (`net.changed`); the relay keeps carrying the session.
#[test]
fn a_network_change_tells_the_app_and_keeps_the_relay() {
    let dir = std::env::temp_dir().join(format!("mnet-rf7-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("interfaces.txt");
    std::fs::write(&file, "wlan0 192.168.1.20 up\n").unwrap();
    let mut fx = setup_case(
        "rf7",
        Case {
            direct_cut: true,
            interfaces: Some(file.clone()),
            ..Case::default()
        },
    );
    let relayed = nth_up(&fx.b, 0);
    assert_eq!(relayed["route"]["kind"], "relay", "{relayed}");
    let relayed = relayed["conn"].as_u64().unwrap();
    fx.b.event("path.direct", |m| m["conn"] == relayed);
    assert!(fx.b.events("net.changed").is_empty());
    std::fs::write(&file, "wlan0 10.0.0.7 up\n").unwrap();
    fx.b.event("net.changed", |_| true);
    carry(&mut fx.b, relayed, &mut fx.a, b"still relayed");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The LAN wins over a relay whatever the round trips.
#[test]
fn a_slower_lan_path_still_takes_over() {
    let mut fx = relayed_case("rf5", Duration::from_millis(100), None);
    let relayed = nth_up(&fx.b, 0);
    assert_eq!(relayed["route"]["kind"], "relay", "{relayed}");
    fx.proxy.restore();
    let relayed = relayed["conn"].as_u64().unwrap();
    let reopen = fx.b.event("path.reopen", |m| m["from"] == relayed);
    let direct = reopen["conn"].as_u64().unwrap();
    let up = fx.b.event("conn.up", |m| m["conn"] == direct);
    assert_eq!(up["route"]["class"], "lan", "{up}");
    fx.b.call(
        "peer.active.select",
        json!({"identity": fx.a.identity, "conn": direct}),
    );
    let down = fx.b.event("conn.down", |m| m["conn"] == relayed);
    assert_eq!(down["reason"], "path_replaced", "{down}");
    carry(&mut fx.b, direct, &mut fx.a, b"on the LAN");
}

#[test]
fn the_relay_carries_the_host_again_when_the_direct_path_drops() {
    let mut fx = relayed_case("rf4", Duration::ZERO, None);
    let relayed = nth_up(&fx.b, 0)["conn"].as_u64().unwrap();
    fx.proxy.restore();
    let reopen = fx.b.event("path.reopen", |m| m["from"] == relayed);
    let direct = reopen["conn"].as_u64().unwrap();
    fx.b.call(
        "peer.active.select",
        json!({"identity": fx.a.identity, "conn": direct}),
    );
    fx.b.event("conn.down", |m| m["conn"] == relayed);
    fx.proxy.cut();
    fx.b.event("conn.down", |m| m["conn"] == direct);
    let again = nth_up(&fx.b, 2);
    assert_eq!(again["route"]["kind"], "relay", "{again}");
    carry(
        &mut fx.b,
        again["conn"].as_u64().unwrap(),
        &mut fx.a,
        b"relayed again",
    );
}

// ---------------------------------------------------------------------------
// A silent relay

/// B's relay dial limit, far past the test's wait: through the relay
/// alone, a silent relay would hold B's first dial that long.
const RELAY_STALLS: (&str, &str) = ("VIA_RELAY_DIAL_MS", "60000");

/// The outbound `conn.up`s on `app` so far.
fn outs(app: &App) -> Vec<Value> {
    app.events("conn.up")
        .into_iter()
        .filter(|m| m["dir"] == "out")
        .collect()
}

/// The relay takes B's circuit and never answers: B's working direct
/// route, cheaper, is dialled first and is the path that comes up, without
/// waiting out the relay's dial limit. It is the only one.
#[test]
fn a_silent_relay_does_not_hold_back_a_working_direct_route() {
    let mut fx = setup_case(
        "rf6",
        Case {
            relay_silent: true,
            b_env: vec![RELAY_STALLS],
            ..Case::default()
        },
    );
    let first = nth_up(&fx.b, 0);
    assert_eq!(first["route"]["kind"], "tcp", "{first}");
    let direct = first["conn"].as_u64().unwrap();
    carry(&mut fx.b, direct, &mut fx.a, b"past a silent relay");
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(outs(&fx.b).len(), 1, "{:?}", outs(&fx.b));
    assert!(fx.b.events("conn.down").is_empty());
}

/// The LAN is away when B dials, and B is trying it again while the relay
/// holds its circuit without an answer.
fn away_behind_a_silent_relay(tag: &str, b_env: &[(&'static str, &'static str)]) -> Fx {
    away_and_held_at(tag, b_env, None)
}

/// [`away_behind_a_silent_relay`], with B stopping at `hold_at`.
fn away_and_held_at(
    tag: &str,
    b_env: &[(&'static str, &'static str)],
    hold_at: Option<&'static str>,
) -> Fx {
    let mut env = vec![RELAY_STALLS];
    env.extend_from_slice(b_env);
    let fx = setup_case(
        tag,
        Case {
            relay_silent: true,
            direct_cut: true,
            b_env: env,
            hold_at,
            ..Case::default()
        },
    );
    wait_until("B's relay try", || {
        fx._relay.connections() > fx.relay_before
    });
    let before = fx.proxy.tries();
    wait_until("B trying the LAN again", || fx.proxy.tries() > before + 1);
    assert!(outs(&fx.b).is_empty(), "{:?}", outs(&fx.b));
    assert!(
        fx.b.events("dial.failed").is_empty(),
        "the relay try is still out"
    );
    fx
}

/// B's records also hold an address of A's that is gone, which takes a
/// whole dial limit to fail: short, so B tries the LAN about twice a second.
const QUICK_TRIES: (&str, &str) = ("DIAL_TIMEOUT_MS", "300");

/// With [`QUICK_TRIES`], B dials the LAN no more: a try already out may
/// still end.
fn no_more_lan_tries(fx: &Fx, why: &str) {
    std::thread::sleep(Duration::from_millis(500));
    let settled = fx.proxy.tries();
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(fx.proxy.tries(), settled, "the LAN was dialled {why}");
}

/// The owner removes the LAN route while B tries it again: it is not
/// dialled any more, also when saving the removal failed late.
#[test]
fn a_removed_lan_route_is_not_tried_again_behind_a_silent_relay() {
    let mut fx = away_behind_a_silent_relay("rf9", &[QUICK_TRIES]);
    std::fs::write(&fx.peers_save_fails, b"late").unwrap();
    let removed = fx.b.request(
        "peer.route.remove",
        json!({"identity": fx.a.identity, "destination": fx.proxy.route}),
    );
    assert_eq!(removed["error"], "store_failed", "{removed}");
    no_more_lan_tries(&fx, "after its removal");
}

/// A removal whose save failed before anything was written changed nothing:
/// the dial under way goes on, and takes the LAN once it is back, long
/// before the relay's limit.
#[test]
fn a_change_that_was_not_saved_leaves_the_dial_under_way() {
    let mut fx = away_behind_a_silent_relay("rf18", &[QUICK_TRIES]);
    std::fs::write(&fx.peers_save_fails, b"fail").unwrap();
    let a_id = fx.a.identity.clone();
    for (op, fields) in [
        (
            "peer.set_ways",
            json!({"identity": a_id, "ways": ["relay"]}),
        ),
        (
            "peer.route.remove",
            json!({"identity": a_id, "destination": fx.proxy.route}),
        ),
    ] {
        let reply = fx.b.request(op, fields);
        assert_eq!(reply["error"], "store_failed", "{op}: {reply}");
    }
    std::fs::remove_file(&fx.peers_save_fails).unwrap();
    fx.proxy.restore();
    let start = Instant::now();
    let up = nth_up(&fx.b, 0);
    assert_eq!(up["route"]["address"], fx.proxy.route.as_str(), "{up}");
    assert!(start.elapsed() < Duration::from_secs(10), "it was cut off");
}

/// Addresses are tried one at a time, and one of them is removed while it
/// waits for its turn behind another: it is not called any more.
#[test]
fn a_route_removed_while_it_waits_its_turn_is_not_called() {
    let mut fx = setup_case(
        "rf19",
        Case {
            b_env: vec![
                RELAY_STALLS,
                ("DIAL_PARALLEL", "1"),
                ("DIAL_TIMEOUT_MS", "1500"),
            ],
            ..Case::default()
        },
    );
    let a_id = fx.a.identity.clone();
    // Two addresses that take a call and never answer it.
    let dumb = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = u64::from(dumb.local_addr().unwrap().port());
    let silent = [
        Proxy::to(port, Duration::ZERO),
        Proxy::to(port, Duration::ZERO),
    ];
    fx.b.call(
        "peer.add",
        json!({"identity": a_id, "name": "hostA",
               "routes": [silent[0].route, silent[1].route]}),
    );
    fx.b.kill();
    fx._relay.cut();
    fx.proxy.cut();
    let circuits = fx._relay.connections();
    fx.restart_b();
    // The relay holds its circuit; the LAN is tried again beside it.
    wait_until("the relay's try", || fx._relay.connections() > circuits);
    let before = [silent[0].tries(), silent[1].tries()];
    wait_until("the LAN's second try", || {
        silent.iter().zip(before).all(|(s, n)| s.tries() > n)
    });
    // The moment one is called, the other is still waiting.
    let now = [silent[0].tries(), silent[1].tries()];
    let first = loop {
        if let Some(n) = (0..2).find(|n| silent[*n].tries() > now[*n]) {
            break n;
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    let other = &silent[1 - first];
    let calls = other.tries();
    fx.b.call(
        "peer.route.remove",
        json!({"identity": a_id, "destination": other.route}),
    );
    std::thread::sleep(Duration::from_secs(4));
    assert_eq!(other.tries(), calls, "a removed address was called");
}

/// The relay a device names and direct QUIC are on its list without being
/// stored: they can be removed however many addresses were removed before.
#[test]
fn what_the_list_shows_can_always_be_removed() {
    let mut fx = setup("rf20", Duration::ZERO, None);
    let a_id = fx.a.identity.clone();
    let remove = |fx: &mut Fx, destination: &str| {
        fx.b.request(
            "peer.route.remove",
            json!({"identity": a_id, "destination": destination}),
        )
    };
    let listed = peer_of(&mut fx.b, &a_id)["routes"].clone();
    let file = std::fs::read_to_string(fx._b_end.dir.join("peers.json")).unwrap();
    let named: Vec<String> = listed
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["destination"].as_str().unwrap().to_owned())
        .filter(|d| !file.contains(d.as_str()))
        .collect();
    assert!(!named.is_empty(), "{listed}");
    let mut n = 0;
    let full = loop {
        let reply = remove(&mut fx, &format!("tcp://10.9.0.{n}:9"));
        if reply["error"] == "too_many_removed" {
            break true;
        }
        assert_eq!(reply["removed"], true, "{reply}");
        n += 1;
    };
    assert!(full && n > 100, "{n}");
    for destination in named {
        let reply = remove(&mut fx, &destination);
        assert_eq!(reply["removed"], true, "{destination}: {reply}");
    }
}

/// The same once the removal is saved.
#[test]
fn a_lan_route_removed_for_good_is_not_tried_again_behind_a_silent_relay() {
    let mut fx = away_behind_a_silent_relay("rf12", &[QUICK_TRIES]);
    fx.b.call(
        "peer.route.remove",
        json!({"identity": fx.a.identity, "destination": fx.proxy.route}),
    );
    no_more_lan_tries(&fx, "after its removal");
}

/// The address answers again while B tries it, and it is another device's
/// now: B says so, and does not call it again.
#[test]
fn a_lan_that_returns_as_another_device_is_not_tried_again() {
    let mut fx = away_behind_a_silent_relay("rf15", &[QUICK_TRIES]);
    let other_end = Endpoint::init("rf15x");
    let mut other = other_end.app("hostX", &FAST);
    let port = other.hello()["port"].as_u64().unwrap();
    fx.proxy.port.store(port as usize, Ordering::SeqCst);
    fx.proxy.restore();
    let (a_id, route) = (fx.a.identity.clone(), fx.proxy.route.clone());
    wait_until("B says another device answers there", || {
        routes_in_use(&mut fx.b, &a_id).iter().any(|r| {
            r["destination"] == route.as_str() && r["last_error"]["code"] == "pin_mismatch"
        })
    });
    no_more_lan_tries(&fx, "though another device answers there");
    assert!(outs(&fx.b).is_empty(), "{:?}", outs(&fx.b));
}

/// The owner turns the LAN off for A while B tries it again: it is not
/// dialled any more, and not used when it is back.
#[test]
fn a_lan_turned_off_is_not_tried_again_behind_a_silent_relay() {
    let mut fx = away_behind_a_silent_relay("rf13", &[QUICK_TRIES]);
    set_ways(&mut fx.b, &fx.a.identity.clone(), &["relay"]);
    no_more_lan_tries(&fx, "after it was turned off");
    fx.proxy.restore();
    no_more_lan_tries(&fx, "after it was turned off and came back");
    assert!(outs(&fx.b).is_empty(), "{:?}", outs(&fx.b));
}

/// The owner removes the device A while B tries its LAN again: it is not
/// dialled any more.
#[test]
fn a_removed_devices_lan_is_not_tried_again_behind_a_silent_relay() {
    let mut fx = away_behind_a_silent_relay("rf14", &[QUICK_TRIES]);
    fx.b.call("peer.unpair", json!({"identity": fx.a.identity}));
    no_more_lan_tries(&fx, "after its device was removed");
    fx.proxy.restore();
    no_more_lan_tries(&fx, "after its device was removed and it came back");
    assert!(outs(&fx.b).is_empty(), "{:?}", outs(&fx.b));
}

/// A removal of the route, or of its way, holds for the tries of the LAN
/// from the moment it is saved, before the dials under way are told.
#[test]
fn the_lan_is_not_tried_again_from_the_moment_a_change_is_saved() {
    for (tag, point) in [("rf16r", "route-removed"), ("rf16w", "ways-saved")] {
        let mut fx = away_and_held_at(tag, &[QUICK_TRIES], Some(point));
        let a_id = fx.a.identity.clone();
        let change = if point == "route-removed" {
            let fields = json!({"identity": a_id, "destination": fx.proxy.route});
            fx.b.start("peer.route.remove", fields)
        } else {
            let fields = json!({"identity": a_id, "ways": ["relay"]});
            fx.b.start("peer.set_ways", fields)
        };
        wait_until("the change is saved", || fx.held.exists());
        no_more_lan_tries(&fx, "after the change was saved");
        std::fs::remove_file(&fx.held).unwrap();
        let reply = fx.b.reply(change);
        assert!(reply.get("error").is_none(), "{reply}");
    }
}

/// The owner replaces A's address while a dial that read the old one is on
/// its first way, the preferred relay: that dial may try the old address
/// once, and does not go on trying it.
#[test]
fn an_address_replaced_during_a_dial_is_not_tried_again_and_again() {
    let mut fx = setup_case(
        "rf11",
        Case {
            b_env: vec![("VIA_RELAY_DIAL_MS", "3000"), QUICK_TRIES],
            ..Case::default()
        },
    );
    let a_id = fx.a.identity.clone();
    // A route is chosen only once it answered: the relay goes silent, and
    // the LAN away, after that.
    fx.b.call(
        "peer.route.choose",
        json!({"identity": a_id, "destination": fx._relay.destination()}),
    );
    fx.b.kill();
    fx._relay.cut();
    fx.proxy.cut();
    // The first dial starts with the preferred relay.
    let circuits = fx._relay.connections();
    fx.restart_b();
    wait_until("the preferred relay's try", || {
        fx._relay.connections() > circuits
    });
    let old = fx.proxy.tries();
    let failed = fx.b.events("dial.failed").len();
    let elsewhere = Proxy::to(1, Duration::ZERO);
    elsewhere.cut();
    set_routes(&mut fx.b, &a_id, &[&elsewhere.route]);
    wait_until("that dial to end", || {
        fx.b.events("dial.failed").len() > failed
    });
    let again = fx.proxy.tries() - old;
    assert!(again <= 1, "the replaced address was dialled {again} times");
    wait_until("the new address dialled", || elsewhere.tries() > 0);
}

/// A removal that cannot be saved pauses networking: B dials nothing while
/// it lasts.
#[test]
fn a_pause_stops_the_lan_tries_behind_a_silent_relay() {
    let mut fx = away_behind_a_silent_relay("rf10", &[QUICK_TRIES]);
    // Another device's grant: A's own would also change A's routes.
    let c_end = Endpoint::init("rf10c");
    let mut c = c_end.app("peerC", &FAST);
    c.hello();
    pair_apps(&mut fx.b, &mut c);
    let grant = fx.b.call("grants.list", json!({}))["grants"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["identity"] == c.identity.as_str())
        .unwrap()["grant"]
        .clone();
    let table = fx._b_end.dir.join("grants.json");
    std::fs::remove_file(&table).unwrap();
    std::fs::create_dir_all(table.join("in-the-way")).unwrap();
    let removed = fx.b.call("grant.remove", json!({"grant": grant}));
    assert_eq!(removed["paused"], true, "{removed}");
    no_more_lan_tries(&fx, "while networking was paused");
}

/// The LAN is away when B dials and the relay takes B's circuit without
/// ever answering: once the LAN is back B is on it within seconds, without
/// waiting out the relay's dial limit.
#[test]
fn a_silent_relay_does_not_hold_back_a_lan_that_returns() {
    let mut fx = away_behind_a_silent_relay("rf8", &[]);
    fx.proxy.restore();
    let back = Instant::now();
    let first = nth_up(&fx.b, 0);
    assert_eq!(first["route"]["class"], "lan", "{first}");
    assert!(
        back.elapsed() < Duration::from_secs(5),
        "on the LAN after {:?}",
        back.elapsed()
    );
    let direct = first["conn"].as_u64().unwrap();
    carry(&mut fx.b, direct, &mut fx.a, b"back on the LAN");
}

/// The host itself refuses B on the direct route while the relay is
/// silent: that refusal is B's answer, without waiting for the relay,
/// and B does not dial A again until something changes.
#[test]
fn the_hosts_refusal_on_the_direct_route_ends_the_dial_past_a_silent_relay() {
    let fx = setup_case(
        "rf7",
        Case {
            relay_silent: true,
            remove_grant: true,
            a_env: vec![("JOIN_PROOF_WAIT_MS", "1000")],
            b_env: vec![RELAY_STALLS],
            ..Case::default()
        },
    );
    let a_id = fx.a.identity.clone();
    let failed =
        fx.b.event("dial.failed", |m| m["identity"] == a_id.as_str());
    assert_eq!(failed["why"], "not_authorized", "{failed}");
    assert!(failed["retry_ms"].is_null(), "parked: {failed}");
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(
        fx.b.events("dial.failed").len(),
        1,
        "parked after the refusal"
    );
    assert!(outs(&fx.b).is_empty(), "{:?}", outs(&fx.b));
}

// ---------------------------------------------------------------------------
// Relay-only link completion recovery

/// The path of A's completion record for `link`.
fn record_path(a_end: &Endpoint, link: &relay_link::Link) -> std::path::PathBuf {
    a_end
        .dir
        .join("joins")
        .join(format!("{}.done", link.hash()))
}

/// A relay-only link join stopped at `point`, after its completion record
/// was saved: after a restart, `join.status` reports it done, A reaches B
/// again through the relay, and B lists A's caller key.
fn a_relay_link_join_stopped_at_comes_back_over_the_relay(tag: &str, point: &str) {
    let mut host = relay_link::RelayHost::start(tag);
    let a_end = Endpoint::init(&format!("{tag}-a"));
    let link = host.join_crashing(&a_end, point);
    let mut a = host.joiner(&a_end, &[], &[]);
    let b_id = host.b.identity.clone();
    let s = relay_link::status(&mut a, &link);
    assert_eq!(s["done"]["identity"], b_id.as_str(), "{s}");
    let up = relay_link::dial_up(&mut a, &b_id);
    assert_eq!(
        up["route"]["kind"], "relay",
        "A came back another way: {up}"
    );
    let a_id = a.identity.clone();
    wait_until("B lists A's caller key", || {
        host.relay_status(&a_id) == "listed"
    });
}

#[test]
fn a_crash_right_after_the_relay_link_record_still_comes_back_over_the_relay() {
    a_relay_link_join_stopped_at_comes_back_over_the_relay("rlc-saved", "link-done-saved");
}

#[test]
fn a_crash_after_the_relay_link_row_still_comes_back_over_the_relay() {
    a_relay_link_join_stopped_at_comes_back_over_the_relay("rlc-row", "link-row-saved");
}

#[test]
fn a_crash_after_the_relay_link_route_still_comes_back_over_the_relay() {
    a_relay_link_join_stopped_at_comes_back_over_the_relay("rlc-route", "link-relay-routes-saved");
}

/// The record keeps the tag sealed for this endpoint: neither the tag nor
/// the ticket's secret or link is in it in the clear, nor in A's log.
#[test]
fn a_relay_link_record_holds_the_tag_only_sealed() {
    let mut host = relay_link::RelayHost::start("rlc-sealed");
    let a_end = Endpoint::init("rlc-sealed-a");
    let link = host.join_crashing(&a_end, "link-done-saved");
    let text = std::fs::read_to_string(record_path(&a_end, &link)).unwrap();
    let record: Value = serde_json::from_str(&text).unwrap();
    assert!(
        record["relay"]["join_tag"].is_string(),
        "no tag kept: {record}"
    );
    let tag = mousse_net_io::store::hex(&link.tag());
    let secret = mousse_net_io::store::hex(link.ticket.secret.expose());
    let fragment = link.uri.rsplit('#').next().unwrap().to_owned();
    for (what, clear) in [
        ("tag", &tag),
        ("ticket secret", &secret),
        ("link", &fragment),
    ] {
        assert!(
            !text.to_lowercase().contains(&clear.to_lowercase()),
            "the record holds the {what} in the clear: {text}"
        );
    }
    let mut a = host.joiner(&a_end, &[], &[]);
    relay_link::status(&mut a, &link);
    assert!(!a_end.log().contains(&tag), "the tag is in A's log");
}

/// A record the app never acknowledged, replayed once the host answered
/// `mousse-keys`, does not bring the retired tag back.
#[test]
fn a_replay_after_the_hosts_keys_arrived_brings_back_no_tag() {
    let mut host = relay_link::RelayHost::start("rlc-keys");
    let a_end = Endpoint::init("rlc-keys-a");
    let mut a = host.joiner(&a_end, &[], &[]);
    let link = host.link();
    let id = host.join(&mut a, &link);
    let reply = a.reply(id);
    assert!(reply.get("error").is_none(), "{reply}");
    let up = a.event("conn.up", |m| m["conn"] == reply["conn"]);
    assert_eq!(up["route"]["kind"], "relay", "{up}");
    let b_id = host.b.identity.clone();
    a.event("peer.keys", |m| m["identity"] == b_id.as_str());
    let entry = relay_link::relay_peer(&a.dir, &b_id);
    assert!(entry["pair_secret"].is_string(), "{entry}");
    assert!(entry["join_tag"].is_null(), "{entry}");
    let s = relay_link::status(&mut a, &link);
    assert_eq!(s["done"]["identity"], b_id.as_str(), "{s}");
    let entry = relay_link::relay_peer(&a.dir, &b_id);
    assert!(
        entry["join_tag"].is_null(),
        "a replay brought back a retired tag: {entry}"
    );
}

/// Past the time the host keeps its recovery entry, a replay still stores
/// the route, but not the tag.
#[test]
fn a_replay_after_the_tag_expired_keeps_the_route_and_not_the_tag() {
    let rejoin = [("VIA_RELAY_REJOIN_SECS", "600")];
    let mut host = relay_link::RelayHost::start("rlc-expired");
    let a_end = Endpoint::init("rlc-expired-a");
    let link = host.join_crashing_with(&a_end, "link-done-saved", &rejoin);
    // The helper starts again only after the tag's time.
    let path = record_path(&a_end, &link);
    let mut record: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert!(record["relay"]["join_tag"].is_string(), "{record}");
    record["relay"]["tag_expires_at"] = json!(1);
    std::fs::write(&path, serde_json::to_vec_pretty(&record).unwrap()).unwrap();
    let mut a = host.joiner(&a_end, &rejoin, &[]);
    let b_id = host.b.identity.clone();
    let s = relay_link::status(&mut a, &link);
    assert_eq!(s["done"]["identity"], b_id.as_str(), "{s}");
    let entry = relay_link::relay_peer(&a.dir, &b_id);
    let hint = link
        .ticket
        .routes
        .iter()
        .find(|r| r.starts_with("relay://"))
        .unwrap()
        .clone();
    assert_eq!(entry["ticket_routes"], json!([hint]), "{entry}");
    wait_relay_route(&mut a, &b_id, &host.destination());
    assert!(
        entry["join_tag"].is_null(),
        "an expired tag came back: {entry}"
    );
}

/// A record without a relay part still replays: the host is stored and
/// reported done, and no tag is made up.
#[test]
fn a_relay_link_record_without_a_relay_part_still_replays() {
    let mut host = relay_link::RelayHost::start("rlc-old");
    let a_end = Endpoint::init("rlc-old-a");
    let link = host.join_crashing(&a_end, "link-done-saved");
    let path = record_path(&a_end, &link);
    let mut record: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert!(record["relay"].is_object(), "{record}");
    record.as_object_mut().unwrap().remove("relay");
    std::fs::write(&path, serde_json::to_vec_pretty(&record).unwrap()).unwrap();
    let mut a = host.joiner(&a_end, &[], &[]);
    let b_id = host.b.identity.clone();
    let s = relay_link::status(&mut a, &link);
    assert_eq!(s["done"]["identity"], b_id.as_str(), "{s}");
    assert_eq!(peer_of(&mut a, &b_id)["name"], "hostB");
    assert!(relay_link::relay_peer(&a.dir, &b_id)["join_tag"].is_null());
}

/// QUIC with a tunnel and a relay (the owner's Plus setup, here with QUIC
/// added): on the tunnel, a relay leg is opened only to set up the punch and
/// closed after it. The host moves to QUIC, and no path is ever published on
/// the relay, so no data rides it.
#[test]
fn on_a_tunnel_quic_is_set_up_through_a_relay_leg_that_carries_nothing() {
    let mut fx = setup_case(
        "rf-tq",
        Case {
            wss: true,
            a_env: vec![("QUIC", "1")],
            b_env: vec![("QUIC", "1")],
            ..Case::default()
        },
    );
    let a_id = fx.a.identity.clone();
    let up = nth_up(&fx.b, 0);
    assert_eq!(up["route"]["class"], "tunnel", "{up}");
    let tunnel = up["route"]["address"].as_str().unwrap().to_owned();
    set_routes(&mut fx.b, &a_id, &[&tunnel, "quic"]);
    let reopen = fx.b.event("path.reopen", |m| m["from"] == up["conn"]);
    let quic = fx.b.event("conn.up", |m| m["conn"] == reopen["conn"]);
    assert_eq!(quic["route"]["kind"], "quic", "{quic}");
    let relayed: Vec<Value> = outs(&fx.b)
        .into_iter()
        .filter(|m| m["route"]["kind"] == "relay")
        .collect();
    assert!(
        relayed.is_empty(),
        "a relayed path was published: {relayed:?}"
    );
}

/// Removing the route a live path runs on moves the host to another route
/// (`path.reopen`) instead of leaving it on the removed one.
#[test]
fn removing_the_route_in_use_moves_the_live_path_off_it() {
    let mut fx = setup("rf-mv", Duration::ZERO, None);
    let a_id = fx.a.identity.clone();
    let up = nth_up(&fx.b, 0);
    assert_eq!(up["route"]["kind"], "tcp", "{up}");
    let removed = fx.b.call(
        "peer.route.remove",
        json!({"identity": a_id, "destination": fx.proxy.route}),
    );
    assert!(removed.get("error").is_none(), "{removed}");
    let reopen = fx.b.event("path.reopen", |m| m["from"] == up["conn"]);
    let next = fx.b.event("conn.up", |m| m["conn"] == reopen["conn"]);
    assert_eq!(next["route"]["kind"], "relay", "{next}");
}

/// A removed relay is in use again once it is added again.
#[test]
fn adding_a_removed_relay_again_brings_it_back() {
    let mut fx = setup("rf-ra", Duration::ZERO, None);
    let a_id = fx.a.identity.clone();
    let destination = fx._relay.destination();
    fx.b.call(
        "peer.route.remove",
        json!({"identity": a_id, "destination": destination}),
    );
    let status = |b: &mut App| {
        peer_of(b, &a_id)["routes"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r["destination"] == destination.as_str())
            .map(|r| r["status"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    assert_eq!(status(&mut fx.b), ["removed"]);
    add_route(&mut fx.b, &a_id, destination.as_str());
    assert_eq!(status(&mut fx.b), ["active"]);
}

/// A probe can complete while an existing route change waits for the app.
#[test]
fn a_route_probe_leaves_the_pending_handoff_intact() {
    let mut fx = setup_case(
        "rchoice-probe",
        Case {
            manual_clock: true,
            ..Case::default()
        },
    );
    let lan = nth_up(&fx.b, 0)["conn"].as_u64().unwrap();
    let destination = fx._relay.destination();
    let candidate = fx.b.call(
        "peer.route.choose",
        json!({"identity": fx.a.identity, "destination": destination}),
    );
    let relay = candidate["conn"]
        .as_u64()
        .expect("relay activation returns a candidate");
    // The setup tried its route as well: B's own connection is the last.
    let on_lan = |app: &App| -> Vec<Value> {
        let mut up = app.events("conn.up");
        up.retain(|event| event["dir"] == "in" && event["route"]["class"] == "lan");
        up
    };
    let before = on_lan(&fx.a);
    let remote_lan = before.last().expect("B is connected over the LAN").clone();
    let remote_relay = fx.a.event("conn.up", |event| {
        event["dir"] == "in" && event["route"]["kind"] == "relay"
    });
    let probe = fx.b.call(
        "path.try",
        json!({"identity": fx.a.identity, "destination": fx.proxy.route}),
    );
    assert!(probe["ms"].is_u64(), "{probe}");
    assert_eq!(probe["route"]["address"], fx.proxy.route);
    assert!(probe.get("conn").is_none(), "{probe}");
    let remote_probe = fx.a.event("conn.up", |event| {
        event["dir"] == "in"
            && event["route"]["class"] == "lan"
            && before.iter().all(|old| old["conn"] != event["conn"])
    });
    fx.a.event("conn.down", |event| event["conn"] == remote_probe["conn"]);
    assert!(fx
        .a
        .events("stream.incoming")
        .iter()
        .all(|event| event["conn"] != remote_probe["conn"]));
    assert!(fx
        .a
        .events("conn.down")
        .iter()
        .all(|event| event["conn"] != remote_relay["conn"] && event["conn"] != remote_lan["conn"]));
    carry(
        &mut fx.b,
        lan,
        &mut fx.a,
        b"original path survived the probe",
    );
    let refused = fx.b.request(
        "path.try",
        json!({"identity": fx.a.identity, "destination": "tcp://127.0.0.1:2"}),
    );
    assert!(refused.get("error").is_some(), "{refused}");
    fx.b.call(
        "peer.active.select",
        json!({"identity": fx.a.identity, "conn": relay}),
    );
    let old = fx.b.event("conn.down", |event| event["conn"] == lan);
    assert_eq!(old["reason"], "path_replaced", "{old}");
    carry(&mut fx.b, relay, &mut fx.a, b"relay remains usable");
    let live = fx.b.event("conn.up", |event| event["conn"] == relay);
    let now = fx.b.call("test.clock", json!({}))["now"].as_i64().unwrap();
    let limits = mousse_net_core::Limits::DEFAULT;
    let due = live["deadline"].as_i64().unwrap()
        - limits.clock_skew_secs() as i64
        - limits.renew_lead_secs() as i64;
    for app in [&mut fx.a, &mut fx.b] {
        app.call("test.clock", json!({"advance_secs": due - now}));
    }
    let renewed = fx.b.event("path.reopen", |event| event["from"] == relay);
    let up =
        fx.b.event("conn.up", |event| event["conn"] == renewed["conn"]);
    assert_eq!(up["route"]["destination"], destination, "{up}");
    fx.b.call(
        "peer.active.select",
        json!({"identity": fx.a.identity, "conn": up["conn"]}),
    );
    carry(
        &mut fx.b,
        up["conn"].as_u64().unwrap(),
        &mut fx.a,
        b"preferred relay renewed",
    );
    let cleared = fx.b.call(
        "peer.route.choose",
        json!({"identity": fx.a.identity, "destination": null}),
    );
    assert!(cleared["preferred"].is_null(), "{cleared}");
    let automatic =
        fx.b.event("path.reopen", |event| event["from"] == up["conn"]);
    let automatic =
        fx.b.event("conn.up", |event| event["conn"] == automatic["conn"]);
    assert_eq!(automatic["route"]["class"], "lan", "{automatic}");
    fx.b.call(
        "peer.active.select",
        json!({"identity": fx.a.identity, "conn": automatic["conn"]}),
    );
}

#[derive(Clone, Copy)]
enum CallbackExit {
    SocketCloses,
    AppWithdraws,
    ChooseRelay,
    OneWayWithProbe,
}

fn keeper_with_inbound_lan(tag: &str, exit: CallbackExit) {
    use relay_link::RelayHost;

    let mut host = RelayHost::start(tag);
    let a_end = Endpoint::init(&format!("{tag}-a"));
    let mut a = host.joiner(&a_end, &[], &[]);
    let link = host.link();
    let join = host.join(&mut a, &link);
    let joined = a.reply(join);
    assert!(joined["conn"].is_u64(), "{joined}");
    let b_id = host.b.identity.clone();
    let a_id = a.identity.clone();

    wait_until("B lists A's relay caller key", || {
        host.relay_status(&a_id) == "listed"
            && relay_link::relay_peer(&a_end.dir, &b_id)["pair_secret"].is_string()
    });

    // Hold the keeper's first direct attempt on a silent TCP listener.
    // The real relay counts traffic, and B can independently dial A.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let browse = a_end.dir.join("browse.txt");
    std::fs::write(&browse, listener.local_addr().unwrap().to_string()).unwrap();
    a.kill();
    a = host.joiner(
        &a_end,
        &[
            ("DIAL_TIMEOUT_MS", "60000"),
            ("KEEP_RETRY_FIRST_MS", "60000"),
            ("KEEP_RETRY_MAX_MS", "60000"),
        ],
        &[("MOUSSE_HELPER_BROWSE_FILE", browse.as_path())],
    );
    let mut held = None;
    wait_until("the keeper starts a LAN dial", || {
        held = listener.accept().ok().map(|(stream, _)| stream);
        held.is_some()
    });
    let mut held = held.unwrap();
    held.set_nonblocking(false).unwrap();
    held.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
    let relay_before = host.relay.connections();
    let proxy = Proxy::to(
        relay_link::greet(&mut a)["port"].as_u64().unwrap(),
        Duration::ZERO,
    );
    if !matches!(exit, CallbackExit::OneWayWithProbe) {
        host.b
            .call("grant.add", json!({"identity": a_id, "name": "peerA"}));
    }
    trust(&mut a, &mut host.b, &[&proxy.route]);
    let inbound = a.event("conn.up", |event| {
        event["dir"] == "in" && event["identity"] == b_id
    });
    assert_eq!(inbound["route"]["class"], "lan", "{inbound}");
    let conn = inbound["conn"].as_u64().unwrap();

    if matches!(exit, CallbackExit::OneWayWithProbe) {
        // A's inbound TCP socket speaks both ways on the wire, but B has
        // given A no callback grant. An isolated measurement from B also
        // gives A no working app callback.
        assert_eq!(inbound["both"], true);
        let probe = host.b.call(
            "path.try",
            json!({"identity": a_id, "destination": proxy.route}),
        );
        assert!(probe["ms"].is_u64(), "{probe}");
        let measured = a.event("conn.up", |event| {
            event["dir"] == "in" && event["conn"] != conn
        });
        a.event("conn.down", |event| event["conn"] == measured["conn"]);
        let dead = a.request(
            "path.callback",
            json!({"conn": measured["conn"], "ready": true}),
        );
        assert_eq!(dead["error"], "no_conn", "{dead}");
        // The unconfirmed LAN and the probe must leave the current
        // automatic attempt running. Read its queued HELLO up to WouldBlock.
        held.set_nonblocking(true).unwrap();
        let pending = std::io::copy(&mut held, &mut std::io::sink());
        assert!(
            pending
                .as_ref()
                .is_err_and(|e| e.kind() == std::io::ErrorKind::WouldBlock),
            "unconfirmed callback cancelled the keeper dial: {pending:?}"
        );
    } else {
        let outbound = nth_up(&host.b, 0)["conn"].as_u64().unwrap();
        carry(&mut host.b, outbound, &mut a, b"caller opens first");
        carry(&mut a, conn, &mut host.b, b"callback works");
        let ready = a.call("path.callback", json!({"conn": conn, "ready": true}));
        assert_eq!(ready["ready"], true, "{ready}");
        // The peer never answered the keeper's TCP attempt. EOF proves
        // readiness cancelled it, before it could fall through to relay.
        let closed = std::io::copy(&mut held, &mut std::io::sink());
        assert!(
            closed.is_ok()
                || closed.as_ref().is_err_and(|e| matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                )),
            "keeper kept dialing while the inbound callback worked: {closed:?}"
        );
    }
    assert_eq!(host.relay.connections(), relay_before);
    assert_eq!(outbound_ups(&a, &b_id), 0);
    // The next dial's direct candidate fails without waiting.
    drop(listener);
    drop(held);
    match exit {
        CallbackExit::SocketCloses => {
            proxy.cut();
            a.event("conn.down", |event| event["conn"] == conn);
        }
        CallbackExit::AppWithdraws => {
            let reply = a.call("path.callback", json!({"conn": conn, "ready": false}));
            assert_eq!(reply["ready"], false, "{reply}");
        }
        CallbackExit::ChooseRelay => {
            a.call(
                "peer.route.choose",
                json!({"identity": b_id, "destination": host.destination()}),
            );
        }
        CallbackExit::OneWayWithProbe => {}
    }
    let fallback = nth_up(&a, 0);
    assert_eq!(
        fallback["route"]["destination"],
        host.destination(),
        "{fallback}"
    );
    assert!(host.relay.connections() > relay_before);
    if matches!(exit, CallbackExit::ChooseRelay) {
        assert_eq!(fallback["selectedPath"], true, "{fallback}");
    }
}

#[test]
fn keeper_reuses_a_ready_lan_callback_until_the_socket_closes() {
    keeper_with_inbound_lan("callback-close", CallbackExit::SocketCloses);
}

#[test]
fn keeper_dials_again_when_the_app_withdraws_a_lan_callback() {
    keeper_with_inbound_lan("callback-withdraw", CallbackExit::AppWithdraws);
}

#[test]
fn keeper_still_dials_an_explicitly_preferred_relay_with_a_ready_callback() {
    keeper_with_inbound_lan("callback-prefer", CallbackExit::ChooseRelay);
}

#[test]
fn keeper_still_dials_with_one_way_lan_and_a_measurement() {
    keeper_with_inbound_lan("callback-oneway", CallbackExit::OneWayWithProbe);
}

/// A preferred direct route is retried after a fallback and stays selected
/// across a helper restart.
#[test]
fn preferred_route_survives_fallback_and_restart() {
    let mut fx = setup("rchoice-fallback", Duration::ZERO, None);
    let lan = nth_up(&fx.b, 0)["conn"].as_u64().unwrap();
    fx.b.call(
        "peer.route.choose",
        json!({"identity": fx.a.identity, "destination": fx.proxy.route}),
    );
    fx.proxy.cut();
    fx.b.event("conn.down", |event| event["conn"] == lan);
    let fallback = nth_up(&fx.b, 1);
    assert_ne!(fallback["selectedPath"], true, "{fallback}");
    assert_eq!(fallback["route"]["kind"], "relay", "{fallback}");
    carry(
        &mut fx.b,
        fallback["conn"].as_u64().unwrap(),
        &mut fx.a,
        b"fallback",
    );
    fx.proxy.restore();
    let next =
        fx.b.event("path.reopen", |event| event["from"] == fallback["conn"]);
    let up = fx.b.event("conn.up", |event| event["conn"] == next["conn"]);
    assert_eq!(up["route"]["address"], fx.proxy.route, "{up}");
    assert_eq!(up["selectedPath"], true, "{up}");
    fx.b.call(
        "peer.active.select",
        json!({"identity": fx.a.identity, "conn": up["conn"]}),
    );
    fx.restart_b();
    let saved = peer_of(&mut fx.b, &fx.a.identity.clone());
    assert_eq!(saved["preferred"], fx.proxy.route.as_str(), "{saved}");
    let again = nth_up(&fx.b, 0);
    assert_eq!(again["route"]["address"], fx.proxy.route, "{again}");
    assert_eq!(again["selectedPath"], true, "{again}");
    assert!(fx.b.events("path.reopen").is_empty());
}

/// Clearing a preference after publication invalidates the candidate's ACK.
#[test]
fn clearing_preference_rejects_a_published_candidates_ack() {
    let mut fx = setup("rchoice-clear", Duration::ZERO, None);
    let lan = nth_up(&fx.b, 0)["conn"].as_u64().unwrap();
    let relay = fx.b.call(
        "peer.route.choose",
        json!({"identity": fx.a.identity, "destination": fx._relay.destination()}),
    );
    let relay = relay["conn"].as_u64().unwrap();
    fx.b.event("path.reopen", |event| {
        event["from"] == lan && event["conn"] == relay
    });
    let cleared = fx.b.call(
        "peer.route.choose",
        json!({"identity": fx.a.identity, "destination": null}),
    );
    assert!(cleared["preferred"].is_null(), "{cleared}");
    let ack = fx.b.request(
        "peer.active.select",
        json!({"identity": fx.a.identity, "conn": relay}),
    );
    assert!(ack.get("error").is_some(), "{ack}");
    fx.b.event("conn.down", |event| event["conn"] == relay);
    carry(&mut fx.b, lan, &mut fx.a, b"the existing LAN path survived");
}

/// Removing a relay lets a stream finish while its replacement is pending.
#[test]
fn removing_the_relay_waits_for_the_announced_handoff() {
    let mut fx = relayed_case("rchoice-remove", Duration::ZERO, None);
    let relay = nth_up(&fx.b, 0)["conn"].as_u64().unwrap();
    let count = fx.a.events("stream.incoming").len();
    let call = fx.b.open(relay, "mousse.rpc", "interactive");
    fx.b.send(call, b"request", false);
    let incoming = fx.a.wait("the request on the relay", WAIT, |st| {
        st.messages
            .iter()
            .filter(|event| event["ev"] == "stream.incoming")
            .nth(count)
            .cloned()
    });
    let handle = incoming["handle"].as_u64().unwrap() as u32;
    fx.a.accept(handle);
    fx.a.credit(handle, 1 << 20);
    fx.b.credit(call, 1 << 20);
    fx.proxy.restore();
    let reopen = fx.b.event("path.reopen", |event| event["from"] == relay);
    let lan =
        fx.b.event("conn.up", |event| event["conn"] == reopen["conn"]);
    assert_eq!(lan["route"]["class"], "lan", "{lan}");
    fx.b.call(
        "peer.route.remove",
        json!({"identity": fx.a.identity, "destination": fx._relay.destination()}),
    );
    let rtt = fx.b.call("conn.rtt", json!({"conn": relay}));
    assert!(rtt["ms"].is_u64(), "{rtt}");
    fx.a.send(handle, b"in-flight reply", true);
    assert_eq!(fx.b.until_fin(call, WAIT), b"in-flight reply");
    fx.b.call(
        "peer.active.select",
        json!({"identity": fx.a.identity, "conn": lan["conn"]}),
    );
    let down = fx.b.event("conn.down", |event| event["conn"] == relay);
    assert_eq!(down["reason"], "path_replaced", "{down}");
    carry(
        &mut fx.b,
        lan["conn"].as_u64().unwrap(),
        &mut fx.a,
        b"LAN still serves calls",
    );
}

/// Two relays that fail for different reasons each keep their own: one
/// takes the call and never answers, the other is not there any more.
#[test]
fn each_relay_that_fails_keeps_its_own_reason() {
    let silent = Relay::start();
    let mut gone = Relay::start();
    let a_end = Endpoint::init("rwa");
    let b_end = Endpoint::init("rwb");
    let mut a = a_end.app("hostA", &FAST);
    a.hello();
    for relay in [&silent, &gone] {
        let enrolled = a.call("relay.enroll", json!({"link": relay.link()}));
        assert_eq!(enrolled["relay"]["state"], "registered", "{enrolled}");
    }
    let mut b = b_end.app("peerB", &FAST);
    b.hello();
    pair_apps(&mut a, &mut b);
    set_ways(&mut a, &b.identity.clone(), &ALL_WAYS);
    b.event("peer.manifest", |m| m["identity"] == a.identity.as_str());
    for relay in [&silent, &gone] {
        wait_relay_route(&mut b, &a.identity, &relay.destination());
    }
    let id = a.identity.clone();
    a.kill();
    silent.cut();
    gone.stop();
    let reply = b.request("dial", json!({"identity": id}));
    assert!(reply["error"].is_string(), "{reply}");
    let tried = reply["routes_tried"].as_array().cloned();
    let tried = tried.unwrap_or_else(|| panic!("{reply}"));
    let list = b.call("peers.list", json!({}));
    let row = list["peers"].as_array().unwrap().iter();
    let row = row.clone().find(|p| p["identity"] == id.as_str()).unwrap();
    let why = |at: &str| {
        assert!(tried.iter().any(|t| t == at), "{at} is missing: {reply}");
        let mut routes = row["routes"].as_array().unwrap().iter();
        let route = routes.find(|r| r["destination"] == at);
        route.unwrap_or_else(|| panic!("no {at}: {row}"))["last_error"]["code"].clone()
    };
    assert_eq!(why(&silent.destination()), "relay_timeout", "{row}");
    assert_eq!(why(&gone.destination()), "relay_unreachable", "{row}");
}
