//! The LAN front (`serve --app --front`, Phase 1b §1.6). The check cell
//! `phase1b.front` runs this file.
//!
//! The test plays the app: it reads `hello`'s `front`, listens on the front
//! address's port on loopback (as the test hook binds `0.0.0.0` on
//! loopback), forwards each connection to the front listener after the
//! `MOUSSE-FRONT/1` header, reports `front.bound` and answers
//! `front.browse`. The front address is `10.255.255.1`, a LAN address the
//! test never binds (the app's socket here is on loopback): it is offered,
//! as a `lan` route, exactly while the app reports it bound.

mod common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::{Duration, Instant};

use common::*;
use serde_json::{json, Value};

const FRONT_IP: &str = "10.255.255.1";

/// A loopback port free now.
fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// `serve --app --front` listening on [`FRONT_IP`] on `port` (0: any).
fn front_app(end: &Endpoint, env: &[(&str, &str)], port: u16) -> App {
    let port = port.to_string();
    end.app_exact(
        "hostA",
        env,
        &[
            "serve",
            "--app",
            "--front",
            "--no-mdns",
            "--listen-ip",
            FRONT_IP,
            "--port",
            &port,
            "--name",
            "hostA",
        ],
    )
}

/// A 1.2 hello: the reply, with `identity` noted.
fn hello(app: &mut App) -> Value {
    let reply = app.call("hello", json!({"proto": [1, 4]}));
    app.identity = reply["identity"].as_str().unwrap().to_owned();
    reply
}

fn header(token: &str, plan_ip: &str, peer: SocketAddr, local: SocketAddr) -> String {
    format!("MOUSSE-FRONT/1 {token} {plan_ip} {peer} {local}\n")
}

/// Open a connection to the front listener and send `line`.
fn send_header(front_port: u64, line: &str) -> TcpStream {
    let mut tcp = TcpStream::connect(("127.0.0.1", u16::try_from(front_port).unwrap())).unwrap();
    tcp.write_all(line.as_bytes()).unwrap();
    tcp
}

/// Whether the helper closes `tcp` within `limit` (it sends nothing first).
fn closed_within(tcp: &mut TcpStream, limit: Duration) -> bool {
    tcp.set_read_timeout(Some(limit)).unwrap();
    let mut buf = [0u8; 64];
    match tcp.read(&mut buf) {
        Ok(0) => true,
        Ok(_) => false,
        Err(e) => !matches!(
            e.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ),
    }
}

/// Wait until the TCP pre-auth places `stats` shows are `open` and
/// `refused`.
fn wait_preauth(app: &mut App, open: u64, refused: u64) {
    let start = Instant::now();
    loop {
        let stats = app.stats();
        let now = (
            stats["preauth_open"]["tcp"].as_u64().unwrap(),
            stats["preauth_refused"]["tcp"].as_u64().unwrap(),
        );
        if now == (open, refused) {
            return;
        }
        assert!(
            start.elapsed() < WAIT,
            "TCP pre-auth places {now:?}, waited for {:?}",
            (open, refused)
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The app's socket on the front address: accepts on `127.0.0.1:port` and
/// forwards each connection to the front listener after its header.
fn forward(port: u16, front_port: u16, token: String) {
    let listener = TcpListener::bind(("127.0.0.1", port)).unwrap();
    std::thread::spawn(move || {
        for inbound in listener.incoming() {
            let Ok(mut inbound) = inbound else { return };
            let token = token.clone();
            std::thread::spawn(move || {
                let peer = inbound.peer_addr().unwrap();
                let local = inbound.local_addr().unwrap();
                let Ok(mut outbound) = TcpStream::connect(("127.0.0.1", front_port)) else {
                    return;
                };
                if outbound
                    .write_all(header(&token, FRONT_IP, peer, local).as_bytes())
                    .is_err()
                {
                    return;
                }
                let (mut a, mut b) = (inbound.try_clone().unwrap(), outbound.try_clone().unwrap());
                std::thread::spawn(move || {
                    let _ = std::io::copy(&mut a, &mut b);
                    let _ = b.shutdown(std::net::Shutdown::Write);
                });
                let _ = std::io::copy(&mut outbound, &mut inbound);
                let _ = inbound.shutdown(std::net::Shutdown::Write);
            });
        }
    });
}

/// Every front address starts pending: the app is told the port, the token
/// and the addresses, and nothing is advertised until the app binds them.
/// A connection forwarded with the header is served as one the helper
/// accepted itself: announced with the class of the app's local address,
/// and closed when the app reports its address unbound.
#[test]
fn a_front_connection_is_served_like_one_the_helper_accepted() {
    let a_end = Endpoint::init("fra");
    let b_end = Endpoint::init("frb");
    let port = free_port();
    // The app's socket is labelled tailnet: only the header's local address
    // names that port; the front listener's own is another.
    let map = format!("{port}=tailnet");
    let mut a = front_app(&a_end, &[("TEST_CLASS_MAP", &map)], port);
    let hello = hello(&mut a);
    let front = &hello["front"];
    assert!(
        hello["features"]
            .as_array()
            .unwrap()
            .contains(&json!("front")),
        "{hello}"
    );
    assert_eq!(hello["port"], port);
    assert_eq!(front["listen_port"], port);
    assert_eq!(front["addrs"], json!([FRONT_IP]));
    assert_eq!(front["mdns"], Value::Null);
    let token = front["token"].as_str().unwrap().to_owned();
    assert_eq!(token.len(), 64);
    assert!(token
        .bytes()
        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
    assert_eq!(hello["routes"], json!([]));
    assert_eq!(hello["unbound"], json!([]));
    let front_port = u16::try_from(front["port"].as_u64().unwrap()).unwrap();
    assert_ne!(front_port, port);

    // The port is free for the app: the helper holds nothing on it.
    forward(port, front_port, token);
    let bound = a.call("front.bound", json!({"bound": [FRONT_IP]}));
    let route = format!("tcp://{FRONT_IP}:{port}");
    assert_eq!(bound["routes"], json!([route]));
    assert_eq!(bound["unbound"], json!([]));
    assert_eq!(bound["port"], port);

    let mut b = b_end.app("peerB", &[]);
    b.hello();
    trust(&mut a, &mut b, &[&format!("tcp://127.0.0.1:{port}")]);
    // B keeps connected to A, through the app's socket.
    let b_identity = b.identity.clone();
    let up = a.event("conn.up", |m| {
        m["dir"] == "in" && m["identity"] == b_identity.as_str()
    });
    let a_conn = up["conn"].as_u64().unwrap();
    assert_eq!(
        up["route"],
        json!({"kind": "tcp", "class": "tailnet"}),
        "{up}"
    );

    let unbound = a.call("front.bound", json!({"bound": [], "unbound": [FRONT_IP]}));
    assert_eq!(unbound["routes"], json!([]));
    assert_eq!(unbound["unbound"], json!([FRONT_IP]));
    a.event("conn.down", |m| m["conn"] == a_conn);
}

/// A connection to the front listener without the right header is closed
/// before it takes a pre-auth place: a wrong token, a front address that is
/// not bound, or no line in time. One with the right header takes one.
#[test]
fn a_front_connection_without_the_right_header_is_closed_unadmitted() {
    let end = Endpoint::init("frh");
    let mut a = front_app(&end, &[("FRONT_HEADER_WAIT_MS", "300")], 0);
    let hello = hello(&mut a);
    let token = hello["front"]["token"].as_str().unwrap().to_owned();
    let front_port = hello["front"]["port"].as_u64().unwrap();
    a.call("front.bound", json!({"bound": [FRONT_IP]}));
    let peer: SocketAddr = "10.0.0.1:4000".parse().unwrap();
    let local: SocketAddr = format!("{FRONT_IP}:7443").parse().unwrap();
    let wrong = token.replace(&token[..1], if &token[..1] == "a" { "b" } else { "a" });
    let rows = [
        ("wrong token", header(&wrong, FRONT_IP, peer, local)),
        ("not bound", header(&token, "10.9.9.9", peer, local)),
        ("no line in time", "MOUSSE-FRONT/1 ".to_owned()),
    ];
    for (what, line) in rows {
        let mut tcp = send_header(front_port, &line);
        assert!(
            closed_within(&mut tcp, Duration::from_secs(5)),
            "{what}: not closed"
        );
        wait_preauth(&mut a, 0, 0);
    }
    let _held = send_header(front_port, &header(&token, FRONT_IP, peer, local));
    wait_preauth(&mut a, 1, 0);
}

/// A front connection takes its pre-auth place for the peer the header
/// names, not for the app's loopback connection: with one place per
/// source, a second connection from the same peer is refused, one from
/// another peer is not.
#[test]
fn a_front_connection_takes_its_place_for_the_real_peer() {
    let end = Endpoint::init("frp");
    let mut a = front_app(&end, &[("PREAUTH_PER_SOURCE", "1")], 0);
    let hello = hello(&mut a);
    let token = hello["front"]["token"].as_str().unwrap().to_owned();
    let front_port = hello["front"]["port"].as_u64().unwrap();
    a.call("front.bound", json!({"bound": [FRONT_IP]}));
    let local: SocketAddr = format!("{FRONT_IP}:7443").parse().unwrap();
    let at = |peer: &str| header(&token, FRONT_IP, peer.parse().unwrap(), local);
    let _first = send_header(front_port, &at("10.0.0.1:4000"));
    wait_preauth(&mut a, 1, 0);
    let mut again = send_header(front_port, &at("10.0.0.1:4001"));
    assert!(closed_within(&mut again, WAIT));
    wait_preauth(&mut a, 1, 1);
    let _other = send_header(front_port, &at("10.0.0.2:4000"));
    wait_preauth(&mut a, 2, 1);
}

/// With the front and LAN on, the helper starts no mDNS daemon: it hands
/// the app the name to announce, and finds a moved host by asking the app
/// to browse (`front.browse`, answered by `front.found`).
#[test]
fn the_front_browses_through_the_app_and_runs_no_mdns() {
    let a_end = Endpoint::init("fma");
    let b_end = Endpoint::init("fmb");
    let mut a = a_end.app("hostA", &[]);
    a.hello();
    let mut b = b_end.app_exact(
        "peerB",
        &[
            ("BROWSE_CACHE_MS", "0"),
            ("KEEP_RETRY_FIRST_MS", "100"),
            ("KEEP_RETRY_MAX_MS", "500"),
        ],
        &[
            "serve",
            "--app",
            "--front",
            "--listen-ip",
            "0.0.0.0",
            "--port",
            "0",
            "--name",
            "peerB",
        ],
    );
    let hello = hello(&mut b);
    let mdns = &hello["front"]["mdns"];
    assert!(
        mdns["name"].as_str().unwrap().starts_with("mousse-"),
        "{mdns}"
    );
    assert_eq!(mdns["port"], hello["front"]["listen_port"]);

    let a_route = route_of(&mut a);
    let dead = format!("tcp://127.0.0.1:{}", free_port());
    trust(&mut a, &mut b, &[&dead]);
    let browse = b.event("front.browse", |_| true);
    b.call(
        "front.found",
        json!({
            "browse": browse["browse"],
            "addrs": [a_route.trim_start_matches("tcp://")],
        }),
    );
    wait_outbound(&b, &a.identity, 0);
    assert_eq!(b.stats()["mdns_daemons"], 0);
}

/// `serve --app --front` on [`FRONT_IP`] with mDNS on (it runs through the
/// app), with `port` arguments.
fn front_app_mdns(end: &Endpoint, port: &[&str]) -> App {
    let mut args = vec!["serve", "--app", "--front", "--listen-ip", FRONT_IP];
    args.extend_from_slice(port);
    args.extend_from_slice(&["--name", "hostA"]);
    end.app_exact("hostA", &[], &args)
}

/// The app could not listen on a port that is not fixed and reports the
/// one it bound instead: the helper serves and advertises that one,
/// announces it in mDNS, and keeps it for the next start.
#[test]
fn a_port_the_app_moves_to_is_kept_and_announced() {
    let end = Endpoint::init("fpm");
    let mut a = front_app_mdns(&end, &["--port", "0"]);
    let hello = hello(&mut a);
    assert_eq!(hello["front"]["fixed"], false, "{hello}");
    let name = hello["front"]["mdns"]["name"].clone();
    let moved = free_port();
    assert_ne!(hello["port"], moved);

    let bound = a.call("front.bound", json!({"bound": [FRONT_IP], "port": moved}));
    assert_eq!(bound["port"], moved);
    assert_eq!(
        bound["routes"],
        json!([format!("tcp://{FRONT_IP}:{moved}")])
    );
    let mdns = a.event("front.mdns", |m| m["port"] == moved);
    assert_eq!(mdns["name"], name);
    let again = a.call("hello", json!({"proto": [1, 4]}));
    assert_eq!(again["port"], moved);
    assert_eq!(again["front"]["listen_port"], moved);

    a.kill();
    // No port given: the kept one.
    let mut a = front_app_mdns(&end, &[]);
    let hello = self::hello(&mut a);
    assert_eq!(hello["front"]["listen_port"], moved, "{hello}");
}

/// A fixed port is never replaced: `front.bound` naming another is
/// refused and changes nothing.
#[test]
fn a_fixed_port_is_never_moved() {
    let end = Endpoint::init("fpf");
    let port = free_port();
    let mut a = front_app_mdns(&end, &["--port", &port.to_string()]);
    let hello = hello(&mut a);
    assert_eq!(hello["front"]["fixed"], true, "{hello}");
    let refused = a.request(
        "front.bound",
        json!({"bound": [FRONT_IP], "port": free_port()}),
    );
    assert_eq!(refused["error"], "bad_request", "{refused}");
    let again = a.call("hello", json!({"proto": [1, 4]}));
    assert_eq!(again["port"], port);
    assert_eq!(again["front"]["listen_port"], port);
    assert_eq!(again["routes"], json!([]));
}

/// Connections that never send a header hold every waiting place only
/// until the header deadline; then a forwarded connection gets in.
#[test]
fn idle_connections_lose_their_place_at_the_header_deadline() {
    let end = Endpoint::init("fri");
    let env = [("FRONT_PENDING_MAX", "2"), ("FRONT_HEADER_WAIT_MS", "1500")];
    let mut a = front_app(&end, &env, 0);
    let hello = hello(&mut a);
    let token = hello["front"]["token"].as_str().unwrap().to_owned();
    let front_port = hello["front"]["port"].as_u64().unwrap();
    a.call("front.bound", json!({"bound": [FRONT_IP]}));
    let local: SocketAddr = format!("{FRONT_IP}:7443").parse().unwrap();
    let good = header(&token, FRONT_IP, "10.0.0.1:4000".parse().unwrap(), local);
    let mut idle: Vec<TcpStream> = (0..2).map(|_| send_header(front_port, "")).collect();
    // Both places are held: one more is closed at once.
    let mut turned_away = send_header(front_port, &good);
    assert!(closed_within(&mut turned_away, WAIT));
    wait_preauth(&mut a, 0, 0);
    for tcp in &mut idle {
        assert!(
            closed_within(tcp, WAIT),
            "an idle connection kept its place"
        );
    }
    let _served = send_header(front_port, &good);
    wait_preauth(&mut a, 1, 0);
}
