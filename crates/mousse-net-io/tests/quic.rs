//! Direct QUIC on loopback (Phase 7 slice 4): the pinned outer handshake,
//! then the inner step 1 and a mux stream over one QUIC stream.
#![cfg(feature = "quic")]

mod common;

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::AtomicUsize;
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use mousse_net_io::quic::outer::{client_config, server_config, QUIC_SERVER_NAME};
use mousse_net_io::quic::{
    Admission, OuterKey, OuterPin, OuterPins, QuicPipe, Socket, SocketConfig,
};
use mousse_net_io::ListenerKind;
use tokio::task::JoinHandle;

fn loopback_socket() -> Arc<Socket> {
    let (socket, _inbound) = Socket::new(SocketConfig {
        v4: (Ipv4Addr::LOCALHOST, 0).into(),
        ..SocketConfig::default()
    });
    socket
}

struct QuicHost {
    socket: Arc<Socket>,
    key: OuterKey,
    addr: SocketAddr,
    admission: Admission<u32>,
    caller_pin: OuterPin,
    task: JoinHandle<()>,
}

impl QuicHost {
    /// Arm `source` for an attempt whose caller key is `pin`.
    fn arm(&self, source: SocketAddr, pin: OuterPin, tag: u32) {
        let pins = OuterPins::new();
        pins.insert(pin);
        self.admission
            .arm(source, server_config(&self.key, pins, 16).unwrap(), tag);
    }
}

/// A QUIC listener in front of `host`: each accepted connection takes a
/// `PREAUTH_QUIC` place, then its stream goes to the inner accept.
fn quic_host(host: &TestHost, caller_pin: OuterPin) -> QuicHost {
    quic_host_with(host, caller_pin, false)
}

/// As [`quic_host`]; with `hold`, admitted `Incoming`s are kept and never
/// answered, so their places stay taken.
fn quic_host_with(host: &TestHost, caller_pin: OuterPin, hold: bool) -> QuicHost {
    let socket = loopback_socket();
    let key = OuterKey::generate();
    // The endpoint's own config pins nothing: every handshake runs with
    // its attempt's config (`Admission::arm`).
    socket.set_server(Some(server_config(&key, OuterPins::new(), 16).unwrap()));
    let endpoint = socket.endpoint(false).unwrap();
    let addr = socket.local_addr(false).unwrap();
    let inner = host.host.clone();
    let admission = Admission::new();
    let task = tokio::spawn({
        let admission = admission.clone();
        async move {
            let mut held = Vec::new();
            while let Some(incoming) = endpoint.accept().await {
                let Some(admitted) = admission.admit(&inner, incoming) else {
                    continue;
                };
                if hold {
                    held.push(admitted);
                    continue;
                }
                let inner = inner.clone();
                tokio::spawn(async move {
                    let Ok((conn, _tag, slot, _hold)) = admitted.accept().await else {
                        return;
                    };
                    let Ok(pipe) = QuicPipe::accept(conn).await else {
                        return;
                    };
                    if let Ok(conn) = inner
                        .accept_admitted(pipe, slot, mousse_net_core::route_select::Way::Quic)
                        .await
                    {
                        serve_echo(conn, Arc::new(AtomicUsize::new(0))).await;
                    }
                });
            }
        }
    });
    QuicHost {
        socket,
        key,
        addr,
        admission,
        caller_pin,
        task,
    }
}

async fn quic_connect(
    socket: &Socket,
    own: &OuterKey,
    host_pin: OuterPin,
    to: SocketAddr,
) -> Result<mousse_net_io::quic::quinn::Connection, String> {
    let endpoint = socket.endpoint_for(to).map_err(|e| e.to_string())?;
    let connecting = endpoint
        .connect_with(client_config(own, host_pin).unwrap(), to, QUIC_SERVER_NAME)
        .map_err(|e| e.to_string())?;
    match tokio::time::timeout(Duration::from_millis(1_500), connecting).await {
        Ok(r) => r.map_err(|e| e.to_string()),
        Err(_) => Err("timed out".into()),
    }
}

fn punch_both(caller: &Socket, host: &QuicHost) {
    let until = Instant::now() + Duration::from_secs(10);
    let caller_addr = caller.local_addr(false).unwrap();
    host.socket.allow_source(caller_addr, until);
    host.arm(caller_addr, host.caller_pin, 0);
    caller.allow_source(host.addr, until);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn step1_and_a_mux_stream_run_over_quic() {
    let mut host = TestHost::start(new_signer()).await;
    let caller = new_caller(new_signer());
    drop(pair(&caller, &mut host, "laptop").await);
    allow_every_way(&host.host);

    let caller_key = OuterKey::generate();
    let qhost = quic_host(&host, caller_key.pin());
    let socket = loopback_socket();
    punch_both(&socket, &qhost);

    let quic = quic_connect(&socket, &caller_key, qhost.key.pin(), qhost.addr)
        .await
        .unwrap();
    let pipe = QuicPipe::open(quic).await.unwrap();
    let conn = within("dial over quic", caller.dial(pipe, host.identity()))
        .await
        .unwrap();
    assert_eq!(conn.kx_group(), "X25519MLKEM768");
    let mut stream = open_echo(&conn).await;
    assert_echo(&mut stream, &vec![0x5a; 200_000]).await;

    // The network changes: the caller's endpoint moves to a new socket
    // and the open connection migrates with it (short headers pass the
    // host's gate).
    let before = socket.local_addr(false).unwrap();
    let rebound = socket.network_changed();
    assert_eq!(rebound.len(), 1);
    assert!(!rebound[0].fallback);
    assert_ne!(socket.local_addr(false).unwrap(), before);
    assert_echo(&mut stream, &vec![0x33; 50_000]).await;

    // Suspend closes it; resume binds again on use.
    socket.suspend();
    assert!(socket.endpoint(false).is_err());
    within("closed after suspend", conn.closed()).await;
    socket.resume().await.unwrap();
    assert!(socket.local_addr(false).is_ok());

    qhost.task.abort();
    host.stop().await;
}

/// The socket traces the path in memory (last receive, largest GSO
/// batch) and, when the QUIC connection closes, records one summary
/// tagged with the inner session's `conn_id`, handed to its sink.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_closed_quic_connection_leaves_one_summary_tagged_with_its_conn_id() {
    let mut host = TestHost::start(new_signer()).await;
    let caller = new_caller(new_signer());
    drop(pair(&caller, &mut host, "laptop").await);
    allow_every_way(&host.host);
    let caller_key = OuterKey::generate();
    let qhost = quic_host(&host, caller_key.pin());
    let socket = loopback_socket();
    let sunk = Arc::new(std::sync::Mutex::new(Vec::new()));
    let into = sunk.clone();
    socket.set_close_sink(Some(Arc::new(
        move |s: &mousse_net_io::quic::CloseSummary| {
            into.lock().unwrap().push(s.clone());
        },
    )));
    punch_both(&socket, &qhost);

    // A QUIC connection that ends before its inner handshake still leaves
    // a summary, untagged.
    let early = quic_connect(&socket, &caller_key, qhost.key.pin(), qhost.addr)
        .await
        .unwrap();
    let _ = socket.watch_close(&early, "direct-out");
    early.close(0u32.into(), b"gone early");
    within("the early summary", async {
        while sunk.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    let first = sunk.lock().unwrap().remove(0);
    assert_eq!(first.conn_id, None);
    assert!(first.to_string().contains("conn_id=- "), "{first}");

    let quic = quic_connect(&socket, &caller_key, qhost.key.pin(), qhost.addr)
        .await
        .unwrap();
    let watch = socket.watch_close(&quic, "direct-out");
    let pipe = QuicPipe::open(quic).await.unwrap();
    let conn = within("dial over quic", caller.dial(pipe, host.identity()))
        .await
        .unwrap();
    watch.set_conn_id(conn.conn_id());
    let mut stream = open_echo(&conn).await;
    assert_echo(&mut stream, &vec![0x5a; 200_000]).await;
    let trace = socket.remote_trace(qhost.addr).expect("the path is traced");
    assert!(trace.last_rx_at.is_some());
    assert!(trace.max_gso_segments >= 1, "{trace:?}");
    assert!(watch.last_rx_age().is_some());
    assert_eq!(socket.recent_closes().len(), 1);

    let id = conn.conn_id().to_string();
    conn.close(mousse_net_core::codes::ErrorCode::NoError);
    drop(stream);
    within("one close summary", async {
        while sunk.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    let got = sunk.lock().unwrap().clone();
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(got[0].conn_id.map(|c| c.to_string()), Some(id.clone()));
    assert_eq!(got[0].path_kind, "direct-out");
    assert_eq!(got[0].remote, qhost.addr);
    assert!(
        got[0].sent_packets > 0 && got[0].last_rx_age.is_some(),
        "{:?}",
        got[0]
    );
    let kept = socket.recent_closes();
    assert_eq!(kept.len(), 2);
    assert!(
        kept[1].contains(&format!("conn_id={id} path=direct-out")),
        "{kept:?}"
    );

    qhost.task.abort();
    host.stop().await;
}

/// A caller that pinned another host key fails the outer handshake; so
/// does a caller key the host never armed. Fails under
/// `quic-skip-outer-pin`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wrong_outer_pin_is_refused() {
    let host = TestHost::start(new_signer()).await;
    let caller_key = OuterKey::generate();
    let qhost = quic_host(&host, caller_key.pin());
    let socket = loopback_socket();
    punch_both(&socket, &qhost);

    let wrong = OuterKey::generate().pin();
    assert!(quic_connect(&socket, &caller_key, wrong, qhost.addr)
        .await
        .is_err());
    // The client finishes its side before the host checks its key: the
    // host then closes the connection, and nothing reaches the inner
    // accept.
    let stranger = OuterKey::generate();
    if let Ok(conn) = quic_connect(&socket, &stranger, qhost.key.pin(), qhost.addr).await {
        let reason = within("host closes", conn.closed()).await;
        assert!(
            matches!(
                reason,
                mousse_net_io::quic::quinn::ConnectionError::ConnectionClosed(_)
                    | mousse_net_io::quic::quinn::ConnectionError::TransportError(_)
            ),
            "{reason:?}"
        );
    }
    assert_eq!(host.accepted.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert_eq!(host.host.preauth_stats().open(ListenerKind::Quic), 0);
    qhost.task.abort();
    host.stop().await;
}

/// Without a punch from the caller's address the host's port answers
/// nothing. Fails under `quic-accept-unpunched`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unpunched_source_gets_no_answer() {
    let host = TestHost::start(new_signer()).await;
    let caller_key = OuterKey::generate();
    let qhost = quic_host(&host, caller_key.pin());
    let socket = loopback_socket();
    // The attempt is armed but the host's socket never saw a punch from
    // the caller; only the caller lets the host in.
    qhost.arm(socket.local_addr(false).unwrap(), caller_key.pin(), 0);
    socket.allow_source(qhost.addr, Instant::now() + Duration::from_secs(10));

    let err = quic_connect(&socket, &caller_key, qhost.key.pin(), qhost.addr)
        .await
        .unwrap_err();
    assert_eq!(err, "timed out");
    assert_eq!(host.host.preauth_stats().refused(ListenerKind::Quic), 0);
    qhost.task.abort();
    host.stop().await;
}

/// A flood of Initials from punched sources never holds more than the
/// `PREAUTH_QUIC` pool of 16 (24 sources, 3 tries each; one place per
/// tuple). The rest are ignored before any handshake. Fails under
/// `quic-preauth-shared`, where QUIC draws on the larger TCP pool.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_initial_flood_cannot_exceed_the_pool() {
    let host = TestHost::start(new_signer()).await;
    let caller_key = OuterKey::generate();
    let qhost = quic_host_with(&host, caller_key.pin(), true);

    let mut tries = Vec::new();
    let mut sockets = Vec::new();
    for _ in 0..24 {
        let socket = loopback_socket();
        punch_both(&socket, &qhost);
        for _ in 0..3 {
            let socket = socket.clone();
            let key = caller_key.clone();
            let (pin, to) = (qhost.key.pin(), qhost.addr);
            tries.push(tokio::spawn(async move {
                let _ = quic_connect(&socket, &key, pin, to).await;
            }));
        }
        sockets.push(socket);
    }
    for t in tries {
        let _ = t.await;
    }
    let stats = host.host.preauth_stats();
    assert_eq!(stats.open(ListenerKind::Quic), 16);
    // The rest never reach the pool: quinn's `max_incoming` (the same
    // bound) turns them away first.
    qhost.task.abort();
    host.stop().await;
}

/// quinn's sends pass the socket's destination filter: with the host's
/// address refused, the caller's Initial never leaves.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_destination_gets_no_quic_send() {
    let host = TestHost::start(new_signer()).await;
    let caller_key = OuterKey::generate();
    let qhost = quic_host(&host, caller_key.pin());
    let socket = loopback_socket();
    punch_both(&socket, &qhost);
    let refused = qhost.addr;
    socket.set_send_filter(Some(Arc::new(move |to| to != refused)));
    let err = quic_connect(&socket, &caller_key, qhost.key.pin(), qhost.addr)
        .await
        .unwrap_err();
    assert_eq!(err, "timed out");

    socket.set_send_filter(None);
    assert!(
        quic_connect(&socket, &caller_key, qhost.key.pin(), qhost.addr)
            .await
            .is_ok()
    );
    qhost.task.abort();
    host.stop().await;
}

/// A tuple armed for one attempt cannot finish the outer handshake with
/// another attempt's caller key: each handshake pins only its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_source_is_bound_to_its_attempts_key() {
    let mut host = TestHost::start(new_signer()).await;
    let caller = new_caller(new_signer());
    drop(pair(&caller, &mut host, "laptop").await);
    allow_every_way(&host.host);
    let key_a = OuterKey::generate();
    let key_b = OuterKey::generate();
    let qhost = quic_host(&host, key_a.pin());
    let socket = loopback_socket();
    punch_both(&socket, &qhost);
    // Another tuple is armed for attempt B.
    qhost.arm("127.0.0.1:9".parse().unwrap(), key_b.pin(), 1);

    if let Ok(conn) = quic_connect(&socket, &key_b, qhost.key.pin(), qhost.addr).await {
        let _ = within("host closes", conn.closed()).await;
    }
    // The right key gets through to the host: the inner step 1 completes,
    // which needs the host to have accepted the outer handshake.
    let quic = quic_connect(&socket, &key_a, qhost.key.pin(), qhost.addr)
        .await
        .unwrap();
    let pipe = within("host stream", QuicPipe::open(quic)).await.unwrap();
    let conn = within("dial over quic", caller.dial(pipe, host.identity()))
        .await
        .unwrap();
    let mut stream = open_echo(&conn).await;
    assert_echo(&mut stream, b"after key b").await;
    qhost.task.abort();
    host.stop().await;
}

/// Bytes written just before a clean shutdown reach the peer although
/// the pipe is dropped at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bytes_before_shutdown_arrive() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let caller_key = OuterKey::generate();
    let host_key = OuterKey::generate();
    let host = loopback_socket();
    let pins = OuterPins::new();
    pins.insert(caller_key.pin());
    host.set_server(Some(server_config(&host_key, pins, 16).unwrap()));
    let endpoint = host.endpoint(false).unwrap();
    let host_addr = host.local_addr(false).unwrap();
    let caller = loopback_socket();
    let until = Instant::now() + Duration::from_secs(10);
    host.allow_source(caller.local_addr(false).unwrap(), until);
    caller.allow_source(host_addr, until);

    let payload = vec![7u8; 256 * 1024];
    let server = tokio::spawn({
        let payload = payload.clone();
        async move {
            let conn = endpoint.accept().await.unwrap().await.unwrap();
            let mut pipe = QuicPipe::accept(conn).await.unwrap();
            pipe.write_all(&payload).await.unwrap();
            pipe.shutdown().await.unwrap();
            drop(pipe);
        }
    });
    let conn = quic_connect(&caller, &caller_key, host_key.pin(), host_addr)
        .await
        .unwrap();
    let mut pipe = QuicPipe::open(conn).await.unwrap();
    pipe.write_all(b"x").await.unwrap();
    let mut got = Vec::new();
    within("read to end", pipe.read_to_end(&mut got))
        .await
        .unwrap();
    assert_eq!(got, payload);
    server.await.unwrap();
}

/// A peer that closes the QUIC connection with a code and reason: the
/// pipe's read and write errors carry that reason, not quinn's bare
/// "connection lost", so the log says why the path ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_peers_close_reason_reaches_the_pipe_error() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let caller_key = OuterKey::generate();
    let host_key = OuterKey::generate();
    let host = loopback_socket();
    let pins = OuterPins::new();
    pins.insert(caller_key.pin());
    host.set_server(Some(server_config(&host_key, pins, 16).unwrap()));
    let endpoint = host.endpoint(false).unwrap();
    let host_addr = host.local_addr(false).unwrap();
    let caller = loopback_socket();
    let until = Instant::now() + Duration::from_secs(10);
    host.allow_source(caller.local_addr(false).unwrap(), until);
    caller.allow_source(host_addr, until);

    let server = tokio::spawn(async move {
        let conn = endpoint.accept().await.unwrap().await.unwrap();
        let mut pipe = QuicPipe::accept(conn.clone()).await.unwrap();
        let mut one = [0u8; 1];
        pipe.read_exact(&mut one).await.unwrap();
        conn.close(5u32.into(), b"unresponsive");
        // Hold the pipe until the close went out.
        tokio::time::sleep(Duration::from_millis(200)).await;
    });
    let conn = quic_connect(&caller, &caller_key, host_key.pin(), host_addr)
        .await
        .unwrap();
    let mut pipe = QuicPipe::open(conn).await.unwrap();
    pipe.write_all(b"x").await.unwrap();
    let mut got = Vec::new();
    let read = within("read", pipe.read_to_end(&mut got))
        .await
        .unwrap_err();
    assert_eq!(
        read.to_string(),
        "the peer closed the QUIC connection (unresponsive)"
    );
    let write = pipe.write_all(b"y").await.unwrap_err();
    assert_eq!(
        write.to_string(),
        "the peer closed the QUIC connection (unresponsive)"
    );
    server.await.unwrap();
}

fn free_port() -> SocketAddr {
    std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
}

/// On a fixed port, a network change moves the endpoint to an ephemeral
/// port (the old socket still holds the fixed one) and says so; once the
/// endpoint is gone a resume gets the fixed port back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fixed_port_survives_a_network_change_and_a_suspend() {
    let fixed = free_port();
    let (socket, _inbound) = Socket::new(SocketConfig {
        v4: fixed,
        ..SocketConfig::default()
    });
    assert_eq!(socket.local_addr(false).unwrap(), fixed);
    let endpoint = socket.endpoint(false).unwrap();

    let rebound = socket.network_changed();
    assert_eq!(rebound.len(), 1);
    assert!(rebound[0].fallback, "{rebound:?}");
    assert_ne!(rebound[0].local, fixed);
    // Same endpoint, now on the new socket.
    assert_eq!(endpoint.local_addr().unwrap(), rebound[0].local);
    // A second change: the fixed port is free again (quinn dropped the
    // first socket), so it is taken back.
    let again = socket.network_changed();
    assert_eq!(again[0].local.port() == fixed.port(), !again[0].fallback);

    socket.suspend();
    drop(endpoint);
    socket.resume().await.unwrap();
    assert_eq!(socket.local_addr(false).unwrap(), fixed);
}
