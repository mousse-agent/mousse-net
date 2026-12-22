//! Socket-backed mux transfer benchmark. Run through tools/netem-bench.sh.
#![cfg(all(target_os = "linux", feature = "quic"))]

mod common;

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::{new_caller, new_signer, pair, TestHost};
use mousse_net_core::{mux::PriorityClass, ErrorCode};
use mousse_net_io::limits::IoLimits;
use mousse_net_io::pipe::{accept_tcp, connect_tcp, route_from_addr, ws};
use mousse_net_io::quic::{
    outer::{client_config, server_config, transport, QUIC_SERVER_NAME},
    quinn, Admission, OuterKey, OuterPins, QuicPipe, Socket, SocketConfig,
};
use mousse_net_io::{Connection, Host};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

const SIZES: [usize; 2] = [256 * 1024, 4 * 1024 * 1024];
const WAIT: Duration = Duration::from_secs(90);

fn loopback_socket() -> Arc<Socket> {
    Socket::new(SocketConfig {
        v4: (Ipv4Addr::LOCALHOST, 0).into(),
        ..SocketConfig::default()
    })
    .0
}

struct QuicListener {
    socket: Arc<Socket>,
    key: OuterKey,
    addr: SocketAddr,
    admission: Admission<()>,
    transport: Arc<quinn::TransportConfig>,
}

impl QuicListener {
    fn start(host: Host, bbr: bool) -> Self {
        let mut config = transport();
        if bbr {
            config.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
        }
        let socket = loopback_socket();
        let key = OuterKey::generate();
        socket.set_server(Some(server_config(&key, OuterPins::new(), 16).unwrap()));
        let endpoint = socket.endpoint(false).unwrap();
        let admission = Admission::new();
        tokio::spawn({
            let admission = admission.clone();
            async move {
                while let Some(incoming) = endpoint.accept().await {
                    let Some(admitted) = admission.admit(&host, incoming) else {
                        continue;
                    };
                    let host = host.clone();
                    tokio::spawn(async move {
                        let (conn, (), slot, _hold) = admitted.accept().await.unwrap();
                        let pipe = QuicPipe::accept(conn).await.unwrap();
                        serve(
                            host.accept_admitted(
                                pipe,
                                slot,
                                mousse_net_core::route_select::Way::Lan,
                            )
                            .await
                            .unwrap(),
                        )
                        .await;
                    });
                }
            }
        });
        Self {
            addr: socket.local_addr(false).unwrap(),
            socket,
            key,
            admission,
            transport: Arc::new(config),
        }
    }

    async fn connect(&self, socket: &Socket) -> QuicPipe {
        let own = OuterKey::generate();
        let from = socket.local_addr(false).unwrap();
        let until = Instant::now() + WAIT;
        let pins = OuterPins::new();
        pins.insert(own.pin());
        let mut server = server_config(&self.key, pins, 16).unwrap();
        server.transport_config(self.transport.clone());
        self.socket.allow_source(from, until);
        self.admission.arm(from, server, ());
        socket.allow_source(self.addr, until);

        let mut client = client_config(&own, self.key.pin()).unwrap();
        client.transport_config(self.transport.clone());
        let conn = socket
            .endpoint_for(self.addr)
            .unwrap()
            .connect_with(client, self.addr, QUIC_SERVER_NAME)
            .unwrap()
            .await
            .unwrap();
        QuicPipe::open(conn).await.unwrap()
    }
}

async fn listen(host: Host, tls: Option<TlsAcceptor>) -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = accept_tcp(&listener).await {
            let host = host.clone();
            let tls = tls.clone();
            tokio::spawn(async move {
                let conn = if let Some(tls) = tls {
                    let outer = tls.accept(tcp).await.unwrap();
                    let pipe = ws::accept(outer, &IoLimits::DEFAULT, || false)
                        .await
                        .unwrap();
                    host.accept(pipe, mousse_net_core::route_select::Way::Lan)
                        .await
                        .unwrap()
                } else {
                    host.accept(tcp, mousse_net_core::route_select::Way::Lan)
                        .await
                        .unwrap()
                };
                serve(conn).await;
            });
        }
    });
    addr
}

fn tls_acceptor() -> TlsAcceptor {
    let cert =
        CertificateDer::from(std::fs::read(std::env::var_os("NETEM_CERT").unwrap()).unwrap());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        std::fs::read(std::env::var_os("NETEM_KEY").unwrap()).unwrap(),
    ));
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert], key)
    .unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    TlsAcceptor::from(Arc::new(config))
}

async fn serve(conn: Connection) {
    let chunk = [0xa5; 16 * 1024];
    while let Some(mut stream) = conn.accept_stream().await {
        let request = stream.reader.read().await.unwrap().unwrap();
        let size = u32::from_be_bytes(request.try_into().unwrap()) as usize;
        for offset in (0..size).step_by(chunk.len()) {
            stream
                .writer
                .write(&chunk[..(size - offset).min(chunk.len())])
                .await
                .unwrap();
        }
        stream.writer.finish();
    }
}

async fn transfer(conn: &Connection, size: usize) -> (f64, f64) {
    let mut stream = conn
        .open_stream(PriorityClass::Interactive, "netem")
        .await
        .unwrap();
    let start = Instant::now();
    stream
        .writer
        .write(&(size as u32).to_be_bytes())
        .await
        .unwrap();
    stream.writer.finish();

    let mut size_read = 0;
    let mut first_byte = None;
    let mut completed = Duration::ZERO;
    while size_read < size {
        let chunk = stream.reader.read().await.unwrap().expect("short response");
        completed = start.elapsed();
        first_byte.get_or_insert(completed);
        size_read += chunk.len();
        assert!(chunk.iter().all(|&byte| byte == 0xa5));
    }
    assert_eq!(size_read, size);
    assert!(stream.reader.read().await.unwrap().is_none());
    (
        first_byte.unwrap().as_secs_f64() * 1_000.0,
        size as f64 / completed.as_secs_f64() / 1_000_000.0,
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "run through tools/netem-bench.sh"]
async fn mux_transfer() {
    let trials = std::env::var("NETEM_TRIALS")
        .unwrap_or_else(|_| "5".into())
        .parse::<usize>()
        .unwrap();
    let idle = std::env::var("NETEM_IDLE_MS")
        .unwrap_or_else(|_| "0".into())
        .parse::<u64>()
        .unwrap();
    let routes = std::env::var("NETEM_PATHS").unwrap_or_else(|_| "tcp,wss,quic".into());
    let routes: Vec<_> = routes.split(',').collect();
    let only = std::env::var("NETEM_SIZE_BYTES").ok().map(|size| {
        let size = size
            .parse::<usize>()
            .expect("NETEM_SIZE_BYTES is a byte count");
        assert!(
            SIZES.contains(&size),
            "NETEM_SIZE_BYTES must be 262144 or 4194304"
        );
        size
    });
    let rtt = std::env::var("NETEM_RTT").unwrap();
    let loss = std::env::var("NETEM_LOSS").unwrap();
    let controller = std::env::var("NETEM_CC").unwrap_or_else(|_| "cubic".into());
    assert!(trials > 0 && matches!(controller.as_str(), "cubic" | "bbr"));

    let mut host = TestHost::start(new_signer()).await;
    let caller = new_caller(new_signer());
    let paired = pair(&caller, &mut host, "netem").await;
    paired.close(ErrorCode::Cancelled);
    paired.closed().await;

    let tcp = route_from_addr(listen(host.host.clone(), None).await);
    let wss_addr = listen(host.host.clone(), Some(tls_acceptor())).await;
    let wss = ws::WsTarget::parse(&format!("wss://{wss_addr}/mousse-net/1")).unwrap();
    let quic = QuicListener::start(host.host.clone(), controller == "bbr");

    for trial in 0..trials {
        for (order, size) in SIZES.into_iter().enumerate() {
            if only.is_some_and(|only| only != size) {
                continue;
            }
            for offset in 0..routes.len() {
                let path = routes[(trial + offset + order) % routes.len()];
                tokio::time::timeout(WAIT, async {
                    let socket = (path == "quic").then(loopback_socket);
                    let conn = match path {
                        "tcp" => {
                            caller
                                .dial(connect_tcp(&tcp).await.unwrap(), host.identity())
                                .await
                        }
                        "wss" => {
                            caller
                                .dial(
                                    ws::dial(&wss, wss_addr, &IoLimits::DEFAULT).await.unwrap(),
                                    host.identity(),
                                )
                                .await
                        }
                        "quic" => {
                            caller
                                .dial(
                                    quic.connect(socket.as_ref().unwrap()).await,
                                    host.identity(),
                                )
                                .await
                        }
                        _ => panic!("unknown transport {path}"),
                    }
                    .unwrap();
                    if idle > 0 {
                        transfer(&conn, SIZES[0]).await;
                        tokio::time::sleep(Duration::from_millis(idle)).await;
                    }
                    let (ttfb, rate) = transfer(&conn, size).await;
                    println!(
                        "NETEM,{rtt},{loss},{path},{controller},{trial},{size},{ttfb:.4},{rate:.4}"
                    );
                    conn.close(ErrorCode::Cancelled);
                    conn.closed().await;
                    drop(socket);
                })
                .await
                .unwrap_or_else(|_| panic!("{path} trial {trial}, {size} bytes timed out"));
            }
        }
    }
    host.stop().await;
}

/// An on-link address in the namespace, so the release build uses the
/// same candidate checks as a physical LAN.
const PUNCH_IP: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 1);

fn real_puncher() -> Arc<mousse_net_io::punch::Puncher> {
    use mousse_net_core::punch::{Candidate, LanInterface, LanScope};
    use mousse_net_io::punch::{Ports, Puncher};
    let (socket, inbound) = Socket::new(SocketConfig {
        v4: (PUNCH_IP, 0).into(),
        ..SocketConfig::default()
    });
    Puncher::start(
        socket,
        inbound.punch,
        Arc::new(mousse_net_io::SystemClock::new()),
        Arc::new(|ports: Ports| {
            let port = ports.v4.expect("bench LAN UDP socket");
            (
                vec![Candidate::new((PUNCH_IP, port).into())],
                LanScope {
                    lan_way: true,
                    interfaces: vec![LanInterface {
                        addr: PUNCH_IP.into(),
                        prefix: 24,
                    }],
                    loopback: false,
                },
            )
        }),
    )
}

async fn punch_relay(host: Host, puncher: Arc<mousse_net_io::punch::Puncher>) -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    puncher.serve_host(
        host.clone(),
        Arc::new(|conn| {
            tokio::spawn(serve(conn));
        }),
    );
    tokio::spawn(async move {
        while let Ok((tcp, _)) = accept_tcp(&listener).await {
            let host = host.clone();
            let puncher = puncher.clone();
            tokio::spawn(async move {
                let conn = Arc::new(host.accept_relay(tcp).await.unwrap());
                while let Some(stream) = conn.accept_stream().await {
                    assert_eq!(stream.label(), mousse_net_core::punch::PUNCH_LABEL);
                    let (host, conn, puncher) = (host.clone(), conn.clone(), puncher.clone());
                    tokio::spawn(async move { puncher.serve_punch(&host, &conn, stream).await });
                }
            });
        }
    });
    addr
}

fn millis(d: Duration) -> f64 {
    d.as_secs_f64() * 1_000.0
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "run through tools/netem-bench.sh with NETEM_TEST=mux_connect"]
async fn mux_connect() {
    use mousse_net_io::pipe::BoxPipe;

    let trials = std::env::var("NETEM_TRIALS")
        .unwrap_or_else(|_| "5".into())
        .parse::<usize>()
        .unwrap();
    let paths = std::env::var("NETEM_PATHS").unwrap_or_else(|_| "tcp,wss,quic".into());
    let paths: Vec<_> = paths.split(',').collect();
    let rtt = std::env::var("NETEM_RTT").unwrap();
    let loss = std::env::var("NETEM_LOSS").unwrap();
    let mut host = TestHost::start(new_signer()).await;
    let caller = Arc::new(new_caller(new_signer()));
    let paired = pair(&caller, &mut host, "netem-connect").await;
    paired.close(ErrorCode::Cancelled);
    paired.closed().await;

    let tcp = route_from_addr(listen(host.host.clone(), None).await);
    let wss_addr = listen(host.host.clone(), Some(tls_acceptor())).await;
    let wss = ws::WsTarget::parse(&format!("wss://{wss_addr}/mousse-net/1")).unwrap();
    let caller_punch = real_puncher();
    let relay_addr = punch_relay(host.host.clone(), real_puncher()).await;
    let relay_route = route_from_addr(relay_addr);

    for trial in 0..trials {
        for offset in 0..paths.len() {
            let path = paths[(trial + offset) % paths.len()];
            tokio::time::timeout(WAIT, async {
                let started = Instant::now();
                let mut relay_ms = 0.0;
                let mut tcp_ms = 0.0;
                let mut exchange_ms = 0.0;
                let mut candidates_ms = 0.0;
                let mut reach_ms = 0.0;
                let mut pings = 0;
                let mut dials = 0;
                let mut lost = 0;
                let (conn, outer_ms, inner_ms, hello_ms) = if path == "quic" {
                    // Measure cold relay setup separately. Its leg is
                    // loopback TCP, with the actual relay listener gate.
                    let relay = caller
                        .dial(connect_tcp(&relay_route).await.unwrap(), host.identity())
                        .await
                        .unwrap();
                    relay_ms = millis(started.elapsed());
                    let (conn, reached) = caller_punch
                        .punch(&caller, &relay, host.identity(), || Ok(()))
                        .await
                        .unwrap();
                    let timing = reached.timing;
                    candidates_ms = millis(timing.candidates);
                    exchange_ms = millis(timing.exchange);
                    reach_ms = millis(timing.reachability);
                    pings = timing.pings;
                    dials = timing.dials;
                    lost = timing.lost_packets;
                    (
                        conn,
                        millis(timing.outer_tls),
                        millis(timing.inner_tls),
                        millis(timing.hello),
                    )
                } else {
                    let (pipe, outer): (BoxPipe, f64) = match path {
                        "tcp" => {
                            let pipe = connect_tcp(&tcp).await.unwrap();
                            tcp_ms = millis(started.elapsed());
                            (Box::new(pipe), 0.0)
                        }
                        "wss" => {
                            let (pipe, timing) = ws::dial_timed(&wss, wss_addr, &IoLimits::DEFAULT)
                                .await
                                .unwrap();
                            tcp_ms = millis(timing.tcp);
                            exchange_ms = millis(timing.upgrade);
                            (Box::new(pipe), millis(timing.tls))
                        }
                        _ => panic!("unknown transport {path}"),
                    };
                    let inner = Instant::now();
                    let passed = caller.step1(pipe, host.identity()).await.unwrap();
                    let hello = Instant::now();
                    let conn = caller.dial_passed(passed).await.unwrap();
                    (conn, outer, millis(hello - inner), millis(hello.elapsed()))
                };
                let ready_ms = millis(started.elapsed());
                if path == "quic" {
                    caller.reopened(&conn).unwrap();
                }
                let response_start = Instant::now();
                let (response_ms, _) = transfer(&conn, 1).await;
                let total_ms = millis(response_start - started) + response_ms;
                let ready_ms = ready_ms - relay_ms;
                let warm_ms = total_ms - relay_ms;
                println!(
                    "CONNECT,{rtt},{loss},{path},{trial},{relay_ms:.3},{tcp_ms:.3},{candidates_ms:.3},{exchange_ms:.3},{reach_ms:.3},{pings},{dials},{lost},{outer_ms:.3},{inner_ms:.3},{hello_ms:.3},{ready_ms:.3},{response_ms:.3},{warm_ms:.3},{total_ms:.3}"
                );
                conn.close(ErrorCode::Cancelled);
                conn.closed().await;
            })
            .await
            .unwrap_or_else(|_| panic!("{path} trial {trial} timed out"));
        }
    }
    host.stop().await;
}
