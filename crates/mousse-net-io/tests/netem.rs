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
                        serve(host.accept_admitted(pipe, slot).await.unwrap()).await;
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
                    host.accept(pipe).await.unwrap()
                } else {
                    host.accept(tcp).await.unwrap()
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
