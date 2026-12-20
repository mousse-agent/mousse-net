//! A relay behind a WebSocket front (`relay.md` 16): the front ends a
//! public TLS and pipes each binary message's bytes to the relay's TCP
//! port. The relay's own TLS runs inside, so its key is still pinned end
//! to end.

// The front stand-in refuses with tungstenite's own large error response.
#![allow(clippy::result_large_err)]

mod common;

use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use common::*;
use futures_util::{SinkExt, StreamExt};
use mousse_net_core::identity::SoftwareKey;
use mousse_net_core::relay::machine::AuthorizedKey;
use mousse_net_core::relay::{RelayClientKey, RelayId, RelayLimits};
use mousse_net_core::time::UnixTime;
use mousse_net_io::pipe::ws::TEST_EXTRA_ROOT_VAR;
use mousse_net_io::relay::{Proof, RelayAddr, RelayError, RelayLink, TargetLink};
use mousse_net_io::rng::os_rng;
use mousse_relay::server::{self, Running, ServerConfig};
use mousse_relay::state::StateDir;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_tungstenite::tungstenite::Message;

const SEGMENT: &str = "relay-b";

fn now() -> UnixTime {
    UnixTime(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
}

/// A test root, trusted through the debug-only extra root, and a
/// `localhost` certificate it signed; one for every test in this file.
fn front_tls() -> Arc<rustls::ServerConfig> {
    static CONFIG: OnceLock<Arc<rustls::ServerConfig>> = OnceLock::new();
    CONFIG.get_or_init(make_front_tls).clone()
}

fn make_front_tls() -> Arc<rustls::ServerConfig> {
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
        KeyPair, KeyUsagePurpose,
    };
    let ca_key = KeyPair::generate().unwrap();
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.distinguished_name
        .push(DnType::CommonName, "mousse-net front test root");
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_cert = ca.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca, ca_key);
    let leaf_key = KeyPair::generate().unwrap();
    let mut leaf = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
    leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    let leaf_cert = leaf.signed_by(&leaf_key, &issuer).unwrap();
    let dir = temp_dir("frontroot");
    std::fs::create_dir_all(&dir).unwrap();
    let root = dir.join("root.der");
    std::fs::write(&root, ca_cert.der().as_ref()).unwrap();
    std::env::set_var(TEST_EXTRA_ROOT_VAR, &root);
    let chain: Vec<CertificateDer<'static>> = vec![leaf_cert.der().clone()];
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(config)
}

/// The front: TLS, a WebSocket upgrade of `/<SEGMENT>`, then each binary
/// message's bytes to `relay` and back, as a byte-pipe proxy does.
async fn start_front(relay: SocketAddr) -> SocketAddr {
    let acceptor = tokio_rustls::TlsAcceptor::from(front_tls());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let check = |req: &tokio_tungstenite::tungstenite::handshake::server::Request,
                             res| {
                    if req.uri().path() == format!("/{SEGMENT}") {
                        Ok(res)
                    } else {
                        Err(tokio_tungstenite::tungstenite::http::Response::builder()
                            .status(404)
                            .body(None)
                            .unwrap())
                    }
                };
                let Ok(ws) = tokio_tungstenite::accept_hdr_async(tls, check).await else {
                    return;
                };
                let Ok(tcp) = tokio::net::TcpStream::connect(relay).await else {
                    return;
                };
                let (mut rd, mut wr) = tcp.into_split();
                let (mut sink, mut stream) = ws.split();
                let up = async move {
                    while let Some(Ok(msg)) = stream.next().await {
                        if let Message::Binary(b) = msg {
                            if wr.write_all(&b).await.is_err() {
                                break;
                            }
                        }
                    }
                    let _ = wr.shutdown().await;
                };
                let down = async move {
                    let mut buf = vec![0u8; 32 * 1024];
                    while let Ok(n) = rd.read(&mut buf).await {
                        if n == 0 || sink.send(Message::binary(buf[..n].to_vec())).await.is_err() {
                            break;
                        }
                    }
                    let _ = sink.close().await;
                };
                tokio::join!(up, down);
            });
        }
    });
    addr
}

async fn start_relay(udp_port: u16) -> (StateDir, Running) {
    let path = temp_dir("front-relay");
    let dir = StateDir::init(&path, "127.0.0.1:443", &mut mousse_relay::os_rng()).unwrap();
    let limits = RelayLimits::DEFAULT
        .with_overrides(&[("RELAY_STATE_POLL_MS", 100)])
        .unwrap();
    let running = server::start(ServerConfig {
        state: dir.clone(),
        listen: "127.0.0.1:0".parse().unwrap(),
        limits,
        hosted: None,
        udp_port: Some(udp_port),
    })
    .await
    .unwrap();
    (dir, running)
}

fn via(front: SocketAddr) -> RelayAddr {
    RelayAddr {
        addr: front,
        name: Some("localhost".into()),
        front: Some(SEGMENT.into()),
        udp_ip: None,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stalled_direct_handshake_leaves_time_to_register_through_front() {
    use mousse_net_core::relay::Class;
    use mousse_net_io::relay::dial_call_with_limits;

    // Accept TCP but never serve TLS. Neither REGISTER nor CALL can have
    // reached the relay, so retrying with a JOIN tag cannot help.
    let stalled = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = RelayAddr {
        addr: stalled.local_addr().unwrap(),
        name: None,
        front: None,
        udp_ip: None,
    };
    let (dir, relay) = start_relay(0).await;
    let front = start_front(relay.local_addr).await;
    let id = relay.relay_id;
    let key = Arc::new(RelayClientKey::new(SoftwareKey::generate(&mut os_rng())));
    dir.update(now(), |l| {
        l.authorized.push(AuthorizedKey::listed(key.fingerprint()))
    })
    .unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let total = Duration::from_secs(10);
    let connect = Duration::from_millis(100);
    tokio::time::timeout(Duration::from_secs(3), async {
        let registration = TargetLink::register_with_connect_limit(
            &addr,
            id,
            key.clone(),
            Proof::Register,
            total,
            connect,
        )
        .await;
        assert!(matches!(registration, Err(RelayError::Timeout)));
        let call = dial_call_with_limits(
            &addr,
            id,
            key.handle(&id),
            &key,
            Class::Interactive,
            (total, connect),
            false,
        )
        .await;
        assert!(matches!(call, Err(RelayError::Io(e)) if e.kind() == std::io::ErrorKind::TimedOut));
    })
    .await
    .expect("outer handshakes consumed the full dial budget");
    let target = TargetLink::register_with_connect_limit(
        &via(front),
        id,
        key.clone(),
        Proof::Register,
        total,
        total,
    )
    .await
    .expect("same registration through the front");
    assert_eq!(target.handle(), key.handle(&id));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_target_registers_through_a_front_on_version_1() {
    let (dir, relay) = start_relay(0).await;
    let front = start_front(relay.local_addr).await;
    let link = within(
        "link",
        RelayLink::connect_as(&via(front), relay.relay_id, WAIT, true),
    )
    .await
    .expect("linked through the front");
    // The relay's IP is behind the front: no UDP observation.
    assert_eq!(link.version(), 1);
    assert_eq!(link.udp_addr(), None);
    let reg = Arc::new(RelayClientKey::new(SoftwareKey::generate(&mut os_rng())));
    dir.update(now(), |l| {
        l.authorized.push(AuthorizedKey::listed(reg.fingerprint()))
    })
    .unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let target = within(
        "register",
        TargetLink::register(
            &via(front),
            relay.relay_id,
            reg.clone(),
            Proof::Register,
            WAIT,
        ),
    )
    .await
    .expect("registered through the front");
    assert_eq!(target.handle(), reg.handle(&relay.relay_id));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_relay_key_is_pinned_through_the_front() {
    let (_dir, relay) = start_relay(0).await;
    let front = start_front(relay.local_addr).await;
    let err = within(
        "link",
        RelayLink::connect(&via(front), RelayId([9; 32]), WAIT),
    )
    .await
    .expect_err("another relay id");
    assert!(matches!(err, RelayError::WrongRelay), "{err:?}");
    let mut bad = via(front);
    bad.front = Some("elsewhere".into());
    let err = within("link", RelayLink::connect(&bad, relay.relay_id, WAIT))
        .await
        .expect_err("the front refuses another path");
    assert!(matches!(err, RelayError::Upgrade(_)), "{err:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn with_the_relays_own_ip_a_fronted_link_observes_there() {
    let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = udp.local_addr().unwrap().port();
    drop(udp);
    let (_dir, relay) = start_relay(port).await;
    let observe_at = relay.udp_addr.expect("observation on");
    let front = start_front(relay.local_addr).await;
    let mut addr = via(front);
    addr.udp_ip = Some(observe_at.ip());
    let link = within(
        "link",
        RelayLink::connect_as(&addr, relay.relay_id, WAIT, true),
    )
    .await
    .expect("linked through the front");
    assert_eq!(link.version(), 2);
    assert_eq!(link.udp_addr(), Some(observe_at));
    // Without it: version 1, as before.
    let link = within(
        "link",
        RelayLink::connect_as(&via(front), relay.relay_id, WAIT, true),
    )
    .await
    .expect("linked through the front");
    assert_eq!((link.version(), link.udp_addr()), (1, None));
}
