//! The UDP front (`docs/front-udp.md`) at the socket: a fake desktop
//! service on loopback exchanges framed datagrams with a front-mode
//! [`Socket`]. Punch datagrams (`0x02`) stand in for all traffic: they take
//! the same path as QUIC through the demux.
#![cfg(feature = "quic")]

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use mousse_net_io::quic::front::{encode, DIR_IN, DIR_OUT, HEADER_LEN};
use mousse_net_io::quic::{FrontLink, FrontPeer, FrontToken, Socket, SocketError};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

const WAIT: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(300);

fn token() -> FrontToken {
    FrontToken::new([0x5a; 16])
}

/// A fake service's loopback socket for one family.
struct Service {
    sock: UdpSocket,
    ext_port: u16,
}

impl Service {
    async fn new(ext_port: u16) -> Self {
        Self {
            sock: UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap(),
            ext_port,
        }
    }

    fn peer(&self) -> FrontPeer {
        FrontPeer {
            ext_port: self.ext_port,
            loop_port: self.sock.local_addr().unwrap().port(),
        }
    }

    /// Deliver `payload` from `remote` to the helper's loopback `port`.
    async fn deliver(
        &self,
        port: u16,
        remote: SocketAddr,
        tok: &FrontToken,
        dir: u8,
        payload: &[u8],
    ) {
        let d = encode(dir, remote, tok, payload);
        self.sock
            .send_to(&d, (Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();
    }

    /// The next datagram the helper sent, as (source, bytes).
    async fn next(&self) -> (SocketAddr, Vec<u8>) {
        let mut buf = vec![0u8; 70_000];
        let (n, from) = tokio::time::timeout(WAIT, self.sock.recv_from(&mut buf))
            .await
            .expect("the helper sent nothing")
            .unwrap();
        buf.truncate(n);
        (from, buf)
    }
}

struct Setup {
    link: Arc<FrontLink>,
    socket: Arc<Socket>,
    punch: mpsc::Receiver<mousse_net_io::quic::Datagram>,
}

fn setup() -> Setup {
    let link = Arc::new(FrontLink::new(token()).unwrap());
    let (socket, inbound) = Socket::new_front(link.clone());
    Setup {
        link,
        socket,
        punch: inbound.punch,
    }
}

fn punch_bytes(n: u8) -> Vec<u8> {
    vec![0x02, n, 1, 2, 3]
}

async fn received(
    rx: &mut mpsc::Receiver<mousse_net_io::quic::Datagram>,
    within: Duration,
) -> Option<mousse_net_io::quic::Datagram> {
    tokio::time::timeout(within, rx.recv()).await.ok().flatten()
}

/// Both families, both directions: what the helper sends reaches the
/// service framed with the true remote and the token, from the helper's
/// loopback port; what the service delivers reaches the demux with the
/// true remote as its source. The helper's local port is the service's
/// network port.
#[tokio::test]
async fn datagrams_cross_the_front_both_ways_on_both_families() {
    let mut s = setup();
    let v4 = Service::new(40_004).await;
    let v6 = Service::new(40_006).await;
    s.link.set_peers(Some(v4.peer()), Some(v6.peer()));
    s.socket.network_changed();
    for (ipv6, svc, remote) in [
        (
            false,
            &v4,
            "203.0.113.5:4433".parse::<SocketAddr>().unwrap(),
        ),
        (true, &v6, "[2001:db8::5]:4433".parse().unwrap()),
    ] {
        let local = s.socket.local_addr(ipv6).unwrap();
        assert_eq!(local.port(), svc.ext_port);
        s.socket.send_raw(&punch_bytes(1), remote).await.unwrap();
        let (from, d) = svc.next().await;
        assert_eq!(
            from,
            SocketAddr::from((Ipv4Addr::LOCALHOST, s.link.loop_port(ipv6)))
        );
        assert_eq!(d, encode(DIR_OUT, remote, &token(), &punch_bytes(1)));
        svc.deliver(
            s.link.loop_port(ipv6),
            remote,
            &token(),
            DIR_IN,
            &punch_bytes(2),
        )
        .await;
        let got = received(&mut s.punch, WAIT)
            .await
            .expect("nothing reached the demux");
        assert_eq!(got.from, remote);
        assert_eq!(got.bytes, punch_bytes(2));
    }
}

/// A datagram with a wrong token, a reflected direction, or from another
/// loopback port is dropped; a good one after them still gets through.
/// Each fails under its control: `front-udp-skip-token`,
/// `front-udp-reflect`, `front-udp-any-peer`.
#[tokio::test]
async fn a_wrong_token_direction_or_source_port_is_dropped() {
    let mut s = setup();
    let svc = Service::new(40_004).await;
    s.link.set_peers(Some(svc.peer()), None);
    s.socket.network_changed();
    s.socket.local_addr(false).unwrap();
    let port = s.link.loop_port(false);
    let remote: SocketAddr = "203.0.113.5:4433".parse().unwrap();

    let wrong = FrontToken::new([0x5b; 16]);
    svc.deliver(port, remote, &wrong, DIR_IN, &punch_bytes(1))
        .await;
    assert!(
        received(&mut s.punch, QUIET).await.is_none(),
        "a wrong token passed"
    );

    svc.deliver(port, remote, &token(), DIR_OUT, &punch_bytes(2))
        .await;
    assert!(
        received(&mut s.punch, QUIET).await.is_none(),
        "a reflected datagram passed"
    );

    let stranger = Service::new(0).await;
    stranger
        .deliver(port, remote, &token(), DIR_IN, &punch_bytes(3))
        .await;
    assert!(
        received(&mut s.punch, QUIET).await.is_none(),
        "another loopback port passed"
    );

    svc.deliver(port, remote, &token(), DIR_IN, &punch_bytes(4))
        .await;
    let got = received(&mut s.punch, WAIT)
        .await
        .expect("the good one was lost");
    assert_eq!(got.bytes, punch_bytes(4));
}

/// Before the service binds a family, it does not exist: the helper binds
/// nothing on the network for it and sends nothing. Fails under
/// `front-binds-udp`.
#[tokio::test]
async fn an_unbound_family_binds_nothing() {
    let s = setup();
    assert!(matches!(
        s.socket.local_addr(false),
        Err(SocketError::FrontUnbound)
    ));
    assert!(!s.socket.is_bound(false));
    assert!(matches!(
        s.socket
            .send_raw(&punch_bytes(1), "203.0.113.5:1".parse().unwrap())
            .await,
        Err(SocketError::FrontUnbound)
    ));
}

/// A rebind moves the family to the service's new sockets: its local port
/// becomes the new network port and sends go to the new loopback peer
/// only. A suspend stops all sending.
#[tokio::test]
async fn a_rebind_moves_to_the_new_service_sockets_and_a_suspend_stops() {
    let s = setup();
    let old = Service::new(40_004).await;
    s.link.set_peers(Some(old.peer()), None);
    s.socket.network_changed();
    assert_eq!(s.socket.local_addr(false).unwrap().port(), 40_004);

    let new = Service::new(40_014).await;
    assert!(s.link.set_peers(Some(new.peer()), None));
    s.socket.network_changed();
    assert_eq!(s.socket.local_addr(false).unwrap().port(), 40_014);
    let remote: SocketAddr = "203.0.113.5:4433".parse().unwrap();
    s.socket.send_raw(&punch_bytes(1), remote).await.unwrap();
    let (_, d) = new.next().await;
    assert_eq!(&d[HEADER_LEN..], &punch_bytes(1)[..]);
    let mut buf = [0u8; 100];
    assert!(
        tokio::time::timeout(QUIET, old.sock.recv_from(&mut buf))
            .await
            .is_err(),
        "the old service socket still got traffic"
    );

    s.link.clear_peers();
    s.socket.suspend();
    assert!(matches!(
        s.socket.send_raw(&punch_bytes(2), remote).await,
        Err(SocketError::Suspended)
    ));
    s.socket.resume().await.unwrap();
    // Resumed, but the service has bound nothing yet.
    assert!(matches!(
        s.socket.local_addr(false),
        Err(SocketError::FrontUnbound)
    ));
}
