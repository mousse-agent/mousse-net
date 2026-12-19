//! Relay version 2 (UDP observation, `relay.md` 15) against a real
//! `mousse-relay` on loopback: version choice in both directions, tokens
//! on both legs of a call, a probe that reports the socket's address, and
//! a relay whose UDP port cannot be bound.

mod common;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use common::*;
use mousse_net_core::identity::SoftwareKey;
use mousse_net_core::relay::machine::AuthorizedKey;
use mousse_net_core::relay::{Class, RelayClientKey, RelayId, RelayLimits};
use mousse_net_core::time::UnixTime;
use mousse_net_io::relay::{
    dial_call_as, AllowSet, Observer, Proof, RelayAddr, RelayLink, TargetEvent, TargetLink,
};
use mousse_net_io::rng::os_rng;
use mousse_relay::server::{self, Running, ServerConfig};
use mousse_relay::state::{hex, StateDir};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};

fn key() -> Arc<RelayClientKey> {
    Arc::new(RelayClientKey::new(SoftwareKey::generate(&mut os_rng())))
}

fn now() -> UnixTime {
    UnixTime(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
}

struct TestRelay {
    dir: StateDir,
    path: PathBuf,
    running: Option<Running>,
}

impl TestRelay {
    /// A relay asked for UDP observation on `udp_port` (0 = off; use
    /// [`any_udp_port`] for a free one).
    async fn start(udp_port: u16) -> Self {
        let path = std::env::temp_dir().join(format!(
            "mousse-net-io-observe-{}",
            hex(&mousse_net_io::rng::random_bytes::<8>())
        ));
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
        Self {
            dir,
            path,
            running: Some(running),
        }
    }

    fn running(&self) -> &Running {
        self.running.as_ref().unwrap()
    }

    fn id(&self) -> RelayId {
        self.running().relay_id
    }

    fn addr(&self) -> RelayAddr {
        RelayAddr {
            addr: self.running().local_addr,
            name: None,
            front: None,
            udp_ip: None,
        }
    }

    async fn authorize(&self, key: &RelayClientKey) {
        self.dir
            .update(now(), |l| {
                l.authorized.push(AuthorizedKey::listed(key.fingerprint()))
            })
            .unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}

impl Drop for TestRelay {
    fn drop(&mut self) {
        drop(self.running.take());
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// A free UDP port on loopback (bound and released).
async fn any_udp_port() -> u16 {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    s.local_addr().unwrap().port()
}

async fn version(relay: &TestRelay, offer_v2: bool) -> (u64, Option<std::net::SocketAddr>) {
    let link = RelayLink::connect_as(&relay.addr(), relay.id(), WAIT, offer_v2)
        .await
        .unwrap();
    (link.version(), link.udp_addr())
}

#[tokio::test]
async fn versions_are_chosen_in_both_directions() {
    let on = TestRelay::start(any_udp_port().await).await;
    let udp = on.running().udp_addr.expect("observation on");
    // A new client gets version 2 and the relay's UDP address.
    assert_eq!(version(&on, true).await, (2, Some(udp)));
    // An old client (version 1 only) on a new relay: version 1, no port.
    assert_eq!(version(&on, false).await, (1, None));
    // A new client on a relay with observation off, which is exactly a
    // version 1 relay on the wire: version 1.
    let off = TestRelay::start(0).await;
    assert!(off.running().udp_addr.is_none());
    assert_eq!(version(&off, true).await, (1, None));
    assert_eq!(version(&off, false).await, (1, None));
    assert_eq!(off.dir.observe_status().as_deref(), Some("off"));
    assert_eq!(on.dir.observe_status(), Some(format!("on {}", udp.port())));
}

#[tokio::test]
async fn a_udp_port_that_cannot_be_bound_turns_observation_off() {
    let taken = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = taken.local_addr().unwrap().port();
    let relay = TestRelay::start(port).await;
    // The relay runs, without observation.
    assert!(relay.running().udp_addr.is_none());
    assert_eq!(version(&relay, true).await, (1, None));
    let status = relay.dir.observe_status().unwrap();
    assert!(status.starts_with("failed: cannot bind"), "{status}");
}

/// A call through a version 2 relay: both legs get a token, and a probe
/// from a plain UDP socket reports that socket's address.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn both_call_legs_observe_their_address() {
    let relay = TestRelay::start(any_udp_port().await).await;
    let reg = key();
    relay.authorize(&reg).await;
    let caller = key();
    let link = TargetLink::register(&relay.addr(), relay.id(), reg, Proof::Register, WAIT)
        .await
        .unwrap()
        .with_observe(true);
    let handle = link.handle();
    let (_allow, allow_rx) = watch::channel(AllowSet {
        callers: vec![caller.fingerprint()],
        invitations: Vec::new(),
    });
    let (_commands, commands_rx) = mpsc::unbounded_channel();
    let (events_tx, mut events) = mpsc::unbounded_channel();
    let _task = tokio::spawn(link.run(
        allow_rx,
        commands_rx,
        events_tx,
        Duration::from_secs(10),
        Duration::from_secs(60),
        4,
    ));
    // The allow-set is in before the call.
    loop {
        match within("allow-set", events.recv()).await.unwrap() {
            TargetEvent::AllowSetOk { .. } => break,
            _ => continue,
        }
    }
    let mut pipe = dial_call_as(
        &relay.addr(),
        relay.id(),
        handle,
        &caller,
        Class::Interactive,
        WAIT,
        true,
    )
    .await
    .unwrap();
    let mut accepted = loop {
        match within("incoming", events.recv()).await.unwrap() {
            TargetEvent::Incoming { pipe, .. } => break pipe,
            _ => continue,
        }
    };
    let udp = relay.running().udp_addr.unwrap();
    let tokens = [
        pipe.take_observe_token().expect("caller token"),
        accepted.take_observe_token().expect("accept leg token"),
    ];
    for token in &tokens {
        assert_eq!(token.relay_udp(), udp);
        let socket = Observer::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let seen = socket.observe(token).await;
        assert_eq!(seen, Some(socket.socket().local_addr().unwrap()));
    }
    // Two observations at once on one socket do not drop each other's
    // replies.
    let socket = Observer::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let me = Some(socket.socket().local_addr().unwrap());
    let (a, b) = tokio::join!(socket.observe(&tokens[0]), socket.observe(&tokens[1]));
    assert_eq!((a, b), (me, me));

    // The shared QUIC socket observes through its own `0x01` channel.
    #[cfg(feature = "quic")]
    {
        use mousse_net_io::punch::ObserveChannel;
        use mousse_net_io::quic::{Socket, SocketConfig};
        let (shared, inbound) = Socket::new(SocketConfig {
            v4: (std::net::Ipv4Addr::LOCALHOST, 0).into(),
            ..SocketConfig::default()
        });
        let me = shared.local_addr(false).unwrap();
        let observer = Observer::new(ObserveChannel::new(shared, inbound.observe));
        assert_eq!(observer.observe(&tokens[0]).await, Some(me));
    }
}

/// A probe under a made-up token gets no datagram back at all.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_forged_token_gets_no_answer() {
    let relay = TestRelay::start(any_udp_port().await).await;
    let udp = relay.running().udp_addr.unwrap();
    let keys = mousse_net_core::relay::ObserveSecret::from_bytes([7; 32]).keys();
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for n in 0..3u8 {
        let probe = mousse_net_core::relay::observe::build_probe(&keys, &[n; 16]);
        socket.send_to(&probe, udp).await.unwrap();
    }
    let mut buf = [0u8; 1500];
    let got = tokio::time::timeout(Duration::from_millis(700), socket.recv_from(&mut buf)).await;
    assert!(got.is_err(), "the relay answered: {got:?}");
}

/// A relay stopped and started again at once gets its UDP port back.
#[tokio::test]
async fn a_restart_binds_the_same_udp_port() {
    let port = any_udp_port().await;
    let mut first = TestRelay::start(port).await;
    assert!(first.running().udp_addr.is_some());
    first.running.take().unwrap().stop().await.unwrap();
    let second = TestRelay::start(port).await;
    assert_eq!(second.running().udp_addr.map(|a| a.port()), Some(port));
}
