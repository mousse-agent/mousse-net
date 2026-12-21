//! The relay dialer against two real `mousse-relay`s on loopback, one of
//! them behind a proxy that accepts connections and then forwards nothing
//! (a grey failure: the TCP connect works, nothing after it does).
//!
//! The call is won by the clean relay one stagger after the stalled one
//! started, the stalled relay cools off for five minutes, the next call
//! goes straight to the clean one, and the winning pipe still carries its
//! observe token with the relay's UDP address.

mod common;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use common::*;
use mousse_net_core::identity::SoftwareKey;
use mousse_net_core::relay::machine::AuthorizedKey;
use mousse_net_core::relay::{Class, RelayClientKey, RelayId, RelayLimits};
use mousse_net_core::relay_endpoint::{RelayEndpoint, RelayRoute};
use mousse_net_core::time::UnixTime;
use mousse_net_io::pipe::AddrPolicy;
use mousse_net_io::pool::{TargetHealth, COOL_OFF, STAGGER};
use mousse_net_io::relay::{
    AllowSet, Proof, RelayAddr, RelayDialer, RelayError, RelayScope, TargetCommand, TargetEvent,
    TargetLink,
};
use mousse_net_io::rng::os_rng;
use mousse_relay::server::{self, Running, ServerConfig};
use mousse_relay::state::{hex, StateDir};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;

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

/// A `mousse-relay` on 127.0.0.1 with observation on.
struct TestRelay {
    dir: StateDir,
    path: PathBuf,
    running: Option<Running>,
}

impl TestRelay {
    async fn start() -> Self {
        let path = std::env::temp_dir().join(format!(
            "mousse-net-io-dialer-{}",
            hex(&mousse_net_io::rng::random_bytes::<8>())
        ));
        let dir = StateDir::init(&path, "127.0.0.1:443", &mut mousse_relay::os_rng()).unwrap();
        let limits = RelayLimits::DEFAULT
            .with_overrides(&[("RELAY_STATE_POLL_MS", 100)])
            .unwrap();
        // A free UDP port for observation (0 would turn it off).
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_port = udp.local_addr().unwrap().port();
        drop(udp);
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

/// Takes every connection and forwards nothing; counts them.
struct StallProxy {
    addr: SocketAddr,
    taken: Arc<AtomicUsize>,
    _task: JoinHandle<()>,
}

impl StallProxy {
    async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let taken = Arc::new(AtomicUsize::new(0));
        let task = tokio::spawn({
            let taken = taken.clone();
            async move {
                let mut parked = Vec::new();
                while let Ok((inbound, _)) = listener.accept().await {
                    taken.fetch_add(1, Ordering::SeqCst);
                    parked.push(inbound);
                }
            }
        });
        Self {
            addr,
            taken,
            _task: task,
        }
    }
}

/// A target registered on a relay; dropping it ends the registration.
struct Registered {
    handle: [u8; 32],
    _task: JoinHandle<RelayError>,
    _serve: JoinHandle<()>,
    _commands: mpsc::UnboundedSender<TargetCommand>,
    _allow: watch::Sender<AllowSet>,
}

/// A target registered on `relay`, letting `caller` in.
async fn register(relay: &TestRelay, caller: &RelayClientKey) -> Registered {
    let reg = key();
    relay.authorize(&reg).await;
    let addr = RelayAddr {
        addr: relay.running().local_addr,
        name: None,
    };
    let link = within(
        "register",
        TargetLink::register(&addr, relay.id(), reg, Proof::Register, WAIT),
    )
    .await
    .expect("registered");
    let handle = link.handle();
    let (allow, allow_rx) = watch::channel(AllowSet {
        callers: vec![caller.fingerprint()],
        invitations: Vec::new(),
    });
    let (commands, commands_rx) = mpsc::unbounded_channel();
    let (events_tx, mut events) = mpsc::unbounded_channel();
    let task = tokio::spawn(link.with_observe(true).run(
        allow_rx,
        commands_rx,
        events_tx,
        Duration::from_secs(10),
        Duration::from_secs(600),
        8,
    ));
    within("first allow-set", async {
        while !matches!(events.recv().await, Some(TargetEvent::AllowSetOk { .. })) {}
    })
    .await;
    // Keep accepted legs open; the test only needs the splice.
    let serve = tokio::spawn(async move {
        let mut legs = Vec::new();
        while let Some(event) = events.recv().await {
            if let TargetEvent::Incoming { pipe, .. } = event {
                legs.push(pipe);
            }
        }
    });
    Registered {
        handle,
        _task: task,
        _serve: serve,
        _commands: commands,
        _allow: allow,
    }
}

fn route(addr: SocketAddr, relay: RelayId, handle: [u8; 32]) -> RelayRoute {
    RelayRoute {
        endpoint: RelayEndpoint::parse(&addr.to_string()).unwrap(),
        relay,
        handle,
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_grey_relay_loses_the_race_and_cools_off_for_five_minutes() {
    let stalled = TestRelay::start().await;
    let clean = TestRelay::start().await;
    let proxy = StallProxy::start().await;
    let caller = key();
    let on_stalled = register(&stalled, &caller).await;
    let on_clean = register(&clean, &caller).await;
    // The stalled relay is reached through the proxy only, and comes first.
    let routes = [
        route(proxy.addr, stalled.id(), on_stalled.handle),
        route(clean.running().local_addr, clean.id(), on_clean.handle),
    ];
    let dialer = RelayDialer::new(AddrPolicy::debug());
    let budget = Duration::from_secs(10);

    let t0 = Instant::now();
    let won = dialer
        .call(&routes, &caller, Class::Interactive, budget)
        .await
        .expect("a call through the clean relay");
    let took = t0.elapsed();
    assert_eq!(won.target.route.relay, clean.id());
    assert!(took >= STAGGER, "{took:?}");
    assert!(took < STAGGER + Duration::from_millis(500), "{took:?}");
    assert_eq!(proxy.taken.load(Ordering::SeqCst), 1);
    // The winning leg still observes on the clean relay's UDP address.
    let mut pipe = won.conn;
    let token = pipe.take_observe_token().expect("observe token");
    assert_eq!(Some(token.relay_udp()), clean.running().udp_addr);
    assert!(matches!(
        dialer.pool().health(&won.target.key()),
        TargetHealth::Healthy { .. }
    ));
    let stalled_key = (stalled.id(), proxy.addr);
    let until = match dialer.pool().health(&stalled_key) {
        TargetHealth::Degraded { until } => until,
        other => panic!("{other:?}"),
    };
    let left = until - Instant::now();
    assert!(
        left > COOL_OFF - Duration::from_secs(1) && left <= COOL_OFF,
        "{left:?}"
    );

    // The next call goes straight to the clean relay.
    let t1 = Instant::now();
    let again = dialer
        .call(&routes, &caller, Class::Interactive, budget)
        .await
        .expect("a second call");
    assert_eq!(again.target.route.relay, clean.id());
    assert!(t1.elapsed() < STAGGER, "{:?}", t1.elapsed());
    assert_eq!(
        proxy.taken.load(Ordering::SeqCst),
        1,
        "the grey relay was not tried"
    );

    // Five minutes on (paused clock), the stalled relay has cooled off.
    tokio::time::pause();
    tokio::time::advance(left - Duration::from_secs(1)).await;
    assert!(matches!(
        dialer.pool().health(&stalled_key),
        TargetHealth::Degraded { until } if until > Instant::now()
    ));
    tokio::time::advance(Duration::from_secs(2)).await;
    assert!(matches!(
        dialer.pool().health(&stalled_key),
        TargetHealth::Degraded { until } if until <= Instant::now()
    ));
    let order = dialer.pool().order([stalled_key, won.target.key()]);
    assert_eq!(order, vec![won.target.key(), stalled_key]);
}

#[tokio::test(flavor = "current_thread")]
async fn a_probe_times_the_relay_and_registration_races_its_addresses() {
    let relay = TestRelay::start().await;
    let proxy = StallProxy::start().await;
    let dialer = RelayDialer::new(AddrPolicy::debug());
    let endpoints = [
        RelayEndpoint::parse(&proxy.addr.to_string()).unwrap(),
        RelayEndpoint::parse(&relay.running().local_addr.to_string()).unwrap(),
    ];
    let rtt = dialer
        .probe(
            relay.id(),
            &endpoints,
            RelayScope::Own,
            Duration::from_secs(5),
        )
        .await
        .expect("probed");
    assert!(rtt < Duration::from_secs(1), "{rtt:?}");
    let reg = key();
    relay.authorize(&reg).await;
    let t0 = Instant::now();
    let won = dialer
        .register(
            relay.id(),
            &endpoints,
            RelayScope::Own,
            reg.clone(),
            Proof::Register,
            Duration::from_secs(5),
        )
        .await
        .expect("registered");
    assert_eq!(won.conn.handle(), reg.handle(&relay.id()));
    assert_eq!(won.target.addr.addr, relay.running().local_addr);
    // The probe already cooled the stalled address off: registration went
    // straight to the relay.
    assert!(t0.elapsed() < STAGGER, "{:?}", t0.elapsed());
}

/// Forwards to `target`, holding every client-to-relay chunk back by
/// `delay` (relay to client goes at once). Held bytes still reach the relay
/// after the client hung up, as they would on a slow path.
struct UpstreamDelay {
    addr: SocketAddr,
    _task: JoinHandle<()>,
}

impl UpstreamDelay {
    async fn start(target: SocketAddr, delay: Duration) -> Self {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            while let Ok((inbound, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let Ok(out) = tokio::net::TcpStream::connect(target).await else {
                        return;
                    };
                    let (mut in_r, mut in_w) = inbound.into_split();
                    let (mut out_r, mut out_w) = out.into_split();
                    let (tx, mut rx) = mpsc::unbounded_channel::<(Instant, Vec<u8>)>();
                    tokio::spawn(async move {
                        let mut buf = vec![0u8; 16_384];
                        while let Ok(n) = in_r.read(&mut buf).await {
                            if n == 0
                                || tx
                                    .send((Instant::now() + delay, buf[..n].to_vec()))
                                    .is_err()
                            {
                                break;
                            }
                        }
                    });
                    tokio::spawn(async move {
                        while let Some((at, bytes)) = rx.recv().await {
                            tokio::time::sleep_until(at).await;
                            if out_w.write_all(&bytes).await.is_err() {
                                break;
                            }
                        }
                    });
                    let _ = tokio::io::copy(&mut out_r, &mut in_w).await;
                });
            }
        });
        Self { addr, _task: task }
    }
}

/// One address of the relay is slow towards it. Registration races only
/// the outer connection and sends `REGISTER` on the winner alone, so no
/// slower attempt's `REGISTER` reaches the relay later and replaces the
/// winning registration (the relay closes a replaced one with 4005).
#[tokio::test(flavor = "current_thread")]
async fn a_slower_attempt_never_replaces_the_winning_registration() {
    let relay = TestRelay::start().await;
    let slow = UpstreamDelay::start(relay.running().local_addr, Duration::from_millis(330)).await;
    let reg = key();
    relay.authorize(&reg).await;
    let dialer = RelayDialer::new(AddrPolicy::debug());
    let endpoints = [
        RelayEndpoint::parse(&slow.addr.to_string()).unwrap(),
        RelayEndpoint::parse(&relay.running().local_addr.to_string()).unwrap(),
    ];
    let won = dialer
        .register(
            relay.id(),
            &endpoints,
            RelayScope::Own,
            reg,
            Proof::Register,
            Duration::from_secs(5),
        )
        .await
        .expect("registered");
    let (_allow, allow_rx) = watch::channel(AllowSet::default());
    let (_commands, commands_rx) = mpsc::unbounded_channel();
    let (events_tx, _events) = mpsc::unbounded_channel();
    let task = tokio::spawn(won.conn.run(
        allow_rx,
        commands_rx,
        events_tx,
        Duration::from_secs(10),
        Duration::from_secs(600),
        8,
    ));
    tokio::time::sleep(Duration::from_millis(1500)).await;
    if task.is_finished() {
        panic!("the registration ended: {:?}", task.await.unwrap());
    }
}
