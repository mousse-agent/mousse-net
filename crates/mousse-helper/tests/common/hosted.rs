//! Hosted relays for the helper's end-to-end tests (Phase 4): real
//! `mousse-relay` processes in hosted mode (in this test process, in their
//! own runtime) and the two Plus test stand-ins, both test fixtures:
//!
//! - the relay side's issuer stand-in (`mousse-relay-plus`'s
//!   `test_issuer_standin.rs`): boot records, heartbeats and usage reports;
//! - the endpoint side's stand-in (`plus_standin.rs`): link, tokens, the
//!   fleet, admission, leases, directory and inbox.
//!
//! Each relay pins the endpoint stand-in's throwaway issuer key, so the
//! admission tokens and blocks the helper gets are the ones the relay
//! checks. A thread carries the finals the relays report over to the
//! endpoint stand-in, as Plus would. Test files include it with `#[path]`
//! and declare `test_issuer_standin` at their root.
#![allow(dead_code)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use mousse_net_core::identity::SoftwareKey;
use mousse_net_core::relay::{RelayId, RelayLimits};
use mousse_net_core::relay_hosted::HostedLimits;
use mousse_net_io::relay::{RelayAddr, RelayLink};
use mousse_relay::server::{self, HostedConfig, Running, ServerConfig, ISSUER_KEYS_FILE};
use mousse_relay::state::{hex, StateDir};
use mousse_relay_plus::settings::{HostedSettings, PlusUrl};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::{mpsc, watch};

use crate::common::plus_standin::PlusStandIn;
use crate::test_issuer_standin::TestIssuerStandIn;

const WAIT: Duration = Duration::from_secs(20);

/// One hosted relay.
pub struct HostedRelay {
    pub id: RelayId,
    pub key: [u8; 65],
    pub addr: SocketAddr,
    path: PathBuf,
    running: Option<Running>,
    /// A forwarder Plus lists instead of `addr`, and the connections open
    /// through it ([`Fleet::front`]).
    front: Option<(SocketAddr, Arc<AtomicUsize>)>,
}

/// Counts a forwarded connection as open until both directions end.
struct Open(Arc<AtomicUsize>);

impl Drop for Open {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Hand on what `from` sends, each piece `late`.
async fn arrive_late(mut from: OwnedReadHalf, mut to: OwnedWriteHalf, late: Duration) {
    let (queue, mut queued) = mpsc::unbounded_channel::<(tokio::time::Instant, Vec<u8>)>();
    let read = async move {
        let mut buf = vec![0; 16_384];
        while let Ok(n @ 1..) = from.read(&mut buf).await {
            let _ = queue.send((tokio::time::Instant::now() + late, buf[..n].to_vec()));
        }
    };
    let write = async move {
        while let Some((at, bytes)) = queued.recv().await {
            tokio::time::sleep_until(at).await;
            if to.write_all(&bytes).await.is_err() {
                return;
            }
        }
        let _ = to.shutdown().await;
    };
    tokio::join!(read, write);
}

/// Plus (both stand-ins) and its relay fleet.
pub struct Fleet {
    pub rt: tokio::runtime::Runtime,
    pub plus: Arc<PlusStandIn>,
    pub issuer: Arc<TestIssuerStandIn>,
    pub relays: Vec<HostedRelay>,
    /// Forwarders added with [`Fleet::add_front`]: relay, address, open
    /// connections, and whether each hangs ([`Fleet::hang_front`]).
    fronts: Vec<(usize, SocketAddr, Arc<AtomicUsize>, watch::Sender<bool>)>,
    /// How late everything arrives on what a forwarder takes from now on
    /// ([`Fleet::slow_new`]), in milliseconds.
    late: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    bridge: Option<std::thread::JoinHandle<()>>,
}

impl Fleet {
    /// Plus and `n` hosted relays; the fleet Plus lists is the first one.
    pub fn start(n: usize) -> Self {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let plus = Arc::new(PlusStandIn::start());
        let issuer = Arc::new(rt.block_on(TestIssuerStandIn::start(77)));
        let mut relays = Vec::new();
        for i in 0..n {
            relays.push(start_relay(&rt, &plus, &issuer, i));
        }
        let stop = Arc::new(AtomicBool::new(false));
        let bridge = std::thread::spawn({
            let plus = plus.clone();
            let issuer = issuer.clone();
            let stop = stop.clone();
            move || {
                while !stop.load(Ordering::SeqCst) {
                    for (lease, _, _, _, done) in plus.leases() {
                        if !done && issuer.final_of(lease).is_some() {
                            plus.finalize_lease(lease);
                        }
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        });
        let fleet = Self {
            rt,
            plus,
            issuer,
            relays,
            fronts: Vec::new(),
            late: Arc::default(),
            stop,
            bridge: Some(bridge),
        };
        fleet.list(&[0]);
        fleet
    }

    /// The fleet Plus lists: these relays, in this order, unloaded.
    pub fn list(&self, which: &[usize]) {
        let loads: Vec<(usize, u8)> = which.iter().map(|&i| (i, 0)).collect();
        self.list_loaded(&loads);
    }

    /// The fleet Plus lists: these relays with their load percent, in
    /// this order.
    pub fn list_loaded(&self, which: &[(usize, u8)]) {
        self.plus.set_relays(
            which
                .iter()
                .map(|&(i, load)| {
                    let r = &self.relays[i];
                    let addr = r.front.as_ref().map_or(r.addr, |(front, _)| *front);
                    (r.key, "test".to_owned(), vec![addr.to_string()], load)
                })
                .collect(),
        );
    }

    /// Put a forwarder in front of relay `i` that counts the connections
    /// open through it, and list it in place of the relay (in the listed
    /// order, unloaded). Before a helper reads the fleet.
    pub fn front(&mut self, i: usize, listed: &[usize]) {
        let (addr, open, _) = self.start_front(i);
        self.relays[i].front = Some((addr, open));
        self.list(listed);
    }

    /// Another counting forwarder in front of relay `i` (see
    /// [`Fleet::front`]), not listed yet: its number, for
    /// [`Fleet::list_front`] and [`Fleet::open_through`]. One per computer
    /// counts each computer's connections apart.
    pub fn add_front(&mut self, i: usize) -> usize {
        let (addr, open, hang) = self.start_front(i);
        self.fronts.push((i, addr, open, hang));
        self.fronts.len() - 1
    }

    /// The fleet Plus lists from now on: forwarder `f`'s relay, through
    /// `f`. A helper keeps the address it read when it chose the relay.
    pub fn list_front(&self, f: usize) {
        let (i, addr, ..) = &self.fronts[f];
        let r = &self.relays[*i];
        self.plus
            .set_relays(vec![(r.key, "test".to_owned(), vec![addr.to_string()], 0)]);
    }

    /// Connections open through forwarder `f` ([`Fleet::add_front`]).
    pub fn open_through(&self, f: usize) -> usize {
        self.fronts[f].2.load(Ordering::SeqCst)
    }

    /// Forwarder `f` goes silent (`true`): its connections stay open, but
    /// nothing sent on them arrives any more, then or later. `false` drops
    /// them and forwards new ones again.
    pub fn hang_front(&self, f: usize, hang: bool) {
        self.fronts[f].3.send_replace(hang);
    }

    /// On connections the forwarders take from now on everything arrives
    /// `late`. The ones open already stay as fast as they were.
    pub fn slow_new(&self, late: Duration) {
        self.late.store(late.as_millis() as u64, Ordering::SeqCst);
    }

    /// Whether relay `i` knows the key Plus signs with. Without it the
    /// relay refuses every admission token, and keeps the blocks it holds.
    pub fn know_issuer(&self, i: usize, known: bool) {
        let key = if known {
            self.plus.issuer_public_key()
        } else {
            *SoftwareKey::from_secret_bytes(&[42; 32])
                .unwrap()
                .public_key()
                .as_bytes()
        };
        std::fs::write(
            self.relays[i].path.join(ISSUER_KEYS_FILE),
            format!("{}\n", hex(&key)),
        )
        .unwrap();
        // The relay reads its state directory every 100 ms here.
        std::thread::sleep(Duration::from_millis(500));
    }

    fn start_front(&self, i: usize) -> (SocketAddr, Arc<AtomicUsize>, watch::Sender<bool>) {
        let target = self.relays[i].addr;
        let open = Arc::new(AtomicUsize::new(0));
        let (hang, hung) = watch::channel(false);
        let listener = self
            .rt
            .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
            .unwrap();
        let front = listener.local_addr().unwrap();
        self.rt.spawn({
            let open = open.clone();
            let late = self.late.clone();
            async move {
                while let Ok((mut inbound, _)) = listener.accept().await {
                    open.fetch_add(1, Ordering::SeqCst);
                    let held = Open(open.clone());
                    let mut hung = hung.clone();
                    let late = Duration::from_millis(late.load(Ordering::SeqCst));
                    tokio::spawn(async move {
                        let _held = held;
                        if !late.is_zero() {
                            if let Ok(out) = tokio::net::TcpStream::connect(target).await {
                                let (near_in, near_out) = inbound.into_split();
                                let (far_in, far_out) = out.into_split();
                                tokio::join!(
                                    arrive_late(near_in, far_out, late),
                                    arrive_late(far_in, near_out, late)
                                );
                            }
                            return;
                        }
                        if let Ok(mut out) = tokio::net::TcpStream::connect(target).await {
                            let silent = tokio::select! {
                                biased;
                                Ok(_) = hung.wait_for(|h| *h) => true,
                                _ = tokio::io::copy_bidirectional(&mut inbound, &mut out) => false,
                            };
                            if silent {
                                let _ = hung.wait_for(|h| !*h).await;
                            }
                        }
                    });
                }
            }
        });
        (front, open, hang)
    }

    /// Connections open through relay `i`'s forwarder ([`Fleet::front`]).
    pub fn open_on(&self, i: usize) -> usize {
        self.relays[i]
            .front
            .as_ref()
            .map_or(0, |(_, open)| open.load(Ordering::SeqCst))
    }

    /// The destination a caller approves for relay `i`.
    pub fn destination(&self, i: usize) -> String {
        format!("relay://{}", self.relays[i].addr)
    }

    /// Stop relay `i`: it reports every lease final and closes.
    pub fn stop_relay(&mut self, i: usize) {
        if let Some(r) = self.relays[i].running.take() {
            let _ = self.rt.block_on(r.stop());
        }
    }

    /// Blocks issued for relay `i`: `(lease, handle, class, done)`.
    pub fn leases_on(&self, i: usize) -> Vec<([u8; 16], [u8; 32], u64, bool)> {
        let id = self.relays[i].id.0;
        self.plus
            .leases()
            .into_iter()
            .filter(|(_, relay, ..)| *relay == id)
            .map(|(l, _, h, c, d)| (l, h, c, d))
            .collect()
    }

    /// Handles given an admission token on relay `i`.
    pub fn handles_on(&self, i: usize) -> Vec<[u8; 32]> {
        let id = self.relays[i].id.0;
        self.plus
            .admitted()
            .into_iter()
            .filter(|(_, relay)| *relay == id)
            .map(|(h, _)| h)
            .collect()
    }

    /// Wait until `what` holds.
    pub fn until(&self, what: &str, mut ok: impl FnMut(&Self) -> bool) {
        let start = Instant::now();
        while !ok(self) {
            assert!(start.elapsed() < WAIT * 2, "never: {what}");
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for Fleet {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(b) = self.bridge.take() {
            let _ = b.join();
        }
        for i in 0..self.relays.len() {
            self.stop_relay(i);
            let _ = std::fs::remove_dir_all(&self.relays[i].path);
        }
    }
}

fn start_relay(
    rt: &tokio::runtime::Runtime,
    plus: &PlusStandIn,
    issuer: &TestIssuerStandIn,
    i: usize,
) -> HostedRelay {
    let tag = mousse_net_io::rng::random_bytes::<6>();
    let path = std::env::temp_dir().join(format!("mousse-helper-hosted-{i}-{}", hex(&tag)));
    let dir = StateDir::init(&path, "127.0.0.1:443", &mut mousse_relay::os_rng()).unwrap();
    std::fs::write(
        path.join(ISSUER_KEYS_FILE),
        format!(
            "# the endpoint stand-in's throwaway issuer key\n{}\n",
            hex(&plus.issuer_public_key())
        ),
    )
    .unwrap();
    let report = mousse_relay_plus::state::report_key(&path).unwrap();
    let id = dir.relay_id().unwrap();
    issuer.add_relay(id.0, report.public_key());
    let key: [u8; 65] = *dir.identity().unwrap().public_key().as_bytes();
    let limits = HostedLimits::DEFAULT
        .with_overrides(&[
            ("RELAY_REPORT_MS", 1_000),
            ("RELAY_REPORT_MIN_MS", 100),
            ("RELAY_PLUS_RETRY_FIRST_MS", 100),
            ("RELAY_PLUS_RETRY_MAX_MS", 1_000),
            ("RELAY_FINAL_REPORT_WAIT_MS", 2_000),
            ("RELAY_PLUS_TIMEOUT_MS", 2_000),
        ])
        .unwrap();
    let running = rt
        .block_on(server::start(ServerConfig {
            state: dir,
            listen: "127.0.0.1:0".parse().unwrap(),
            limits: RelayLimits::DEFAULT
                .with_overrides(&[("RELAY_STATE_POLL_MS", 100)])
                .unwrap(),
            udp_port: Some(0),
            hosted: Some(HostedConfig {
                settings: HostedSettings {
                    plus_url: PlusUrl::parse(&issuer.url()).unwrap(),
                    limits,
                },
                build_id: "mousse-relay test".into(),
            }),
        }))
        .unwrap();
    let addr = running.local_addr;
    // The relay's boot is known at Plus (its boot record): blocks name it.
    let boot = rt
        .block_on(RelayLink::connect(
            &RelayAddr { addr, name: None },
            id,
            WAIT,
        ))
        .unwrap()
        .boot_id();
    plus.register_boot(id.0, boot);
    // Boot acknowledged: its boot record has arrived.
    let start = Instant::now();
    while issuer.boot_bodies().len() <= i {
        assert!(start.elapsed() < WAIT, "no boot record");
        std::thread::sleep(Duration::from_millis(10));
    }
    HostedRelay {
        id,
        key,
        addr,
        path,
        running: Some(running),
        front: None,
    }
}
