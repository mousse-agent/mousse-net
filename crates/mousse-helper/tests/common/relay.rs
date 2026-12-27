//! A real `mousse-relay` on loopback for the helper's relay tests, in its
//! own runtime, behind a forwarder that counts the connections made to it.
//! Enrollment links name the forwarder, so every connection a helper makes
//! to this relay is counted. Test files include it with `#[path]`.
#![allow(dead_code)]

use std::net::SocketAddr;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use mousse_net_core::identity::IdentityPublicKey;
use mousse_net_core::pairing::RouteHost;
use mousse_net_core::relay::{Class, RelayClientKey, RelayId, RelayLimits};
use mousse_net_core::relay_endpoint::{derive_key, CALLER_KEY_INFO, REGISTRATION_KEY_INFO};
use mousse_net_core::time::UnixTime;
use mousse_net_io::keystore::{relay_seed, KeyStorage};
use mousse_net_io::relay::{dial_call, RelayAddr};
use mousse_net_io::store::unhex;
use mousse_net_io::{Caller, Connection, NetError};
use mousse_relay::server::{self, Running, ServerConfig};
use mousse_relay::state::{hex, StateDir};
use serde_json::Value;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

const WAIT: Duration = Duration::from_secs(20);

pub struct TestRelay {
    rt: tokio::runtime::Runtime,
    pub dir: StateDir,
    path: PathBuf,
    running: Option<Running>,
    relay_id: RelayId,
    front: SocketAddr,
    connections: Arc<AtomicUsize>,
    live: Arc<AtomicUsize>,
    /// Bytes carried both ways.
    bytes: Arc<AtomicU64>,
    forwarder: JoinHandle<()>,
    /// While true the forwarder carries nothing: open connections stay
    /// open but silent, new ones are taken and held.
    cut: tokio::sync::watch::Sender<bool>,
    /// The forwarder carries nothing on these connections, in the order
    /// they were made: they stay open but silent.
    stalled: tokio::sync::watch::Sender<Range<usize>>,
}

fn now() -> UnixTime {
    UnixTime(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
}

/// Counts a forwarded connection as live until both directions end.
struct Live(Arc<AtomicUsize>);

impl Drop for Live {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl TestRelay {
    pub fn start() -> Self {
        Self::start_with(&[])
    }

    /// A relay with its UDP observation port on (Phase 7 §2.5).
    #[allow(dead_code)]
    pub fn start_udp() -> Self {
        let free = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = free.local_addr().unwrap().port();
        drop(free);
        Self::start_full(&[], port)
    }

    /// A relay with these `RELAY_*` limits overridden.
    pub fn start_with(overrides: &[(&'static str, u64)]) -> Self {
        Self::start_full(overrides, 0)
    }

    fn start_full(overrides: &[(&'static str, u64)], udp_port: u16) -> Self {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let tag = mousse_net_io::rng::random_bytes::<6>();
        let path = std::env::temp_dir().join(format!("mousse-helper-relay-{}", hex(&tag)));
        let dir = StateDir::init(&path, "127.0.0.1:443", &mut mousse_relay::os_rng()).unwrap();
        let mut all = vec![("RELAY_STATE_POLL_MS", 100)];
        all.extend_from_slice(overrides);
        let limits = RelayLimits::DEFAULT.with_overrides(&all).unwrap();
        let running = rt
            .block_on(server::start(ServerConfig {
                state: dir.clone(),
                listen: "127.0.0.1:0".parse().unwrap(),
                limits,
                hosted: None,
                udp_port: Some(udp_port),
            }))
            .unwrap();
        let target = running.local_addr;
        let relay_id = running.relay_id;
        let connections = Arc::new(AtomicUsize::new(0));
        let live = Arc::new(AtomicUsize::new(0));
        let bytes = Arc::new(AtomicU64::new(0));
        let listener = rt.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
        let front = listener.local_addr().unwrap();
        let (cut, cut_rx) = tokio::sync::watch::channel(false);
        let (stalled, stalled_rx) = tokio::sync::watch::channel(0..0);
        let forwarder = rt.spawn({
            let connections = connections.clone();
            let live = live.clone();
            let bytes = bytes.clone();
            async move {
                while let Ok((mut inbound, _)) = listener.accept().await {
                    let no = connections.fetch_add(1, Ordering::SeqCst);
                    live.fetch_add(1, Ordering::SeqCst);
                    let held = Live(live.clone());
                    let mut cut = cut_rx.clone();
                    let mut stalled = stalled_rx.clone();
                    let bytes = bytes.clone();
                    tokio::spawn(async move {
                        let _held = held;
                        let taken_while_cut = *cut.borrow_and_update();
                        if taken_while_cut {
                            // Taken while cut: held silent, dropped after.
                            let _ = cut.wait_for(|c| !*c).await;
                            return;
                        }
                        let Ok(out) = TcpStream::connect(target).await else {
                            return;
                        };
                        let stall = async { stalled.wait_for(|s| s.contains(&no)).await.map(drop) };
                        let (was_cut, was_stalled) = tokio::select! {
                            () = counted(&mut inbound, out, &bytes) => (false, false),
                            r = cut.wait_for(|c| *c) => (r.is_ok(), false),
                            r = stall => (false, r.is_ok()),
                        };
                        if was_stalled {
                            std::future::pending::<()>().await;
                        }
                        if was_cut {
                            // Silent until the cut ends, then dropped.
                            let _ = cut.wait_for(|c| !*c).await;
                        }
                    });
                }
            }
        });
        Self {
            rt,
            dir,
            path,
            running: Some(running),
            relay_id,
            front,
            connections,
            live,
            bytes,
            forwarder,
            cut,
            stalled,
        }
    }

    /// Carry nothing more: what is sent to the relay now is lost, though
    /// every connection stays open.
    pub fn cut(&self) {
        self.cut.send_replace(true);
    }

    /// End the cut: the connections held through it are dropped, new ones
    /// are carried again.
    pub fn resume(&self) {
        self.cut.send_replace(false);
    }

    /// Carry nothing more on the connections made while
    /// [`TestRelay::connections`] was in `made`.
    pub fn stall(&self, made: Range<usize>) {
        self.stalled.send_replace(made);
    }

    /// A fresh enrollment link naming the forwarder.
    pub fn link(&self) -> String {
        let mut link = self
            .dir
            .enroll(now(), 600, &mut mousse_relay::os_rng())
            .unwrap();
        link.host = RouteHost::Ipv4(std::net::Ipv4Addr::LOCALHOST);
        link.port = self.front.port();
        // The running relay reads new codes every RELAY_STATE_POLL_MS.
        std::thread::sleep(Duration::from_millis(300));
        link.to_text()
    }

    /// The destination helpers approve: `relay://127.0.0.1:<forwarder>`.
    pub fn destination(&self) -> String {
        format!("relay://{}", self.front)
    }

    /// Bytes the relay carried so far, both ways.
    pub fn bytes(&self) -> u64 {
        self.bytes.load(Ordering::SeqCst)
    }

    /// Connections made to this relay so far.
    pub fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    /// Wait until exactly `n` connections to this relay are open. With no
    /// circuits up, that is the number of live registrations.
    pub fn wait_live(&self, n: usize) {
        let start = Instant::now();
        while self.live.load(Ordering::SeqCst) != n {
            assert!(
                start.elapsed() < WAIT,
                "{} connections open, not {n}",
                self.live.load(Ordering::SeqCst)
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// `CALL` `handle` with `key` and wait for the answer: `Ok` once
    /// spliced, else the error's word (`relay_refused` when the relay
    /// does not list the key for the handle).
    pub fn call(&self, handle: [u8; 32], key: &RelayClientKey) -> Result<(), &'static str> {
        let addr = RelayAddr {
            addr: self.front,
            name: None,
        };
        self.rt
            .block_on(dial_call(
                &addr,
                self.relay_id,
                handle,
                key,
                Class::Interactive,
                WAIT,
            ))
            .map(drop)
            .map_err(|e| e.word())
    }

    /// [`TestRelay::call`], then `caller` dials the host pinned as `pin` on
    /// that circuit, and what the host answers.
    pub fn dial_host(
        &self,
        handle: [u8; 32],
        key: &RelayClientKey,
        caller: &Caller,
        pin: IdentityPublicKey,
    ) -> Result<Connection, NetError> {
        let addr = RelayAddr {
            addr: self.front,
            name: None,
        };
        self.rt.block_on(async {
            let id = self.relay_id;
            let circuit = dial_call(&addr, id, handle, key, Class::Interactive, WAIT);
            let circuit = circuit.await.expect("the relay takes the key");
            let answer = tokio::time::timeout(WAIT, caller.dial(circuit, pin));
            answer.await.expect("the host answers")
        })
    }

    /// Stop the relay and its forwarder: dials to it are refused.
    pub fn stop(&mut self) {
        self.forwarder.abort();
        if let Some(r) = self.running.take() {
            let _ = self.rt.block_on(r.stop());
        }
    }

    /// The handle of `host_dir`'s current registration key on this relay,
    /// from its relay seed and stored salt.
    pub fn handle_of(&self, host_dir: &Path) -> [u8; 32] {
        handle_in(host_dir, &self.relay_id)
    }
}

impl Drop for TestRelay {
    fn drop(&mut self) {
        self.stop();
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// The handle of `host_dir`'s current registration key on the relay
/// `relay_id`, from its relay seed and stored salt.
pub fn handle_in(host_dir: &Path, relay_id: &RelayId) -> [u8; 32] {
    let relays = read_json(&host_dir.join("relays.json"));
    let salt = relays["relays"][0]["salt"].as_str().unwrap();
    key_from(host_dir, REGISTRATION_KEY_INFO, salt).handle(relay_id)
}

fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn key_from(dir: &Path, info: &str, salt: &str) -> RelayClientKey {
    let seed = relay_seed(dir, "", KeyStorage::InsecureFile).unwrap();
    RelayClientKey::new(derive_key(&seed, info, &unhex(salt).unwrap()).unwrap())
}

/// The caller key `caller_dir` uses for the host `host_identity` (hex),
/// from its relay seed and stored salt.
pub fn caller_key_of(caller_dir: &Path, host_identity: &str) -> RelayClientKey {
    let peers = read_json(&caller_dir.join("relay-peers.json"));
    let salt = peers["peers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["identity"] == host_identity)
        .unwrap()["salt"]
        .as_str()
        .unwrap()
        .to_owned();
    key_from(caller_dir, CALLER_KEY_INFO, &salt)
}

/// Copy both ways between `a` and `b` until either ends, counting bytes.
async fn counted(a: &mut TcpStream, mut b: TcpStream, bytes: &AtomicU64) {
    let (mut ar, mut aw) = a.split();
    let (mut br, mut bw) = b.split();
    tokio::join!(
        one_way(&mut ar, &mut bw, bytes),
        one_way(&mut br, &mut aw, bytes)
    );
}

async fn one_way<R, W>(r: &mut R, w: &mut W, bytes: &AtomicU64)
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        let n = match r.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        bytes.fetch_add(n as u64, Ordering::SeqCst);
        if w.write_all(&buf[..n]).await.is_err() {
            break;
        }
    }
    let _ = w.shutdown().await;
}
