//! A repeatable load test of the relay on loopback (Linux): it starts the
//! given `mousse-relay` binary with its own temporary state directory and
//! its capacity limits lifted, drives it with many pairs, and reads the
//! relay's CPU time, context switches and memory from `/proc`.
//!
//!     cargo build --release -p mousse-relay
//!     cargo run --release -p mousse-relay --features bench \
//!         --example relay_load -- target/release/mousse-relay [scenario] [options]
//!
//! Scenarios (`all` runs each once, on a fresh relay):
//!
//! - `bulk`: one pair, `--mb` of 16 KiB messages one way;
//! - `small`: one pair, `--small` messages of 64 bytes one way, unpaced;
//! - `mixed`: `--pairs` pairs for `--secs`, one in five sending bulk data and
//!   the others a 64-byte echo every 20 ms;
//! - `ceiling`: `mixed` at the relay's default egress ceiling;
//! - `idle`: `--idle` spliced circuits that say nothing, then `bulk` and an
//!   echo beside them;
//! - `storm`: `--storm` connections opened 64 at a time.
//!
//! `--workers` sets the relay's worker threads (4). Results are `scenario
//! key value` lines. CPU time is the relay's alone, so it is steadier than
//! throughput on a busy machine; repeat runs and compare the spread.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use mousse_net_core::identity::SoftwareKey;
use mousse_net_core::relay::machine::AuthorizedKey;
use mousse_net_core::relay::{Class, RelayClientKey, RelayId, RelayMessage};
use mousse_net_core::time::UnixTime;
use mousse_relay::client::{Received, RelayConn};
use mousse_relay::os_rng;
use mousse_relay::state::{hex, StateDir};

/// What the native client writes per message (`WRITE_CHUNK`).
const BULK: usize = 16 * 1024;
const SMALL: usize = 64;
/// The egress ceiling out of the way (the largest allowed), and the default.
const LIFTED: u64 = 12_500_000_000;
const CEILING: u64 = 12_500_000;
/// Accept legs per handle and circuits per caller and handle (relay limits).
const PER_TARGET: usize = 64;
const PER_CALLER: usize = 8;

/// The relay under test, and what `/proc` says about it.
struct Relay {
    child: Child,
    dir: PathBuf,
    addr: SocketAddr,
    id: RelayId,
}

#[derive(Clone, Copy)]
struct Usage {
    cpu: Duration,
    switches: u64,
    rss_kb: u64,
}

impl Relay {
    async fn start(binary: &Path, targets: &[Arc<Target>], workers: usize, egress: u64) -> Self {
        let mut tag = [0u8; 8];
        getrandom::fill(&mut tag).unwrap();
        let dir = std::env::temp_dir().join(format!("mousse-relay-load-{}", hex(&tag)));
        let state = StateDir::init(&dir, "127.0.0.1:443", &mut os_rng()).unwrap();
        state
            .update(UnixTime(0), |l| {
                l.authorized = targets
                    .iter()
                    .map(|t| AuthorizedKey::listed(t.key.fingerprint()))
                    .collect();
            })
            .unwrap();
        // A free port: taken, then given up for the relay to bind.
        let addr = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .unwrap();
        let child = Command::new(binary)
            .args(["--state", dir.to_str().unwrap(), "run", "--udp-port", "0"])
            .args(["--listen", &addr.to_string()])
            .env("TOKIO_WORKER_THREADS", workers.to_string())
            .env("MOUSSE_NET_RELAY_MAX_CONNECTIONS", "65536")
            .env("MOUSSE_NET_RELAY_CONNECTIONS_PER_IP", "65536")
            .env("MOUSSE_NET_RELAY_EGRESS_BPS", egress.to_string())
            .env("MOUSSE_NET_RELAY_CIRCUIT_IDLE_MS", "600000")
            .stderr(Stdio::null())
            .spawn()
            .expect("the relay binary starts");
        let relay = Self {
            child,
            id: state.relay_id().unwrap(),
            dir,
            addr,
        };
        for _ in 0..200 {
            if tokio::net::TcpStream::connect(addr).await.is_ok() {
                return relay;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("the relay does not listen on {addr}");
    }

    fn usage(&self) -> Usage {
        let proc = PathBuf::from(format!("/proc/{}", self.child.id()));
        let read = |p: PathBuf| std::fs::read_to_string(p).unwrap_or_default();
        let field = |text: &str, name: &str| -> u64 {
            text.lines()
                .find_map(|l| l.strip_prefix(name))
                .and_then(|v| v.split_whitespace().next())
                .and_then(|v| v.parse().ok())
                .unwrap_or(0)
        };
        let (mut cpu_ns, mut switches) = (0u64, 0);
        for task in std::fs::read_dir(proc.join("task")).unwrap().flatten() {
            cpu_ns += field(&read(task.path().join("schedstat")), "");
            switches += field(
                &read(task.path().join("status")),
                "voluntary_ctxt_switches:",
            );
        }
        Usage {
            cpu: Duration::from_nanos(cpu_ns),
            switches,
            rss_kb: field(&read(proc.join("status")), "VmRSS:"),
        }
    }

    async fn dial(&self) -> RelayConn {
        RelayConn::dial(self.addr, "127.0.0.1", self.id)
            .await
            .unwrap_or_else(|e| panic!("dial failed: {e:?}"))
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        // SIGTERM, so a tracer around the relay can write its summary.
        let _ = Command::new("kill")
            .arg(self.child.id().to_string())
            .status();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// A target and the callers its allow-set lists.
struct Target {
    key: RelayClientKey,
    callers: Vec<RelayClientKey>,
}

fn new_key() -> RelayClientKey {
    RelayClientKey::new(SoftwareKey::generate(&mut os_rng()))
}

async fn message(c: &mut RelayConn) -> RelayMessage {
    loop {
        match tokio::time::timeout(Duration::from_secs(60), c.recv()).await {
            Ok(Received::Relay(RelayMessage::Ping { .. })) => {}
            Ok(Received::Relay(m)) => return m,
            other => panic!("expected a relay message, got {other:?}"),
        }
    }
}

impl Target {
    fn new() -> Self {
        Self {
            key: new_key(),
            callers: (0..PER_TARGET / PER_CALLER).map(|_| new_key()).collect(),
        }
    }

    /// Register, open `n` spliced circuits of the classes `class` gives,
    /// and end the registration (circuits outlive it). Returns the
    /// caller's and the accept leg of each.
    async fn circuits(
        &self,
        relay: &Relay,
        n: usize,
        class: impl Fn(usize) -> Class,
    ) -> Vec<(RelayConn, RelayConn)> {
        let handle = self.key.handle(&relay.id);
        let mut reg = relay.dial().await;
        reg.send(&RelayMessage::Register {
            key: self.key.public_key(),
            proof: self.key.register_proof(&relay.id, &reg.binding),
            hosted: None,
        })
        .await
        .unwrap();
        assert!(matches!(
            message(&mut reg).await,
            RelayMessage::Registered { .. }
        ));
        reg.send(&RelayMessage::AllowSet {
            sequence: 1,
            callers: self.callers.iter().map(|k| k.fingerprint()).collect(),
            invitations: vec![],
        })
        .await
        .unwrap();
        assert!(matches!(
            message(&mut reg).await,
            RelayMessage::AllowSetOk { .. }
        ));
        let mut open = Vec::new();
        for i in 0..n {
            let (caller, class) = (&self.callers[i / PER_CALLER], class(i));
            let mut leg = relay.dial().await;
            leg.send(&RelayMessage::Call {
                handle,
                key: caller.public_key(),
                proof: caller.call_proof(&relay.id, &handle, &leg.binding, class),
                class,
            })
            .await
            .unwrap();
            let RelayMessage::Incoming { circuit, .. } = message(&mut reg).await else {
                panic!("expected INCOMING");
            };
            let mut acc = relay.dial().await;
            acc.send(&RelayMessage::Accept {
                handle,
                circuit,
                proof: self.key.accept_proof(&relay.id, &circuit, &acc.binding),
            })
            .await
            .unwrap();
            for c in [&mut leg, &mut acc] {
                assert!(matches!(message(c).await, RelayMessage::Spliced { .. }));
            }
            open.push((leg, acc));
        }
        reg.close().await;
        open
    }
}

/// `n` spliced circuits spread over `targets`, opened by all targets at once.
async fn circuits(
    relay: &Arc<Relay>,
    targets: &[Arc<Target>],
    n: usize,
    class: fn(usize) -> Class,
) -> Vec<(RelayConn, RelayConn)> {
    let tasks: Vec<_> = (0..n)
        .step_by(PER_TARGET)
        .zip(targets)
        .map(|(first, t)| {
            let (relay, t) = (relay.clone(), t.clone());
            let count = PER_TARGET.min(n - first);
            tokio::spawn(async move { t.circuits(&relay, count, |i| class(first + i)).await })
        })
        .collect();
    let mut all = Vec::new();
    for t in tasks {
        all.extend(t.await.unwrap());
    }
    assert_eq!(all.len(), n, "too few targets");
    all
}

async fn peer(c: &mut RelayConn) -> usize {
    match tokio::time::timeout(Duration::from_secs(60), c.recv()).await {
        Ok(Received::Peer(b)) => b.len(),
        other => panic!("expected peer bytes, got {other:?}"),
    }
}

/// Send `count` messages of `size` bytes one way and wait for all of them.
async fn one_way(leg: &mut RelayConn, acc: &mut RelayConn, count: usize, size: usize) {
    let send = async {
        for _ in 0..count {
            leg.send_raw(vec![0xa5; size]).await.unwrap();
        }
    };
    let recv = async {
        let mut left = count * size;
        while left > 0 {
            left -= peer(acc).await;
        }
    };
    tokio::join!(send, recv);
}

fn echo_back(mut acc: RelayConn) {
    tokio::spawn(async move {
        while let Received::Peer(b) = acc.recv().await {
            if acc.send_raw(b).await.is_err() {
                break;
            }
        }
    });
}

/// Echoes of [`SMALL`] bytes every 20 ms until `until`; round trips in us.
async fn echoes(leg: &mut RelayConn, until: Instant) -> Vec<f64> {
    let mut rtts = Vec::new();
    while Instant::now() < until {
        let t = Instant::now();
        leg.send_raw(vec![1; SMALL]).await.unwrap();
        peer(leg).await;
        rtts.push(t.elapsed().as_secs_f64() * 1e6);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    rtts
}

fn print_rtts(scenario: &str, mut rtts: Vec<f64>) {
    rtts.sort_by(f64::total_cmp);
    for (name, p) in [("p50", 0.5), ("p99", 0.99), ("max", 1.0)] {
        let i = ((rtts.len() - 1) as f64 * p).round() as usize;
        println!("{scenario} echo_us_{name} {:.0}", rtts[i]);
    }
}

fn print_transfer(
    scenario: &str,
    before: Usage,
    after: Usage,
    took: Duration,
    messages: usize,
    bytes: usize,
) {
    let cpu = after.cpu - before.cpu;
    let gb = bytes as f64 / 1e9;
    println!("{scenario} mbyte_s {:.0}", gb * 1e3 / took.as_secs_f64());
    println!("{scenario} cpu_s_per_gb {:.3}", cpu.as_secs_f64() / gb);
    println!(
        "{scenario} cpu_us_per_message {:.2}",
        cpu.as_secs_f64() * 1e6 / messages as f64
    );
    println!(
        "{scenario} switches_per_1k_messages {:.0}",
        (after.switches - before.switches) as f64 * 1e3 / messages as f64
    );
}

async fn transfer(
    relay: &Relay,
    scenario: &str,
    pair: &mut (RelayConn, RelayConn),
    count: usize,
    size: usize,
) {
    // A short run first, so buffers and pages are there.
    one_way(&mut pair.0, &mut pair.1, count / 20 + 1, size).await;
    let (before, start) = (relay.usage(), Instant::now());
    one_way(&mut pair.0, &mut pair.1, count, size).await;
    print_transfer(
        scenario,
        before,
        relay.usage(),
        start.elapsed(),
        count,
        count * size,
    );
}

/// One circuit in five is bulk.
fn mixed_class(i: usize) -> Class {
    match i % 5 {
        0 => Class::Bulk,
        _ => Class::Interactive,
    }
}

/// Bulk pairs sending as fast as they can beside pairs that echo.
async fn mixed(name: &str, relay: &Relay, open: Vec<(RelayConn, RelayConn)>, secs: u64) {
    let (before, start) = (relay.usage(), Instant::now());
    let until = start + Duration::from_secs(secs);
    let (mut bulk, mut quick) = (Vec::new(), Vec::new());
    for (i, (mut leg, mut acc)) in open.into_iter().enumerate() {
        if mixed_class(i) == Class::Bulk {
            bulk.push(tokio::spawn(async move {
                let send = async move {
                    while Instant::now() < until {
                        leg.send_raw(vec![0xa5; BULK]).await.unwrap();
                    }
                    leg.close().await;
                };
                let recv = async move {
                    let mut got = 0;
                    while let Received::Peer(b) = acc.recv().await {
                        got += b.len();
                    }
                    got
                };
                tokio::join!(send, recv).1
            }));
        } else {
            quick.push((leg, acc));
        }
    }
    let mut tasks = Vec::new();
    for (mut leg, acc) in quick {
        echo_back(acc);
        tasks.push(tokio::spawn(async move { echoes(&mut leg, until).await }));
    }
    let mut moved = Vec::new();
    for t in bulk {
        moved.push(t.await.unwrap());
    }
    let (after, took) = (relay.usage(), start.elapsed());
    let mut rtts = Vec::new();
    for t in tasks {
        rtts.extend(t.await.unwrap());
    }
    let bytes: usize = moved.iter().sum();
    let messages = bytes / BULK + 2 * rtts.len();
    print_transfer(name, before, after, took, messages, bytes);
    moved.sort_unstable();
    println!(
        "{name} slowest_to_fastest_bulk_pair {:.2}",
        moved[0] as f64 / moved[moved.len() - 1] as f64
    );
    print_rtts(name, rtts);
}

#[tokio::main(flavor = "multi_thread", worker_threads = 12)]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let binary = PathBuf::from(args.first().expect("the mousse-relay binary"));
    let scenario = args
        .get(1)
        .filter(|a| !a.starts_with("--"))
        .map_or("all", String::as_str);
    let opt = |name: &str, default: usize| -> usize {
        args.iter()
            .position(|a| a == name)
            .and_then(|i| args.get(i + 1))
            .map_or(default, |v| v.parse().expect("a number"))
    };
    let on = |name: &str| scenario == "all" || scenario == name;
    let (idle, pairs) = (opt("--idle", 2_000), opt("--pairs", 50));
    let bulk_messages = opt("--mb", 4_000) * 1_000_000 / BULK;
    let targets: Vec<Arc<Target>> = (0..idle.max(pairs).div_ceil(PER_TARGET) + 1)
        .map(|_| Arc::new(Target::new()))
        .collect();
    let extra = &targets[targets.len() - 1..];
    let start = |egress: u64| {
        let (binary, targets) = (&binary, &targets);
        let workers = opt("--workers", 4);
        async move { Arc::new(Relay::start(binary, targets, workers, egress).await) }
    };

    if on("bulk") {
        let relay = start(LIFTED).await;
        let mut pair = circuits(&relay, &targets, 1, |_| Class::Bulk).await;
        transfer(&relay, "bulk", &mut pair[0], bulk_messages, BULK).await;
    }

    if on("small") {
        let relay = start(LIFTED).await;
        let mut pair = circuits(&relay, &targets, 1, |_| Class::Interactive).await;
        let count = opt("--small", 1_000_000);
        transfer(&relay, "small", &mut pair[0], count, SMALL).await;
    }

    for (name, egress) in [("mixed", LIFTED), ("ceiling", CEILING)] {
        if on(name) {
            let relay = start(egress).await;
            let open = circuits(&relay, &targets, pairs, mixed_class).await;
            mixed(name, &relay, open, opt("--secs", 10) as u64).await;
        }
    }

    if on("idle") {
        let relay = start(LIFTED).await;
        // The first connections pay for the allocator's arenas.
        let mut busy = circuits(&relay, extra, 2, |_| Class::Bulk).await;
        let before = relay.usage();
        let held = circuits(&relay, &targets, idle, |_| Class::Interactive).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        let after = relay.usage();
        println!("idle circuits {idle}");
        println!(
            "idle kb_per_connection {:.1}",
            (after.rss_kb - before.rss_kb) as f64 / (2 * idle) as f64
        );
        println!(
            "idle cpu_us_per_connection_opened {:.0}",
            (after.cpu - before.cpu).as_secs_f64() * 1e6 / (2 * idle) as f64
        );
        let before = relay.usage();
        tokio::time::sleep(Duration::from_secs(5)).await;
        println!(
            "idle cpu_ms_per_s {:.2}",
            (relay.usage().cpu - before.cpu).as_secs_f64() * 1e3 / 5.0
        );
        transfer(&relay, "idle_bulk", &mut busy[0], bulk_messages / 8, BULK).await;
        let (mut leg, acc) = busy.pop().unwrap();
        echo_back(acc);
        let until = Instant::now() + Duration::from_secs(3);
        print_rtts("idle", echoes(&mut leg, until).await);
        drop(held);
    }

    if on("storm") {
        let relay = start(LIFTED).await;
        relay.dial().await.close().await;
        let count = opt("--storm", 4_000);
        let (before, start) = (relay.usage(), Instant::now());
        let tasks: Vec<_> = (0..64)
            .map(|_| {
                let relay = relay.clone();
                tokio::spawn(async move {
                    for _ in 0..count / 64 {
                        relay.dial().await.close().await;
                    }
                })
            })
            .collect();
        for t in tasks {
            t.await.unwrap();
        }
        let (count, cpu) = (count / 64 * 64, relay.usage().cpu - before.cpu);
        println!(
            "storm connections_s {:.0}",
            count as f64 / start.elapsed().as_secs_f64()
        );
        println!(
            "storm cpu_us_per_connection {:.0}",
            cpu.as_secs_f64() * 1e6 / count as f64
        );
    }
}
