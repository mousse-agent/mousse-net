//! What the mux costs per byte and per message, with no network and no TLS.
//!
//! ```text
//! cargo bench -p mousse-net-core --bench mux            # everything
//! cargo bench -p mousse-net-core --bench mux -- typing  # names with "typing"
//! ```
//!
//! Two muxes in one thread talk through memory, one frame at a time, the way
//! `mousse-net-io` drives them. Each time is the fastest of several runs, with
//! the median beside it: a large gap means the machine was busy. Allocations,
//! bytes held and waits are exact, so compare those first.
//!
//! `cargo test` does not build this file.

use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};

use mousse_net_core::mux::{Mux, MuxEvent, MuxRole, PriorityClass, StreamId};
use mousse_net_core::time::Millis;

/// The system allocator, counting what is asked of it.
struct Counting;

static ALLOCS: AtomicU64 = AtomicU64::new(0);
static ALLOCATED: AtomicU64 = AtomicU64::new(0);
static FREED: AtomicU64 = AtomicU64::new(0);

// SAFETY: every call goes to `System` unchanged; only counters are added.
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Relaxed);
        ALLOCATED.fetch_add(layout.size() as u64, Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        FREED.fetch_add(layout.size() as u64, Relaxed);
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOCS.fetch_add(1, Relaxed);
        ALLOCATED.fetch_add(new_size as u64, Relaxed);
        FREED.fetch_add(layout.size() as u64, Relaxed);
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

fn held() -> u64 {
    ALLOCATED.load(Relaxed) - FREED.load(Relaxed)
}

/// Runs of each timed scenario.
const RUNS: usize = 15;
/// What `mousse-net-io` queues on a stream before a writer waits.
const HIGH_WATER: usize = 256 * 1024;
/// One keystroke or a short line of terminal output.
const TYPED: &[u8] = b"ls -la\r\n";

/// Time spent and allocations made on each side of the pipe.
#[derive(Clone, Copy, Default)]
struct Cost {
    send: Duration,
    receive: Duration,
    allocs: u64,
}

struct Pair {
    caller: Mux,
    host: Mux,
    now: Millis,
    cost: Cost,
}

impl Pair {
    /// Two connected muxes with `idle` streams that carry nothing, half of
    /// each class.
    fn new(idle: usize) -> Self {
        let now = Millis(0);
        let mut pair = Self {
            caller: Mux::new(MuxRole::Caller, now),
            host: Mux::new(MuxRole::Host, now),
            now,
            cost: Cost::default(),
        };
        for i in 0..idle {
            let class = if i % 2 == 0 {
                PriorityClass::Interactive
            } else {
                PriorityClass::Bulk
            };
            pair.open(class);
        }
        pair
    }

    fn open(&mut self, class: PriorityClass) -> StreamId {
        let id = self.caller.open_stream(class, "bench").expect("a stream");
        self.settle();
        id
    }

    /// Both sides exchange frames until neither has any left. Returns the
    /// stream bytes that reached (host, caller).
    fn settle(&mut self) -> (u64, u64) {
        let (mut to_host, mut to_caller) = (0, 0);
        loop {
            let up = carry(&mut self.caller, &mut self.host, self.now, &mut self.cost);
            let down = carry(&mut self.host, &mut self.caller, self.now, &mut self.cost);
            to_host += up.1;
            to_caller += down.1;
            if up.0 + down.0 == 0 {
                return (to_host, to_caller);
            }
        }
    }
}

/// Move every waiting frame from one mux to the other. The receiving app
/// reads at once. Returns (frames, stream bytes).
fn carry(from: &mut Mux, to: &mut Mux, now: Millis, cost: &mut Cost) -> (u64, u64) {
    let (mut frames, mut bytes) = (0, 0);
    loop {
        // A few frames per clock reading, so that reading the clock does not
        // show in the result.
        let mut batch: [Option<Vec<u8>>; 16] = Default::default();
        let start = Instant::now();
        let mut n = 0;
        while n < batch.len() {
            batch[n] = from.poll_transmit(now);
            if batch[n].is_none() {
                break;
            }
            n += 1;
        }
        let sent = Instant::now();
        for frame in batch.iter().flatten() {
            for event in to.receive(frame, now).expect("a valid frame") {
                if let MuxEvent::Data {
                    stream,
                    bytes: data,
                } = event
                {
                    bytes += black_box(&data).len() as u64;
                    to.release_at(stream, data.len() as u64, now);
                }
            }
        }
        cost.send += sent - start;
        cost.receive += sent.elapsed();
        frames += n as u64;
        if n < batch.len() {
            return (frames, bytes);
        }
    }
}

/// Run `body` on a fresh pair [`RUNS`] times.
fn measure(idle: usize, mut body: impl FnMut(&mut Pair)) -> [Cost; RUNS] {
    let mut costs = [Cost::default(); RUNS];
    for cost in &mut costs {
        let mut pair = Pair::new(idle);
        pair.cost = Cost::default();
        let allocs = ALLOCS.load(Relaxed);
        body(&mut pair);
        *cost = pair.cost;
        cost.allocs = ALLOCS.load(Relaxed) - allocs;
    }
    costs
}

fn fastest_and_median(costs: &[Cost], of: impl Fn(&Cost) -> Duration) -> (f64, f64) {
    let mut nanos: Vec<f64> = costs.iter().map(|c| of(c).as_nanos() as f64).collect();
    nanos.sort_by(f64::total_cmp);
    (nanos[0], nanos[nanos.len() / 2])
}

fn report(name: &str, unit: &str, units: u64, costs: &[Cost]) {
    let per = |of: fn(&Cost) -> Duration| {
        let (fast, median) = fastest_and_median(costs, of);
        (fast / units as f64, median / units as f64)
    };
    let (send, send_median) = per(|c| c.send);
    let (receive, receive_median) = per(|c| c.receive);
    println!(
        "{name:<34} per {unit:<8} send {send:>8.0} ns ({send_median:>8.0})   \
         receive {receive:>8.0} ns ({receive_median:>8.0})   {:>6.2} allocations",
        costs[0].allocs as f64 / units as f64
    );
}

/// `active` bulk streams share 32 MiB, among `idle` quiet ones.
fn bulk(name: &str, active: usize, idle: usize) {
    const TOTAL: usize = 32 << 20;
    // Small enough that every stream gets a share.
    let write = vec![7u8; (TOTAL / active).min(64 * 1024)];
    let costs = measure(idle, |pair| {
        let ids: Vec<_> = (0..active)
            .map(|_| pair.open(PriorityClass::Bulk))
            .collect();
        let mut left = TOTAL;
        let mut received = 0;
        while left > 0 {
            for &id in &ids {
                while left > 0 && pair.caller.queued(id).expect("open") < HIGH_WATER {
                    let n = write.len().min(left);
                    let start = Instant::now();
                    pair.caller.send(id, &write[..n]).expect("open");
                    pair.cost.send += start.elapsed();
                    left -= n;
                    if active > 1 {
                        break;
                    }
                }
            }
            received += pair.settle().0;
        }
        assert_eq!(received, TOTAL as u64);
    });
    let (send, _) = fastest_and_median(&costs, |c| c.send);
    let (receive, _) = fastest_and_median(&costs, |c| c.receive);
    let gib = TOTAL as f64 / f64::from(1 << 30);
    report(name, "16 KiB", (TOTAL / 16_384) as u64, &costs);
    println!(
        "{:<34} send {:.2} GiB/s, receive {:.2} GiB/s",
        "",
        gib / (send / 1e9),
        gib / (receive / 1e9)
    );
}

/// A keystroke goes to the host and comes back, among `idle` quiet streams.
fn typing(name: &str, idle: usize) {
    const KEYS: u64 = 20_000;
    let costs = measure(idle, |pair| {
        let id = pair.open(PriorityClass::Interactive);
        for _ in 0..KEYS {
            pair.now = pair.now.plus(1);
            pair.caller.send(id, TYPED).expect("open");
            assert_eq!(pair.settle().0, TYPED.len() as u64);
            pair.host.send(id, TYPED).expect("open");
            assert_eq!(pair.settle().1, TYPED.len() as u64);
        }
    });
    report(name, "echo", KEYS, &costs);
}

/// The timers the I/O layer reads after every step.
fn timers(name: &str, idle: usize) {
    const READS: u64 = 20_000;
    let costs = measure(idle, |pair| {
        let start = Instant::now();
        for _ in 0..READS {
            black_box(black_box(&pair.caller).poll_timeout());
        }
        pair.cost.send = start.elapsed();
    });
    report(name, "reading", READS, &costs);
}

/// How long a keystroke waits behind a file copy that fills a link of
/// `bytes_per_ms`. Simulated, so the same on every machine: the next frame is
/// taken when the last one has left. Anything the sockets below the mux
/// buffer comes on top.
fn wait_behind_bulk(name: &str, copies: usize, bytes_per_ms: f64) {
    let mut pair = Pair::new(0);
    let bulk: Vec<_> = (0..copies)
        .map(|_| pair.open(PriorityClass::Bulk))
        .collect();
    let typed = pair.open(PriorityClass::Interactive);
    let write = vec![7u8; 64 * 1024];
    let mut waits = Vec::new();
    let mut clock = 0.0_f64;
    let mut key_at = 100.0;
    let mut pressed: Option<f64> = None;
    while waits.len() < 2_000 {
        for &id in &bulk {
            while pair.caller.queued(id).expect("open") < HIGH_WATER {
                pair.caller.send(id, &write).expect("open");
            }
        }
        if pressed.is_none() && key_at <= clock {
            pair.caller.send(typed, TYPED).expect("open");
            pressed = Some(key_at);
        }
        let now = Millis(clock as u64);
        let frame = pair
            .caller
            .poll_transmit(now)
            .expect("the copies are endless");
        clock += frame.len() as f64 / bytes_per_ms;
        for event in pair.host.receive(&frame, now).expect("a valid frame") {
            if let MuxEvent::Data { stream, bytes } = event {
                pair.host.release_at(stream, bytes.len() as u64, now);
                if stream == typed {
                    waits.push(clock - pressed.take().expect("one key at a time"));
                    // Uneven gaps, so that keys land anywhere in a copy's frame.
                    key_at = clock + 20.0 + (waits.len() as f64 * 0.618_034).fract() * 50.0;
                }
            }
        }
        while let Some(credit) = pair.host.poll_transmit(now) {
            pair.caller.receive(&credit, now).expect("a valid frame");
        }
    }
    waits.sort_by(f64::total_cmp);
    println!(
        "{name:<34} waits {:.2} ms (median), {:.2} ms (95th percentile), {:.2} ms (longest)",
        waits[waits.len() / 2],
        waits[waits.len() * 95 / 100],
        waits[waits.len() - 1]
    );
}

/// What a connection keeps after each stream carried one burst and went quiet.
fn memory(name: &str, streams: usize) {
    let burst = vec![7u8; HIGH_WATER];
    let before = held();
    let mut pair = Pair::new(0);
    let ids: Vec<_> = (0..streams)
        .map(|_| pair.open(PriorityClass::Interactive))
        .collect();
    let opened = held() - before;
    for &id in &ids {
        pair.caller.send(id, &burst).expect("open");
        pair.settle();
    }
    println!(
        "{name:<34} holds {} KiB once open, {} KiB after a burst on each stream",
        opened / 1024,
        (held() - before) / 1024
    );
}

type Scenario = fn(&str);

fn main() {
    // Cargo passes `--bench`; any other argument picks scenarios by name.
    let filter = std::env::args().skip(1).find(|a| !a.starts_with('-'));
    let scenarios: [(&str, Scenario); 13] = [
        ("bulk, 1 stream", |n| bulk(n, 1, 0)),
        ("bulk, 1 stream among 31 idle", |n| bulk(n, 1, 31)),
        ("bulk, 1 stream among 1000 idle", |n| bulk(n, 1, 1_000)),
        ("bulk, 32 streams at once", |n| bulk(n, 32, 0)),
        ("bulk, 1000 streams at once", |n| bulk(n, 1_000, 0)),
        ("typing, 1 stream", |n| typing(n, 0)),
        ("typing among 31 idle", |n| typing(n, 31)),
        ("typing among 1000 idle", |n| typing(n, 1_000)),
        ("timer among 31 idle", |n| timers(n, 31)),
        ("timer among 1000 idle", |n| timers(n, 1_000)),
        ("typing behind 1 copy, 10 Mbit/s", |n| {
            wait_behind_bulk(n, 1, 1_250.0)
        }),
        ("typing behind 32 copies, 10 Mbit/s", |n| {
            wait_behind_bulk(n, 32, 1_250.0)
        }),
        ("memory, 32 streams", |n| memory(n, 32)),
    ];
    println!("Fastest of {RUNS} runs, median in brackets.");
    for (name, run) in scenarios {
        if filter.as_ref().is_none_or(|f| name.contains(f.as_str())) {
            run(name);
        }
    }
}
