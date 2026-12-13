//! Lease blocks on a hosted relay, per registration handle (design A.8,
//! B.10): prefetch at the threshold, one current and one pending per
//! class, re-presenting a block refused for `not before`, bulk paused on
//! a failed refill, and the remaining time per class.
//!
//! [`Book`] is the decision logic with no I/O; [`run`] drives it against a
//! relay registration (through channels) and Plus.

use std::sync::Arc;

use serde_json::{json, Value as Json};
use tokio::sync::mpsc;

use super::client::{Backoff, Failure, Plus};
use crate::limits::{helper, ms};
use mousse_net_core::plus::{Block, Class};

/// A `LEASE_STATUS` entry from the relay (B.3 type 15).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatusEntry {
    /// The lease.
    pub lease_id: [u8; 16],
    /// Its class.
    pub class: Class,
    /// Bytes forwarded so far.
    pub used: u64,
    /// Its bytes.
    pub bytes: u64,
    /// 0 pending, 1 current, 2 final, 3 refused.
    pub state: u8,
}

/// A held block and what the relay last said about it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Held {
    block: Block,
    used: u64,
}

/// One class's blocks on one handle.
#[derive(Clone, Debug, Default)]
struct ClassBook {
    current: Option<Held>,
    pending: Option<Held>,
    /// A block the relay refused, to present again at this monotonic time.
    retry: Option<(Block, u64)>,
    /// A request to Plus runs since this monotonic time.
    requesting_since: Option<u64>,
    /// The last refill failed with this error word.
    refill_error: Option<String>,
    /// Shown paused (bulk only).
    paused: bool,
    /// Bytes used, sampled for the rate: `(mono ms, total used)`.
    samples: Vec<(u64, u64)>,
    /// Total used on blocks that are final.
    used_before: u64,
}

/// What the driver must do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// Send `LEASE` with this block.
    Present(Block),
    /// Ask Plus for the next block of this class.
    Request(Class),
    /// Show this class paused (`true`) or running again.
    Paused(Class, bool),
}

/// `MOUSSE_NET_PLUS_PREFETCH_LIFETIME_PERCENT`'s default, for books made
/// with explicit numbers.
pub const DEFAULT_LIFETIME_PERCENT: u64 = 25;

/// Half of a two-hour block leaves an hour to keep typing. Each new
/// block's lifetime starts at grant, so fetching much earlier shortens
/// the time it covers beyond the first block.
const INTERACTIVE_MIN_LIFETIME_PERCENT: u64 = 50;

/// The blocks of one handle on one relay boot.
#[derive(Clone, Debug)]
pub struct Book {
    percent: u64,
    lifetime_percent: u64,
    refill_deadline_ms: u64,
    not_before_retry_ms: u64,
    classes: [ClassBook; 2],
    /// Plus funds only the newest handle on the one funded relay (A.8): an
    /// older handle, or a staged relay, keeps what it holds and asks for
    /// nothing.
    funded: bool,
}

fn idx(class: Class) -> usize {
    match class {
        Class::Interactive => 0,
        Class::Bulk => 1,
    }
}

impl Book {
    /// A book with the helper's limits.
    pub fn new() -> Self {
        let h = helper();
        Self::with(
            h.plus_prefetch_percent(),
            h.plus_refill_deadline_ms(),
            h.plus_not_before_retry_ms(),
        )
        .with_lifetime_percent(h.plus_prefetch_lifetime_percent())
    }

    /// A book with explicit numbers.
    pub fn with(percent: u64, refill_deadline_ms: u64, not_before_retry_ms: u64) -> Self {
        Self {
            percent,
            lifetime_percent: DEFAULT_LIFETIME_PERCENT,
            refill_deadline_ms,
            not_before_retry_ms,
            classes: Default::default(),
            funded: true,
        }
    }

    /// Ask for the next block once this share of the current block's
    /// lifetime (`expires at − not before`), in percent, is left.
    pub fn with_lifetime_percent(mut self, percent: u64) -> Self {
        self.lifetime_percent = percent;
        self
    }

    /// Whether this handle asks Plus for blocks.
    pub fn set_funded(&mut self, funded: bool) {
        self.funded = funded;
    }

    /// Blocks this handle held before a restart or a dropped registration,
    /// on the same relay boot: the relay still holds them, so they are not
    /// presented again, but they count for prefetch and are named in
    /// `RELEASE`. Each class's oldest is current, the next pending.
    pub fn adopt(&mut self, mut blocks: Vec<Block>) {
        blocks.sort_by_key(|b| (b.class, b.sequence));
        for block in blocks {
            let c = self.class(block.class);
            let held = Held { block, used: 0 };
            if c.current.is_none() {
                c.current = Some(held);
            } else if c.pending.is_none() {
                c.pending = Some(held);
            }
        }
    }

    /// The signed blocks held now (current and pending), to keep on disk.
    pub fn held_envelopes(&self) -> Vec<Vec<u8>> {
        self.classes
            .iter()
            .flat_map(|c| [&c.current, &c.pending])
            .flatten()
            .map(|h| h.block.envelope.clone())
            .collect()
    }

    fn class(&mut self, class: Class) -> &mut ClassBook {
        &mut self.classes[idx(class)]
    }

    /// Request a missing block or prefetch at the byte or time threshold.
    /// Interactive reaches its time threshold by halfway through the block.
    pub fn wants(&self, class: Class, now_secs: u64) -> bool {
        let c = &self.classes[idx(class)];
        if !self.funded || c.requesting_since.is_some() || c.retry.is_some() {
            return false;
        }
        match (&c.current, &c.pending) {
            (None, None) => true,
            (Some(cur), None) => {
                cfg!(not(mousse_control = "no-prefetch"))
                    && (cur.used.saturating_mul(100)
                        >= cur.block.bytes.saturating_mul(self.percent)
                        || self.late_in_life(&cur.block, now_secs))
            }
            // A pending block becomes current when the current one ends.
            _ => false,
        }
    }

    /// Whether the current block has reached its class's time threshold.
    fn late_in_life(&self, block: &Block, now_secs: u64) -> bool {
        let percent = match block.class {
            Class::Interactive => self.lifetime_percent.max(INTERACTIVE_MIN_LIFETIME_PERCENT),
            Class::Bulk => self.lifetime_percent,
        };
        let life = block.expires_at.saturating_sub(block.not_before);
        let left = block.expires_at.saturating_sub(now_secs);
        life > 0 && left.saturating_mul(100) <= life.saturating_mul(percent)
    }

    /// A request to Plus for `class` started.
    pub fn requested(&mut self, class: Class, now_ms: u64) {
        let c = self.class(class);
        c.requesting_since.get_or_insert(now_ms);
    }

    /// The request for `class` failed with `word` (`allowance_used`,
    /// `balance_empty`, `cap_reached`, ...). The driver retries.
    pub fn request_failed(&mut self, class: Class, word: &str) {
        let c = self.class(class);
        c.refill_error = Some(word.to_owned());
    }

    /// A block arrived from Plus: present it to the relay.
    pub fn on_block(&mut self, block: Block, now_ms: u64) -> Vec<Action> {
        let class = block.class;
        let c = self.class(class);
        c.requesting_since = None;
        c.refill_error = None;
        let held = Held {
            block: block.clone(),
            used: 0,
        };
        if c.current.is_none() {
            c.current = Some(held);
        } else {
            c.pending = Some(held);
        }
        let mut out = vec![Action::Present(block)];
        if c.paused {
            c.paused = false;
            out.push(Action::Paused(class, false));
        }
        c.samples.push((now_ms, c.used_before));
        out
    }

    /// A `LEASE_STATUS` from the relay.
    pub fn on_status(
        &mut self,
        entries: &[StatusEntry],
        now_ms: u64,
        now_secs: u64,
    ) -> Vec<Action> {
        let mut out = Vec::new();
        for e in entries {
            let retry_ms = self.not_before_retry_ms;
            let c = self.class(e.class);
            let is = |h: &Option<Held>| h.as_ref().is_some_and(|h| h.block.lease_id == e.lease_id);
            match e.state {
                // Pending or current: note its use.
                0 | 1 => {
                    for h in [&mut c.current, &mut c.pending].into_iter().flatten() {
                        if h.block.lease_id == e.lease_id {
                            h.used = e.used;
                        }
                    }
                    if e.state == 1 && is(&c.pending) {
                        // The relay moved on to the pending block.
                        if let Some(cur) = c.current.take() {
                            c.used_before += cur.used;
                        }
                        c.current = c.pending.take();
                    }
                }
                // Final: the pending block (if any) is current now.
                2 => {
                    if is(&c.current) {
                        if let Some(cur) = c.current.take() {
                            c.used_before += e.used.max(cur.used);
                        }
                        c.current = c.pending.take();
                    } else if is(&c.pending) {
                        c.pending = None;
                    }
                }
                // Refused: present it again after the retry wait (a block
                // refused for `not before`, or before the relay's first Plus
                // answer, is fine a moment later).
                _ => {
                    let block = if is(&c.current) {
                        c.current.take().map(|h| h.block)
                    } else if is(&c.pending) {
                        c.pending.take().map(|h| h.block)
                    } else {
                        None
                    };
                    if let Some(block) = block {
                        c.retry = Some((block, now_ms + retry_ms));
                    }
                }
            }
            let total = c.used_before + c.current.as_ref().map_or(0, |h| h.used);
            c.samples.push((now_ms, total));
            if c.samples.len() > 32 {
                c.samples.remove(0);
            }
        }
        for class in [Class::Interactive, Class::Bulk] {
            if self.wants(class, now_secs) {
                out.push(Action::Request(class));
            }
        }
        out
    }

    /// Timers: re-present refused blocks; show bulk paused when its refill
    /// is late (`MOUSSE_NET_PLUS_REFILL_DEADLINE_MS`) and it has nothing
    /// left. Interactive is never paused by this: it has its own blocks.
    pub fn tick(&mut self, now_ms: u64, now_secs: u64) -> Vec<Action> {
        let mut out = Vec::new();
        let deadline = self.refill_deadline_ms;
        for class in [Class::Interactive, Class::Bulk] {
            let c = self.class(class);
            if let Some((block, at)) = c.retry.clone() {
                if block.expires_at <= now_secs {
                    c.retry = None;
                } else if now_ms >= at {
                    c.retry = None;
                    if c.current.is_none() {
                        c.current = Some(Held {
                            block: block.clone(),
                            used: 0,
                        });
                    } else {
                        c.pending = Some(Held {
                            block: block.clone(),
                            used: 0,
                        });
                    }
                    out.push(Action::Present(block));
                }
            }
            let empty = c
                .current
                .as_ref()
                .is_none_or(|h| h.used >= h.block.bytes || h.block.expires_at <= now_secs)
                && c.pending.is_none();
            let late = c
                .requesting_since
                .is_some_and(|since| now_ms.saturating_sub(since) >= deadline)
                || c.refill_error.is_some();
            let pause_this = if cfg!(mousse_control = "pause-all-classes") {
                true
            } else {
                class == Class::Bulk
            };
            if pause_this && empty && late && !c.paused {
                c.paused = true;
                out.push(Action::Paused(class, true));
            }
        }
        // A refused block that expired before it could be presented again
        // leaves its class wanting one, and an idle block late in its life
        // wants its successor: ask Plus.
        for class in [Class::Interactive, Class::Bulk] {
            if self.wants(class, now_secs) && !out.contains(&Action::Request(class)) {
                out.push(Action::Request(class));
            }
        }
        if cfg!(mousse_control = "pause-all-classes")
            && out
                .iter()
                .any(|a| matches!(a, Action::Paused(Class::Bulk, true)))
            && !self.classes[0].paused
        {
            self.classes[0].paused = true;
            out.push(Action::Paused(Class::Interactive, true));
        }
        out
    }

    /// Whether `class` shows paused.
    #[cfg(test)]
    pub fn is_paused(&self, class: Class) -> bool {
        self.classes[idx(class)].paused
    }

    /// Lease ids held for `class` (current and pending): what `RELEASE`
    /// names when the helper stops using this handle.
    pub fn held_ids(&self) -> Vec<[u8; 16]> {
        self.classes
            .iter()
            .flat_map(|c| [&c.current, &c.pending])
            .flatten()
            .map(|h| h.block.lease_id)
            .collect()
    }

    /// Forget every block (after `RELEASE`).
    pub fn released(&mut self) {
        for c in &mut self.classes {
            c.current = None;
            c.pending = None;
            c.retry = None;
        }
    }

    /// What the app shows for `class`: bytes left, when the blocks expire,
    /// and how long they last at the recent rate (the outage display:
    /// a host stays reachable through a Plus outage this long).
    pub fn view(&self, class: Class, now_secs: u64) -> Json {
        let c = &self.classes[idx(class)];
        let live = |h: &&Held| h.block.expires_at > now_secs;
        let left: u64 = [&c.current, &c.pending]
            .into_iter()
            .flatten()
            .filter(live)
            .map(|h| h.block.bytes.saturating_sub(h.used))
            .sum();
        let expires = [&c.current, &c.pending]
            .into_iter()
            .flatten()
            .filter(live)
            .map(|h| h.block.expires_at)
            .max();
        let rate = rate(&c.samples);
        let by_bytes = (rate > 0).then(|| left / rate);
        let by_time = expires.map(|e| e.saturating_sub(now_secs));
        let lasts = match (by_bytes, by_time) {
            (Some(b), Some(t)) => Some(b.min(t)),
            (None, t) => t,
            (b, None) => b.filter(|_| left > 0),
        };
        let state = if c.paused {
            "paused"
        } else if left == 0 {
            "unfunded"
        } else {
            "funded"
        };
        json!({
            "class": class.name(),
            "state": state,
            "bytes_left": left,
            "expires_at": expires,
            "lasts_secs": lasts,
            "refill_error": c.refill_error,
        })
    }
}

impl Default for Book {
    fn default() -> Self {
        Self::new()
    }
}

/// Bytes per second, from samples `(mono ms, total used)`.
fn rate(samples: &[(u64, u64)]) -> u64 {
    let (Some(first), Some(last)) = (samples.first(), samples.last()) else {
        return 0;
    };
    let dt = last.0.saturating_sub(first.0);
    if dt == 0 {
        return 0;
    }
    last.1.saturating_sub(first.1).saturating_mul(1000) / dt
}

/// What the relay registration (and the hosted relay client) tells the
/// driver.
#[derive(Clone, Debug)]
pub enum RelayEvent {
    /// A `LEASE_STATUS`.
    Status(Vec<StatusEntry>),
    /// The registration ended.
    Closed,
    /// Ask Plus for blocks (`true`), or stop asking and keep what is held:
    /// a newer handle or another relay is funded now (A.8).
    Funded(bool),
    /// `RELEASE` every held block and end: the handle is no longer used
    /// (the end of a rotation overlap, or a relay move's cutover, §B.10).
    ReleaseAll,
}

/// What the driver sends on the registration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RelayCommand {
    /// `LEASE {block}`.
    Lease(Vec<u8>),
    /// `RELEASE {lease ids}`.
    Release(Vec<[u8; 16]>),
}

/// The relay registration a driver funds.
#[derive(Clone, Copy, Debug)]
pub struct Registration {
    /// Relay id.
    pub relay_id: [u8; 32],
    /// The relay boot (`RELAY_HELLO` key 3).
    pub boot_id: [u8; 16],
    /// The handle.
    pub handle: [u8; 32],
}

/// Keep `registration` funded from Plus until the relay says it closed or
/// `commands` closes. App events (`plus.relay`) go to `events`.
#[cfg(test)]
pub async fn run(
    plus: Arc<Plus>,
    reg: Registration,
    relay: mpsc::UnboundedReceiver<RelayEvent>,
    commands: mpsc::UnboundedSender<RelayCommand>,
    events: mpsc::UnboundedSender<Json>,
    clock: Arc<dyn mousse_net_io::Clock>,
) {
    let held = HeldBlocks {
        adopted: Vec::new(),
        keep: Box::new(|_| {}),
    };
    run_funded(plus, reg, true, held, relay, commands, events, clock).await
}

/// What a driver starts with and where it keeps its blocks: the blocks of
/// an earlier run on this boot, and a sink called with the held blocks'
/// envelopes whenever they change (so a restart can still release them).
pub struct HeldBlocks {
    /// Blocks held before, on this relay boot.
    pub adopted: Vec<Block>,
    /// Called with the held envelopes after every change.
    pub keep: Box<dyn Fn(Vec<Vec<u8>>) + Send + Sync>,
}

/// [`run`], starting funded or not (a staged relay, an older handle), with
/// the blocks held before.
#[allow(clippy::too_many_arguments)]
pub async fn run_funded(
    plus: Arc<Plus>,
    reg: Registration,
    funded: bool,
    held: HeldBlocks,
    mut relay: mpsc::UnboundedReceiver<RelayEvent>,
    commands: mpsc::UnboundedSender<RelayCommand>,
    events: mpsc::UnboundedSender<Json>,
    clock: Arc<dyn mousse_net_io::Clock>,
) {
    let mut book = Book::new();
    book.set_funded(funded);
    book.adopt(held.adopted);
    let mut kept = book.held_envelopes();
    (held.keep)(kept.clone());
    let (got, mut blocks) = mpsc::unbounded_channel::<(Class, Result<Block, Failure>)>();
    let mut tick = tokio::time::interval(ms(helper().plus_not_before_retry_ms()));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut backoff = [Backoff::new(), Backoff::new()];
    let mut actions: Vec<Action> = [Class::Interactive, Class::Bulk]
        .into_iter()
        .filter(|c| book.wants(*c, clock.now().secs()))
        .map(Action::Request)
        .collect();
    loop {
        let now_held = book.held_envelopes();
        if now_held != kept {
            (held.keep)(now_held.clone());
            kept = now_held;
        }
        for action in std::mem::take(&mut actions) {
            match action {
                Action::Present(block) => {
                    let _ = commands.send(RelayCommand::Lease(block.envelope));
                }
                Action::Request(class) => {
                    book.requested(class, clock.mono().ms());
                    let plus = plus.clone();
                    let got = got.clone();
                    tokio::spawn(async move {
                        let r = plus
                            .lease(&reg.relay_id, &reg.boot_id, &reg.handle, class)
                            .await;
                        let _ = got.send((class, r));
                    });
                }
                Action::Paused(class, paused) => {
                    let _ = events.send(json!({
                        "ev": "plus.relay.paused",
                        "class": class.name(),
                        "paused": paused,
                    }));
                }
            }
        }
        let now_ms = clock.mono().ms();
        tokio::select! {
            ev = relay.recv() => match ev {
                Some(RelayEvent::Status(entries)) => {
                    actions = book.on_status(&entries, now_ms, clock.now().secs())
                }
                Some(RelayEvent::Funded(funded)) => {
                    book.set_funded(funded);
                    actions = [Class::Interactive, Class::Bulk]
                        .into_iter()
                        .filter(|c| book.wants(*c, clock.now().secs()))
                        .map(Action::Request)
                        .collect();
                }
                Some(RelayEvent::ReleaseAll) => {
                    for ids in book.held_ids().chunks(mousse_net_core::relay::msg::RELEASE_MAX) {
                        let _ = commands.send(RelayCommand::Release(ids.to_vec()));
                    }
                    // The stored blocks stay until each RELEASE is sent: the
                    // registration forgets them then (a restart before
                    // that still releases them).
                    book.released();
                    return;
                }
                Some(RelayEvent::Closed) | None => return,
            },
            Some((class, result)) = blocks.recv() => match result {
                Ok(block) => {
                    backoff[idx(class)].reset();
                    actions = book.on_block(block, now_ms);
                    let _ = events.send(json!({
                        "ev": "plus.relay.block",
                        "relay": mousse_net_io::store::hex(&reg.relay_id),
                        "class": class.name(),
                    }));
                }
                Err(e) => {
                    book.request_failed(class, &e.word());
                    let wait = e.retry_after().unwrap_or_else(|| backoff[idx(class)].next());
                    // Retried with the same stored request id.
                    let got = got.clone();
                    let plus = plus.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(wait).await;
                        let r = plus.lease(&reg.relay_id, &reg.boot_id, &reg.handle, class).await;
                        let _ = got.send((class, r));
                    });
                }
            },
            _ = tick.tick() => {
                actions = book.tick(clock.mono().ms(), clock.now().secs());
                let _ = events.send(json!({
                    "ev": "plus.relay",
                    "relay": mousse_net_io::store::hex(&reg.relay_id),
                    "interactive": book.view(Class::Interactive, clock.now().secs()),
                    "bulk": book.view(Class::Bulk, clock.now().secs()),
                }));
            }
            () = commands.closed() => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mousse_net_core::relay_hosted::LeaseBlock;

    fn block(class: Class, id: u8, bytes: u64, expires_at: u64) -> Block {
        Block {
            envelope: vec![id],
            record: LeaseBlock {
                issuer_key_id: [0; 8],
                lease_id: [id; 16],
                relay_id: [1; 32],
                boot_id: [2; 16],
                handle: [3; 32],
                class,
                sequence: u64::from(id),
                rate_cap: 65_536,
                bytes,
                not_before: 0,
                expires_at,
                rate_group: [4; 16],
            },
        }
    }

    fn status(class: Class, id: u8, used: u64, bytes: u64, state: u8) -> StatusEntry {
        StatusEntry {
            lease_id: [id; 16],
            class,
            used,
            bytes,
            state,
        }
    }

    #[test]
    fn the_next_block_is_asked_for_at_the_threshold_and_one_is_pending() {
        let mut b = Book::with(50, 5_000, 1_000);
        assert!(b.wants(Class::Bulk, 0));
        b.requested(Class::Bulk, 0);
        assert!(!b.wants(Class::Bulk, 0), "one request at a time");
        let out = b.on_block(block(Class::Bulk, 1, 1000, 10_000), 0);
        assert_eq!(
            out,
            vec![Action::Present(block(Class::Bulk, 1, 1000, 10_000))]
        );
        assert!(!b.wants(Class::Bulk, 0));
        // Below the threshold: nothing.
        let out = b.on_status(&[status(Class::Bulk, 1, 499, 1000, 1)], 10, 0);
        assert!(!out.contains(&Action::Request(Class::Bulk)));
        // At it: the next block.
        let out = b.on_status(&[status(Class::Bulk, 1, 500, 1000, 1)], 20, 0);
        assert!(out.contains(&Action::Request(Class::Bulk)));
        b.requested(Class::Bulk, 20);
        b.on_block(block(Class::Bulk, 2, 1000, 10_000), 30);
        // Current and pending held: no third.
        let out = b.on_status(&[status(Class::Bulk, 1, 900, 1000, 1)], 40, 0);
        assert!(!out.contains(&Action::Request(Class::Bulk)));
        // The current one is final: the pending one is current, and at its
        // threshold the next is asked for.
        b.on_status(&[status(Class::Bulk, 1, 1000, 1000, 2)], 50, 0);
        let out = b.on_status(&[status(Class::Bulk, 2, 600, 1000, 1)], 60, 0);
        assert!(out.contains(&Action::Request(Class::Bulk)));
        assert_eq!(b.held_ids(), vec![[2; 16]]);
    }

    #[test]
    fn bulk_pauses_alone_when_its_refill_is_late() {
        let mut b = Book::with(50, 5_000, 1_000);
        b.on_block(block(Class::Interactive, 1, 1000, 10_000), 0);
        b.on_block(block(Class::Bulk, 2, 1000, 10_000), 0);
        b.on_status(&[status(Class::Bulk, 2, 1000, 1000, 2)], 10, 0);
        b.requested(Class::Bulk, 10);
        // The refill is slow: paused only once the deadline passes.
        assert!(b.tick(4_000, 100).is_empty());
        let out = b.tick(5_100, 100);
        assert!(out.contains(&Action::Paused(Class::Bulk, true)));
        assert!(!b.is_paused(Class::Interactive));
        // Interactive running out with its refill late does not pause it.
        b.on_status(&[status(Class::Interactive, 1, 1000, 1000, 2)], 5_200, 0);
        b.requested(Class::Interactive, 5_200);
        b.tick(20_000, 100);
        assert!(!b.is_paused(Class::Interactive));
        // A block arrives: running again.
        let out = b.on_block(block(Class::Bulk, 3, 1000, 10_000), 6_000);
        assert!(out.contains(&Action::Paused(Class::Bulk, false)));
        // A refill Plus refuses (the allowance is spent) pauses at once.
        b.on_status(&[status(Class::Bulk, 3, 1000, 1000, 2)], 6_100, 0);
        b.requested(Class::Bulk, 6_100);
        b.request_failed(Class::Bulk, "allowance_used");
        assert!(b
            .tick(6_200, 100)
            .contains(&Action::Paused(Class::Bulk, true)));
    }

    #[test]
    fn a_refused_block_is_presented_again_after_the_retry_wait() {
        let mut b = Book::with(50, 5_000, 1_000);
        b.on_block(block(Class::Interactive, 1, 1000, 10_000), 0);
        b.on_status(&[status(Class::Interactive, 1, 0, 1000, 3)], 100, 0);
        assert!(
            !b.wants(Class::Interactive, 0),
            "the refused block comes back"
        );
        let early = b.tick(900, 50);
        assert!(!early
            .iter()
            .any(|a| matches!(a, Action::Present(_) | Action::Request(Class::Interactive))));
        let out = b.tick(1_100, 50);
        assert!(out.contains(&Action::Present(block(Class::Interactive, 1, 1000, 10_000))));
        assert!(!out.contains(&Action::Request(Class::Interactive)));
        // An expired one is not presented again; the class asks Plus for
        // a new block instead of staying unfunded.
        b.on_status(&[status(Class::Interactive, 1, 0, 1000, 3)], 1_200, 0);
        let out = b.tick(5_000, 10_001);
        assert!(!out.iter().any(|a| matches!(a, Action::Present(_))));
        assert!(
            out.contains(&Action::Request(Class::Interactive)),
            "{out:?}"
        );
    }

    #[test]
    fn remaining_time_is_the_sooner_of_bytes_at_the_rate_and_expiry() {
        let mut b = Book::with(50, 5_000, 1_000);
        b.on_block(block(Class::Bulk, 1, 100_000, 1_000), 0);
        b.on_status(&[status(Class::Bulk, 1, 10_000, 100_000, 1)], 10_000, 0);
        // 1000 bytes/s, 90 000 left: 90 s; expiry is 900 s away.
        let v = b.view(Class::Bulk, 100);
        assert_eq!(v["bytes_left"], 90_000);
        assert_eq!(v["lasts_secs"], 90);
        assert_eq!(v["state"], "funded");
        // Idle: until expiry.
        let mut idle = Book::with(50, 5_000, 1_000);
        idle.on_block(block(Class::Bulk, 1, 100_000, 1_000), 0);
        assert_eq!(idle.view(Class::Bulk, 100)["lasts_secs"], 900);
    }

    #[test]
    fn an_idle_block_asks_for_its_successor_late_in_its_life() {
        // Lifetime 0..1000 s, nothing used: 25% left is at 750 s.
        let mut b = Book::with(50, 5_000, 1_000).with_lifetime_percent(25);
        b.on_block(block(Class::Interactive, 1, 1000, 1_000), 0);
        b.on_block(block(Class::Bulk, 2, 1000, 1_000), 0);
        assert!(!b.wants(Class::Bulk, 0));
        assert!(!b.wants(Class::Bulk, 749), "26% left is too early");
        assert!(!b.tick(10, 749).contains(&Action::Request(Class::Bulk)));
        let out = b.on_status(&[status(Class::Bulk, 2, 0, 1000, 1)], 20, 700);
        assert!(!out.contains(&Action::Request(Class::Bulk)));
        // At 25% left, idle Bulk asks for its next block. Interactive asked
        // at half its lifetime and, never marked as requested here, still does.
        assert!(b.wants(Class::Bulk, 750));
        let out = b.tick(30, 750);
        assert!(out.contains(&Action::Request(Class::Bulk)), "{out:?}");
        assert!(
            out.contains(&Action::Request(Class::Interactive)),
            "{out:?}"
        );
        b.requested(Class::Bulk, 30);
        assert!(!b.wants(Class::Bulk, 800), "one request at a time");
        // With the successor pending, nothing more.
        b.on_block(block(Class::Bulk, 3, 1000, 2_000), 40);
        assert!(!b.wants(Class::Bulk, 900));
    }

    const HOUR: u64 = 3_600;

    /// Interactive and Bulk blocks with the given lifetime, nothing used.
    fn two_classes(b: &mut Book, life: u64) {
        b.on_block(block(Class::Interactive, 1, 1_000_000, life), 0);
        b.on_block(block(Class::Bulk, 2, 1_000_000, life), 0);
    }

    #[test]
    fn idle_interactive_asks_at_half_its_two_hour_life_at_the_defaults() {
        let mut b = Book::with(50, 5_000, 1_000);
        two_classes(&mut b, 2 * HOUR);
        // Exact boundary: one second before an hour left is too early.
        assert!(!b.wants(Class::Interactive, HOUR - 1));
        assert!(b.wants(Class::Interactive, HOUR), "an hour left");
        let out = b.tick(10, HOUR);
        assert!(
            out.contains(&Action::Request(Class::Interactive)),
            "{out:?}"
        );
        // Bulk keeps 25%: 30 minutes left.
        assert!(!out.contains(&Action::Request(Class::Bulk)));
        assert!(!b.wants(Class::Bulk, 2 * HOUR - HOUR / 2 - 1));
        assert!(b.wants(Class::Bulk, 2 * HOUR - HOUR / 2));
    }

    #[test]
    fn an_outage_at_minute_75_has_an_hour_of_interactive_time_left() {
        let mut b = Book::with(50, 5_000, 1_000);
        two_classes(&mut b, 2 * HOUR);
        for action in b.tick(HOUR * 1000, HOUR) {
            if let Action::Request(class) = action {
                b.requested(class, HOUR * 1000);
                let mut next = block(class, 3, 1_000_000, 3 * HOUR);
                next.record.not_before = HOUR;
                b.on_block(next, HOUR * 1000);
            }
        }
        let outage = 75 * 60;
        assert_eq!(b.view(Class::Interactive, outage)["lasts_secs"], 105 * 60);
        assert_eq!(b.view(Class::Bulk, outage)["lasts_secs"], 45 * 60);
    }

    #[test]
    fn low_use_does_not_change_the_interactive_time_trigger() {
        let mut b = Book::with(50, 5_000, 1_000);
        two_classes(&mut b, 2 * HOUR);
        let out = b.on_status(
            &[status(Class::Interactive, 1, 10, 1_000_000, 1)],
            20,
            HOUR - 1,
        );
        assert!(!out.contains(&Action::Request(Class::Interactive)));
        let out = b.on_status(&[status(Class::Interactive, 1, 10, 1_000_000, 1)], 30, HOUR);
        assert!(
            out.contains(&Action::Request(Class::Interactive)),
            "{out:?}"
        );
        // The byte threshold still asks earlier.
        let mut b = Book::with(50, 5_000, 1_000);
        two_classes(&mut b, 2 * HOUR);
        let out = b.on_status(
            &[status(Class::Interactive, 1, 500_000, 1_000_000, 1)],
            20,
            60,
        );
        assert!(out.contains(&Action::Request(Class::Interactive)));
    }

    #[test]
    fn a_higher_setting_still_asks_earlier_for_both_classes() {
        let mut b = Book::with(50, 5_000, 1_000).with_lifetime_percent(75);
        two_classes(&mut b, 1_000);
        assert!(!b.wants(Class::Interactive, 249));
        assert!(b.wants(Class::Interactive, 250));
        assert!(b.wants(Class::Bulk, 250));
        // The lowest setting leaves Interactive at half and Bulk at 5%.
        let mut b = Book::with(50, 5_000, 1_000).with_lifetime_percent(5);
        two_classes(&mut b, 1_000);
        assert!(b.wants(Class::Interactive, 500));
        assert!(!b.wants(Class::Bulk, 949));
        assert!(b.wants(Class::Bulk, 950));
    }

    #[test]
    fn in_flight_and_pending_suppress_the_interactive_ask() {
        let mut b = Book::with(50, 5_000, 1_000);
        two_classes(&mut b, 2 * HOUR);
        b.requested(Class::Interactive, 10);
        assert!(
            !b.wants(Class::Interactive, HOUR + 60),
            "one request at a time"
        );
        b.on_block(block(Class::Interactive, 3, 1_000_000, 4 * HOUR), 20);
        assert!(!b.wants(Class::Interactive, HOUR + 120), "one pending");
        assert!(!b
            .tick(30, 2 * HOUR - 1)
            .contains(&Action::Request(Class::Interactive)));
        // Unfunded asks for nothing.
        let mut b = Book::with(50, 5_000, 1_000);
        two_classes(&mut b, 2 * HOUR);
        b.set_funded(false);
        assert!(!b.wants(Class::Interactive, HOUR));
    }

    #[test]
    fn adopted_blocks_use_their_own_start_and_expiry() {
        let mut b = Book::with(50, 5_000, 1_000);
        let mut future = block(Class::Interactive, 1, 1000, 3 * HOUR);
        future.record.not_before = HOUR;
        let mut empty = block(Class::Bulk, 2, 1000, HOUR);
        empty.record.not_before = HOUR;
        b.adopt(vec![future, empty]);

        assert!(!b.wants(Class::Interactive, HOUR - 1));
        assert!(!b.wants(Class::Interactive, 2 * HOUR - 1));
        assert!(b.wants(Class::Interactive, 2 * HOUR));
        assert!(!b.wants(Class::Bulk, HOUR));
    }

    #[test]
    fn a_promoted_idle_interactive_block_asks_at_half_its_own_life() {
        let mut b = Book::with(50, 5_000, 1_000);
        b.on_block(block(Class::Interactive, 1, 1000, 2 * HOUR), 0);
        b.requested(Class::Interactive, 0);
        // The successor, granted at the hour mark, runs 1 h to 3 h.
        let mut next = block(Class::Interactive, 2, 1000, 3 * HOUR);
        next.record.not_before = HOUR;
        b.on_block(next, 10);
        // The current one expires unused and the pending one is promoted.
        assert!(!b.wants(Class::Interactive, 2 * HOUR - 1));
        let out = b.on_status(&[status(Class::Interactive, 1, 0, 1000, 2)], 20, 2 * HOUR);
        assert!(out.contains(&Action::Request(Class::Interactive)));
        // Bulk, never given a block here, is untouched by Interactive's timing.
        assert!(b.wants(Class::Bulk, 2 * HOUR));
    }
}
