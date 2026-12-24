//! Lease blocks on a hosted relay, per registration handle (design A.8,
//! B.10): prefetch at the threshold, one current and one pending per
//! class, re-presenting a block refused for `not before` and those held
//! before a restart, bulk paused on a failed refill, and the remaining time
//! per class.
//!
//! [`Book`] is the decision logic with no I/O; [`run`] drives it against a
//! relay registration (through channels) and Plus.

use std::sync::Arc;

use serde_json::{json, Value as Json};
use tokio::sync::mpsc;

use super::client::{Backoff, Failure, Plus};
use super::proto::{Block, Class, ClassCode};
use crate::limits::{helper, ms};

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
    /// Kept from an earlier run: whether the relay has it is not known
    /// ([`Book::adopt`]).
    adopted: Option<Adopted>,
}

impl Held {
    fn new(block: Block) -> Self {
        Self {
            block,
            used: 0,
            adopted: None,
        }
    }
}

/// How an adopted block is presented again.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Adopted {
    /// Times the relay refused it.
    refused: u32,
    /// Present it again at this monotonic time.
    again_at: Option<u64>,
}

/// Refusals of an adopted block after which the relay is taken to have it.
/// It says no reason, and one for `not before`, or for having no Plus
/// answer yet, is over a moment later.
const ADOPTED_REFUSALS: u32 = 5;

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

/// The blocks of one handle on one relay boot.
#[derive(Clone, Debug)]
pub struct Book {
    percent: u64,
    refill_deadline_ms: u64,
    not_before_retry_ms: u64,
    classes: [ClassBook; 2],
    funding: Funding,
}

/// How much a handle asks Plus for (A.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Funding {
    /// The primary relay's current handle: a block per class, and the next
    /// one once the current one passes the threshold.
    Full,
    /// The backup relay's current handle: a block per class when it holds
    /// none, never a prefetch, so taking over costs no wait.
    Single,
    /// An older handle: keeps what it holds and asks for nothing.
    Nothing,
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
    }

    /// A book with explicit numbers.
    pub fn with(percent: u64, refill_deadline_ms: u64, not_before_retry_ms: u64) -> Self {
        Self {
            percent,
            refill_deadline_ms,
            not_before_retry_ms,
            classes: Default::default(),
            funding: Funding::Full,
        }
    }

    /// How much this handle asks Plus for.
    pub fn set_funding(&mut self, funding: Funding) {
        self.funding = funding;
    }

    /// Blocks this handle held before a restart or a dropped registration,
    /// on the same relay boot. They count for prefetch and are named in
    /// `RELEASE`. Each class's oldest is current, the next pending.
    ///
    /// Each is presented again: a block is kept before it is sent, so the
    /// helper may have stopped, or lost the registration, before the relay
    /// got it, and nothing says so. A relay that has it refuses it, which
    /// changes nothing here.
    pub fn adopt(&mut self, mut blocks: Vec<Block>) -> Vec<Action> {
        let mut out = Vec::new();
        blocks.sort_by_key(|b| (b.class, b.sequence));
        for block in blocks {
            let c = self.class(block.class);
            let place = if c.current.is_none() {
                &mut c.current
            } else if c.pending.is_none() {
                &mut c.pending
            } else {
                continue;
            };
            *place = Some(Held {
                adopted: Some(Adopted::default()),
                ..Held::new(block.clone())
            });
            out.push(Action::Present(block));
        }
        out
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

    /// Whether `class` needs another block from Plus now: none is current,
    /// or the current one passed the threshold and none is pending.
    pub fn wants(&self, class: Class) -> bool {
        let c = &self.classes[idx(class)];
        if self.funding == Funding::Nothing || c.requesting_since.is_some() || c.retry.is_some() {
            return false;
        }
        match (&c.current, &c.pending) {
            (None, None) => true,
            (Some(cur), None) => {
                self.funding == Funding::Full
                    && cfg!(not(mousse_control = "no-prefetch"))
                    && cur.used.saturating_mul(100) >= cur.block.bytes.saturating_mul(self.percent)
            }
            // A pending block becomes current when the current one ends.
            _ => false,
        }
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
        let held = Held::new(block.clone());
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
    pub fn on_status(&mut self, entries: &[StatusEntry], now_ms: u64) -> Vec<Action> {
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
                    // One held before stays held: the relay refuses a block
                    // it already has. In case this was another refusal, it
                    // is presented a few times more.
                    let adopted = [&mut c.current, &mut c.pending]
                        .into_iter()
                        .flatten()
                        .filter(|h| h.block.lease_id == e.lease_id)
                        .find_map(|h| h.adopted.as_mut());
                    if let Some(a) = adopted {
                        a.refused += 1;
                        a.again_at = (a.refused < ADOPTED_REFUSALS).then_some(now_ms + retry_ms);
                        continue;
                    }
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
            if self.wants(class) {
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
                        c.current = Some(Held::new(block.clone()));
                    } else {
                        c.pending = Some(Held::new(block.clone()));
                    }
                    out.push(Action::Present(block));
                }
            }
            for h in [&mut c.current, &mut c.pending].into_iter().flatten() {
                let due = |a: &&mut Adopted| a.again_at.is_some_and(|at| now_ms >= at);
                if let Some(a) = h.adopted.as_mut().filter(due) {
                    a.again_at = None;
                    out.push(Action::Present(h.block.clone()));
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
        // leaves its class wanting one: ask Plus.
        for class in [Class::Interactive, Class::Bulk] {
            if self.wants(class) && !out.contains(&Action::Request(class)) {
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
    /// How much to ask Plus for from now: a backup promoted to primary, or
    /// a handle a newer one replaced (A.8).
    Funding(Funding),
    /// `RELEASE` every held block and end: the handle is no longer used
    /// (the end of a rotation overlap, or a relay that is neither primary
    /// nor backup any more, §B.10).
    ReleaseAll,
}

/// What the driver sends on the registration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RelayCommand {
    /// `LEASE {block}`.
    Lease(Vec<u8>),
    /// Give these leases back and end the registration: always the
    /// driver's last command, also when it holds none.
    Release(Vec<[u8; 16]>),
}

/// How often `plus.relay` is sent while nothing but its countdown moves,
/// so the time left the app shows is at most this old.
const COUNTDOWN_EVERY_MS: u64 = 60_000;

/// Decides which checks tell the app. The driver checks its blocks every
/// `MOUSSE_NET_PLUS_NOT_BEFORE_RETRY_MS`; a view that differs from the last
/// one sent only in `lasts_secs`, which counts down by itself, waits for
/// [`COUNTDOWN_EVERY_MS`]. Anything else goes out at the check that saw it.
#[derive(Default)]
struct Shown {
    /// The last view sent, without its countdown, and when.
    last: Option<(Json, u64)>,
}

impl Shown {
    /// Whether to send `view` (the `plus.relay` event) at `now_ms`; if so
    /// it counts as sent.
    fn due(&mut self, view: &Json, now_ms: u64) -> bool {
        let mut still = view.clone();
        for class in [Class::Interactive, Class::Bulk] {
            if let Some(c) = still.get_mut(class.name()).and_then(Json::as_object_mut) {
                c.remove("lasts_secs");
            }
        }
        if let Some((last, at)) = &self.last {
            if *last == still && now_ms.saturating_sub(*at) < COUNTDOWN_EVERY_MS {
                return false;
            }
        }
        self.last = Some((still, now_ms));
        true
    }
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
    let Some(gen) = plus.link_generation() else {
        return;
    };
    run_funded(
        plus,
        gen,
        reg,
        Funding::Full,
        held,
        relay,
        commands,
        events,
        clock,
    )
    .await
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

/// [`run`] for the registration's own link generation `gen`, starting with
/// `funding` (a backup, an older handle), with the blocks held before.
/// Under any other link it asks Plus for nothing: it gives back the blocks
/// it was handed, so the relay frees them now rather than at their expiry,
/// and ends.
#[allow(clippy::too_many_arguments)]
pub async fn run_funded(
    plus: Arc<Plus>,
    gen: u64,
    reg: Registration,
    funding: Funding,
    held: HeldBlocks,
    mut relay: mpsc::UnboundedReceiver<RelayEvent>,
    commands: mpsc::UnboundedSender<RelayCommand>,
    events: mpsc::UnboundedSender<Json>,
    clock: Arc<dyn mousse_net_io::Clock>,
) {
    if plus.link_generation() != Some(gen) {
        let mut book = Book::new();
        let _ = book.adopt(held.adopted);
        let _ = commands.send(RelayCommand::Release(book.held_ids()));
        return;
    }
    let mut book = Book::new();
    book.set_funding(funding);
    let mut actions = book.adopt(held.adopted);
    let mut kept = book.held_envelopes();
    (held.keep)(kept.clone());
    let (got, mut blocks) = mpsc::unbounded_channel::<(Class, Result<Block, Failure>)>();
    let mut tick = tokio::time::interval(ms(helper().plus_not_before_retry_ms()));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut shown = Shown::default();
    let settings = super::settings();
    let mut backoff = [Backoff::new(&settings), Backoff::new(&settings)];
    actions.extend(
        [Class::Interactive, Class::Bulk]
            .into_iter()
            .filter(|c| book.wants(*c))
            .map(Action::Request),
    );
    loop {
        let now_held = book.held_envelopes();
        if now_held != kept {
            (held.keep)(now_held.clone());
            kept = now_held;
            // Test hook: stop here, before the relay got the interactive block
            // just kept.
            if book.class(Class::Interactive).current.is_some() {
                crate::peer::crash_point("lease-kept");
            }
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
                            .lease_for(gen, &reg.relay_id, &reg.boot_id, &reg.handle, class)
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
                Some(RelayEvent::Status(entries)) => actions = book.on_status(&entries, now_ms),
                Some(RelayEvent::Funding(funding)) => {
                    book.set_funding(funding);
                    actions = [Class::Interactive, Class::Bulk]
                        .into_iter()
                        .filter(|c| book.wants(*c))
                        .map(Action::Request)
                        .collect();
                }
                Some(RelayEvent::ReleaseAll) => {
                    // The stored blocks stay until the relay confirms: the
                    // registration forgets them then (a restart before
                    // that still releases them).
                    let _ = commands.send(RelayCommand::Release(book.held_ids()));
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
                        let r = plus.lease_for(gen, &reg.relay_id, &reg.boot_id, &reg.handle, class).await;
                        let _ = got.send((class, r));
                    });
                }
            },
            _ = tick.tick() => {
                actions = book.tick(clock.mono().ms(), clock.now().secs());
                let view = json!({
                    "ev": "plus.relay",
                    "relay": mousse_net_io::store::hex(&reg.relay_id),
                    "interactive": book.view(Class::Interactive, clock.now().secs()),
                    "bulk": book.view(Class::Bulk, clock.now().secs()),
                });
                // Every event wakes the app, so an idle relay sends few.
                if shown.due(&view, clock.mono().ms()) {
                    let _ = events.send(view);
                }
            }
            () = plus.link_ended(gen) => {
                let _ = commands.send(RelayCommand::Release(book.held_ids()));
                return;
            },
            () = commands.closed() => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(class: Class, id: u8, bytes: u64, expires_at: u64) -> Block {
        Block {
            envelope: vec![id],
            record: mousse_net_core::relay_hosted::records::LeaseBlock {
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
        assert!(b.wants(Class::Bulk));
        b.requested(Class::Bulk, 0);
        assert!(!b.wants(Class::Bulk), "one request at a time");
        let out = b.on_block(block(Class::Bulk, 1, 1000, 10_000), 0);
        assert_eq!(
            out,
            vec![Action::Present(block(Class::Bulk, 1, 1000, 10_000))]
        );
        assert!(!b.wants(Class::Bulk));
        // Below the threshold: nothing.
        let out = b.on_status(&[status(Class::Bulk, 1, 499, 1000, 1)], 10);
        assert!(!out.contains(&Action::Request(Class::Bulk)));
        // At it: the next block.
        let out = b.on_status(&[status(Class::Bulk, 1, 500, 1000, 1)], 20);
        assert!(out.contains(&Action::Request(Class::Bulk)));
        b.requested(Class::Bulk, 20);
        b.on_block(block(Class::Bulk, 2, 1000, 10_000), 30);
        // Current and pending held: no third.
        let out = b.on_status(&[status(Class::Bulk, 1, 900, 1000, 1)], 40);
        assert!(!out.contains(&Action::Request(Class::Bulk)));
        // The current one is final: the pending one is current, and at its
        // threshold the next is asked for.
        b.on_status(&[status(Class::Bulk, 1, 1000, 1000, 2)], 50);
        let out = b.on_status(&[status(Class::Bulk, 2, 600, 1000, 1)], 60);
        assert!(out.contains(&Action::Request(Class::Bulk)));
        assert_eq!(b.held_ids(), vec![[2; 16]]);
    }

    /// A backup holds one block per class: asked for when it holds none,
    /// never at the threshold. Taking over as primary prefetches again; an
    /// older handle asks for nothing.
    #[test]
    fn a_backup_asks_for_one_block_per_class_and_never_prefetches() {
        let mut b = Book::with(50, 5_000, 1_000);
        b.set_funding(Funding::Single);
        assert!(b.wants(Class::Interactive) && b.wants(Class::Bulk));
        b.on_block(block(Class::Bulk, 1, 1000, 10_000), 0);
        let out = b.on_status(&[status(Class::Bulk, 1, 900, 1000, 1)], 10);
        assert!(!out.contains(&Action::Request(Class::Bulk)), "no prefetch");
        b.set_funding(Funding::Full);
        assert!(b.wants(Class::Bulk), "the primary prefetches");
        b.set_funding(Funding::Nothing);
        assert!(!b.wants(Class::Bulk) && !b.wants(Class::Interactive));
        b.set_funding(Funding::Single);
        b.on_status(&[status(Class::Bulk, 1, 1000, 1000, 2)], 20);
        assert!(b.wants(Class::Bulk), "spent: the next one");
    }

    #[test]
    fn bulk_pauses_alone_when_its_refill_is_late() {
        let mut b = Book::with(50, 5_000, 1_000);
        b.on_block(block(Class::Interactive, 1, 1000, 10_000), 0);
        b.on_block(block(Class::Bulk, 2, 1000, 10_000), 0);
        b.on_status(&[status(Class::Bulk, 2, 1000, 1000, 2)], 10);
        b.requested(Class::Bulk, 10);
        // The refill is slow: paused only once the deadline passes.
        assert!(b.tick(4_000, 100).is_empty());
        let out = b.tick(5_100, 100);
        assert!(out.contains(&Action::Paused(Class::Bulk, true)));
        assert!(!b.is_paused(Class::Interactive));
        // Interactive running out with its refill late does not pause it.
        b.on_status(&[status(Class::Interactive, 1, 1000, 1000, 2)], 5_200);
        b.requested(Class::Interactive, 5_200);
        b.tick(20_000, 100);
        assert!(!b.is_paused(Class::Interactive));
        // A block arrives: running again.
        let out = b.on_block(block(Class::Bulk, 3, 1000, 10_000), 6_000);
        assert!(out.contains(&Action::Paused(Class::Bulk, false)));
        // A refill Plus refuses (the allowance is spent) pauses at once.
        b.on_status(&[status(Class::Bulk, 3, 1000, 1000, 2)], 6_100);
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
        b.on_status(&[status(Class::Interactive, 1, 0, 1000, 3)], 100);
        assert!(!b.wants(Class::Interactive), "the refused block comes back");
        let early = b.tick(900, 50);
        assert!(!early
            .iter()
            .any(|a| matches!(a, Action::Present(_) | Action::Request(Class::Interactive))));
        let out = b.tick(1_100, 50);
        assert!(out.contains(&Action::Present(block(Class::Interactive, 1, 1000, 10_000))));
        assert!(!out.contains(&Action::Request(Class::Interactive)));
        // An expired one is not presented again; the class asks Plus for
        // a new block instead of staying unfunded.
        b.on_status(&[status(Class::Interactive, 1, 0, 1000, 3)], 1_200);
        let out = b.tick(5_000, 10_001);
        assert!(!out.iter().any(|a| matches!(a, Action::Present(_))));
        assert!(
            out.contains(&Action::Request(Class::Interactive)),
            "{out:?}"
        );
    }

    /// Blocks held before a restart are presented again, as the relay may
    /// never have got them. One it refuses, because it has it, stays held:
    /// no new one is asked for, and it is presented a few times more only.
    #[test]
    fn an_adopted_block_is_presented_again_and_stays_held_when_refused() {
        let one = || block(Class::Interactive, 1, 1000, 10_000);
        let two = || block(Class::Interactive, 2, 1000, 10_000);
        let mut b = Book::with(50, 5_000, 1_000);
        assert_eq!(
            b.adopt(vec![two(), one()]),
            vec![Action::Present(one()), Action::Present(two())]
        );
        let held = b.held_ids();
        assert_eq!(held, vec![[1; 16], [2; 16]]);

        let mut presented = 0;
        for at in (0..20_000).step_by(1_000) {
            let out = b.on_status(&[status(Class::Interactive, 1, 0, 1000, 3)], at);
            assert!(!out.contains(&Action::Request(Class::Interactive)));
            assert!(!b.tick(at + 999, 50).contains(&Action::Present(one())));
            let out = b.tick(at + 1_000, 50);
            assert!(!out.contains(&Action::Present(two())), "it was taken");
            if !out.contains(&Action::Present(one())) {
                break;
            }
            presented += 1;
        }
        assert_eq!(presented, ADOPTED_REFUSALS - 1);
        assert_eq!(b.held_ids(), held);
        // Its use still counts: spent, the pending one takes over.
        b.on_status(&[status(Class::Interactive, 1, 1000, 1000, 2)], 30_000);
        assert_eq!(b.held_ids(), vec![[2; 16]]);
    }

    /// The app hears of a change at the next check, and of a countdown that
    /// runs by itself once a minute, not at every check.
    #[test]
    fn an_idle_relay_tells_the_app_once_a_minute_and_a_change_at_once() {
        let mut b = Book::with(50, 5_000, 1_000);
        b.on_block(block(Class::Interactive, 1, 1_000, 10_000), 0);
        b.on_block(block(Class::Bulk, 2, 1_000, 10_000), 0);
        let mut shown = Shown::default();
        let view = |b: &Book, secs: u64| {
            json!({
                "ev": "plus.relay",
                "interactive": b.view(Class::Interactive, secs),
                "bulk": b.view(Class::Bulk, secs),
            })
        };
        assert_ne!(view(&b, 0), view(&b, 1), "the countdown moves");
        let sent: Vec<u64> = (0..180)
            .filter(|s| shown.due(&view(&b, *s), s * 1_000))
            .collect();
        assert_eq!(sent, [0, 60, 120]);
        // Bytes used, then a failed refill: each at the next check.
        b.on_status(&[status(Class::Bulk, 2, 10, 1_000, 1)], 180_000);
        assert!(shown.due(&view(&b, 180), 180_000));
        assert!(!shown.due(&view(&b, 181), 181_000));
        b.request_failed(Class::Interactive, "allowance_used");
        assert!(shown.due(&view(&b, 182), 182_000));
        // The blocks expire: unfunded.
        assert!(shown.due(&view(&b, 10_000), 183_000));
    }

    #[test]
    fn remaining_time_is_the_sooner_of_bytes_at_the_rate_and_expiry() {
        let mut b = Book::with(50, 5_000, 1_000);
        b.on_block(block(Class::Bulk, 1, 100_000, 1_000), 0);
        b.on_status(&[status(Class::Bulk, 1, 10_000, 100_000, 1)], 10_000);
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
}
