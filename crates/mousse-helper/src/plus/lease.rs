//! Lease blocks on a hosted relay, per registration handle (design A.8,
//! B.10): prefetch at the threshold, one current and one pending per
//! class, re-presenting a block refused for `not before`, bulk paused on
//! a failed refill, and the remaining time per class.
//!
//! [`Book`] is the decision logic with no I/O; [`run`] drives it against a
//! relay registration (through channels) and Plus.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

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
    /// Presented again after a restart whose earlier `LEASE` may have
    /// reached the relay: a refusal may only mean the relay holds it.
    again: bool,
}

/// One class's blocks on one handle.
#[derive(Clone, Debug, Default)]
struct ClassBook {
    current: Option<Held>,
    pending: Option<Held>,
    /// A block the relay refused, to present again at this monotonic time,
    /// and whether it is still presented again after a restart (see
    /// [`Held::again`]).
    retry: Option<(Block, u64, bool)>,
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
    /// Blocks presented again and refused: the relay may hold them from the
    /// earlier `LEASE` (it refuses a duplicate) or not. Kept stored and
    /// named in `RELEASE` until final or expired, never counted as cover.
    uncertain: Vec<Block>,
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
    ///
    /// Blocks in `unsent` were never reported written: they are presented
    /// again (returned) and a refusal of them is uncertain.
    pub fn adopt(
        &mut self,
        mut blocks: Vec<Block>,
        unsent: &[[u8; 16]],
        uncertain: &[[u8; 16]],
    ) -> Vec<Action> {
        let mut again = Vec::new();
        blocks.sort_by_key(|b| (b.class, b.sequence));
        for block in blocks {
            let c = self.class(block.class);
            if uncertain.contains(&block.lease_id) {
                c.uncertain.push(block);
                continue;
            }
            let present = unsent.contains(&block.lease_id);
            if present {
                again.push(Action::Present(block.clone()));
            }
            let held = Held {
                again: present,
                block,
                used: 0,
            };
            if c.current.is_none() {
                c.current = Some(held);
            } else if c.pending.is_none() {
                c.pending = Some(held);
            }
        }
        again
    }

    fn class(&mut self, class: Class) -> &mut ClassBook {
        &mut self.classes[idx(class)]
    }

    /// Every block this handle holds or may hold: current, pending,
    /// refused duplicates, and a refused block waiting to be presented
    /// again (granted, so kept until the relay finishes it or it expires;
    /// one presented again after a restart may be the relay's).
    fn held_blocks(&self) -> impl Iterator<Item = &Block> {
        self.classes.iter().flat_map(|c| {
            [&c.current, &c.pending]
                .into_iter()
                .flatten()
                .map(|h| &h.block)
                .chain(&c.uncertain)
                .chain(c.retry.as_ref().map(|(b, _, _)| b))
        })
    }

    fn snapshot(&self) -> Snapshot {
        Snapshot {
            envelopes: self.held_blocks().map(|b| b.envelope.clone()).collect(),
            uncertain: self
                .classes
                .iter()
                .flat_map(|c| &c.uncertain)
                .map(|b| b.lease_id)
                .collect(),
            retry: self
                .classes
                .iter()
                .flat_map(|c| &c.retry)
                .map(|(b, _, _)| b.lease_id)
                .collect(),
            settle: Vec::new(),
        }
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

    /// The request for `class` was given up without a block (unfunded, or
    /// the driver is ending): a later [`Book::wants`] may ask again.
    pub fn request_dropped(&mut self, class: Class) {
        self.class(class).requesting_since = None;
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
            again: false,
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
                            h.again = false;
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
                    c.uncertain.retain(|b| b.lease_id != e.lease_id);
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
                    let again = [&c.current, &c.pending]
                        .into_iter()
                        .flatten()
                        .any(|h| h.again && h.block.lease_id == e.lease_id);
                    let block = if is(&c.current) {
                        c.current.take().map(|h| h.block)
                    } else if is(&c.pending) {
                        c.pending.take().map(|h| h.block)
                    } else {
                        None
                    };
                    match block {
                        // The relay refuses a duplicate of a lease it holds:
                        // keep it to release, without counting on it. Not
                        // before the block's `not before`: a relay holding
                        // it took it no earlier, so that refusal is the
                        // early one. It is presented again, still
                        // uncertain, like a fresh block.
                        Some(block) if again && now_secs >= block.not_before => {
                            c.uncertain.push(block)
                        }
                        Some(block) => c.retry = Some((block, now_ms + retry_ms, again)),
                        None => {}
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
            c.uncertain.retain(|b| b.expires_at > now_secs);
            if let Some((block, at, again)) = c.retry.clone() {
                if block.expires_at <= now_secs {
                    c.retry = None;
                } else if now_ms >= at {
                    c.retry = None;
                    if c.current.is_none() {
                        c.current = Some(Held {
                            block: block.clone(),
                            used: 0,
                            again,
                        });
                    } else {
                        c.pending = Some(Held {
                            block: block.clone(),
                            used: 0,
                            again,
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

    /// Whether `lease_id` is one of the blocks held ([`Book::held_ids`]).
    pub fn holds(&self, lease_id: &[u8; 16]) -> bool {
        self.held_blocks().any(|b| &b.lease_id == lease_id)
    }

    /// Release every block the relay may hold, including refused duplicates.
    pub fn held_ids(&self) -> Vec<[u8; 16]> {
        self.held_blocks().map(|b| b.lease_id).collect()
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
        uncertain: Vec::new(),
        unsent: Vec::new(),
        settle: Vec::new(),
        keep: Box::new(|_| true),
    };
    run_funded(plus, reg, true, held, relay, commands, events, clock).await
}

/// What a driver starts with and where it keeps its blocks: the blocks of
/// an earlier run on this boot, and a sink called with the held blocks'
/// envelopes whenever they change (so a restart can still release them).
pub struct HeldBlocks {
    /// Blocks held before, on this relay boot.
    pub adopted: Vec<Block>,
    /// Lease ids of adopted blocks whose `LEASE` was never reported
    /// written: the driver presents them first.
    pub unsent: Vec<[u8; 16]>,
    /// Refused duplicates are retained for release only, even across restarts.
    pub uncertain: Vec<[u8; 16]>,
    /// Request ids an earlier run on this boot kept a block of but may not
    /// have forgotten ([`Snapshot::settle`]): forgotten before that class
    /// asks Plus again.
    pub settle: Vec<(Class, [u8; 16])>,
    /// Stores the held blocks; whether they were saved. The driver saves
    /// again until they are, and does not end on an unsaved change before
    /// trying for [`RELEASE_SETTLE`].
    pub keep: Box<dyn Fn(Snapshot) -> bool + Send + Sync>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub envelopes: Vec<Vec<u8>>,
    pub uncertain: Vec<[u8; 16]>,
    /// Refused blocks waiting to be presented again: after a restart they
    /// are presented again (unsent) rather than taken as the relay's.
    pub retry: Vec<[u8; 16]>,
    /// Request ids whose block is kept here but that may still be stored
    /// at Plus's client: a class asks again only once its id is forgotten,
    /// also in a later run (the id would bring that block back, spent and
    /// finished or not).
    pub settle: Vec<(Class, [u8; 16])>,
}

/// [`run`], starting funded or not (a staged relay, an older handle), with
/// the blocks held before.
#[allow(clippy::too_many_arguments)]
pub async fn run_funded(
    plus: Arc<Plus>,
    reg: Registration,
    funded: bool,
    held: HeldBlocks,
    relay: mpsc::UnboundedReceiver<RelayEvent>,
    commands: mpsc::UnboundedSender<RelayCommand>,
    events: mpsc::UnboundedSender<Json>,
    clock: Arc<dyn mousse_net_io::Clock>,
) {
    let settle: Settle = {
        let plus = plus.clone();
        Arc::new(move |class, id| {
            plus.lease_settled(&reg.relay_id, &reg.boot_id, &reg.handle, class, &id)
        })
    };
    let ask: Ask = Arc::new(move |class| {
        let plus = plus.clone();
        Box::pin(async move {
            plus.lease_with_id(&reg.relay_id, &reg.boot_id, &reg.handle, class)
                .await
        })
    });
    drive(
        ask, settle, reg, funded, held, relay, commands, events, clock,
    )
    .await
}

/// How long a release waits for the relay to report the released blocks
/// final before the driver ends anyway, leaving them stored. Also how long
/// an ending driver keeps trying to save its held blocks.
const RELEASE_SETTLE: Duration = Duration::from_secs(5);

/// The wait between tries to save the held blocks after a failed save.
const SAVE_RETRY: Duration = Duration::from_millis(250);

/// Before the driver ends: `last` (the held blocks) is saved. After a
/// failed save it tries again for up to [`RELEASE_SETTLE`]. Whether it was
/// saved: a block that never was keeps its request id, so the next request
/// of its class (after a reconnect or a restart) gets it again.
async fn save_before_end(
    keep: &(dyn Fn(Snapshot) -> bool + Send + Sync),
    last: Snapshot,
    saved: bool,
) -> bool {
    if saved {
        return true;
    }
    let until = tokio::time::Instant::now() + RELEASE_SETTLE;
    loop {
        tokio::time::sleep(SAVE_RETRY).await;
        if keep(last.clone()) {
            return true;
        }
        if tokio::time::Instant::now() >= until {
            crate::applog::line(
                "hosted relay: held blocks could not be saved; their request ids are kept",
            );
            return false;
        }
    }
}

/// [`save_before_end`], then forget the request ids of the blocks it saved.
async fn finish(
    keep: &(dyn Fn(Snapshot) -> bool + Send + Sync),
    settle: &Settle,
    last: Snapshot,
    saved: bool,
    unsettled: [Option<[u8; 16]>; 2],
) {
    if save_before_end(keep, last, saved).await {
        for class in [Class::Interactive, Class::Bulk] {
            if let Some(id) = unsettled[idx(class)] {
                // Left in the saved snapshot if this fails: the next run
                // forgets it before asking.
                settle(class, id);
            }
        }
    }
}

/// Forget the request id of a class's last block once it is kept here
/// (saved with the held blocks): until then a retry, also after a restart
/// or a lost save, gets the same block from Plus. Whether it was
/// forgotten: a class asks Plus again only once it is, or it would get
/// that block back (also after it was spent and finished).
type Settle = Arc<dyn Fn(Class, [u8; 16]) -> bool + Send + Sync>;

/// One request to Plus for the next block of a class.
type Ask = Arc<
    dyn Fn(Class) -> Pin<Box<dyn Future<Output = Result<(Block, [u8; 16]), Failure>> + Send>>
        + Send
        + Sync,
>;

/// Why a driver is ending.
#[derive(Clone, Copy, PartialEq, Eq)]
enum End {
    /// `RELEASE` every held block, then end.
    Release,
    /// The registration or its command channel is gone: keep what is held.
    Close,
}

/// [`run_funded`] with the Plus request as a function, so tests control
/// when and how each request ends.
///
/// When it is told to end it asks for nothing more and drops retries that
/// are still waiting. Requests already sent still finish, and a block they
/// bring is stored with `keep` first. On a release that block is also
/// presented, so the `LEASE` reaches the relay before the `RELEASE` that
/// names it (the relay ignores a `RELEASE` of a lease it does not hold).
/// After the `RELEASE` the blocks stay stored until the relay reports each
/// final or refused. Unconfirmed blocks survive [`RELEASE_SETTLE`].
/// On close nothing is presented. No event is sent while ending.
#[allow(clippy::too_many_arguments)]
async fn drive(
    ask: Ask,
    settle: Settle,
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
    let again = book.adopt(held.adopted, &held.unsent, &held.uncertain);
    // Each class's request id whose block came and is not forgotten yet,
    // also from an earlier run.
    let mut unsettled: [Option<[u8; 16]>; 2] = [None, None];
    for (class, id) in &held.settle {
        unsettled[idx(*class)] = Some(*id);
    }
    let snap = |book: &Book, unsettled: &[Option<[u8; 16]>; 2]| {
        let mut s = book.snapshot();
        s.settle = [Class::Interactive, Class::Bulk]
            .into_iter()
            .filter_map(|c| unsettled[idx(c)].map(|id| (c, id)))
            .collect();
        s
    };
    let mut kept = snap(&book, &unsettled);
    let mut saved = (held.keep)(kept.clone());
    let mut requests = tokio::task::JoinSet::new();
    let mut tick = tokio::time::interval(ms(helper().plus_not_before_retry_ms()));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut backoff = [Backoff::new(), Backoff::new()];
    let mut retry_at: [Option<tokio::time::Instant>; 2] = [None, None];
    let mut ending: Option<End> = None;
    let mut release_by: Option<tokio::time::Instant> = None;
    let mut relay_open = true;
    // New grants waiting for a saved snapshot before their `LEASE`.
    let mut unsaved_grants: Vec<Block> = Vec::new();
    let mut actions: Vec<Action> = [Class::Interactive, Class::Bulk]
        .into_iter()
        .filter(|c| book.wants(*c, clock.now().secs()))
        .map(Action::Request)
        .collect();
    actions.splice(0..0, again);
    loop {
        let now_held = snap(&book, &unsettled);
        if now_held != kept || !saved {
            saved = (held.keep)(now_held.clone());
            kept = now_held;
        }
        if saved {
            for class in [Class::Interactive, Class::Bulk] {
                if let Some(id) = unsettled[idx(class)] {
                    if settle(class, id) {
                        unsettled[idx(class)] = None;
                    }
                }
            }
        }
        // A new grant goes to the relay only once a snapshot holding it is
        // saved: one the relay spent but no file kept would leave only its
        // request id, which brings back that spent block. A release still
        // presents its late blocks (that handle asks for nothing more).
        if saved || ending.is_some() {
            actions.splice(0..0, unsaved_grants.drain(..).map(Action::Present));
        }
        match ending {
            // A release presents late blocks until its RELEASE is sent.
            Some(End::Release) if release_by.is_none() => {
                actions.retain(|a| matches!(a, Action::Present(_)))
            }
            Some(_) => actions.clear(),
            None => {}
        }
        for action in std::mem::take(&mut actions) {
            match action {
                Action::Present(block) => {
                    let _ = commands.send(RelayCommand::Lease(block.envelope));
                }
                // Not while the class's last request id is still stored:
                // Plus would answer that block again. The class asks once
                // it is forgotten (a later tick or status).
                Action::Request(class) if unsettled[idx(class)].is_some() => {}
                Action::Request(class) => {
                    book.requested(class, clock.mono().ms());
                    let result = ask(class);
                    requests.spawn(async move { (class, result.await) });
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
        if let Some(end) = ending {
            if requests.is_empty() {
                if end == End::Release && release_by.is_none() {
                    for ids in book
                        .held_ids()
                        .chunks(mousse_net_core::relay::msg::RELEASE_MAX)
                    {
                        let _ = commands.send(RelayCommand::Release(ids.to_vec()));
                    }
                    release_by = Some(tokio::time::Instant::now() + RELEASE_SETTLE);
                }
                // Sending RELEASE settles nothing: the blocks stay stored
                // until the relay reports each final or refused. Any it
                // does not report within RELEASE_SETTLE stay stored until
                // they expire.
                if end == End::Close || !relay_open || book.held_blocks().next().is_none() {
                    return finish(held.keep.as_ref(), &settle, kept, saved, unsettled).await;
                }
            }
        }
        let now_ms = clock.mono().ms();
        let next_retry = retry_at.iter().flatten().min().copied();
        tokio::select! {
            ev = relay.recv(), if relay_open => match ev {
                Some(RelayEvent::Status(entries)) if ending != Some(End::Close) => {
                    actions = book.on_status(&entries, now_ms, clock.now().secs())
                }
                Some(RelayEvent::Funded(funded)) if ending.is_none() => {
                    book.set_funded(funded);
                    if !funded {
                        // A retry waiting now would ask while unfunded.
                        for class in [Class::Interactive, Class::Bulk] {
                            if retry_at[idx(class)].take().is_some() {
                                book.request_dropped(class);
                            }
                        }
                    }
                    actions = [Class::Interactive, Class::Bulk]
                        .into_iter()
                        .filter(|c| book.wants(*c, clock.now().secs()))
                        .map(Action::Request)
                        .collect();
                }
                Some(RelayEvent::ReleaseAll) => {
                    ending.get_or_insert(End::Release);
                    retry_at = [None, None];
                }
                Some(RelayEvent::Status(_) | RelayEvent::Funded(_)) => {}
                // A release already asked for still goes out if the
                // command path is open.
                Some(RelayEvent::Closed) | None => {
                    relay_open = false;
                    if release_by.is_some() {
                        // No final status can come any more.
                        ending = Some(End::Close);
                    }
                    ending.get_or_insert(End::Close);
                    retry_at = [None, None];
                }
            },
            Some(answer) = requests.join_next(), if !requests.is_empty() => {
                let Ok((class, result)) = answer else {
                    // A failed task cannot deliver an answer. Drain the
                    // other class before restarting the registration.
                    ending.get_or_insert(End::Close);
                    retry_at = [None, None];
                    continue;
                };
                match result {
                    // A kept request id answered with a block held already
                    // (kept, then stopped before its id was forgotten):
                    // nothing new; the id is forgotten and the class asks
                    // afresh.
                    Ok((block, id)) if book.holds(&block.lease_id) => {
                        backoff[idx(class)].reset();
                        book.request_dropped(class);
                        unsettled[idx(class)] = (!(saved && settle(class, id))).then_some(id);
                        if unsettled[idx(class)].is_none()
                            && ending.is_none()
                            && book.wants(class, clock.now().secs())
                        {
                            actions.push(Action::Request(class));
                        }
                    }
                    Ok((block, id)) => {
                        backoff[idx(class)].reset();
                        unsettled[idx(class)] = Some(id);
                        actions = book.on_block(block, now_ms);
                        // Presented once saved (above).
                        actions.retain(|a| match a {
                            Action::Present(b) => {
                                unsaved_grants.push(b.clone());
                                false
                            }
                            _ => true,
                        });
                        if ending.is_none() {
                            let _ = events.send(json!({
                                "ev": "plus.relay.block",
                                "relay": mousse_net_io::store::hex(&reg.relay_id),
                                "class": class.name(),
                            }));
                        }
                    }
                    Err(e) if ending.is_none() && book.funded => {
                        book.request_failed(class, &e.word());
                        let wait = e.retry_after().unwrap_or_else(|| backoff[idx(class)].next());
                        // Retried with the same stored request id.
                        retry_at[idx(class)] = Some(tokio::time::Instant::now() + wait);
                    }
                    Err(_) => book.request_dropped(class),
                }
            }
            () = async {
                match next_retry {
                    Some(at) => tokio::time::sleep_until(at).await,
                    None => std::future::pending().await,
                }
            } => {
                let now = tokio::time::Instant::now();
                for class in [Class::Interactive, Class::Bulk] {
                    if retry_at[idx(class)].is_some_and(|at| at <= now) {
                        retry_at[idx(class)] = None;
                        if book.funded {
                            actions.push(Action::Request(class));
                        } else {
                            book.request_dropped(class);
                        }
                    }
                }
            }
            () = async {
                match release_by {
                    Some(at) => tokio::time::sleep_until(at).await,
                    None => std::future::pending().await,
                }
            } => return finish(held.keep.as_ref(), &settle, kept, saved, unsettled).await,
            // A failed save is tried again (at the top of the loop).
            () = tokio::time::sleep(SAVE_RETRY), if !saved => {}
            _ = tick.tick(), if ending.is_none() => {
                actions = book.tick(clock.mono().ms(), clock.now().secs());
                let _ = events.send(json!({
                    "ev": "plus.relay",
                    "relay": mousse_net_io::store::hex(&reg.relay_id),
                    "interactive": book.view(Class::Interactive, clock.now().secs()),
                    "bulk": book.view(Class::Bulk, clock.now().secs()),
                }));
            }
            () = commands.closed(), if ending != Some(End::Close) => {
                ending = Some(End::Close);
                retry_at = [None, None];
            }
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
        b.adopt(vec![future, empty], &[], &[]);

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

    /// A driver with a scripted Plus: each request shows up on `asks` with
    /// a sender the test answers when it likes.
    struct Rig {
        asks:
            mpsc::UnboundedReceiver<(Class, tokio::sync::oneshot::Sender<Result<Block, Failure>>)>,
        relay: mpsc::UnboundedSender<RelayEvent>,
        commands: mpsc::UnboundedReceiver<RelayCommand>,
        events: mpsc::UnboundedReceiver<Json>,
        kept: Arc<std::sync::Mutex<Vec<Vec<Vec<u8>>>>>,
        /// While set, saving the held blocks fails.
        fail_save: Arc<std::sync::atomic::AtomicBool>,
        /// Classes whose request id was forgotten, in order.
        settled: Arc<std::sync::Mutex<Vec<Class>>>,
        /// While set, forgetting a request id fails.
        fail_settle: Arc<std::sync::atomic::AtomicBool>,
        /// The request ids to forget in each saved snapshot.
        marks: Arc<std::sync::Mutex<Vec<Marks>>>,
        done: tokio::task::JoinHandle<()>,
    }

    /// The request ids to forget in one saved snapshot.
    type Marks = Vec<(Class, [u8; 16])>;

    fn rig() -> Rig {
        rig_with(Vec::new(), Vec::new(), true)
    }

    fn rig_with(adopted: Vec<Block>, unsent: Vec<[u8; 16]>, funded: bool) -> Rig {
        rig_marked(adopted, unsent, funded, Vec::new())
    }

    /// The request id a test block is asked with: its lease id.
    fn request_of(block: &Block) -> [u8; 16] {
        block.lease_id
    }

    /// [`rig_with`], with request ids an earlier run left to forget.
    fn rig_marked(
        adopted: Vec<Block>,
        unsent: Vec<[u8; 16]>,
        funded: bool,
        settle: Vec<(Class, [u8; 16])>,
    ) -> Rig {
        let (ask_tx, asks) = mpsc::unbounded_channel();
        let ask: Ask = Arc::new(move |class| {
            let (tx, rx) = tokio::sync::oneshot::channel();
            let _ = ask_tx.send((class, tx));
            Box::pin(async move {
                rx.await
                    .unwrap_or(Err(Failure::Local("gone".into())))
                    .map(|b| {
                        let id = request_of(&b);
                        (b, id)
                    })
            })
        });
        let (relay, relay_rx) = mpsc::unbounded_channel();
        let (cmd_tx, commands) = mpsc::unbounded_channel();
        let (ev_tx, events) = mpsc::unbounded_channel();
        let kept = Arc::new(std::sync::Mutex::new(Vec::new()));
        let fail_save = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let marks = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (k, fail, m) = (kept.clone(), fail_save.clone(), marks.clone());
        let held = HeldBlocks {
            adopted,
            unsent,
            uncertain: Vec::new(),
            settle,
            keep: Box::new(move |b| {
                if fail.load(std::sync::atomic::Ordering::SeqCst) {
                    return false;
                }
                k.lock().unwrap().push(b.envelopes);
                m.lock().unwrap().push(b.settle);
                true
            }),
        };
        let reg = Registration {
            relay_id: [1; 32],
            boot_id: [2; 16],
            handle: [3; 32],
        };
        let clock: Arc<dyn mousse_net_io::Clock> =
            Arc::new(mousse_net_io::clock::SystemClock::new());
        let settled = Arc::new(std::sync::Mutex::new(Vec::new()));
        let s = settled.clone();
        let fail_settle = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let failing = fail_settle.clone();
        let settle: Settle = Arc::new(move |class, _| {
            if failing.load(std::sync::atomic::Ordering::SeqCst) {
                return false;
            }
            s.lock().unwrap().push(class);
            true
        });
        let done = tokio::spawn(drive(
            ask, settle, reg, funded, held, relay_rx, cmd_tx, ev_tx, clock,
        ));
        Rig {
            asks,
            relay,
            commands,
            events,
            kept,
            fail_save,
            settled,
            fail_settle,
            marks,
            done,
        }
    }

    async fn ask(r: &mut Rig) -> (Class, tokio::sync::oneshot::Sender<Result<Block, Failure>>) {
        tokio::time::timeout(std::time::Duration::from_secs(5), r.asks.recv())
            .await
            .expect("an ask in time")
            .unwrap()
    }

    /// Both classes, in either order.
    async fn both(r: &mut Rig) -> [tokio::sync::oneshot::Sender<Result<Block, Failure>>; 2] {
        let (c1, t1) = ask(r).await;
        let (_, t2) = ask(r).await;
        if c1 == Class::Interactive {
            [t1, t2]
        } else {
            [t2, t1]
        }
    }

    async fn command(r: &mut Rig) -> RelayCommand {
        tokio::time::timeout(std::time::Duration::from_secs(1), r.commands.recv())
            .await
            .expect("a command in time")
            .unwrap()
    }

    async fn ended(r: &mut Rig) -> Vec<RelayCommand> {
        tokio::time::timeout(std::time::Duration::from_secs(60), &mut r.done)
            .await
            .expect("driver ends")
            .unwrap();
        let mut out = Vec::new();
        while let Ok(c) = r.commands.try_recv() {
            out.push(c);
        }
        out
    }

    fn quiet(r: &mut Rig) -> Vec<Json> {
        let mut out = Vec::new();
        while let Ok(e) = r.events.try_recv() {
            if e["ev"] != "plus.relay" {
                out.push(e);
            }
        }
        out
    }

    #[tokio::test(start_paused = true)]
    async fn a_block_granted_after_release_all_is_kept_then_released() {
        let mut r = rig();
        let [inter, bulk] = both(&mut r).await;
        r.relay.send(RelayEvent::ReleaseAll).unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        assert!(!r.done.is_finished(), "waits for the requests already sent");
        quiet(&mut r);
        inter
            .send(Ok(block(Class::Interactive, 7, 1000, u64::MAX)))
            .unwrap();
        bulk.send(Err(Failure::Local("x".into()))).unwrap();
        // LEASE first: the relay ignores a RELEASE of a lease it lacks.
        assert_eq!(command(&mut r).await, RelayCommand::Lease(vec![7]));
        assert_eq!(command(&mut r).await, RelayCommand::Release(vec![[7; 16]]));
        // Sent is not settled: still stored, and the driver waits.
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        assert!(!r.done.is_finished());
        assert_eq!(r.kept.lock().unwrap().last().unwrap(), &vec![vec![7u8]]);
        // The relay reports it final: forgotten, and the driver ends.
        r.relay
            .send(RelayEvent::Status(vec![status(
                Class::Interactive,
                7,
                0,
                1000,
                2,
            )]))
            .unwrap();
        assert!(ended(&mut r).await.is_empty());
        assert!(r.kept.lock().unwrap().last().unwrap().is_empty());
        assert!(quiet(&mut r).is_empty(), "no events while ending");
        // No retry ask for the failed Bulk request.
        assert!(r.asks.try_recv().is_err());
    }

    /// A block granted during a release whose `LEASE` the relay refuses
    /// (here before its `not before`) is not the relay's to finish: it
    /// stays stored, to be presented again, rather than forgotten when the
    /// driver ends.
    #[tokio::test(start_paused = true)]
    async fn a_late_block_refused_during_a_release_stays_stored() {
        let mut r = rig();
        let [inter, bulk] = both(&mut r).await;
        r.relay.send(RelayEvent::ReleaseAll).unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        inter
            .send(Ok(block(Class::Interactive, 7, 1000, u64::MAX)))
            .unwrap();
        bulk.send(Err(Failure::Local("x".into()))).unwrap();
        assert_eq!(command(&mut r).await, RelayCommand::Lease(vec![7]));
        assert_eq!(command(&mut r).await, RelayCommand::Release(vec![[7; 16]]));
        r.relay
            .send(RelayEvent::Status(vec![status(
                Class::Interactive,
                7,
                0,
                1000,
                3,
            )]))
            .unwrap();
        ended(&mut r).await;
        assert_eq!(
            r.kept.lock().unwrap().last().unwrap(),
            &vec![vec![7u8]],
            "a refused grant was forgotten"
        );
    }

    /// A grant that arrives after the registration closed is stored before
    /// the driver ends: a failed save is tried again, and the driver waits
    /// for it.
    #[tokio::test(start_paused = true)]
    async fn a_late_block_whose_save_failed_is_saved_before_the_driver_ends() {
        let mut r = rig();
        let [inter, bulk] = both(&mut r).await;
        r.fail_save.store(true, std::sync::atomic::Ordering::SeqCst);
        r.relay.send(RelayEvent::Closed).unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        inter
            .send(Ok(block(Class::Interactive, 7, 1000, u64::MAX)))
            .unwrap();
        bulk.send(Err(Failure::Local("x".into()))).unwrap();
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        assert!(!r.done.is_finished(), "ended with the grant unsaved");
        assert!(
            r.settled.lock().unwrap().is_empty(),
            "forgot an unsaved grant's id"
        );
        r.fail_save
            .store(false, std::sync::atomic::Ordering::SeqCst);
        assert!(ended(&mut r).await.is_empty(), "nothing sent on a close");
        assert_eq!(r.kept.lock().unwrap().last().unwrap(), &vec![vec![7u8]]);
        assert_eq!(*r.settled.lock().unwrap(), vec![Class::Interactive]);
    }

    /// Saving still fails when the driver must end: the grant's request id
    /// is kept, so the next request of its class (a reconnect, a restart)
    /// gets the same block from Plus instead of losing it.
    #[tokio::test(start_paused = true)]
    async fn a_grant_never_saved_keeps_its_request_id() {
        let mut r = rig();
        let [inter, bulk] = both(&mut r).await;
        r.fail_save.store(true, std::sync::atomic::Ordering::SeqCst);
        r.relay.send(RelayEvent::Closed).unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        inter
            .send(Ok(block(Class::Interactive, 7, 1000, u64::MAX)))
            .unwrap();
        bulk.send(Err(Failure::Local("x".into()))).unwrap();
        assert!(ended(&mut r).await.is_empty());
        assert!(
            r.settled.lock().unwrap().is_empty(),
            "the only way back to the grant was forgotten"
        );
    }

    /// Forgetting a block's request id failed: the class does not ask Plus
    /// again until it is forgotten (Plus would answer that block again,
    /// also once it is spent and finished); then it asks at once.
    #[tokio::test(start_paused = true)]
    async fn a_class_asks_again_only_once_its_last_request_id_is_forgotten() {
        let mut r = rig();
        let [inter, _bulk] = both(&mut r).await;
        r.fail_settle
            .store(true, std::sync::atomic::Ordering::SeqCst);
        inter
            .send(Ok(block(Class::Interactive, 7, 1000, u64::MAX)))
            .unwrap();
        assert_eq!(command(&mut r).await, RelayCommand::Lease(vec![7]));
        // Half spent: the class wants its next block.
        r.relay
            .send(RelayEvent::Status(vec![status(
                Class::Interactive,
                7,
                600,
                1000,
                1,
            )]))
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_secs(10)).await;
        assert!(r.asks.try_recv().is_err(), "asked with the old id stored");
        assert!(r.settled.lock().unwrap().is_empty());
        r.fail_settle
            .store(false, std::sync::atomic::Ordering::SeqCst);
        let (class, _next) = ask(&mut r).await;
        assert_eq!(class, Class::Interactive);
        assert_eq!(*r.settled.lock().unwrap(), vec![Class::Interactive]);
        r.relay.send(RelayEvent::Closed).unwrap();
    }

    /// A block is kept, then forgetting its request id keeps failing while
    /// it is spent and finished and the run ends: the id to forget is in
    /// the saved snapshot, and the next run forgets it before its class
    /// asks Plus (which would answer the finished block again and leave the
    /// class without cover until it expires).
    #[tokio::test(start_paused = true)]
    async fn a_request_id_not_forgotten_is_forgotten_by_the_next_run_first() {
        let mut r = rig();
        let [inter, bulk] = both(&mut r).await;
        r.fail_settle
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let spent = block(Class::Interactive, 7, 1000, u64::MAX);
        inter.send(Ok(spent.clone())).unwrap();
        assert_eq!(command(&mut r).await, RelayCommand::Lease(vec![7]));
        // Spent and final: no longer held, and no longer stored.
        r.relay
            .send(RelayEvent::Status(vec![status(
                Class::Interactive,
                7,
                1000,
                1000,
                2,
            )]))
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        r.relay.send(RelayEvent::Closed).unwrap();
        bulk.send(Err(Failure::Local("x".into()))).unwrap();
        ended(&mut r).await;
        assert!(r.kept.lock().unwrap().last().unwrap().is_empty());
        let left = r.marks.lock().unwrap().last().unwrap().clone();
        assert_eq!(
            left,
            vec![(Class::Interactive, request_of(&spent))],
            "the id to forget was not saved"
        );
        assert!(r.settled.lock().unwrap().is_empty());
        // The next run (a reconnect or a restart) starts from that snapshot.
        // While the old id still cannot be forgotten, only the other
        // class asks.
        let mut next = rig_marked(Vec::new(), Vec::new(), true, left);
        next.fail_settle
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let (class, _bulk) = ask(&mut next).await;
        assert_eq!(class, Class::Bulk);
        tokio::time::sleep(std::time::Duration::from_secs(10)).await;
        assert!(
            next.asks.try_recv().is_err(),
            "asked with the old id stored"
        );
        next.fail_settle
            .store(false, std::sync::atomic::Ordering::SeqCst);
        let (class, _inter) = ask(&mut next).await;
        assert_eq!(class, Class::Interactive);
        assert_eq!(*next.settled.lock().unwrap(), vec![Class::Interactive]);
        // Forgotten: the next save drops the mark.
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        assert!(next.marks.lock().unwrap().last().unwrap().is_empty());
        next.relay.send(RelayEvent::Closed).unwrap();
    }

    /// The held blocks cannot be saved: a new grant is not presented (the
    /// relay could spend it while no file keeps it, and its kept request id
    /// would then bring back the spent block), and its class does not ask
    /// Plus. Once a save succeeds the grant goes out, its id is forgotten,
    /// and the class asks again at its threshold.
    #[tokio::test(start_paused = true)]
    async fn a_new_grant_is_presented_and_settled_only_once_saved() {
        let mut r = rig();
        let [inter, _bulk] = both(&mut r).await;
        r.fail_save.store(true, std::sync::atomic::Ordering::SeqCst);
        inter
            .send(Ok(block(Class::Interactive, 7, 1000, u64::MAX)))
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_secs(10)).await;
        assert!(
            r.commands.try_recv().is_err(),
            "presented before it was saved"
        );
        assert!(r.asks.try_recv().is_err(), "asked before it was saved");
        assert!(r.settled.lock().unwrap().is_empty());
        r.fail_save
            .store(false, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(command(&mut r).await, RelayCommand::Lease(vec![7]));
        assert_eq!(r.kept.lock().unwrap().last().unwrap(), &vec![vec![7u8]]);
        assert_eq!(*r.settled.lock().unwrap(), vec![Class::Interactive]);
        r.relay
            .send(RelayEvent::Status(vec![status(
                Class::Interactive,
                7,
                600,
                1000,
                1,
            )]))
            .unwrap();
        let (class, _next) = ask(&mut r).await;
        assert_eq!(class, Class::Interactive);
        r.relay.send(RelayEvent::Closed).unwrap();
    }

    /// A save that works keeps the normal path: the grant goes out at once.
    #[tokio::test(start_paused = true)]
    async fn a_saved_grant_is_presented_at_once() {
        let mut r = rig();
        let [inter, _bulk] = both(&mut r).await;
        inter
            .send(Ok(block(Class::Interactive, 7, 1000, u64::MAX)))
            .unwrap();
        assert_eq!(command(&mut r).await, RelayCommand::Lease(vec![7]));
        r.relay.send(RelayEvent::Closed).unwrap();
    }

    /// A kept request id answered with a block this handle already holds
    /// (it was kept, then the id was not forgotten): it is not presented or
    /// held twice; the id is forgotten and the class asks again.
    #[tokio::test(start_paused = true)]
    async fn a_repeat_answer_for_a_held_block_is_not_taken_twice() {
        let mut r = rig();
        let [inter, _bulk] = both(&mut r).await;
        inter
            .send(Ok(block(Class::Interactive, 7, 1000, u64::MAX)))
            .unwrap();
        assert_eq!(command(&mut r).await, RelayCommand::Lease(vec![7]));
        // Half spent: the class asks for the next block.
        r.relay
            .send(RelayEvent::Status(vec![status(
                Class::Interactive,
                7,
                600,
                1000,
                1,
            )]))
            .unwrap();
        let (class, again) = ask(&mut r).await;
        assert_eq!(class, Class::Interactive);
        again
            .send(Ok(block(Class::Interactive, 7, 1000, u64::MAX)))
            .unwrap();
        let (class, _fresh) = ask(&mut r).await;
        assert_eq!(class, Class::Interactive, "asks afresh");
        assert!(r.commands.try_recv().is_err(), "presented twice");
        assert_eq!(
            *r.settled.lock().unwrap(),
            vec![Class::Interactive, Class::Interactive]
        );
        assert_eq!(r.kept.lock().unwrap().last().unwrap(), &vec![vec![7u8]]);
        r.relay.send(RelayEvent::Closed).unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn release_all_drops_a_waiting_retry() {
        let mut r = rig();
        let [inter, bulk] = both(&mut r).await;
        inter
            .send(Ok(block(Class::Interactive, 1, 1000, u64::MAX)))
            .unwrap();
        bulk.send(Err(Failure::Local("x".into()))).unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        r.relay.send(RelayEvent::ReleaseAll).unwrap();
        let cmds = ended(&mut r).await;
        assert_eq!(cmds.last(), Some(&RelayCommand::Release(vec![[1; 16]])));
        tokio::time::sleep(ms(helper().plus_retry_max_ms()) * 2).await;
        assert!(r.asks.try_recv().is_err(), "no ask after release");
    }

    #[tokio::test(start_paused = true)]
    async fn a_retry_waiting_when_funding_ends_never_asks() {
        let mut r = rig();
        let [inter, bulk] = both(&mut r).await;
        // Interactive stays in flight, so only Bulk can ask below.
        bulk.send(Err(Failure::Local("x".into()))).unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        r.relay.send(RelayEvent::Funded(false)).unwrap();
        tokio::time::sleep(ms(helper().plus_retry_max_ms()) * 2).await;
        assert!(r.asks.try_recv().is_err(), "no ask while unfunded");
        // Funded again, Bulk asks at once (the dropped request is cleared).
        r.relay.send(RelayEvent::Funded(true)).unwrap();
        let (class, _t) = ask(&mut r).await;
        assert_eq!(class, Class::Bulk);
        drop(inter);
        r.relay.send(RelayEvent::Closed).unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_request_is_retried_after_the_backoff() {
        let mut r = rig();
        let [_inter, bulk] = both(&mut r).await;
        bulk.send(Err(Failure::Local("x".into()))).unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        assert!(r.asks.try_recv().is_err(), "not before the backoff");
        let (class, _t) = ask(&mut r).await;
        assert_eq!(class, Class::Bulk);
    }

    #[tokio::test(start_paused = true)]
    async fn a_block_granted_after_close_is_kept_not_presented() {
        let mut r = rig();
        let [inter, bulk] = both(&mut r).await;
        r.relay.send(RelayEvent::Closed).unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        quiet(&mut r);
        inter
            .send(Ok(block(Class::Interactive, 9, 1000, u64::MAX)))
            .unwrap();
        drop(bulk);
        let cmds = ended(&mut r).await;
        assert!(cmds.is_empty(), "no LEASE or RELEASE: {cmds:?}");
        assert_eq!(r.kept.lock().unwrap().last().unwrap(), &vec![vec![9u8]]);
        assert!(quiet(&mut r).is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn a_closed_command_channel_still_keeps_a_late_block() {
        let mut r = rig();
        let [inter, bulk] = both(&mut r).await;
        r.commands.close();
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        inter
            .send(Ok(block(Class::Interactive, 5, 1000, u64::MAX)))
            .unwrap();
        drop(bulk);
        ended(&mut r).await;
        assert_eq!(r.kept.lock().unwrap().last().unwrap(), &vec![vec![5u8]]);
    }

    #[tokio::test(start_paused = true)]
    async fn release_all_survives_the_relay_events_ending_mid_request() {
        let mut r = rig();
        let [inter, bulk] = both(&mut r).await;
        r.relay.send(RelayEvent::ReleaseAll).unwrap();
        // The event sender goes away while both requests are in flight.
        r.relay = mpsc::unbounded_channel().0;
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        inter
            .send(Ok(block(Class::Interactive, 4, 1000, u64::MAX)))
            .unwrap();
        drop(bulk);
        // Nothing can report it final: it stays stored once the wait ends.
        let cmds = ended(&mut r).await;
        assert_eq!(
            cmds,
            vec![
                RelayCommand::Lease(vec![4]),
                RelayCommand::Release(vec![[4; 16]])
            ]
        );
        assert_eq!(r.kept.lock().unwrap().last().unwrap(), &vec![vec![4u8]]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_failure_while_unfunded_leaves_no_retry_behind() {
        let mut r = rig();
        let [inter, bulk] = both(&mut r).await;
        r.relay.send(RelayEvent::Funded(false)).unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        bulk.send(Err(Failure::Local("x".into()))).unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        // Funded again well before the first backoff: Bulk asks at once,
        // and only once.
        r.relay.send(RelayEvent::Funded(true)).unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        assert!(ms(helper().plus_retry_first_ms()) > std::time::Duration::from_millis(20));
        let (class, _t) = r.asks.try_recv().expect("asks before any backoff");
        assert_eq!(class, Class::Bulk);
        tokio::time::sleep(ms(helper().plus_retry_max_ms()) * 2).await;
        assert!(r.asks.try_recv().is_err(), "no stale retry");
        drop(inter);
        r.relay.send(RelayEvent::Closed).unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_release_ends_after_the_settle_wait_without_forgetting() {
        let mut r = rig();
        let [inter, bulk] = both(&mut r).await;
        inter
            .send(Ok(block(Class::Interactive, 3, 1000, u64::MAX)))
            .unwrap();
        drop(bulk);
        assert_eq!(command(&mut r).await, RelayCommand::Lease(vec![3]));
        r.relay.send(RelayEvent::ReleaseAll).unwrap();
        assert_eq!(command(&mut r).await, RelayCommand::Release(vec![[3; 16]]));
        tokio::time::sleep(RELEASE_SETTLE - std::time::Duration::from_millis(100)).await;
        assert!(!r.done.is_finished(), "waits for the final status");
        ended(&mut r).await;
        assert_eq!(r.kept.lock().unwrap().last().unwrap(), &vec![vec![3u8]]);
    }

    #[test]
    fn a_huge_retry_hint_is_capped() {
        let e = Failure::Plus(mousse_net_core::plus::PlusError {
            status: 503,
            code: String::new(),
            retry_after: Some(u64::MAX),
        });
        let w = e.retry_after().unwrap();
        assert_eq!(w, Duration::from_secs(86_400));
        let _ = tokio::time::Instant::now() + w;
        let none = Failure::Local("x".into());
        assert_eq!(none.retry_after(), None);
    }

    #[tokio::test(start_paused = true)]
    async fn a_huge_retry_hint_waits_without_panicking() {
        let mut r = rig();
        let [_inter, bulk] = both(&mut r).await;
        bulk.send(Err(Failure::Plus(mousse_net_core::plus::PlusError {
            status: 503,
            code: "busy".into(),
            retry_after: Some(u64::MAX),
        })))
        .unwrap();
        tokio::time::sleep(std::time::Duration::from_secs(3_600)).await;
        assert!(!r.done.is_finished(), "the driver did not panic");
        assert!(r.asks.try_recv().is_err());
        let (class, _t) = tokio::time::timeout(Duration::from_secs(86_400), r.asks.recv())
            .await
            .expect("asks again at the cap")
            .unwrap();
        assert_eq!(class, Class::Bulk);
    }

    /// After a restart, a block never reported written is presented first.
    /// If the earlier LEASE did reach the relay, it refuses the duplicate:
    /// that block is kept and released, not dropped or retried.
    #[tokio::test(start_paused = true)]
    async fn a_block_presented_again_and_refused_is_kept_to_release() {
        let sent = block(Class::Interactive, 1, 1000, u64::MAX);
        let unsent = block(Class::Interactive, 2, 1000, u64::MAX);
        let mut r = rig_with(vec![sent, unsent], vec![[2; 16]], false);
        assert_eq!(command(&mut r).await, RelayCommand::Lease(vec![2]));
        r.relay
            .send(RelayEvent::Status(vec![status(
                Class::Interactive,
                2,
                0,
                1000,
                3,
            )]))
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        assert!(r.commands.try_recv().is_err(), "not presented again");
        assert_eq!(
            r.kept.lock().unwrap().last().unwrap(),
            &vec![vec![1u8], vec![2u8]],
            "still stored"
        );
        r.relay.send(RelayEvent::ReleaseAll).unwrap();
        assert_eq!(
            command(&mut r).await,
            RelayCommand::Release(vec![[1; 16], [2; 16]])
        );
        r.relay
            .send(RelayEvent::Status(vec![
                status(Class::Interactive, 1, 0, 1000, 2),
                status(Class::Interactive, 2, 0, 1000, 2),
            ]))
            .unwrap();
        ended(&mut r).await;
        assert!(r.kept.lock().unwrap().last().unwrap().is_empty());
    }

    #[test]
    fn a_refused_duplicate_survives_another_restart_outside_both_lease_slots() {
        let class = Class::Interactive;
        let grant = |id| block(class, id, 1000, u64::MAX);
        let mut book = Book::new();
        book.adopt(vec![grant(1), grant(2)], &[[2; 16]], &[]);
        let before = book.snapshot();
        book.on_status(&[status(class, 2, 0, 1000, 3)], 1, 0);
        let after = book.snapshot();
        assert_eq!(before.envelopes, after.envelopes);
        assert_eq!(after.uncertain, vec![[2; 16]]);
        assert_ne!(
            before, after,
            "persist the change even with identical envelopes"
        );
        book.on_block(grant(3), 2);
        let saved = book.snapshot();
        let mut restarted = Book::new();
        let blocks = saved.envelopes.iter().map(|e| grant(e[0])).collect();
        assert!(restarted.adopt(blocks, &[], &saved.uncertain).is_empty());
        assert_eq!(restarted.snapshot(), saved);
        assert_eq!(restarted.held_ids(), vec![[1; 16], [3; 16], [2; 16]]);
        restarted.on_status(&[status(class, 2, 0, 1000, 2)], 3, 0);
        assert_eq!(restarted.held_ids(), vec![[1; 16], [3; 16]]);
    }

    /// A block presented again after a restart and refused before its
    /// `not before` cannot be one the relay holds (it would have taken it
    /// no earlier): it is presented again after the wait, still uncertain,
    /// and stays stored and named in a release meanwhile. Refused again
    /// once that time has passed, it is kept for release only.
    #[test]
    fn a_recovered_block_refused_before_its_not_before_is_presented_again() {
        let class = Class::Interactive;
        let mut early = block(class, 5, 1000, 10_000);
        early.record.not_before = 500;
        let mut b = Book::with(50, 60_000, 1_000);
        assert_eq!(
            b.adopt(vec![early.clone()], &[[5; 16]], &[]),
            vec![Action::Present(early.clone())]
        );
        b.on_status(&[status(class, 5, 0, 1000, 3)], 0, 100);
        let waiting = b.snapshot();
        assert!(waiting.uncertain.is_empty(), "taken as the relay's");
        assert_eq!(waiting.retry, vec![[5; 16]]);
        assert_eq!(waiting.envelopes, vec![vec![5u8]]);
        assert_eq!(b.held_ids(), vec![[5; 16]]);
        assert!(b.tick(1_000, 600).contains(&Action::Present(early.clone())));
        b.on_status(&[status(class, 5, 0, 1000, 3)], 1_100, 600);
        let after = b.snapshot();
        assert_eq!(after.uncertain, vec![[5; 16]]);
        assert!(after.retry.is_empty());
        assert!(!b.tick(5_000, 700).contains(&Action::Present(early)));
    }

    /// A fresh block the relay refused stays stored while it waits to be
    /// presented again, marked to be presented again after a restart.
    #[test]
    fn a_refused_block_waiting_to_be_presented_again_is_stored() {
        let class = Class::Interactive;
        let mut b = Book::with(50, 60_000, 1_000);
        b.on_block(block(class, 1, 1000, 10_000), 0);
        b.on_status(&[status(class, 1, 0, 1000, 3)], 100, 0);
        let saved = b.snapshot();
        assert_eq!(saved.envelopes, vec![vec![1u8]]);
        assert_eq!(saved.retry, vec![[1; 16]]);
        assert!(saved.uncertain.is_empty());
        // Presented again: no longer waiting.
        b.tick(1_100, 50);
        assert!(b.snapshot().retry.is_empty());
        assert_eq!(b.snapshot().envelopes, vec![vec![1u8]]);
    }

    /// An adopted block reported written is not presented again.
    #[tokio::test(start_paused = true)]
    async fn an_adopted_written_block_is_not_presented_again() {
        let mut r = rig_with(
            vec![block(Class::Interactive, 1, 1000, u64::MAX)],
            Vec::new(),
            false,
        );
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        assert!(r.commands.try_recv().is_err());
        r.relay.send(RelayEvent::Closed).unwrap();
        ended(&mut r).await;
    }
}
