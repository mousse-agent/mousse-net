//! The end of a pairing reaches the other device.
//!
//! - **Ended here** (`peer.unpair`, `plus.device.remove`, a grant removed
//!   or run out with nothing else pairing the two). The record keeps what
//!   telling the device takes
//!   ([`EndedLink`](mousse_net_io::peer_state::EndedLink)) until the device
//!   is known to know: it answered a `mousse-ended` stream, or it says
//!   itself that nothing links the two (`NOT_PAIRED`, `SIGNED_OUT`).
//!   [`run`] calls it, at once and then less and less often, also after a
//!   restart. A device this computer cannot call hears it when it calls:
//!   the host refuses it with `NOT_PAIRED`.
//! - **Taken off the Mousse ID here** (`plus.device.remove`): the same, and
//!   the stream names the membership that ended. A refusal does not say
//!   that, so a device that calls is called back at once. Mousse's servers
//!   tell it too: once they confirmed the removal, and no pairing ended with
//!   it, there is nothing left to say.
//! - **Ended there** ([`heard`]). The device said so on a call of its own
//!   ([`serve`]) or refused one of this computer's. Its record goes, unless
//!   the two paired again since the word was asked for.
//! - **Ended on both sides.** One call settles both ends, whichever side it
//!   comes from: it is refused as not paired, so the one that calls knows, and
//!   the one that refused knows that ([`refused`]), also when each blocked the
//!   other.
//! - **Paired again.** What is said of an end names the pairings that ended,
//!   so it never ends one that the device made since, however late it gets
//!   there. And nothing old is said to a device that was let in again
//!   ([`paired_again`]).
//! - One direction turned off is not an end: the device is refused with
//!   `NOT_AUTHORIZED`, and both keep the other.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mousse_net_core::cbor::{self, Fields, Value as Cbor};
use mousse_net_core::identity::IdentityPublicKey;
use mousse_net_core::mux::PriorityClass;
use mousse_net_core::ErrorCode;
use mousse_net_io::peer_state::{
    EndName, EndedLink, PeerStateError, PeerStateRecord, PAIRINGS_KEPT,
};
use mousse_net_io::store::{hex, short_id, unhex};
use mousse_net_io::{CloseReason, Connection, MuxStream, NetError};
use serde_json::{json, Value};
use tokio::sync::{watch, Notify};
use tokio::time::Instant;

use super::{devices, lock, paths, relay, Shared};
use crate::applog;
use crate::engine::stream::{self, MessageReader};
use crate::limits::ms;
use crate::plus::account::Removing;

/// The label of the stream that says a pairing ended.
pub const ENDED_LABEL: &str = "mousse-ended";

/// The wire minor that brought it (`spec/wire.md` section 2).
const ENDED_MIN_MINOR: u64 = 7;

/// How long a device that was refused as not paired any more is still
/// known here: should it have stopped before it wrote that down, it hears
/// it again.
pub(super) const KEPT_ONCE_TOLD_SECS: u64 = 86_400;

/// How long an app has to add this computer at the device it let in here.
const ADD_COMPLETES: Duration = Duration::from_secs(120);

/// How long to wait for the reason a connection ended, once its stream did.
const CLOSE_WAIT: Duration = Duration::from_secs(1);

/// How long a device that said a pairing ended stays listed at the relays,
/// for the answer to reach it.
const ANSWER_ARRIVES: Duration = Duration::from_secs(2);

/// How long a device that cut a call off is tried again before the reply.
const CALL_AGAIN: Duration = Duration::from_secs(2);

/// How long a pairing waits for a call to the device to let go.
const LET_GO: Duration = Duration::from_secs(1);

/// A device to tell: when next, and how long to wait after that.
struct Due {
    at: Instant,
    wait: Duration,
    /// The call under way.
    task: Option<tokio::task::AbortHandle>,
}

pub(super) struct State {
    due: Mutex<HashMap<IdentityPublicKey, Due>>,
    wake: Notify,
    /// Counts the ends that got through.
    through: watch::Sender<u64>,
    /// When this computer last called a device again because it called in
    /// and was refused.
    called_back: Mutex<HashMap<IdentityPublicKey, Instant>>,
    /// The devices an app lets in again while the pairing stands here, with
    /// which receipt and since when ([`add_under_way`]).
    adding: Mutex<HashMap<IdentityPublicKey, (String, Instant)>>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            due: Mutex::default(),
            wake: Notify::new(),
            through: watch::Sender::new(0),
            called_back: Mutex::default(),
            adding: Mutex::default(),
        }
    }
}

impl State {
    fn due(&self) -> std::sync::MutexGuard<'_, HashMap<IdentityPublicKey, Due>> {
        self.due.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Look at what is to be told again.
    pub(super) fn look(&self) {
        self.wake.notify_one();
    }

    fn adding(&self) -> std::sync::MutexGuard<'_, HashMap<IdentityPublicKey, (String, Instant)>> {
        self.adding.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// `pin` uses a connection of its own for more than to say an end: it
    /// has this computer, so an add under way there is done.
    pub(super) fn add_done(&self, pin: &IdentityPublicKey) {
        self.adding().remove(pin);
    }

    /// `pin` is there now, or was only just removed: tell it at once.
    pub(super) fn now(&self, pin: &IdentityPublicKey) {
        self.due().retain(|p, d| p != pin || d.task.is_some());
        self.look();
    }
}

fn first_wait(shared: &Shared) -> Duration {
    ms(shared.limits.end_retry_first_ms())
}

/// What still has to be told, or finished, for the device of `record`.
fn pending(record: &PeerStateRecord) -> bool {
    record.unpair_intent.is_some() || record.ended.is_some()
}

/// The task: runs while the helper runs.
pub(super) async fn run(shared: Arc<Shared>) {
    let mut confirmed = shared.engine.account().map(|a| a.removals_done());
    loop {
        let next = if shared.removal.is_paused() {
            Some(Instant::now() + first_wait(&shared))
        } else {
            round(&shared)
        };
        tokio::select! {
            () = shared.ending.wake.notified() => {}
            () = async {
                let changed = match &mut confirmed {
                    Some(done) => done.changed().await.is_ok(),
                    None => false,
                };
                if !changed {
                    std::future::pending::<()>().await;
                }
            } => {}
            () = async {
                match next {
                    Some(at) => tokio::time::sleep_until(at).await,
                    None => std::future::pending().await,
                }
            } => {}
        }
    }
}

/// Start what is due; when to look again.
fn round(shared: &Arc<Shared>) -> Option<Instant> {
    let records = match shared.peers().store().load() {
        Ok(records) => records,
        Err(e) => {
            applog::line(format!("reading peers.json failed: {e}"));
            return Some(Instant::now() + first_wait(shared));
        }
    };
    let now = Instant::now();
    let mut next: Option<Instant> = None;
    let mut waiting = Vec::new();
    for record in records.into_iter().filter(pending) {
        let Ok(pin) = record.pin() else { continue };
        if let Some(end) = told_by_the_servers(shared, &record) {
            note_told(shared, &record.identity, &end);
        }
        waiting.push(pin);
        // Looked at again once the pairing is over.
        if shared.keep.is_pairing(&pin) {
            continue;
        }
        let mut due = shared.ending.due();
        let entry = due.entry(pin).or_insert(Due {
            at: now,
            wait: first_wait(shared),
            task: None,
        });
        if entry.task.is_some() {
            continue;
        }
        if entry.at <= now {
            let task = tokio::spawn(attempt(shared.clone(), pin, record));
            entry.task = Some(task.abort_handle());
            continue;
        }
        let at = entry.at;
        next = Some(next.map_or(at, |n| n.min(at)));
    }
    shared
        .ending
        .due()
        .retain(|pin, d| d.task.is_some() || waiting.contains(pin));
    next
}

/// The end of `record` when its device was only taken off the Mousse ID, and
/// Mousse's servers have confirmed that: they tell it. The same once it
/// knows of the pairing that ended too.
fn told_by_the_servers(shared: &Shared, record: &PeerStateRecord) -> Option<EndName> {
    let ended = record.ended.as_ref().filter(|e| e.told_at.is_none())?;
    let endpoint = ended.membership.as_ref()?;
    // Must-fail control (tests only): what a refusal said does not count.
    let told = ended.pairing_told && !cfg!(mousse_control = "half-told-waits");
    if (ended.can_dial || ended.grant.is_some()) && !told {
        return None;
    }
    let waits = |r: &Removing| r.endpoint == *endpoint;
    (!shared.engine.account()?.removing().iter().any(waits)).then(|| ended.end())
}

/// The device `identity` knows of the end `end`, or is told by others.
fn note_told(shared: &Shared, identity: &str, end: &EndName) {
    crate::peer::crash_point("end-told");
    let done = shared
        .peers()
        .locked(|held| held.end_told(identity, end, crate::peer::now_secs()));
    if let Err(e) = done {
        applog::line(format!("keeping that a device was told failed: {e}"));
    }
    devices::drop_left_ssh(shared);
    shared.ending.through.send_modify(|n| *n += 1);
}

/// One try for `record`, and when the next one is due.
async fn attempt(shared: Arc<Shared>, pin: IdentityPublicKey, record: PeerStateRecord) {
    let through = if record.unpair_intent.is_some() {
        // A removal that stopped part way (a full disk) is finished first.
        let done = devices::finish_unpair(&shared, pin, Some(&record));
        if let Err(e) = &done {
            applog::line(format!("finishing a removal failed: {e}"));
        }
        // What it leaves to tell is due at once.
        done.map(|_| Duration::ZERO).ok()
    } else {
        tell(&shared, &pin, &record).await.then_some(Duration::MAX)
    };
    {
        let mut due = shared.ending.due();
        if let Some(entry) = due.get_mut(&pin) {
            entry.task = None;
            match through {
                Some(Duration::ZERO) => entry.at = Instant::now(),
                Some(_) => {}
                None => {
                    let longest = ms(shared.limits.end_retry_max_ms());
                    entry.at = Instant::now() + entry.wait;
                    entry.wait = (entry.wait * 2).min(longest);
                }
            }
        }
    }
    shared.ending.look();
}

/// Tell the device of `record` that its pairing with this computer ended.
/// Whether nothing of it is left to tell.
async fn tell(shared: &Arc<Shared>, pin: &IdentityPublicKey, record: &PeerStateRecord) -> bool {
    let Some(ended) = &record.ended else {
        return true;
    };
    if paired_again(shared, pin) {
        return false;
    }
    let end = ended.end();
    let old = ended
        .told_at
        .is_some_and(|t| t.saturating_add(KEPT_ONCE_TOLD_SECS) <= crate::peer::now_secs());
    if old {
        return known(shared, pin, &end);
    }
    let told = if let Some(conn) = live(shared, pin) {
        // The account still links the two: over what is up. A connection
        // from before the pairing cannot end it: the next one can.
        let told = say(shared, pin, &end, &conn).await;
        if told == Answer::None {
            conn.close(ErrorCode::Cancelled);
        }
        match told {
            Answer::CutOff if record.to_tell().is_some() => call(shared, pin, &end).await,
            told => told != Answer::None,
        }
    } else if record.to_tell().is_some() {
        call(shared, pin, &end).await
    } else {
        // It hears it when it calls, or once it is connected.
        false
    };
    told && known(shared, pin, &end)
}

/// Whether `pin` was let in again, also when its grant is not committed yet
/// or its record does not say so yet: the end that the record still has is of
/// the pairing before. It goes once the record follows, and is told after all
/// should the grant lapse.
fn paired_again(shared: &Shared, pin: &IdentityPublicKey) -> bool {
    // Must-fail control (tests only): only what the record says counts.
    shared.host.holds_pairing(pin) && !cfg!(mousse_control = "old-end-told-to-new-pairing")
}

/// A connection to `pin` that is up and may carry an engine stream.
fn live(shared: &Shared, pin: &IdentityPublicKey) -> Option<Arc<Connection>> {
    lock(&shared.core)
        .conns
        .values()
        .find(|e| {
            e.identity == *pin
                && (!e.inbound || e.caller_opened)
                && !e.conn.is_closing()
                && e.conn.supports_minor(ENDED_MIN_MINOR)
        })
        .map(|e| e.conn.clone())
}

/// Call the device, over the routes it had when the pairing ended, only to
/// tell it. Whether it knows.
///
/// Cut off because it took this computer's access away, it is called once
/// more at once: it may have ended the pairing itself, and then still has to
/// tell this computer. Out of reach by now, it is taken to have heard.
async fn call(shared: &Arc<Shared>, pin: &IdentityPublicKey, end: &EndName) -> bool {
    let Some(_turn) = shared.caller.try_path_turn(pin) else {
        return false;
    };
    match call_once(shared, pin, end).await {
        // Must-fail control (tests only): it is left waiting to tell.
        Answer::CutOff if !cfg!(mousse_control = "cut-off-end-not-asked") => {
            let again = call_once(shared, pin, end);
            let _ = tokio::time::timeout(CALL_AGAIN, again).await;
            true
        }
        answer => answer != Answer::None,
    }
}

async fn call_once(shared: &Arc<Shared>, pin: &IdentityPublicKey, end: &EndName) -> Answer {
    let routes_gen = shared.caller.route_generation(pin);
    // Read again after the generation: the two may have paired meanwhile.
    let Some(record) = shared
        .record(pin)
        .filter(|r| r.ended.as_ref().is_some_and(|e| e.end() == *end))
        .and_then(|r| r.to_tell())
    else {
        return Answer::None;
    };
    let reached = paths::reach(shared, &record, routes_gen).await;
    // Nothing of this call is about a device the app has.
    shared.select.forget(pin);
    shared.failures.forget(pin);
    match reached {
        Ok((conn, _)) => {
            let told = say(shared, pin, end, &conn).await;
            conn.close(ErrorCode::NoError);
            told
        }
        Err(e) => {
            applog::line(format!(
                "telling {} that its pairing ended failed: {e}",
                short_id(pin)
            ));
            match over(&e) {
                Some(_) => Answer::Knows,
                None => Answer::None,
            }
        }
    }
}

/// What came of telling a device.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Answer {
    /// It knows.
    Knows,
    /// It took this computer's access away before it answered.
    CutOff,
    None,
}

/// Say it on `conn` and wait for the answer.
async fn say(shared: &Shared, pin: &IdentityPublicKey, end: &EndName, conn: &Connection) -> Answer {
    if conn.hello_minor().await.is_none() || !conn.supports_minor(ENDED_MIN_MINOR) {
        return Answer::None;
    }
    // Paired again while the call was out: there is nothing to say any more.
    let Some(message) = shared
        .record(pin)
        .filter(|_| !paired_again(shared, pin))
        .and_then(|r| {
            let ended = r.ended.as_ref().filter(|e| e.end() == *end)?;
            Some(message(ended, &r.names()))
        })
    else {
        return Answer::None;
    };
    let Ok(stream) = conn
        .open_stream(PriorityClass::Interactive, ENDED_LABEL)
        .await
    else {
        return Answer::None;
    };
    let (reader, writer) = stream.split();
    if stream::write(&writer, &message).await.is_err() {
        return Answer::None;
    }
    writer.finish();
    let wait = ms(shared.limits.removal_answer_wait_ms());
    match MessageReader::new(reader).next_within(wait).await {
        Ok(Some(answer)) if answer == empty() => Answer::Knows,
        Ok(Some(_)) => Answer::None,
        _ => match tokio::time::timeout(CLOSE_WAIT, conn.closed()).await {
            Ok(CloseReason::Peer(
                ErrorCode::NotPaired | ErrorCode::SignedOut | ErrorCode::KeptOut,
            )) => Answer::Knows,
            Ok(CloseReason::Peer(ErrorCode::GrantRevoked)) => Answer::CutOff,
            _ => Answer::None,
        },
    }
}

/// The answer: an empty map.
fn empty() -> Vec<u8> {
    crate::plus::proto::map(Vec::new())
}

/// What is said of `ended`: `{1: the membership that ended too, 2: the
/// invitations of the pairings that ended}`, each only when there is one.
fn message(ended: &EndedLink, pairings: &[String]) -> Vec<u8> {
    let bytes = |name: &String| unhex(name).ok().map(Cbor::Bytes);
    let membership = ended.membership.as_ref().and_then(bytes);
    let pairings: Vec<Cbor> = pairings.iter().filter_map(bytes).collect();
    let pairings = (!pairings.is_empty()).then_some(Cbor::Array(pairings));
    let of = [(1, membership), (2, pairings)];
    crate::plus::proto::map(
        of.into_iter()
            .filter_map(|(key, value)| Some((key, value?)))
            .collect(),
    )
}

/// What a [`message`] names.
struct Said {
    membership: Option<[u8; 16]>,
    /// The invitations (hex) of the pairings that ended.
    pairings: Vec<String>,
}

/// Read a [`message`]. An error for any other.
fn read_message(message: &[u8]) -> Result<Said, ()> {
    let id = |value: Cbor| match value {
        Cbor::Bytes(b) => <[u8; 16]>::try_from(b).map_err(|_| ()),
        _ => Err(()),
    };
    let mut f = Fields::from_value(cbor::decode(message).map_err(|_| ())?).map_err(|_| ())?;
    let membership = f.optional(1).map(id).transpose()?;
    let pairings = match f.optional(2) {
        None => Vec::new(),
        Some(Cbor::Array(all)) if (1..=PAIRINGS_KEPT).contains(&all.len()) => all
            .into_iter()
            .map(|name| id(name).map(|n| hex(&n)))
            .collect::<Result<_, _>>()?,
        Some(_) => return Err(()),
    };
    f.finish().map_err(|_| ())?;
    Ok(Said {
        membership,
        pairings,
    })
}

/// The device knows of the end `end`: nothing of it is kept here.
fn known(shared: &Arc<Shared>, pin: &IdentityPublicKey, end: &EndName) -> bool {
    let identity = hex(pin.as_bytes());
    crate::peer::crash_point("end-told");
    // It knows, and the two are paired by now: no end to report.
    if paired_again(shared, pin) {
        return false;
    }
    let name = shared
        .record(pin)
        .and_then(|r| r.ended)
        .and_then(|e| e.name)
        .unwrap_or_default();
    let done = shared.peers().locked(|held| held.end_known(&identity, end));
    match done {
        Ok(true) => {
            relay::forget_peer(shared, pin, paths::account_link(shared, pin));
            relay::refresh_allow(shared);
            devices::drop_left_ssh(shared);
            applog::line(format!("{} knows that its pairing ended", short_id(pin)));
            shared.ending.through.send_modify(|n| *n += 1);
            shared.event(json!({
                "ev": "peer.ended",
                "identity": identity,
                "name": name,
                "by": "here",
            }));
            true
        }
        // Paired again meanwhile, or known already.
        Ok(false) => true,
        Err(e) => {
            applog::line(format!("keeping that a device was told failed: {e}"));
            false
        }
    }
}

/// `done` once the device `pin` is known to know that its pairing ended,
/// `waiting` when that takes longer than a reply should.
pub(super) async fn settled(shared: &Shared, pin: &IdentityPublicKey) -> &'static str {
    shared.ending.now(pin);
    let mut through = shared.ending.through.subscribe();
    let wait = ms(shared.limits.end_reply_wait_ms());
    let told = || {
        !shared.record(pin).is_some_and(|r| {
            r.unpair_intent.is_some() || r.ended.is_some_and(|e| e.told_at.is_none())
        })
    };
    let waited = tokio::time::timeout(wait, async {
        while !told() {
            if through.changed().await.is_err() {
                return;
            }
        }
    });
    if waited.await.is_ok() {
        "done"
    } else {
        "waiting"
    }
}

/// The ended pairings the devices do not know of yet, as `peers.list` shows
/// them.
pub(super) fn waiting(records: &[PeerStateRecord]) -> Vec<Value> {
    records
        .iter()
        .filter_map(|r| {
            let ended = r.ended.as_ref().filter(|e| e.told_at.is_none())?;
            Some(json!({
                "identity": r.identity,
                "name": ended.name.as_deref().unwrap_or(""),
                "at": ended.at,
            }))
        })
        .collect()
}

/// A pairing with `pin` starts: a removal of it that stopped part way is
/// finished, and until the returned guard is dropped nothing else calls it,
/// neither to say that the last pairing ended nor to keep a path to it.
pub(super) async fn before_pairing(shared: &Arc<Shared>, pin: &IdentityPublicKey) -> Pairing {
    shared.keep.pairing(*pin);
    shared.host.pairing_with(pin, true);
    let pairing = Pairing {
        shared: shared.clone(),
        pin: *pin,
    };
    if let Some(account) = shared.engine.account() {
        account.unpaired(pin);
    }
    if let Some(record) = shared.record(pin).filter(|r| r.unpair_intent.is_some()) {
        if let Err(e) = devices::finish_unpair(shared, *pin, Some(&record)) {
            applog::line(format!("finishing a removal failed: {e}"));
        }
    }
    if let Some(task) = shared.ending.due().remove(pin).and_then(|d| d.task) {
        task.abort();
    }
    // The dial that was out has let go once its lock is free.
    let lock = shared.keep.lock_for(*pin);
    let _ = tokio::time::timeout(LET_GO, lock.lock()).await;
    pairing
}

/// A pairing of this computer with `pin` under way ([`before_pairing`]).
#[must_use]
pub(super) struct Pairing {
    shared: Arc<Shared>,
    pin: IdentityPublicKey,
}

impl Drop for Pairing {
    fn drop(&mut self) {
        self.shared.host.pairing_with(&self.pin, false);
        self.shared.keep.pairing_over(self.pin);
        self.shared.ending.look();
    }
}

/// The app lets `pin` in with `receipt` (`grant.add`), and adds this computer
/// there next. When the pairing stands here, the device may have ended it and
/// not have got through to say so: until the add is done there, or
/// [`ADD_COMPLETES`] is over, it is asked to say that again later
/// ([`put_off`]), or it would end what is just being made.
pub(super) fn add_under_way(shared: &Shared, pin: &IdentityPublicKey, receipt: &String) {
    let identity = hex(pin.as_bytes());
    let mut standing = false;
    let noted = shared.peers().locked(|held| {
        held.edit(&identity, |record| {
            let known = record.names().contains(receipt);
            standing = record.is_paired() && record.unpair_intent.is_none() && !known;
            if standing {
                record.note_receipt(receipt);
            }
            Ok(())
        })
    });
    match noted {
        Ok(_) | Err(PeerStateError::NoPeer) => {}
        Err(e) => applog::line(format!("keeping the receipt of an add failed: {e}")),
    }
    if standing {
        let mut adding = shared.ending.adding();
        adding.insert(*pin, (receipt.clone(), Instant::now()));
    }
}

/// Whether what `pin` said is about a pairing that is being made again at
/// this moment ([`add_under_way`]), and does not say that this one ended too.
fn put_off(shared: &Shared, pin: &IdentityPublicKey, said: &Said) -> bool {
    let mut adding = shared.ending.adding();
    adding.retain(|_, (_, since)| since.elapsed() < ADD_COMPLETES);
    let Some((receipt, _)) = adding.get(pin) else {
        return false;
    };
    // Must-fail control (tests only): it is heard all the same.
    let stands = shared.record(pin).is_some_and(|r| r.is_paired());
    stands && !said.pairings.contains(receipt) && !cfg!(mousse_control = "end-beats-add-under-way")
}

// ---------------------------------------------------------------------------
// The other side ended it

/// Whether `e` is the device saying that nothing links the two any more,
/// and which way.
pub(super) fn over(e: &NetError) -> Option<ErrorCode> {
    match e {
        NetError::Closed(CloseReason::Peer(
            code @ (ErrorCode::NotPaired | ErrorCode::SignedOut | ErrorCode::KeptOut),
        )) => Some(*code),
        _ => None,
    }
}

/// What a record says of its pairing when a call starts or a connection
/// comes up: a word that arrives on it is about this pairing only.
pub(super) type Seen = (u64, Option<u64>);

/// The device `pin` ended the pairing `seen`: its record goes here too, and
/// nobody is told. `named`: the pairings (invitations) it says ended, when it
/// said so in words. `true` once it is gone, or was before, or when the
/// pairing here is newer than those named; `false` when it could not be
/// written down, or the two paired again since `seen`. `on`: the connection
/// it came in on, which closes with `NOT_PAIRED` when nothing else links the
/// two: the device is sure to have been heard then.
pub(super) fn heard(
    shared: &Arc<Shared>,
    pin: &IdentityPublicKey,
    seen: Seen,
    named: Option<&[String]>,
    code: ErrorCode,
    on: Option<&Connection>,
) -> bool {
    let identity = hex(pin.as_bytes());
    let before = shared.record(pin);
    let mut newer = false;
    let done = shared.peers().locked(|held| {
        let record = held.get(&identity)?;
        newer = named.is_some_and(|n| record.is_some_and(|r| r.paired_since(n)));
        if newer {
            return Ok(false);
        }
        held.intend_ended_by_peer(&identity, seen, crate::peer::now_secs())
    });
    match done {
        Ok(false) if newer => return true,
        Ok(true) => {}
        Ok(false) => return !shared.record(pin).is_some_and(|r| r.is_paired()),
        Err(PeerStateError::NoPeer) => return true,
        Err(e) => {
            applog::line(format!("ending a pairing the device ended failed: {e}"));
            return false;
        }
    }
    crate::peer::crash_point("end-heard");
    if let Some(conn) = on.filter(|_| before.as_ref().is_some_and(|r| !r.account)) {
        conn.close(ErrorCode::NotPaired);
    }
    applog::line(format!(
        "{} ended its pairing with this computer",
        short_id(pin)
    ));
    if let Err(e) = devices::finish_unpair(shared, *pin, before.as_ref()) {
        // Written down: it is not listed any more, and finished later.
        applog::line(format!("removing a device stopped part way: {e}"));
    }
    shared.event(json!({
        "ev": "peer.ended",
        "identity": identity,
        "name": before.as_ref().map_or("", |r| r.shown_name()),
        "by": "device",
        "why": code.name(),
    }));
    true
}

/// The device opened a [`ENDED_LABEL`] stream on a connection that came up
/// while its record said `seen`: its pairing with this computer ended.
/// Answered once this side has written it down.
pub(super) async fn serve(
    shared: Arc<Shared>,
    conn: Arc<Connection>,
    inbound: bool,
    seen: Option<Seen>,
    stream: MuxStream,
) {
    let pin = *conn.peer();
    // Test hook: said, and not read yet.
    crate::peer::crash_point("end-word");
    let (reader, writer) = stream.split();
    let wait = ms(shared.limits.removal_answer_wait_ms());
    let read = match MessageReader::new(reader).next_within(wait).await {
        Ok(Some(message)) => read_message(&message),
        _ => Err(()),
    };
    let Ok(said) = read else {
        return writer.reset(ErrorCode::ProtocolError);
    };
    if put_off(&shared, &pin, &said) {
        return writer.reset(ErrorCode::InternalError);
    }
    let _listed = relay::keep_listed(&shared, &pin);
    // Must-fail control (tests only): it is answered, and nothing ends.
    let done = cfg!(mousse_control = "end-not-heard")
        || seen.is_none_or(|seen| {
            let named = Some(&said.pairings[..]);
            let on = inbound.then_some(&*conn);
            heard(&shared, &pin, seen, named, ErrorCode::NotPaired, on)
        });
    if let (Some(endpoint), Some(account)) = (said.membership, shared.engine.account()) {
        account.taken_off(&shared.engine, &pin, endpoint);
    }
    if !done {
        return writer.reset(ErrorCode::InternalError);
    }
    // Its access ended with that, which may have closed the connection:
    // that says it too, once it gets there.
    if stream::write(&writer, &empty()).await.is_ok() {
        writer.finish();
    }
    tokio::time::sleep(ANSWER_ARRIVES).await;
}

/// The device knows that the pairing ended, not that it was taken off the
/// Mousse ID as well.
fn note_pairing_told(shared: &Shared, identity: &str, end: &EndName) {
    let done = shared
        .peers()
        .locked(|held| held.pairing_end_told(identity, end));
    if let Err(e) = done {
        applog::line(format!("keeping that a device was told failed: {e}"));
    }
}

/// `identity` called and was refused with `code`, which was about the end
/// `end`.
///
/// - Blocked here, and named by the account: it knows that it is out, which
///   says that its pairing ended as well.
/// - Not paired any more: it knows of that end now, and it is there to be
///   called. An end since is still to be told.
/// - Refused although this computer has it: it may have ended the pairing
///   and not be able to say so, so this computer's own call, which may be
///   parked after a refusal, is tried again.
pub(super) fn refused(
    shared: &Arc<Shared>,
    identity: IdentityPublicKey,
    code: ErrorCode,
    end: Option<&EndName>,
) {
    let held = (code == ErrorCode::SignedOut) && crate::peer::crash_point("refusal-heard");
    let _done = crate::peer::HoldDone::new("refusal-heard", held);
    if code == ErrorCode::KeptOut {
        let of = hex(identity.as_bytes());
        let told = shared
            .peers()
            .locked(|held| held.block_told(&of, crate::peer::now_secs()));
        if let Err(e) = told {
            applog::line(format!("keeping that a device was told failed: {e}"));
        }
    }
    let Some(record) = shared.record(&identity) else {
        return;
    };
    let untold = record.ended.as_ref().filter(|e| e.told_at.is_none());
    // That it was taken off the Mousse ID is not in a refusal; that this
    // computer is on none any more says as much.
    let told = |e: &EndedLink| match code {
        ErrorCode::SignedOut => true,
        ErrorCode::NotPaired | ErrorCode::KeptOut => e.membership.is_none(),
        _ => false,
    };
    // Must-fail control (tests only): whatever ended since counts as told.
    let named =
        |e: &EndedLink| Some(&e.end()) == end || cfg!(mousse_control = "stale-refusal-counts");
    if let Some(ended) = untold.filter(|e| told(e) && named(e)) {
        note_told(shared, &record.identity, &ended.end());
        shared.ending.now(&identity);
        return;
    }
    if let Some(ended) = untold.filter(|e| code == ErrorCode::NotPaired && named(e)) {
        note_pairing_told(shared, &record.identity, &ended.end());
        shared.ending.look();
    }
    let to_tell = untold.is_some() && record.to_tell().is_some();
    if !to_tell && (!record.is_listed() || !paths::dialable(shared, &record, &identity)) {
        return;
    }
    let gap = ms(shared.limits.route_recheck_ms());
    let mut called = shared
        .ending
        .called_back
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    called.retain(|_, at| now < *at + gap);
    if called.contains_key(&identity) {
        return;
    }
    called.insert(identity, now);
    drop(called);
    if to_tell {
        shared.ending.now(&identity);
        return;
    }
    shared.keep.kick(paths::Kick::Reset(Some(identity)));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(of: Vec<(u64, Cbor)>) -> Vec<u8> {
        crate::plus::proto::map(of)
    }

    /// What is said names the membership and the pairings that ended, and is
    /// read back as said. Anything else is refused.
    #[test]
    fn a_word_is_read_as_it_was_said() {
        let id = |n: u8| Cbor::Bytes(vec![n; 16]);
        let read = |m: &[u8]| read_message(m).map(|s| (s.membership, s.pairings));
        let named = |n: u8| hex(&[n; 16]);
        let none = map(Vec::new());
        assert_eq!(read(&none), Ok((None, Vec::new())));
        assert_eq!(read(&map(vec![(1, id(7))])), Ok((Some([7; 16]), vec![])));
        let both = map(vec![(1, id(7)), (2, Cbor::Array(vec![id(1), id(2)]))]);
        let names = vec![named(1), named(2)];
        assert_eq!(read(&both), Ok((Some([7; 16]), names.clone())));
        let ended: EndedLink = serde_json::from_value(json!({
            "at": 1, "can_dial": true, "ways": [], "membership": named(7),
        }))
        .unwrap();
        assert_eq!(message(&ended, &names), both);
        for bad in [
            map(vec![(1, Cbor::Bytes(vec![7; 15]))]),
            map(vec![(2, id(1))]),
            map(vec![(2, Cbor::Array(Vec::new()))]),
            map(vec![(2, Cbor::Array(vec![id(1); PAIRINGS_KEPT + 1]))]),
            map(vec![(2, Cbor::Array(vec![Cbor::Bytes(vec![1; 17])]))]),
            map(vec![(3, id(1))]),
            b"no map".to_vec(),
        ] {
            assert!(read(&bad).is_err(), "{bad:?}");
        }
    }
}
