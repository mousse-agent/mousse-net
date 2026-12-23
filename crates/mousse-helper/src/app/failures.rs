//! What is known about how reaching a device failed, route by route.
//!
//! - **On the route.** Every route of a search that fails tells
//!   [`watch`], which keeps why with the route in the device's record
//!   (`last_error`). A route the device names itself (a relay, direct
//!   QUIC) has no entry there until the owner chooses it, so its state is
//!   kept in memory ([`Failures::named`]).
//! - **Another device answers** (`pin_mismatch`). Such a route is left out
//!   of every dial, also after a restart, until the owner asks (`dial`,
//!   `path.try`, `peer.route.choose`, a refresh they asked for), the route
//!   is edited or the network changes. Each of those starts a new
//!   generation ([`generation`]); a route is tried once per generation. The
//!   device proving its key there, or pairing again, clears it.
//! - **In words.** [`failure`] turns how a dial ended into what
//!   `dial.failed`, `dial` and `peers.list` say. A dial that had nothing to
//!   try says what is missing (`no_routes`).

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard};

use mousse_net_core::identity::IdentityPublicKey;
use mousse_net_core::route_select::Way;
use mousse_net_io::peer_state::{PeerStateRecord, RouteError, KEPT_OUT, PIN_MISMATCH};
use mousse_net_io::pipe::LocalRoute;
use mousse_net_io::store::{hex, short_id};
use mousse_net_io::{NetError, RouteFailed};
use serde_json::json;

use super::paths::{self, DialEnd, Failure, QUIC_ROUTE};
use super::relay::RelayFailed;
use super::{path_choice, relay, Shared};
use crate::applog;

/// Why a dial had nothing to try: no LAN, no relay the device named, no
/// directory slot of the device, no answer from the directory.
const LAN_OFF: &str = "lan_off";
const NO_MANIFEST: &str = "no_manifest";
pub(super) const SLOT_NOT_FOUND: &str = "slot_not_found";
pub(super) const PLUS_UNREACHABLE: &str = "plus_unreachable";

/// How the last try of a route without an entry of its own went.
#[derive(Clone, Debug, Default)]
pub(super) struct Note {
    pub ms: Option<u64>,
    pub last_error: Option<RouteError>,
    pub last_good_at: Option<u64>,
}

/// One route tried by the dial under way.
#[derive(Clone, Debug)]
struct Try {
    destination: String,
    telling: u8,
    why: String,
    reason: String,
}

#[derive(Default)]
struct Inner {
    /// Per device, how often the owner asked for a try.
    asks: HashMap<IdentityPublicKey, u64>,
    /// The generation each route with a mismatch was last tried in.
    seen: HashMap<(IdentityPublicKey, String), u64>,
    tries: HashMap<IdentityPublicKey, Vec<Try>>,
    named: HashMap<(IdentityPublicKey, String), Note>,
    /// Why the device's directory slot gave nothing, when it was read.
    slots: HashMap<IdentityPublicKey, &'static str>,
}

#[derive(Default)]
pub(super) struct Failures(Mutex<Inner>);

impl Failures {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The owner asked for a try: a route where another device answered is
    /// tried once more.
    pub(super) fn asked(&self, pin: &IdentityPublicKey) {
        *self.lock().asks.entry(*pin).or_default() += 1;
    }

    /// A dial starts: what it tries is collected from here.
    pub(super) fn begin(&self, pin: &IdentityPublicKey) {
        self.lock().tries.remove(pin);
    }

    fn tried(&self, pin: &IdentityPublicKey, destination: &str, e: &NetError) {
        let error = path_choice::route_error(e, crate::peer::now_secs());
        self.tried_as(pin, destination, e.telling(), error);
    }

    fn tried_as(&self, pin: &IdentityPublicKey, destination: &str, telling: u8, e: RouteError) {
        let mut inner = self.lock();
        let tries = inner.tries.entry(*pin).or_default();
        tries.retain(|t| t.destination != destination);
        tries.push(Try {
            destination: destination.to_owned(),
            telling,
            why: e.code,
            reason: e.reason,
        });
    }

    /// What `destination`, which has no entry of its own, did last.
    pub(super) fn named(&self, pin: &IdentityPublicKey, destination: &str) -> Note {
        let key = (*pin, destination.to_owned());
        self.lock().named.get(&key).cloned().unwrap_or_default()
    }

    /// Keep how a try of a route without an entry of its own ended.
    /// Whether that is news.
    pub(super) fn note_named(
        &self,
        pin: &IdentityPublicKey,
        destination: &str,
        outcome: Result<Option<u64>, RouteError>,
        now: u64,
    ) -> bool {
        let mut inner = self.lock();
        let note = inner
            .named
            .entry((*pin, destination.to_owned()))
            .or_default();
        match outcome {
            Ok(ms) => {
                let news = ms.is_some() || note.last_error.is_some();
                note.ms = ms.or(note.ms);
                note.last_good_at = Some(now);
                note.last_error = None;
                news
            }
            Err(error) => {
                let news = note.last_error.as_ref().is_none_or(|e| error.replaces(e));
                if news {
                    note.last_error = Some(error);
                }
                news
            }
        }
    }

    /// How reading the device's directory slot ended.
    pub(super) fn slot(&self, pin: &IdentityPublicKey, miss: Option<&'static str>) {
        match miss {
            Some(miss) => self.lock().slots.insert(*pin, miss),
            None => self.lock().slots.remove(pin),
        };
    }

    /// The device is gone: nothing about it is kept.
    pub(super) fn forget(&self, pin: &IdentityPublicKey) {
        let mut inner = self.lock();
        inner.tries.remove(pin);
        inner.slots.remove(pin);
        inner.named.retain(|(p, _), _| p != pin);
        inner.seen.retain(|(p, _), _| p != pin);
    }
}

/// The generation a dial of `pin` started now belongs to: a new one each
/// time the owner asks and each time the network changes.
fn generation(shared: &Shared, pin: &IdentityPublicKey) -> u64 {
    let asks = shared.failures.lock().asks.get(pin).copied().unwrap_or(0);
    asks + shared.net_gen()
}

/// The routes of `record` no dial takes now: another device answered there
/// in this generation, or before the helper started.
pub(super) fn left_out(
    shared: &Shared,
    record: &PeerStateRecord,
    pin: &IdentityPublicKey,
) -> HashSet<String> {
    let now = generation(shared, pin);
    let inner = shared.failures.lock();
    record
        .mismatched()
        .into_iter()
        .filter(|d| {
            let key = (*pin, (*d).to_owned());
            now <= inner.seen.get(&key).copied().unwrap_or(0)
        })
        .map(str::to_owned)
        .collect()
}

/// Whether a route where another device answered is due for one more try.
pub(super) fn mismatch_due(
    shared: &Shared,
    record: &PeerStateRecord,
    pin: &IdentityPublicKey,
) -> bool {
    left_out(shared, record, pin).len() < record.mismatched().len()
}

/// Whether another device answers at every route this computer has for the
/// device, and no relay is left to reach it through.
pub(super) fn only_others_answer(
    shared: &Shared,
    record: &PeerStateRecord,
    pin: &IdentityPublicKey,
) -> bool {
    all_mismatched(record) && relay::candidates(shared, pin).is_empty()
}

fn all_mismatched(record: &PeerStateRecord) -> bool {
    let own: Vec<&str> = record
        .dialable_routes()
        .into_iter()
        .filter(|(d, r)| r.way != Way::Relay && *d != QUIC_ROUTE)
        .map(|(d, _)| d)
        .collect();
    !own.is_empty() && own.iter().all(|d| record.is_mismatched(d))
}

/// For [`mousse_net_io::Search::failed`]: keep each failure with its route,
/// unless the device was paired again or the route changed since `record`
/// was read.
pub(super) fn watch(
    shared: &Shared,
    record: &PeerStateRecord,
    pin: IdentityPublicKey,
) -> RouteFailed {
    let me = shared.me.clone();
    let at = generation(shared, &pin);
    let record = record.clone();
    Arc::new(move |route: &LocalRoute, e: &NetError| {
        let Some(shared) = me.upgrade() else {
            return;
        };
        let destination = route.uri();
        shared.failures.tried(&pin, &destination, e);
        let Some(entry) = record.routes.get(&destination) else {
            return;
        };
        let now = crate::peer::now_secs();
        let error = path_choice::route_error(e, now);
        // Tried in this generation, whatever came of it.
        if error.code == PIN_MISMATCH || record.is_mismatched(&destination) {
            let key = (pin, destination.clone());
            shared.failures.lock().seen.insert(key, at);
        }
        let noted = shared.peers().store().lock().and_then(|held| {
            let same = held.get(&record.identity)?.is_some_and(|r| {
                r.peer_gen == record.peer_gen
                    && r.routes
                        .get(&destination)
                        .is_some_and(|r| r.route_gen == entry.route_gen)
            });
            Ok(same && held.note_try(&record.identity, &destination, Err(error), now)?)
        });
        match noted {
            Ok(true) => paths::device_changed(&shared, &pin),
            Ok(false) => {}
            Err(e) => applog::line(format!("keeping why a route failed: {e}")),
        }
    })
}

/// Each relay of the device that was tried failed, as `failed` says.
pub(super) fn relays_failed(shared: &Shared, pin: &IdentityPublicKey, failed: Vec<RelayFailed>) {
    for RelayFailed {
        destination,
        telling,
        error,
    } in failed
    {
        shared
            .failures
            .tried_as(pin, &destination, telling, error.clone());
        let now = error.at;
        path_choice::note_outcome(shared, pin, &destination, Err(error), now);
    }
}

/// The device refused this computer on a dial that began while its record
/// was at `peer_gen`: kept until it takes this computer again or the two
/// pair again. An older pairing's refusal is not kept.
pub(super) fn note_refused(
    shared: &Shared,
    pin: &IdentityPublicKey,
    peer_gen: u64,
    failure: &Failure,
) {
    let error = RouteError {
        code: failure.why.clone(),
        reason: failure.reason.clone(),
        at: crate::peer::now_secs(),
        key_fp: None,
    };
    let noted = shared
        .peers()
        .store()
        .lock()
        .and_then(|held| held.note_refused(&hex(pin.as_bytes()), peer_gen, error));
    match noted {
        Ok(true) => paths::device_changed(shared, pin),
        Ok(false) => {}
        Err(e) => applog::line(format!("keeping a refusal failed: {e}")),
    }
}

/// `pin` answered with `e` that its owner keeps this computer out, on a dial
/// that started when the record said `seen`. What only the Mousse ID links is
/// no device here from now on; a pairing ends besides ([`ending::heard`]).
pub(super) fn note_kept_out(
    shared: &Shared,
    pin: &IdentityPublicKey,
    seen: super::ending::Seen,
    e: &NetError,
) {
    let identity = hex(pin.as_bytes());
    let error = RouteError {
        code: crate::peer::reason_of(e),
        reason: crate::peer::describe(e),
        at: crate::peer::now_secs(),
        key_fp: None,
    };
    let name = shared.record(pin).map(|r| r.shown_name().to_owned());
    let noted = shared
        .peers()
        .locked(|held| held.note_kept_out(&identity, seen, error));
    match noted {
        Ok(true) => {
            applog::line(format!("{} keeps this computer out", short_id(pin)));
            shared.event(json!({
                "ev": "peer.ended",
                "identity": identity,
                "name": name.unwrap_or_default(),
                "by": "device",
                "why": KEPT_OUT,
            }));
            paths::device_changed(shared, pin);
        }
        Ok(false) => {}
        Err(e) => applog::line(format!("keeping a refusal failed: {e}")),
    }
}

/// `pin` uses this computer: if it kept it out, that is over, and it is
/// listed again.
pub(super) fn takes_again(shared: &Shared, pin: &IdentityPublicKey) {
    if !shared.record(pin).is_some_and(|r| r.keeps_out()) {
        return;
    }
    let identity = hex(pin.as_bytes());
    match shared.peers().locked(|held| held.takes_again(&identity)) {
        Ok(true) => paths::device_changed(shared, pin),
        Ok(false) => {}
        Err(e) => applog::line(format!("clearing a refusal failed: {e}")),
    }
}

/// How the dial of `record`'s device, which failed with `e`, is reported.
/// `end`: whether the device's own answer, or a missing step of the owner,
/// ended it.
pub(super) fn failure(
    shared: &Shared,
    record: &PeerStateRecord,
    pin: &IdentityPublicKey,
    e: &NetError,
    end: DialEnd,
) -> Failure {
    let tries = shared.failures.lock().tries.remove(pin).unwrap_or_default();
    let mut out = Failure::of(e, end);
    out.routes_tried = tries.iter().map(|t| t.destination.clone()).collect();
    if end != DialEnd::Failed {
        return out;
    }
    let others = record.mismatched();
    if all_mismatched(record) {
        (out.why, out.reason) = others_answer(record);
        if only_others_answer(shared, record, pin) {
            out.end = DialEnd::Mismatch;
        }
        return out;
    }
    if out.why == PIN_MISMATCH && others.is_empty() {
        // Only computers found on the network answered as others: that is
        // no news about this one.
        let own = tries
            .iter()
            .filter(|t| t.why != PIN_MISMATCH)
            .max_by_key(|t| t.telling);
        (out.why, out.reason) = match own {
            Some(t) => (t.why.clone(), t.reason.clone()),
            None => (
                "unreachable".into(),
                "it was not found on this network: every computer that answered is another one"
                    .into(),
            ),
        };
    }
    if matches!(e, NetError::NoRoutes) {
        (out.missing, out.reason) = no_routes(shared, record, pin);
    }
    out
}

/// That another device answers at the routes of `record`'s: the code and
/// the words.
pub(super) fn others_answer(record: &PeerStateRecord) -> (String, String) {
    let at = record.mismatched().join(" and ");
    (
        PIN_MISMATCH.into(),
        format!("another device answers at {at}, not the one you paired with"),
    )
}

/// What is missing for a route to the device, as codes and in words.
fn no_routes(
    shared: &Shared,
    record: &PeerStateRecord,
    pin: &IdentityPublicKey,
) -> (Vec<&'static str>, String) {
    if record.ways.is_empty() {
        return (Vec::new(), "every way is off for this device".into());
    }
    let mut missing = Vec::new();
    let mut words = Vec::new();
    if !record.ways.contains(Way::Lan) {
        missing.push(LAN_OFF);
        words.push("the LAN is off for it");
    } else if shared.info.browse.is_none() {
        missing.push(LAN_OFF);
        words.push("this computer does not look on the LAN");
    } else {
        words.push("it was not found on the LAN");
    }
    if !record.ways.contains(Way::Relay) {
        words.push("relays are off for it");
    } else if relay::candidates(shared, pin).is_empty() {
        missing.push(NO_MANIFEST);
        words.push("it has named no relay");
        match shared.failures.lock().slots.get(pin).copied() {
            Some(SLOT_NOT_FOUND) => {
                missing.push(SLOT_NOT_FOUND);
                words.push("it has no entry in the directory");
            }
            Some(miss) => {
                missing.push(miss);
                words.push("the directory did not answer");
            }
            None => {}
        }
    }
    let routes = record.routes.values().any(|r| {
        r.status == mousse_net_io::peer_state::RouteStatus::Active && !record.ways.contains(r.way)
    });
    let start = if routes {
        "no route may be used"
    } else {
        "no routes known yet"
    };
    (missing, format!("{start}: {}", words.join(", ")))
}
