//! The devices of this computer on the app channel: what `peers.list`
//! shows, and every change of a device, its routes and its ways.
//!
//! Each device has one durable record ([`crate::peers`]). A change is one
//! write of it, and everything else (connections, dials, the host's copy of
//! the ways, relay admission) follows from what it says then.
//!
//! - **`peers.list {}`** → `{peers}`: every device something links here
//!   (its pairing, its grant or the account). Nothing half made is listed.
//!   Each says how this computer's own connection stands (`dial_state`,
//!   with why in words after a failure), how each route failed last, and
//!   which connection is in use in each direction (`active`).
//! - **`peer.active.select {identity, conn}`** → `{active}`: the app uses
//!   `conn` for the device from now on. For a path announced with
//!   `path.reopen` it takes the old path's place, which closes with
//!   `PATH_REPLACED`; `not_renewed` leaves everything as it was. Any other
//!   live connection of the device, one it opened included, is only noted.
//! - **`peer.routes.refresh {identity, asked?}`** ([`recheck`]).
//! - **`peer.add {identity, name, role?, routes?, offered?, ssh?}`** →
//!   `{already, ms?}`: this computer may dial the device (a pairing back,
//!   or an SSH add). With `ssh: {route_id, selector, shell?}` the route is
//!   tried first, and the pairing and the route are stored in one write or
//!   not at all.
//! - **`peer.route.add {identity, target, op_id, peer_gen, route_gen,
//!   allow_offline?}`** → `{destination, way, ms, already, peer_gen,
//!   route_gen, policy_gen}`: `target` is a route's text, `"quic"`, a relay
//!   the device names, or `{route_id, selector, shell?}` for SSH. The route
//!   is tried first and stored only if it answered. A failure that may pass
//!   has `can_save_offline: true`, and `allow_offline: true` then stores
//!   the route with the failure. The generations are those of the list the
//!   app showed; repeating `op_id` gives the first outcome.
//! - **`peer.route.remove {identity, destination}`** → `{removed}`: gone
//!   for good, whoever names it again, until it is added again or a new
//!   pairing goes over it. Live traffic moves off it.
//! - **`peer.route.use_offered {identity, destination}`**, **`peer.route.choose
//!   {identity, destination}`** ([`path_choice`]).
//! - **`peer.routes.device {identity, routes}`** → `{changed, route_gen}`:
//!   every address the device says it has now (`tcp` or `wss`), in place of
//!   those it said before. They are in use at once, listed with `source:
//!   "device"`. What the owner typed, removed or disabled stands.
//! - **`peer.set_ways {identity, ways, policy_gen?}`** → `{ways,
//!   policy_gen}`: the ways the device may use, for both directions. An
//!   empty list turns every way off and keeps the pairing.
//! - **`peer.unpair {identity, block?}`** → `{unpaired}`: ends the pairing
//!   in both directions. Written down first, so a stop part way is finished
//!   at the next start. A device the account links too stays, under the
//!   account; `block` keeps it out whatever links it.
//! - **`plus.device.remove {identity}`** → `{removed, state, device,
//!   account?}`: the device goes, whatever links it: its pairing here, and
//!   its place on the Mousse ID, so every computer drops it. `state` is
//!   `done`, or `waiting` while the device (`device`) or the Mousse ID
//!   (`account`) has not confirmed yet; both are told until they do. Works
//!   without a Mousse ID too. This computer itself is `own_device`.
//! - **`peer.forget {identity}`** → `{forgotten}`: this computer stops
//!   dialling the device. What lets the device in stays.
//! - **`peer.replace {old, new}`** → `{replaced}`: `new` is the same
//!   computer as `old` with new keys: `old` is unpaired in one step with
//!   the check that `new` is linked, so never both and never neither.
//! - Event **`peer.routes.changed {identity}`**: something `peers.list`
//!   says about the device changed (a route, its last failure or round
//!   trip, the choice, the ways, `dial_state` or `active`): read it again.
//!
//! [`recover`] runs before anything is served: it finishes or undoes what a
//! stop left half done.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mousse_net_core::grants::{GrantId, GrantSource};
use mousse_net_core::identity::IdentityPublicKey;
use mousse_net_core::route_select::{Way, WaySet};
use mousse_net_core::ErrorCode;
use mousse_net_io::peer_state::{
    AddRouteRequest, EndedBy, ForgetFence, PairedPeer, PairedRoute, PeerStateError, PeerStateLock,
    PeerStateRecord, PeerStateStore, RouteEntry, RouteOpOutcome, RouteSource, RouteStatus,
    SshRouteBinding, UnpairEffects,
};
use mousse_net_io::pipe::LocalRoute;
use mousse_net_io::store::{hex, identity_from_hex, CompletionRecord, CompletionStore};
use mousse_net_io::{Connection, NetError, Search};
use serde_json::{json, Map, Value};

use super::paths::{DialState, Kick, QUIC_ROUTE};
use super::{ending, error, failures, lock, path_choice, paths, recheck, relay, select, Shared};
use crate::applog;
use crate::limits::ms;
use crate::plus::account::Removing;

/// The requests this module answers.
pub(super) const OPS: [&str; 14] = [
    "peers.list",
    "peer.active.select",
    "peer.routes.refresh",
    "peer.add",
    "peer.forget",
    "peer.unpair",
    "peer.replace",
    "peer.set_ways",
    "peer.route.add",
    "peer.route.remove",
    "peer.route.use_offered",
    "peer.route.choose",
    "peer.routes.device",
    "plus.device.remove",
];

/// Most addresses a device says it has.
const DEVICE_ROUTES_MAX: usize = 32;

/// Longest `op_id`.
const OP_ID_MAX: usize = 128;

/// The route adds under way, by device and `op_id`, with the destination:
/// a removal of it meanwhile refuses them, also when they are repeated.
#[derive(Default)]
pub(super) struct State {
    adding: Mutex<HashMap<(IdentityPublicKey, String), String>>,
}

/// One add under way.
struct Adding<'a> {
    state: &'a State,
    key: (IdentityPublicKey, String),
}

impl State {
    fn begin(&self, pin: IdentityPublicKey, op_id: &str, destination: &str) -> Option<Adding<'_>> {
        let key = (pin, op_id.to_owned());
        let mut adding = self.adding.lock().unwrap_or_else(|e| e.into_inner());
        if adding.contains_key(&key) {
            return None;
        }
        adding.insert(key.clone(), destination.to_owned());
        Some(Adding { state: self, key })
    }

    /// The adds of `destinations` under way for `pin`.
    fn of(&self, pin: &IdentityPublicKey, destinations: &[(String, Way)]) -> Vec<String> {
        self.adding
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|((p, _), d)| p == pin && destinations.iter().any(|(gone, _)| gone == *d))
            .map(|((_, op), _)| op.clone())
            .collect()
    }
}

impl Drop for Adding<'_> {
    fn drop(&mut self) {
        self.state
            .adding
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.key);
    }
}

/// Answer one request in [`OPS`].
pub(super) fn on_request(shared: &Arc<Shared>, id: Value, op: &str, map: Map<String, Value>) {
    let done = match op {
        "peers.list" => only_fields(&id, op, &map, &[]).and_then(|()| list(shared, &id)),
        "peer.active.select" => select_active(shared, &id, &map),
        "peer.routes.refresh" => recheck::refresh(shared, &id, &map),
        "peer.add" if map.contains_key("ssh") => {
            let shared = shared.clone();
            tokio::spawn(async move {
                let done = add_device_over_ssh(&shared, &id, &map).await;
                shared.event(done.unwrap_or_else(|e| e));
            });
            return;
        }
        "peer.add" => add_device(shared, &id, &map),
        "peer.forget" => forget(shared, &id, &map),
        "peer.unpair" => {
            // Ended here before anything else is read; how the other side
            // took it follows in the reply.
            let done = unpair(shared, &id, &map);
            let pin = read_pin(&id, op, &map);
            let (Ok(mut reply), Ok(pin)) = (done.clone(), pin) else {
                return shared.event(done.unwrap_or_else(|e| e));
            };
            let shared = shared.clone();
            tokio::spawn(async move {
                reply["state"] = json!(ending::settled(&shared, &pin).await);
                shared.event(reply);
            });
            return;
        }
        "peer.replace" => replace(shared, &id, &map),
        "peer.set_ways" => set_ways(shared, &id, &map),
        "peer.route.add" => {
            let shared = shared.clone();
            tokio::spawn(async move {
                let done = add_route(&shared, &id, &map).await;
                shared.event(done.unwrap_or_else(|e| e));
            });
            return;
        }
        "peer.route.remove" => remove_route(shared, &id, &map),
        "peer.route.use_offered" => use_offered(shared, &id, &map),
        "peer.routes.device" => device_routes(shared, &id, &map),
        "plus.device.remove" => {
            let shared = shared.clone();
            tokio::spawn(async move {
                let done = remove_device(&shared, &id, &map).await;
                shared.event(done.unwrap_or_else(|e| e));
            });
            return;
        }
        "peer.route.choose" => {
            tokio::spawn(path_choice::choose_op(shared.clone(), id, map));
            return;
        }
        other => Err(error(&id, "unknown_op", format!("unknown op {other:?}"))),
    };
    shared.event(done.unwrap_or_else(|e| e));
}

// ---------------------------------------------------------------------------
// Reading requests

/// Refuse a field `op` does not take.
pub(super) fn only_fields(
    id: &Value,
    op: &str,
    map: &Map<String, Value>,
    fields: &[&str],
) -> Result<(), Value> {
    match map
        .keys()
        .find(|k| !matches!(k.as_str(), "id" | "op") && !fields.contains(&k.as_str()))
    {
        Some(field) => Err(error(
            id,
            "bad_request",
            format!("{op} has no field {field:?}"),
        )),
        None => Ok(()),
    }
}

fn pin_field(
    id: &Value,
    op: &str,
    map: &Map<String, Value>,
    field: &str,
) -> Result<IdentityPublicKey, Value> {
    map.get(field)
        .and_then(Value::as_str)
        .and_then(|text| identity_from_hex(text).ok())
        .ok_or_else(|| error(id, "bad_request", format!("{op} needs {field} (hex)")))
}

/// The device a request names.
pub(super) fn read_pin(
    id: &Value,
    op: &str,
    map: &Map<String, Value>,
) -> Result<IdentityPublicKey, Value> {
    pin_field(id, op, map, "identity")
}

fn text_field<'a>(
    id: &Value,
    op: &str,
    map: &'a Map<String, Value>,
    field: &str,
) -> Result<&'a str, Value> {
    map.get(field)
        .and_then(Value::as_str)
        .filter(|t| !t.is_empty())
        .ok_or_else(|| error(id, "bad_request", format!("{op} needs {field}")))
}

pub(super) fn flag(
    id: &Value,
    op: &str,
    map: &Map<String, Value>,
    field: &str,
) -> Result<bool, Value> {
    match map.get(field) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(on)) => Ok(*on),
        Some(_) => Err(error(
            id,
            "bad_request",
            format!("{op}: {field} is true or false"),
        )),
    }
}

/// The reply to a change of the records that failed.
pub(super) fn state_error(id: &Value, e: PeerStateError) -> Value {
    let mut reply = error(id, e.code(), e.to_string());
    match e {
        PeerStateError::WayNotAllowed { way } => {
            reply["error"] = json!("route_not_allowed");
            reply["reason"] = json!(format!("{} is turned off for this device", way.name()));
            reply["way"] = json!(way.name());
        }
        PeerStateError::Store(_) | PeerStateError::Unsettled(_) => {
            applog::line(format!("a change of the device records failed: {e}"));
            reply["error"] = json!("store_failed");
        }
        _ => {}
    }
    reply
}

/// [`state_error`] for a change that takes something away from `pin`: one
/// whose save failed late is in the records already, so a dial out now must
/// not go on with what it read before. One that failed before that changed
/// nothing, and the dial goes on.
fn taken_error(shared: &Shared, pin: &IdentityPublicKey, id: &Value, e: PeerStateError) -> Value {
    let changed = matches!(e, PeerStateError::Unsettled(_))
        // Must-fail control (tests only): any failed save ends the dial.
        || cfg!(mousse_control = "failed-save-ends-dial");
    if changed {
        shared.forget_routes(pin);
    }
    state_error(id, e)
}

/// After a request to narrow what `pin` may do: whatever `saved` answers,
/// what the record says now holds from here on in both directions. A save
/// that failed late is in the file, so the device list shows it and the
/// host follows it already ([`crate::peers::Peers::change`]); `follow` has
/// this computer's own side follow as well. One that failed before that
/// changed nothing. `Ok` is the record as it reads now.
fn narrowed<R>(
    shared: &Shared,
    pin: &IdentityPublicKey,
    id: &Value,
    saved: Result<R, PeerStateError>,
    follow: impl FnOnce(&PeerStateRecord),
) -> Result<PeerStateRecord, Value> {
    let late = matches!(saved, Err(PeerStateError::Unsettled(_)));
    // Must-fail control (tests only): a failed save is only reported.
    if saved.is_ok() || (late && !cfg!(mousse_control = "failed-save-not-followed")) {
        // Written first, so no dial that starts now takes what is gone; one
        // that started before ends unpublished, or is closed by `follow`.
        // Must-fail control (tests only): neither.
        if !cfg!(mousse_control = "ways-leave-dials") {
            paths::routes_changed(shared, pin);
        }
        if let Some(record) = shared.record(pin) {
            follow(&record);
            saved.map_err(|e| state_error(id, e))?;
            return Ok(record);
        }
    }
    match saved {
        Ok(_) => Err(error(
            id,
            "store_failed",
            "the device record cannot be read",
        )),
        Err(e) => Err(taken_error(shared, pin, id, e)),
    }
}

pub(super) fn no_peer(id: &Value) -> Value {
    error(id, "no_peer", "not paired with that identity")
}

// ---------------------------------------------------------------------------
// peers.list

fn list(shared: &Arc<Shared>, id: &Value) -> Result<Value, Value> {
    let records = shared.peers().settle().map_err(|e| state_error(id, e))?;
    let peers: Vec<Value> = records
        .iter()
        .filter(|r| r.is_listed())
        .filter_map(|r| Some(peer_json(shared, r, &r.pin().ok()?)))
        .collect();
    let ended = ending::waiting(&records);
    Ok(json!({"re": id, "peers": peers, "ended": ended}))
}

fn peer_json(shared: &Shared, record: &PeerStateRecord, pin: &IdentityPublicKey) -> Value {
    let mut sources = Vec::new();
    if record.paired || record.grant.is_some() {
        sources.push("local");
    }
    if record.account {
        sources.push("account");
    }
    let dials = paths::dialable(shared, record, pin);
    json!({
        "identity": record.identity,
        "name": record.shown_name(),
        "sources": sources,
        "paired": record.paired,
        "paired_at": record.paired_at,
        "grant": record.grant,
        "role": dials.then(|| paths::role_of(record)),
        "ways": record.ways.names(),
        "blocked": record.blocked,
        "dial_state": dials.then(|| dial_state(shared, record, pin)),
        "active": active_json(&lock(&shared.core), pin),
        "preferred": record.preferred,
        "last_route": record.last_route,
        "routes": routes_json(shared, record, pin),
        "peer_gen": record.peer_gen,
        "route_gen": record.route_gen,
        "policy_gen": record.policy_gen,
        "relay": relay::peer_json(shared, pin),
        "version_refusal": shared
            .refusals
            .get(&record.identity)
            .map_or(Value::Null, |r| r.json()),
    })
}

/// How this computer's own connection to the device stands. A refusal by
/// the device, and another device answering at its routes, are said until
/// they are over, whatever failed since.
pub(super) fn dial_state(
    shared: &Shared,
    record: &PeerStateRecord,
    pin: &IdentityPublicKey,
) -> Value {
    if record.ways.is_empty() {
        return json!({"state": "parked", "why": "ways_off", "reason": "every way is off for this device"});
    }
    if let Some(conn) = paths::current_outbound(shared, pin) {
        return json!({"state": "connected", "conn": conn});
    }
    let (state, last) = shared.keep.state_of(pin);
    // Only the LAN is looked over now and then: nothing is dialled.
    let others = failures::only_others_answer(shared, record, pin);
    let left_alone = others && !failures::mismatch_due(shared, record, pin);
    let mut out = match state {
        _ if left_alone => json!({"state": "parked"}),
        Some(DialState::Dialling { .. }) => json!({"state": "dialing"}),
        Some(DialState::Parked) => json!({"state": "parked"}),
        Some(DialState::Waiting { due, .. }) => {
            let left = due.saturating_duration_since(tokio::time::Instant::now());
            json!({
                "state": "waiting",
                "retry_ms": u64::try_from(left.as_millis()).unwrap_or(u64::MAX),
            })
        }
        None => json!({"state": "waiting", "retry_ms": 0}),
    };
    if let Some(refused) = &record.refused {
        out["why"] = json!(refused.code);
        out["reason"] = json!(refused.reason);
        out["since"] = json!(refused.at);
    } else if others {
        let failure = failures::others_answer(record);
        out["why"] = json!(failure.0);
        out["reason"] = json!(failure.1);
    } else if let Some(failure) = last {
        failure.describe(&mut out);
    }
    out
}

// ---------------------------------------------------------------------------
// The connections in use

/// The connection in use with the device in each direction: `out`, the one
/// this computer's calls go over, and `in`, the newest the device opened.
fn active_json(core: &super::Core, pin: &IdentityPublicKey) -> Value {
    let live = |entry: &super::ConnEntry| {
        entry.identity == *pin
            && !entry.conn.is_closing()
            && (!entry.inbound || entry.conn.status().is_live())
    };
    let selected = core
        .selected
        .get(pin)
        .copied()
        .filter(|no| core.conns.get(no).is_some_and(live));
    let newest = |inbound: bool| {
        core.conns
            .iter()
            .filter(|(_, e)| live(e) && e.inbound == inbound && !e.reopen)
            .map(|(no, _)| *no)
            .max()
    };
    let shown = |no: u64| {
        let entry = &core.conns[&no];
        let mut out = json!({
            "conn": no,
            "way": entry_way(entry).map(Way::name),
            "address": entry.address,
            "ms": entry.ms,
        });
        if let Some(kind) = &entry.relay_kind {
            out["relay_kind"] = json!(kind);
        }
        out
    };
    let mut active = json!({});
    if let Some(no) = selected.or_else(|| newest(false)) {
        active["out"] = shown(no);
        active["out"]["selected"] = json!(selected.is_some());
        // The device opened it: this computer's calls go back over it.
        active["out"]["reversed"] = json!(core.conns[&no].inbound);
    }
    if let Some(no) = newest(true) {
        active["in"] = shown(no);
    }
    active
}

fn entry_way(entry: &super::ConnEntry) -> Option<Way> {
    select::way_of(entry.quic, entry.via.is_some(), entry.class.as_deref())
}

/// `peer.active.select`. A path the caller holds as the device's candidate
/// (announced by `path.reopen`, or a dial while a path was up) becomes
/// current, and the old one closes. Decided and noted under the peers lock
/// and the core lock, so no removal or ways edit falls in between.
fn select_active(
    shared: &Arc<Shared>,
    id: &Value,
    map: &Map<String, Value>,
) -> Result<Value, Value> {
    let op = "peer.active.select";
    only_fields(id, op, map, &["identity", "conn"])?;
    let pin = read_pin(id, op, map)?;
    let no = map
        .get("conn")
        .and_then(Value::as_u64)
        .ok_or_else(|| error(id, "bad_request", format!("{op} needs conn (a number)")))?;
    let held = shared
        .peers()
        .store()
        .lock()
        .map_err(|e| state_error(id, e))?;
    let identity = hex(pin.as_bytes());
    let record = held
        .get(&identity)
        .map_err(|e| state_error(id, e))?
        .filter(PeerStateRecord::is_listed)
        .ok_or_else(|| no_peer(id))?;
    let mut core = lock(&shared.core);
    let gen = core.peer_gen.get(&pin).copied().unwrap_or(0);
    let entry = core
        .conns
        .get_mut(&no)
        .filter(|e| e.identity == pin)
        .ok_or_else(|| error(id, "no_conn", "no such connection with this device"))?;
    if entry.conn.is_closing()
        || (!entry.inbound && entry.gen != gen)
        || (entry.inbound && !entry.conn.status().is_live())
    {
        return Err(error(id, "no_conn", format!("connection {no} is closing")));
    }
    if let Some(way) = entry_way(entry).filter(|way| !record.ways.contains(*way)) {
        return Err(state_error(id, PeerStateError::WayNotAllowed { way }));
    }
    if entry.reopen {
        shared
            .caller
            .reopened(&entry.conn)
            .map_err(|e| error(id, "not_renewed", e.to_string()))?;
        entry.reopen = false;
        shared.select.wake.notify_waiters();
    }
    let reached = entry.address.clone().filter(|_| !entry.inbound);
    core.selected.insert(pin, no);
    let active = active_json(&core, &pin);
    drop(core);
    // The route it is on is tried first next time.
    if let Some(at) = reached.filter(|at| record.is_active(at)) {
        let noted = held.edit(&identity, |record| {
            record.last_route = Some(at);
            Ok(())
        });
        if let Err(e) = noted {
            applog::line(format!("remembering a working route failed: {e}"));
        }
    }
    drop(held);
    paths::device_changed(shared, &pin);
    Ok(json!({"re": id, "active": active}))
}

fn route_row(destination: &str, entry: &RouteEntry) -> Value {
    let mut row = json!({
        "destination": destination,
        "way": entry.way.name(),
        "source": entry.source,
        "status": entry.status,
        "ms": entry.ms,
        "last_error": entry.last_error,
        "last_good_at": entry.last_good_at,
    });
    if let Some(ssh) = &entry.ssh {
        row["ssh"] = json!(ssh);
    }
    row
}

/// The device's routes: the record's, then the relays it names and direct
/// QUIC, which have an entry of their own only once the owner chose or
/// removed them. A Mousse relay shows once, by its key.
fn routes_json(shared: &Shared, record: &PeerStateRecord, pin: &IdentityPublicKey) -> Vec<Value> {
    let named = relay::relays_of(shared, record, pin);
    let mut rows = Vec::new();
    for (destination, entry) in &record.routes {
        let relay = named.iter().find(|n| n.shown == *destination);
        if entry.way == Way::Relay {
            // An endpoint of a Mousse relay never leaves the helper, and a
            // relay the device names no more is no route of it.
            if relay::is_fleet_endpoint(shared, destination)
                || (relay.is_none() && entry.status == RouteStatus::Active)
            {
                continue;
            }
        }
        let mut row = route_row(destination, entry);
        if let Some(relay) = relay {
            row["relay_kind"] = json!(relay.kind.as_str());
        }
        rows.push(row);
    }
    let given = |destination: &str, way: Way, source: &str| {
        let note = shared.failures.named(pin, destination);
        json!({
            "destination": destination,
            "way": way.name(),
            "source": source,
            "status": RouteStatus::Active,
            "ms": note.ms,
            "last_error": note.last_error,
            "last_good_at": note.last_good_at,
        })
    };
    for relay in &named {
        if !record.routes.contains_key(&relay.shown) {
            let source = if relay.from_ticket {
                "ticket"
            } else {
                "device"
            };
            let mut row = given(&relay.shown, Way::Relay, source);
            row["relay_kind"] = json!(relay.kind.as_str());
            rows.push(row);
        }
    }
    if !named.is_empty() && !record.routes.contains_key(QUIC_ROUTE) {
        rows.push(given(QUIC_ROUTE, Way::Quic, "device"));
    }
    rows
}

// ---------------------------------------------------------------------------
// Adding a device

/// The name, role and routes `peer.add` gives.
fn added_device(
    shared: &Shared,
    id: &Value,
    map: &Map<String, Value>,
) -> Result<(IdentityPublicKey, PairedPeer), Value> {
    let op = "peer.add";
    only_fields(
        id,
        op,
        map,
        &[
            "identity", "name", "role", "routes", "offered", "ssh", "receipt",
        ],
    )?;
    let pin = read_pin(id, op, map)?;
    let name = text_field(id, op, map, "name")?;
    let receipt = match map.get("receipt") {
        None | Some(Value::Null) => None,
        Some(v) => match super::pairing::parse_invitation(v.as_str()) {
            Some(r) => Some(hex(&r.0)),
            None => return Err(error(id, "bad_request", "receipt is 16 bytes in hex")),
        },
    };
    let policy = shared.caller.addr_policy();
    // The routes a host sends when it pairs back: private ranges only;
    // the others it offered are suggestions, never dialled (§1.3).
    let bad_route = |e: String| error(id, "bad_route", e);
    let used = paths::parse_routes(policy, map.get("routes")).map_err(bad_route)?;
    let offered = paths::parse_offered(policy, map.get("offered")).map_err(bad_route)?;
    let mut routes: Vec<PairedRoute> = Vec::new();
    for (texts, active) in [(used, true), (offered, false)] {
        for text in texts {
            if routes.iter().any(|r| r.destination == text) {
                continue;
            }
            let Ok(route) = LocalRoute::parse(&text) else {
                continue;
            };
            routes.push(PairedRoute {
                way: crate::peer::route_way(policy, &route),
                destination: text,
                active,
                ssh: None,
            });
        }
    }
    let peer = PairedPeer {
        identity: hex(pin.as_bytes()),
        name: name.to_owned(),
        role: map
            .get("role")
            .and_then(Value::as_str)
            .unwrap_or("owner")
            .to_owned(),
        // Taken under the lock it is stored under.
        number: 0,
        invitation: receipt,
        at: crate::peer::now_secs(),
        source: RouteSource::PairbackOffered,
        routes,
        reached: None,
    };
    Ok((pin, peer))
}

/// Store what `peer.add` gave: a new pairing, or the newer name, role and
/// routes of one that stands. Returns whether it stood already.
fn store_device(shared: &Shared, mut peer: PairedPeer) -> Result<bool, PeerStateError> {
    shared.peers().locked(|held| {
        // Its grant here, made just before, is on the same record, and a
        // block that a new pairing lifted is gone from it.
        shared.peers().settle_first(held)?;
        let before = held.get(&peer.identity)?;
        let already = before.is_some_and(|r| r.paired && r.is_listed());
        if already && peer.reached.is_none() {
            held.name_routes(&peer.identity, peer.source, &peer.routes)?;
            held.edit(&peer.identity, |record| {
                record.name = Some(peer.name.clone());
                record.role = Some(peer.role.clone());
                if let Some(receipt) = &peer.invitation {
                    record.note_receipt(receipt);
                }
                Ok(())
            })?;
        } else {
            peer.number = crate::peer::next_number(&shared.info.state_dir, held, &peer.identity)?;
            held.apply_pairing(&peer)?;
        }
        shared.peers().settle_held(held)?;
        Ok(already)
    })
}

fn add_device(shared: &Arc<Shared>, id: &Value, map: &Map<String, Value>) -> Result<Value, Value> {
    let (pin, peer) = added_device(shared, id, map)?;
    let already = store_device(shared, peer).map_err(|e| state_error(id, e))?;
    device_added(shared, &pin);
    Ok(json!({"re": id, "already": already}))
}

fn device_added(shared: &Shared, pin: &IdentityPublicKey) {
    crate::peer::crash_point("peer-added");
    paths::routes_changed(shared, pin);
    // An end that was still to be told went with the new pairing.
    drop_left_ssh(shared);
    shared.keep.kick(Kick::Reset(Some(*pin)));
}

/// `peer.add` with `ssh`: the route is set up and tried first. The pairing
/// and its route land in one write, so an SSH add that stops part way
/// leaves no device here.
async fn add_device_over_ssh(
    shared: &Arc<Shared>,
    id: &Value,
    map: &Map<String, Value>,
) -> Result<Value, Value> {
    let (pin, mut peer) = added_device(shared, id, map)?;
    let Some(Value::Object(fields)) = map.get("ssh") else {
        return Err(error(
            id,
            "bad_request",
            "ssh is {route_id, selector, shell?}",
        ));
    };
    if shared.removal.is_paused() {
        return Err(error(id, "paused", "networking is paused"));
    }
    let binding = shared
        .ssh
        .binding(fields)
        .map_err(|e| error(id, e.error, e.reason))?;
    let destination = crate::ssh::address(&binding.route_id);
    let _pairing = ending::before_pairing(shared, &pin).await;
    let gen = shared.peer_gen(&pin);
    let bound = Bound::to(shared, &binding).map_err(|e| error(id, e.error, e.reason))?;
    let route =
        LocalRoute::parse(&destination).map_err(|e| error(id, "bad_route", e.to_string()))?;
    let tried = match probe(shared, pin, route, WaySet::only(Way::Ssh)).await {
        Ok(tried) => tried,
        Err(e) => return Err(probe_error(id, &e)),
    };
    let (way, ms) = (tried.way, tried.ms);
    crate::peer::crash_point("ssh-probed");
    if shared.peer_gen(&pin) != gen {
        return Err(error(id, "stale_route", "the device was removed meanwhile"));
    }
    peer.reached = Some(PairedRoute {
        destination,
        way,
        active: true,
        ssh: Some(binding),
    });
    peer.source = RouteSource::Owner;
    let already = store_device(shared, peer).map_err(|e| state_error(id, e))?;
    bound.keep();
    device_added(shared, &pin);
    tried.keep(shared);
    Ok(json!({"re": id, "already": already, "ms": ms}))
}

// ---------------------------------------------------------------------------
// Routes

/// An SSH route pointed at a remote profile for a try: put back as it was
/// unless the try was stored.
struct Bound<'a> {
    shared: &'a Shared,
    route_id: String,
    before: Option<SshRouteBinding>,
    /// Only an ended pairing needed it before.
    left: bool,
    kept: bool,
}

impl<'a> Bound<'a> {
    fn to(shared: &'a Shared, binding: &SshRouteBinding) -> Result<Self, crate::ssh::Fail> {
        let left = shared.ssh.left().contains(&binding.route_id);
        let before = shared.ssh.rebind(&binding.route_id, Some(binding))?;
        Ok(Self {
            shared,
            route_id: binding.route_id.clone(),
            before,
            left,
            kept: false,
        })
    }

    fn keep(mut self) {
        self.kept = true;
    }
}

impl Drop for Bound<'_> {
    fn drop(&mut self) {
        if !self.kept {
            let undone = self
                .shared
                .ssh
                .rebind(&self.route_id, self.before.as_ref())
                .and_then(|_| match self.left {
                    true => release_ssh(self.shared, &self.route_id),
                    false => Ok(()),
                });
            if let Err(e) = undone {
                applog::line(format!("undoing an ssh route failed: {}", e.reason));
            }
        }
    }
}

/// A route that answered when it was tried, before it is stored.
struct Tried {
    pin: IdentityPublicKey,
    way: Way,
    ms: u64,
    /// With no other connection to the device, the one the try made, for
    /// [`Tried::keep`]. It closes when this is dropped.
    open: Option<Open>,
}

struct Open {
    conn: Connection,
    reached: mousse_net_io::Reached,
    net: u64,
    /// No other dial to the device while this one may become its path.
    _turn: Turn,
}

/// The turn to dial a device: the keeper's and the renewals'.
type Turn = (
    tokio::sync::OwnedMutexGuard<()>,
    tokio::sync::OwnedMutexGuard<()>,
);

impl Tried {
    /// The route is stored: go on with the connection the try made, rather
    /// than dial once more. An `ssh` host takes only a few connections in
    /// a while, and a first one was just measured.
    fn keep(mut self, shared: &Arc<Shared>) {
        let Some(open) = self.open.take() else {
            return;
        };
        let pin = self.pin;
        // Read first: whatever changes the device after this refuses it.
        let fence = (
            shared.peer_gen(&pin),
            super::RouteFence::Search(shared.caller.route_generation(&pin)),
            open.net,
        );
        let destination = open.reached.route.uri();
        let record = shared
            .record(&pin)
            .filter(|r| r.can_dial() && r.is_active(&destination) && r.ways.contains(self.way));
        let Some(record) = record else {
            open.conn.close(ErrorCode::Cancelled);
            return;
        };
        let via = paths::Via::Local(open.reached);
        if let Some(no) = paths::publish_reached(shared, &record, None, fence, open.conn, via) {
            select::start(shared, pin, no, fence.0);
        }
    }
}

impl Drop for Tried {
    fn drop(&mut self) {
        if let Some(open) = &self.open {
            open.conn.close(ErrorCode::Cancelled);
        }
    }
}

/// The turn to dial `pin`, when nothing is connected to it from here and
/// nothing is dialling it.
fn dial_turn(shared: &Shared, pin: &IdentityPublicKey) -> Option<Turn> {
    let dial = shared.keep.lock_for(*pin).try_lock_owned().ok()?;
    let path = shared.caller.try_path_turn(pin)?;
    paths::current_outbound(shared, pin)
        .is_none()
        .then_some((dial, path))
}

/// Reach `pin` on `route` alone and measure it. Nothing live is touched;
/// see [`Tried`] for what becomes of the connection.
async fn probe(
    shared: &Shared,
    pin: IdentityPublicKey,
    route: LocalRoute,
    ways: WaySet,
) -> Result<Tried, NetError> {
    let io = crate::limits::get().net.io();
    let mut within = path_choice::TRY_LIMIT;
    if route.kind() == mousse_net_io::pipe::RouteKind::Ssh {
        within += crate::limits::ms(io.ssh_dial_timeout_ms());
    }
    let ping = crate::limits::ms(io.wake_ping_ms());
    let turn = dial_turn(shared, &pin);
    let net = shared.net_gen();
    let isolated = turn.is_none().then(|| shared.caller.isolated());
    let caller = isolated.as_ref().unwrap_or(&shared.caller);
    let mut search = Search::of(vec![route]);
    search.ways = Some(ways);
    let attempt = async {
        let (conn, reached) = caller.search(search, pin).await?;
        let rtt: Option<Duration> = if select::proven(&conn).await {
            mousse_net_io::upgrade::round_trip(&conn, ping).await
        } else {
            None
        };
        let Some(rtt) = rtt else {
            conn.close(ErrorCode::Cancelled);
            return Err(NetError::Timeout("route measurement"));
        };
        if turn.is_none() {
            conn.close(ErrorCode::Cancelled);
        }
        Ok(Tried {
            pin,
            way: reached.class.way(),
            ms: u64::try_from(rtt.as_millis()).unwrap_or(u64::MAX),
            open: turn.map(|turn| Open {
                conn,
                reached,
                net,
                _turn: turn,
            }),
        })
    };
    tokio::time::timeout(within, attempt)
        .await
        .unwrap_or(Err(NetError::Timeout("route try")))
}

/// Whether a failed try says nothing about the route itself: the device may
/// just be off or away now.
fn may_pass(e: &NetError) -> bool {
    matches!(
        crate::peer::reason_of(e).as_str(),
        "unreachable"
            | "timeout"
            | "unresponsive"
            | "connection_dropped"
            | "tls"
            | "shutting_down"
            | "remote_not_running"
            | "remote_no_endpoint"
    )
}

/// The reply to a try that failed; nothing was stored.
fn probe_error(id: &Value, e: &NetError) -> Value {
    let mut reply = error(id, &crate::peer::reason_of(e), crate::peer::describe(e));
    if may_pass(e) {
        reply["can_save_offline"] = json!(true);
    }
    reply
}

/// What a `peer.route.add` names.
enum Target {
    Route(LocalRoute),
    Ssh(SshRouteBinding),
    Quic,
    /// A relay the device names, removed before.
    Relay {
        shown: String,
        endpoints: Vec<String>,
    },
}

impl Target {
    fn read(
        shared: &Shared,
        id: &Value,
        value: Option<&Value>,
        record: &PeerStateRecord,
        pin: &IdentityPublicKey,
    ) -> Result<Self, Value> {
        let bad = |why: String| error(id, "bad_route", why);
        match value {
            Some(Value::Object(fields)) => shared
                .ssh
                .binding(fields)
                .map(Self::Ssh)
                .map_err(|e| error(id, e.error, e.reason)),
            Some(Value::String(text)) if text == "quic" || text == QUIC_ROUTE => Ok(Self::Quic),
            Some(Value::String(text)) if relay::is_relay_destination(text) => {
                let relays = relay::relays_of(shared, record, pin);
                match relays.into_iter().find(|n| n.shown == *text) {
                    Some(relay) => Ok(Self::Relay {
                        shown: relay.shown,
                        endpoints: relay.destinations,
                    }),
                    None => Err(bad("this device does not use that relay".into())),
                }
            }
            Some(Value::String(text)) => {
                let route = LocalRoute::parse(text).map_err(|e| bad(e.to_string()))?;
                if route.kind() == mousse_net_io::pipe::RouteKind::Ssh {
                    return Err(bad(
                        "an SSH route is added with its route_id, selector and shell".into(),
                    ));
                }
                if shared.caller.addr_policy().names_forbidden(&route) {
                    return Err(error(
                        id,
                        "forbidden_address",
                        format!("{} is an address that is never dialled", route.uri()),
                    ));
                }
                Ok(Self::Route(route))
            }
            _ => Err(error(id, "bad_request", "peer.route.add needs target")),
        }
    }

    fn destination(&self) -> String {
        match self {
            Self::Route(route) => route.uri(),
            Self::Ssh(binding) => crate::ssh::address(&binding.route_id),
            Self::Quic => QUIC_ROUTE.into(),
            Self::Relay { shown, .. } => shown.clone(),
        }
    }

    /// The way it takes, when that is known before it is dialled.
    fn way(&self, shared: &Shared) -> Option<Way> {
        match self {
            Self::Route(route) => mousse_net_io::route_way(shared.caller.addr_policy(), route),
            Self::Ssh(_) => Some(Way::Ssh),
            Self::Quic => Some(Way::Quic),
            Self::Relay { .. } => Some(Way::Relay),
        }
    }
}

async fn add_route(
    shared: &Arc<Shared>,
    id: &Value,
    map: &Map<String, Value>,
) -> Result<Value, Value> {
    let op = "peer.route.add";
    only_fields(
        id,
        op,
        map,
        &[
            "identity",
            "target",
            "op_id",
            "peer_gen",
            "route_gen",
            "allow_offline",
        ],
    )?;
    let pin = read_pin(id, op, map)?;
    let op_id = text_field(id, op, map, "op_id")?;
    if op_id.trim().is_empty() || op_id.len() > OP_ID_MAX {
        return Err(error(id, "bad_request", "op_id is 1 to 128 characters"));
    }
    let gen = |field: &str| {
        map.get(field)
            .and_then(Value::as_u64)
            .ok_or_else(|| error(id, "bad_request", format!("{op} needs {field} (a number)")))
    };
    let (peer_gen, route_gen) = (gen("peer_gen")?, gen("route_gen")?);
    let offline = flag(id, op, map, "allow_offline")?;
    // A device that was only let in so far too: the route is how this
    // computer starts to dial it.
    let record = shared
        .record(&pin)
        .filter(|r| r.is_listed() && !r.blocked)
        .ok_or_else(|| no_peer(id))?;
    // Done before: the first outcome, without another try.
    if let Some(done) = record.applied_ops.iter().find(|o| o.op_id == op_id) {
        return Ok(added_json(
            id,
            &record,
            &done.destination,
            done.outcome == RouteOpOutcome::AlreadyActive,
        ));
    }
    let target = Target::read(shared, id, map.get("target"), &record, &pin)?;
    let destination = target.destination();
    let stale = |why: &str| error(id, "stale_route", why);
    if record
        .routes
        .get(&destination)
        .is_some_and(|r| r.refused_op_ids.contains(op_id))
    {
        return Err(stale("the route was removed while it was being added"));
    }
    if record.peer_gen != peer_gen || record.route_gen != route_gen {
        return Err(stale("the device's routes changed meanwhile"));
    }
    let known = target.way(shared);
    if let Some(way) = known.filter(|way| !record.ways.contains(*way)) {
        return Err(state_error(id, PeerStateError::WayNotAllowed { way }));
    }
    if matches!(target, Target::Quic) && relay::candidates(shared, &pin).is_empty() {
        return Err(error(
            id,
            "needs_relay",
            "direct QUIC needs a relay both computers can use first",
        ));
    }
    let Some(_adding) = shared.devices.begin(pin, op_id, &destination) else {
        return Err(error(id, "busy", "this add is under way already"));
    };
    let bound = match &target {
        Target::Ssh(binding) => {
            Some(Bound::to(shared, binding).map_err(|e| error(id, e.error, e.reason))?)
        }
        _ => None,
    };
    let route = match &target {
        Target::Route(route) => Some(route.clone()),
        Target::Ssh(_) => Some(
            LocalRoute::parse(&destination).map_err(|e| error(id, "bad_route", e.to_string()))?,
        ),
        Target::Quic | Target::Relay { .. } => None,
    };
    let mut way = known.unwrap_or(Way::Public);
    let (mut ms, mut last_error) = (None, None);
    let mut tried = None;
    if let Some(route) = route {
        if shared.removal.is_paused() {
            return Err(error(id, "paused", "networking is paused"));
        }
        match probe(shared, pin, route, record.ways).await {
            Ok(found) => {
                (way, ms) = (found.way, Some(found.ms));
                tried = Some(found);
            }
            Err(e) if offline && may_pass(&e) => {
                last_error = Some(path_choice::route_error(&e, crate::peer::now_secs()));
            }
            Err(e) => return Err(probe_error(id, &e)),
        }
        crate::peer::crash_point("route-probed");
    }
    // One write, refused if the device, its routes or its ways changed
    // during the try.
    let added = shared
        .peers()
        .change(|store| {
            store.add_route(AddRouteRequest {
                identity: record.identity.clone(),
                destination: destination.clone(),
                way,
                source: RouteSource::Owner,
                op_id: op_id.to_owned(),
                expected_peer_gen: peer_gen,
                expected_route_gen: route_gen,
                expected_policy_gen: Some(record.policy_gen),
                ssh: match &target {
                    Target::Ssh(binding) => Some(binding.clone()),
                    _ => None,
                },
                last_error,
                ms,
                now: crate::peer::now_secs(),
            })
        })
        .map_err(|e| state_error(id, e))?;
    if let Some(bound) = bound {
        bound.keep();
    }
    crate::peer::crash_point("route-added");
    if let Target::Relay { shown, endpoints } = &target {
        lift_endpoints(shared, &record.identity, shown, endpoints);
    }
    paths::routes_changed(shared, &pin);
    shared.keep.kick(Kick::Reset(Some(pin)));
    if let Some(tried) = tried.filter(|t| t.open.is_some()) {
        tried.keep(shared);
    } else if let Some(from) = paths::current_outbound(shared, &pin) {
        select::start(shared, pin, from, shared.peer_gen(&pin));
    }
    let record = shared.record(&pin).unwrap_or(record);
    Ok(added_json(
        id,
        &record,
        &destination,
        added.outcome == RouteOpOutcome::AlreadyActive,
    ))
}

fn added_json(id: &Value, record: &PeerStateRecord, destination: &str, already: bool) -> Value {
    let entry = record.routes.get(destination);
    json!({
        "re": id,
        "destination": destination,
        "way": entry.map(|r| r.way.name()),
        "ms": entry.and_then(|r| r.ms),
        "already": already,
        "peer_gen": record.peer_gen,
        "route_gen": record.route_gen,
        "policy_gen": record.policy_gen,
    })
}

/// The Mousse relay `shown` is in use again: so are the endpoints it was
/// removed with.
fn lift_endpoints(shared: &Shared, identity: &str, shown: &str, endpoints: &[String]) {
    let lifted = shared.peers().locked(|held| {
        held.edit(identity, |record| {
            record.routes.retain(|destination, r| {
                r.status != RouteStatus::Removed
                    || destination == shown
                    || !endpoints.contains(destination)
            });
            Ok(())
        })
    });
    if let Err(e) = lifted {
        applog::line(format!("using a relay again failed: {e}"));
    }
}

/// What `peer.route.remove` removes: the destination, and for a Mousse
/// relay its endpoints as well, so it stays gone also while this computer
/// does not know the relay's list.
fn removed_routes(
    shared: &Shared,
    record: &PeerStateRecord,
    text: &str,
) -> Result<Vec<(String, Way)>, String> {
    if text == "quic" || text == QUIC_ROUTE {
        return Ok(vec![(QUIC_ROUTE.into(), Way::Quic)]);
    }
    if relay::is_relay_destination(text) {
        // A Mousse relay is listed under its key: one of its endpoints
        // names the whole of it.
        let text = &relay::listed_name(shared, text);
        let mut out = vec![(text.clone(), Way::Relay)];
        for endpoint in relay::destinations(shared, text).unwrap_or_default() {
            if !out.iter().any(|(d, _)| *d == endpoint) {
                out.push((endpoint, Way::Relay));
            }
        }
        return Ok(out);
    }
    let route = LocalRoute::parse(text).map_err(|e| e.to_string())?;
    let destination = route.uri();
    let way = record.routes.get(&destination).map_or_else(
        || crate::peer::route_way(shared.caller.addr_policy(), &route),
        |r| r.way,
    );
    Ok(vec![(destination, way)])
}

fn remove_route(
    shared: &Arc<Shared>,
    id: &Value,
    map: &Map<String, Value>,
) -> Result<Value, Value> {
    let op = "peer.route.remove";
    only_fields(id, op, map, &["identity", "destination"])?;
    let pin = read_pin(id, op, map)?;
    let text = text_field(id, op, map, "destination")?;
    let record = shared
        .record(&pin)
        .filter(PeerStateRecord::is_listed)
        .ok_or_else(|| no_peer(id))?;
    let gone = removed_routes(shared, &record, text).map_err(|e| error(id, "bad_route", e))?;
    let refused = shared.devices.of(&pin, &gone);
    if refused.is_empty()
        && gone.iter().all(|(d, _)| {
            record
                .routes
                .get(d)
                .is_some_and(|r| r.status == RouteStatus::Removed)
        })
    {
        return Ok(json!({"re": id, "removed": false}));
    }
    // What the list shows can always go, stored or only named by the device.
    // Must-fail control (tests only): only what is stored.
    let listed = !cfg!(mousse_control = "listed-route-stays")
        && routes_json(shared, &record, &pin)
            .iter()
            .any(|row| gone.iter().any(|(d, _)| row["destination"] == d.as_str()));
    let saved = shared
        .peers()
        .locked(|held| held.remove_routes(&record.identity, &gone, &refused, listed));
    crate::peer::crash_point("route-removed");
    narrowed(shared, &pin, id, saved, |_| {
        left_routes(shared, pin, &record, &gone);
    })?;
    Ok(json!({"re": id, "removed": true}))
}

/// What follows the removal of `gone` from the device of `record` (as it
/// was before).
fn left_routes(
    shared: &Arc<Shared>,
    pin: IdentityPublicKey,
    record: &PeerStateRecord,
    gone: &[(String, Way)],
) {
    let gone: Vec<String> = gone.iter().map(|(d, _)| d.clone()).collect();
    paths::leave_routes(shared, pin, &gone);
    drop_ssh(shared, record, |d| gone.iter().any(|g| g == d));
}

/// Forget the `ssh` setup of the routes of `record` that `which` picks,
/// unless it is still in use ([`release_ssh`]).
fn drop_ssh(shared: &Shared, record: &PeerStateRecord, which: impl Fn(&str) -> bool) {
    let ids = record
        .routes
        .iter()
        .filter(|(d, r)| r.status != RouteStatus::Removed && which(d))
        .filter_map(|(_, r)| Some(&r.ssh.as_ref()?.route_id));
    for id in ids {
        if let Err(e) = release_ssh(shared, id) {
            applog::line(format!(
                "dropping an ssh route's files failed: {}",
                e.reason
            ));
        }
    }
}

/// Forget the setup of the `ssh` route `id`, unless a device has the route.
/// While a pairing that ended is still to be told over it, it only stops
/// being any device's, and goes with that ([`drop_left_ssh`]).
fn release_ssh(shared: &Shared, id: &str) -> Result<(), crate::ssh::Fail> {
    let records = shared.peers().store().load().map_err(ssh_store_failed)?;
    if records.iter().any(|r| uses_ssh(r, id)) {
        return Ok(());
    }
    let mut to_tell = records.iter().flat_map(tells_over_ssh);
    match to_tell.find(|b| b.route_id == id) {
        Some(binding) => shared.ssh.leave(binding),
        None => shared.ssh.forget(id),
    }
}

/// Forget the `ssh` setups that only an ended pairing still needed, once
/// none does: the device was told, or the two paired again.
pub(super) fn drop_left_ssh(shared: &Shared) {
    let left = shared.ssh.left();
    if left.is_empty() {
        return;
    }
    let Ok(records) = shared.peers().store().load() else {
        return;
    };
    for id in left {
        let needed =
            |r: &PeerStateRecord| uses_ssh(r, &id) || tells_over_ssh(r).any(|b| b.route_id == id);
        if records.iter().any(needed) {
            continue;
        }
        if let Err(e) = shared.ssh.forget_left(&id) {
            applog::line(format!(
                "dropping an ssh route's files failed: {}",
                e.reason
            ));
        }
    }
}

fn ssh_store_failed(e: PeerStateError) -> crate::ssh::Fail {
    crate::ssh::Fail {
        error: "store_failed",
        reason: e.to_string(),
    }
}

fn uses_ssh(record: &PeerStateRecord, route_id: &str) -> bool {
    record.routes.values().any(|r| {
        r.status != RouteStatus::Removed && r.ssh.as_ref().is_some_and(|s| s.route_id == route_id)
    })
}

/// The `ssh` routes that telling the device of `record` that its pairing
/// ended may take.
fn tells_over_ssh(record: &PeerStateRecord) -> impl Iterator<Item = &SshRouteBinding> {
    record
        .ended
        .iter()
        .filter(|e| (e.can_dial || e.membership.is_some()) && e.told_at.is_none())
        .filter(|e| e.ways.contains(Way::Ssh))
        // Must-fail control (tests only): its setup goes with the device.
        .filter(|_| !cfg!(mousse_control = "ended-ssh-dropped"))
        .flat_map(|e| e.routes.values())
        .filter_map(|r| r.ssh.as_ref())
}

/// `ssh.forget {route_id}`: no device has the route any more, and its setup
/// goes ([`release_ssh`]).
pub(super) fn forget_ssh(shared: &Arc<Shared>, id: &str) -> Result<(), crate::ssh::Fail> {
    let id = crate::ssh::route_id(id)?;
    forget_ssh_route(shared, &crate::ssh::address(&id)).map_err(ssh_store_failed)?;
    release_ssh(shared, &id)
}

/// The `ssh` route `uri` was forgotten: no device keeps it.
fn forget_ssh_route(shared: &Arc<Shared>, uri: &str) -> Result<(), PeerStateError> {
    let using: Vec<PeerStateRecord> = shared
        .peers()
        .listed()?
        .into_iter()
        .filter(|r| {
            r.routes
                .get(uri)
                .is_some_and(|e| e.status != RouteStatus::Removed)
        })
        .collect();
    let gone = [(uri.to_owned(), Way::Ssh)];
    for record in using {
        let pin = record.pin()?;
        let refused = shared.devices.of(&pin, &gone);
        let saved = shared
            .peers()
            .locked(|held| held.remove_routes(&record.identity, &gone, &refused, true));
        if matches!(saved, Ok(_) | Err(PeerStateError::Unsettled(_))) {
            paths::routes_changed(shared, &pin);
            left_routes(shared, pin, &record, &gone);
        }
        saved?;
    }
    Ok(())
}

/// The key of the host of the `ssh` route `route_id` was trusted: every
/// device that waited for that is dialled again.
pub(super) fn ssh_trusted(shared: &Arc<Shared>, route_id: &str) {
    let waited = shared
        .peers()
        .store()
        .lock()
        .and_then(|held| held.note_trusted(|other| shared.ssh.same_host(route_id, other)));
    let waited = match waited {
        Ok(waited) => waited,
        Err(e) => return applog::line(format!("noting a trusted ssh key failed: {e}")),
    };
    for pin in waited.iter().filter_map(|i| identity_from_hex(i).ok()) {
        paths::device_changed(shared, &pin);
        shared.keep.kick(Kick::Retry(pin));
    }
}

fn use_offered(shared: &Arc<Shared>, id: &Value, map: &Map<String, Value>) -> Result<Value, Value> {
    let op = "peer.route.use_offered";
    only_fields(id, op, map, &["identity", "destination"])?;
    let pin = read_pin(id, op, map)?;
    let destination = text_field(id, op, map, "destination")?;
    let record = shared
        .peers()
        .change(|store| store.use_offered(&hex(pin.as_bytes()), destination))
        .map_err(|e| state_error(id, e))?;
    paths::routes_changed(shared, &pin);
    shared.keep.kick(Kick::Reset(Some(pin)));
    if let Some(from) = paths::current_outbound(shared, &pin) {
        select::start(shared, pin, from, shared.peer_gen(&pin));
    }
    Ok(added_json(id, &record, destination, false))
}

/// `peer.routes.device`: the addresses the device says it has now.
fn device_routes(
    shared: &Arc<Shared>,
    id: &Value,
    map: &Map<String, Value>,
) -> Result<Value, Value> {
    let op = "peer.routes.device";
    only_fields(id, op, map, &["identity", "routes"])?;
    let pin = read_pin(id, op, map)?;
    if !matches!(map.get("routes"), Some(Value::Array(list)) if list.len() <= DEVICE_ROUTES_MAX) {
        return Err(error(
            id,
            "bad_request",
            format!("{op} needs routes (a list of at most {DEVICE_ROUTES_MAX} addresses)"),
        ));
    }
    let policy = shared.caller.addr_policy();
    let said: Vec<(String, Way)> = paths::parse_offered(policy, map.get("routes"))
        .map_err(|e| error(id, "bad_route", e))?
        .into_iter()
        .filter_map(|text| {
            let way = crate::peer::route_way(policy, &LocalRoute::parse(&text).ok()?);
            Some((text, way))
        })
        .collect();
    let (record, changed) = shared
        .peers()
        .locked(|held| held.set_device_routes(&hex(pin.as_bytes()), &said))
        .map_err(|e| state_error(id, e))?;
    if changed {
        crate::peer::crash_point("device-routes-saved");
        paths::routes_changed(shared, &pin);
        shared.keep.kick(Kick::Reset(Some(pin)));
        // What is up stays up, and moves if one of these is better.
        if let Some(from) = paths::current_outbound(shared, &pin) {
            select::start(shared, pin, from, shared.peer_gen(&pin));
        }
    }
    Ok(json!({"re": id, "changed": changed, "route_gen": record.route_gen}))
}

// ---------------------------------------------------------------------------
// Ways

/// `ways` as a list of names; an empty one is every way off.
pub(super) fn ways_field(id: &Value, op: &str, value: Option<&Value>) -> Result<WaySet, Value> {
    let bad = |why: String| error(id, "bad_request", why);
    let Some(Value::Array(list)) = value else {
        return Err(bad(format!("{op} needs ways (a list of way names)")));
    };
    if list.is_empty() {
        return Ok(WaySet::EMPTY);
    }
    let names = list
        .iter()
        .map(Value::as_str)
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| bad("ways is a list of way names".into()))?;
    WaySet::from_names(names).map_err(|e| bad(format!("ways: {e}")))
}

fn set_ways(shared: &Arc<Shared>, id: &Value, map: &Map<String, Value>) -> Result<Value, Value> {
    let op = "peer.set_ways";
    only_fields(id, op, map, &["identity", "ways", "policy_gen"])?;
    let pin = read_pin(id, op, map)?;
    let ways = ways_field(id, op, map.get("ways"))?;
    let expected = match map.get("policy_gen") {
        None | Some(Value::Null) => None,
        Some(gen) => Some(
            gen.as_u64()
                .ok_or_else(|| error(id, "bad_request", "policy_gen is a number"))?,
        ),
    };
    let before = shared
        .record(&pin)
        .filter(PeerStateRecord::is_listed)
        .ok_or_else(|| no_peer(id))?;
    let saved = shared
        .peers()
        .change(|store| store.set_ways(&before.identity, ways, expected));
    crate::peer::crash_point("ways-saved");
    // The host's copy follows with the write and ends what came in on a way
    // now off. What this computer opened ends here.
    let record = narrowed(shared, &pin, id, saved, |_| {
        close_ways_off(shared);
        super::reset_unserved(shared);
        relay::refresh_allow(shared);
        shared.select.wake.notify_waiters();
        shared.keep.owner_changed(pin);
        if let Some(from) = paths::current_outbound(shared, &pin) {
            select::start(shared, pin, from, shared.peer_gen(&pin));
        }
    })?;
    Ok(json!({
        "re": id,
        "ways": record.ways.names(),
        "policy_gen": record.policy_gen,
        "changed": record.ways != before.ways,
    }))
}

/// A device's one list of ways holds for what this computer opened as well:
/// what runs on a way the host no longer takes from it ends here.
pub(super) fn close_ways_off(shared: &Shared) {
    if cfg!(mousse_control = "ways-leave-dials") {
        return;
    }
    for entry in lock(&shared.core).conns.values().filter(|e| !e.inbound) {
        let ways = shared.host.peer_ways(&entry.identity);
        if entry_way(entry).is_some_and(|way| ways.is_some_and(|ways| !ways.contains(way))) {
            entry.conn.close(ErrorCode::RouteNotAllowed);
        }
    }
}

/// Close the connections this computer opened to `pin` that `which` picks,
/// those still being handed over included.
fn close_outbound(
    shared: &Shared,
    pin: &IdentityPublicKey,
    code: ErrorCode,
    which: impl Fn(&super::ConnEntry) -> bool,
) {
    for entry in lock(&shared.core).conns.values() {
        if !entry.inbound && entry.identity == *pin && which(entry) {
            entry.conn.close(code);
        }
    }
}

// ---------------------------------------------------------------------------
// Ending a device

/// What ending a device takes besides its record, in the order it is
/// written down. Each part may run again after a stop.
struct Ending<'a> {
    shared: &'a Arc<Shared>,
    pin: IdentityPublicKey,
    /// Who ended it. A device that ended it itself, or a removal finished
    /// for one that did, stops no join: it is a new pairing's.
    by: EndedBy,
    /// The tickets of the completion records dropped.
    tickets: Vec<[u8; 32]>,
}

impl Ending<'_> {
    /// No join, dial or renewal that started before counts any more. Under
    /// the peers lock, which a join checks under before it stores.
    fn fence(&mut self) {
        let mut core = lock(&self.shared.core);
        *core.peer_gen.entry(self.pin).or_default() += 1;
        core.void_joins(self.pin);
        drop(core);
        self.shared.select.forget(&self.pin);
        self.shared.failures.forget(&self.pin);
    }

    fn drop_records(&mut self, held: &PeerStateLock<'_>, identity: &str) -> Result<(), NetError> {
        let dropped = crate::peer::drop_completions(&self.shared.info.state_dir, held, identity)?;
        self.tickets.extend(dropped.tickets);
        dropped.direct
    }

    /// Once the peers lock is let go: repeating the tickets of the joins
    /// dropped cannot pair again.
    fn settle(self) {
        for hash in &self.tickets {
            if let Err(e) = self.shared.caller.settle_stored(hash) {
                applog::line(format!("clearing a pending pairing mark failed: {e}"));
            }
        }
    }
}

impl UnpairEffects for Ending<'_> {
    fn void_joins_and_completions(
        &mut self,
        held: &PeerStateLock<'_>,
        identity: &str,
        _peer_gen: u64,
    ) -> Result<(), String> {
        crate::peer::crash_point("unpair-intended");
        if self.by == EndedBy::Device {
            self.shared.select.forget(&self.pin);
            self.shared.failures.forget(&self.pin);
            return Ok(());
        }
        self.fence();
        self.drop_records(held, identity).map_err(|e| e.to_string())
    }

    fn close_connections(
        &mut self,
        held: &PeerStateLock<'_>,
        identity: &str,
        _local_grant_id: Option<u64>,
        block: bool,
    ) -> Result<(), String> {
        crate::peer::crash_point("unpair-fenced");
        // Under the account the two stay linked, and only what the pairing
        // brought goes.
        let record = held.get(identity).map_err(|e| e.to_string())?;
        let linked = !block && record.as_ref().is_some_and(|r| r.account);
        close_outbound(self.shared, &self.pin, ErrorCode::Cancelled, |entry| {
            !linked || entry.account.is_none()
        });
        // What the relays need of it stays until it was told.
        let to_tell = record
            .and_then(|r| r.ended)
            .is_some_and(|e| e.can_dial || e.membership.is_some());
        if linked || !to_tell {
            relay::forget_peer(self.shared, &self.pin, linked);
        }
        Ok(())
    }

    fn revoke_grant(
        &mut self,
        _held: &PeerStateLock<'_>,
        _identity: &str,
        local_grant_id: Option<u64>,
    ) -> Result<(), String> {
        crate::peer::crash_point("unpair-closed");
        // Ids only grow: a later one is a new pairing's. Must-fail control
        // (tests only): a removal finished late takes that one too.
        let last = if cfg!(mousse_control = "late-removal-takes-new-grant") {
            u64::MAX
        } else {
            local_grant_id.unwrap_or(0)
        };
        let grants: Vec<GrantId> = self
            .shared
            .host
            .grants()
            .iter()
            .chain(&self.shared.host.provisional_grants())
            .filter(|g| g.identity == self.pin && g.source == GrantSource::Local)
            .map(|g| g.id)
            .filter(|id| id.0 <= last)
            .collect();
        if self.by == EndedBy::Device {
            self.shared.host.keep_pairing_open(&self.pin);
        }
        for grant in grants {
            self.shared
                .removal
                .remove_written_down(grant)
                .map_err(|e| format!("ending its grant failed: {e}"))?;
        }
        // What an earlier try took out in memory is no longer there to find:
        // the removal stays written down until the saved table is without it
        // as well, or the next start loads it again. Must-fail control
        // (tests only): gone from memory is enough.
        let host = &self.shared.host;
        if host.has_unsaved_changes() && !cfg!(mousse_control = "unpair-trusts-memory") {
            host.save()
                .map_err(|e| format!("saving the grants failed: {e}"))?;
        }
        Ok(())
    }

    fn write_denial(&mut self, _held: &PeerStateLock<'_>, _identity: &str) -> Result<(), String> {
        crate::peer::crash_point("unpair-revoked");
        self.shared
            .host
            .deny(self.pin)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}

impl ForgetFence for Ending<'_> {
    fn last_number(&mut self, held: &PeerStateLock<'_>, identity: &str) -> Result<u64, NetError> {
        let dir = &self.shared.info.state_dir;
        crate::peer::last_number(dir, held, identity)
    }

    fn void_joins(&mut self, _identity: &str, _peer_gen: u64) {
        crate::peer::crash_point("forget-saved");
        self.fence();
    }

    fn drop_completions_locked(
        &mut self,
        held: &PeerStateLock<'_>,
        identity: &str,
    ) -> Result<(), NetError> {
        self.drop_records(held, identity)
    }
}

/// Finish the unpair written down for `pin`. A failure leaves it written
/// down: the device stays unlisted and undialled, and the next try, or the
/// next start, goes on from there.
pub(super) fn finish_unpair(
    shared: &Arc<Shared>,
    pin: IdentityPublicKey,
    before: Option<&PeerStateRecord>,
) -> Result<PeerStateRecord, String> {
    let by = shared
        .record(&pin)
        .and_then(|r| r.unpair_intent)
        .map_or(EndedBy::Here, |i| i.by);
    let mut ending = Ending {
        shared,
        pin,
        by,
        tickets: Vec::new(),
    };
    let done = shared.peers().change(|store| {
        store
            .replay_unpair(&hex(pin.as_bytes()), &mut ending)
            .map_err(EndError)
    });
    ending.settle();
    ended(shared, &pin);
    let record = done.map_err(|e| e.0)?;
    if let Some(before) = before.filter(|_| !record.is_linked()) {
        drop_ssh(shared, before, |d| !record.routes.contains_key(d));
    }
    Ok(record)
}

/// An error of [`PeerStateStore::replay_unpair`], as words.
struct EndError(String);

impl From<PeerStateError> for EndError {
    fn from(e: PeerStateError) -> Self {
        Self(e.to_string())
    }
}

/// What follows the end of a device, or of a part of it.
fn ended(shared: &Arc<Shared>, pin: &IdentityPublicKey) {
    shared.settle_peers();
    paths::routes_changed(shared, pin);
    super::reset_unserved(shared);
    relay::refresh_allow(shared);
    shared.keep.kick(Kick::Reset(Some(*pin)));
}

fn unpair(shared: &Arc<Shared>, id: &Value, map: &Map<String, Value>) -> Result<Value, Value> {
    let op = "peer.unpair";
    only_fields(id, op, map, &["identity", "block"])?;
    let pin = read_pin(id, op, map)?;
    let block = flag(id, op, map, "block")?;
    let known = end_device(shared, id, pin, block)?;
    Ok(json!({"re": id, "unpaired": known}))
}

/// End the pairing with `pin` in both directions, written down first.
/// `false`: there was none. An error is the reply to `id`.
fn end_device(
    shared: &Arc<Shared>,
    id: &Value,
    pin: IdentityPublicKey,
    block: bool,
) -> Result<bool, Value> {
    let identity = hex(pin.as_bytes());
    let before = shared
        .peers()
        .store()
        .get(&identity)
        .map_err(|e| state_error(id, e))?;
    // Let in, and not committed yet: the pairing that is ended is that one.
    // Must-fail control (tests only): it is not looked at, and commits.
    let provisional = || {
        let link = shared.host.provisional_link(&pin);
        link.filter(|_| !cfg!(mousse_control = "provisional-outlives-removal"))
    };
    let known = provisional().is_some()
        || before
            .as_ref()
            .is_some_and(|r| r.is_linked() || r.unpair_intent.is_some());
    if !known && !block {
        // Nothing to end; a join under way must still not bring it back.
        return forget(shared, id, &identity_only(&identity)).map(|_| false);
    }
    if before.is_none() {
        // Blocked without ever being a device: the record is only its floor.
        forget(shared, id, &identity_only(&identity))?;
    }
    let begun = shared.peers().locked(|held| {
        // Which grant it is about is read from the host, not remembered.
        shared.peers().settle_first(held)?;
        if let Some(seen) = provisional() {
            held.count_grant(&seen)?;
        }
        held.intend_unpair(&identity, block, crate::peer::now_secs())
    });
    written_down(shared, &pin, id, begun)?;
    match finish_unpair(shared, pin, before.as_ref()) {
        Ok(_) => Ok(known),
        Err(e) => {
            applog::line(format!("removing a device stopped part way: {e}"));
            Err(error(
                id,
                "store_failed",
                "the device is removed, but not everything could be saved yet; Mousse finishes it at the next start or when you remove it again",
            ))
        }
    }
}

/// Whether the removal of `pin` is written down after the save that
/// answered `begun`. One that failed late is, and goes on: everything it
/// ends must end now.
fn written_down<R>(
    shared: &Shared,
    pin: &IdentityPublicKey,
    id: &Value,
    begun: Result<R, PeerStateError>,
) -> Result<(), Value> {
    match begun {
        Err(PeerStateError::Unsettled(e)) if !cfg!(mousse_control = "failed-save-not-followed") => {
            applog::line(format!("saving a removal failed late, going on: {e}"));
            Ok(())
        }
        other => other
            .map(|_| ())
            .map_err(|e| taken_error(shared, pin, id, e)),
    }
}

/// `plus.device.remove`: the device goes from this computer and, when it is
/// on the same Mousse ID, off the Mousse ID, so from every computer of it.
/// Both end here before anything is answered; what others have to hear is
/// sent until they confirm.
async fn remove_device(
    shared: &Arc<Shared>,
    id: &Value,
    map: &Map<String, Value>,
) -> Result<Value, Value> {
    let op = "plus.device.remove";
    only_fields(id, op, map, &["identity"])?;
    let pin = read_pin(id, op, map)?;
    if pin == shared.engine.host.identity() {
        return Err(error(
            id,
            "own_device",
            "this is this computer: sign out here instead",
        ));
    }
    let account = shared.engine.account();
    let before = shared.record(&pin);
    let name = before
        .as_ref()
        .filter(|r| r.is_linked())
        .map(|r| r.shown_name());
    let taken = match account {
        Some(account) => account
            .remove_device(&shared.engine, &pin, name)
            .map_err(|e| {
                applog::line(format!("taking a device off the Mousse ID: {e}"));
                error(
                    id,
                    "store_failed",
                    "the device could not be removed: saving failed",
                )
            })?,
        None => None,
    };
    if let Some(taken) = &taken {
        note_taken_off(shared, taken, before.as_ref()).map_err(|e| state_error(id, e))?;
    }
    let listed = taken.is_some();
    let known = end_device(shared, id, pin, false)?;
    if let Some(account) = account {
        account.unpaired(&pin);
    }
    let wait = ms(shared.limits.end_reply_wait_ms());
    let (device, off) = tokio::join!(ending::settled(shared, &pin), async {
        match account {
            Some(account) => account.removal_confirmed(&pin, taken.as_ref(), wait).await,
            None => true,
        }
    });
    let state = |done: bool| if done { "done" } else { "waiting" };
    // A phone is never called: only the servers tell it.
    let device = match &taken {
        Some(taken) if !taken.computer && !off => "waiting",
        _ => device,
    };
    let mut reply = json!({
        "re": id,
        "removed": listed || known,
        "state": state(device == "done" && off),
        "device": device,
    });
    if listed || !off {
        reply["account"] = json!(state(off));
    }
    Ok(reply)
}

/// A computer that was taken off the Mousse ID is to hear so from this one,
/// however else it hears of it.
fn note_taken_off(
    shared: &Shared,
    taken: &Removing,
    before: Option<&PeerStateRecord>,
) -> Result<(), PeerStateError> {
    if !taken.computer {
        return Ok(());
    }
    let noted = shared.peers().locked(|held| {
        shared.peers().settle_first(held)?;
        held.note_taken_off(
            &taken.identity,
            &taken.endpoint,
            before,
            crate::peer::now_secs(),
        )
    });
    match noted {
        // It is in the file, and the removal goes on.
        Err(PeerStateError::Unsettled(e)) => {
            applog::line(format!("saving a removal failed late, going on: {e}"));
            Ok(())
        }
        other => other,
    }
}

fn identity_only(identity: &str) -> Map<String, Value> {
    Map::from_iter([("identity".to_owned(), json!(identity))])
}

pub(super) fn forget(
    shared: &Arc<Shared>,
    id: &Value,
    map: &Map<String, Value>,
) -> Result<Value, Value> {
    let op = "peer.forget";
    only_fields(id, op, map, &["identity"])?;
    let pin = read_pin(id, op, map)?;
    let identity = hex(pin.as_bytes());
    let before = shared.record(&pin);
    let mut ending = Ending {
        shared,
        pin,
        by: EndedBy::Here,
        tickets: Vec::new(),
    };
    let done = shared.peers().change(|store: &PeerStateStore| {
        store.forget_peer(&identity, crate::peer::now_secs(), &mut ending)
    });
    ending.settle();
    let done = done.map_err(|e| taken_error(shared, &pin, id, e))?;
    crate::peer::crash_point("peer-forgotten");
    if shared.record(&pin).is_none_or(|r| r.to_tell().is_none()) {
        relay::forget_peer(shared, &pin, paths::account_link(shared, &pin));
    }
    close_outbound(shared, &pin, ErrorCode::Cancelled, |_| true);
    ended(shared, &pin);
    if let (Some(before), Some(now)) = (&before, shared.record(&pin)) {
        drop_ssh(shared, before, |d| !now.routes.contains_key(d));
    }
    for hash in &done.tickets {
        if let Err(e) = shared.caller.settle_stored(hash) {
            applog::line(format!("clearing a pending pairing mark failed: {e}"));
        }
    }
    if let Err(e) = done.extra {
        // The host stays journaled, so fenced, until the drop finishes on a
        // later removal or at start.
        applog::line(format!(
            "dropping the Pair with IP records of a forgotten host failed: {e}"
        ));
        return Err(error(
            id,
            "store_failed",
            "the device is forgotten, but not everything could be saved yet; what still names it stays blocked and is dropped later",
        ));
    }
    Ok(json!({"re": id, "forgotten": before.is_some_and(|r| r.paired)}))
}

fn replace(shared: &Arc<Shared>, id: &Value, map: &Map<String, Value>) -> Result<Value, Value> {
    let op = "peer.replace";
    only_fields(id, op, map, &["old", "new"])?;
    let (old, new) = (
        pin_field(id, op, map, "old")?,
        pin_field(id, op, map, "new")?,
    );
    let before = shared
        .record(&old)
        .filter(|r| r.is_linked() || r.unpair_intent.is_some());
    let Some(before) = before else {
        return Ok(json!({"re": id, "replaced": false}));
    };
    let begun = shared.peers().locked(|held| {
        // What links `new` is read from the grants, not remembered.
        shared.peers().settle_first(held)?;
        held.replace(
            &before.identity,
            &hex(new.as_bytes()),
            crate::peer::now_secs(),
        )
    });
    written_down(shared, &old, id, begun)?;
    match finish_unpair(shared, old, Some(&before)) {
        Ok(_) => Ok(json!({"re": id, "replaced": true})),
        Err(e) => {
            applog::line(format!("retiring a replaced device stopped part way: {e}"));
            Err(error(
                id,
                "store_failed",
                "the old device is replaced, but not everything could be saved yet; Mousse finishes it at the next start",
            ))
        }
    }
}

// ---------------------------------------------------------------------------
// Start

/// Finish or undo what a stop left half done, before anything is served:
///
/// 1. a removal written down is finished;
/// 2. a pairing written down (its completion record) is applied, once;
/// 3. every record is compared with the grants: a grant without a record
///    gets one, a record nothing links any more ends;
/// 4. relay entries and `ssh` setups follow the records.
///
/// So no device is ever half linked, and none is listed that is.
pub(super) fn recover(shared: &Arc<Shared>) {
    let logged = |what: &str, e: &dyn std::fmt::Display| {
        applog::line(format!("at start: {what} failed: {e}"));
    };
    match shared.peers().store().pending_unpairs() {
        Ok(pending) => {
            for (identity, _) in pending {
                let before = shared.peers().store().get(&identity).ok().flatten();
                if let Some(pin) = before.as_ref().and_then(|r| r.pin().ok()) {
                    if let Err(e) = finish_unpair(shared, pin, before.as_ref()) {
                        logged("finishing a removal", &e);
                    }
                }
            }
        }
        Err(e) => logged("reading peers.json", &e),
    }
    // Taken off the Mousse ID here, and stopped before the pairing ended.
    if let Some(account) = shared.engine.account() {
        for (pin, taken) in account.to_unpair() {
            if let Err(e) = note_taken_off(shared, &taken, shared.record(&pin).as_ref()) {
                logged("finishing a removal", &e);
                continue;
            }
            match end_device(shared, &Value::Null, pin, false) {
                Ok(_) => account.unpaired(&pin),
                Err(e) => logged("finishing a removal", &e["reason"]),
            }
        }
    }
    let dir = &shared.info.state_dir;
    let stale = Some((
        shared.caller.now().secs(),
        shared.limits.join_done_keep_secs(),
    ));
    let replay = |held: &PeerStateLock<'_>, done: &CompletionRecord| {
        relay::replay_completion(shared, held, done)
    };
    match CompletionStore::in_dir(dir).list() {
        Ok(records) => {
            for (hash, _) in records {
                let done = crate::peer::replay_completion(dir, &hash, stale, &replay);
                match done {
                    Ok(Some(_)) => {
                        if let Err(e) = shared.caller.settle_stored(&hash) {
                            logged("clearing a pending pairing mark", &e);
                        }
                    }
                    Ok(None) => {}
                    Err(e) => logged("finishing a pairing", &e),
                }
            }
        }
        Err(e) => logged("reading the finished joins", &e),
    }
    let direct = shared
        .peers()
        .locked(|held| crate::direct::replay_completions(dir, held));
    if let Err(e) = direct {
        logged("finishing a Pair with IP join", &e);
    }
    match shared.peers().settle() {
        Ok(records) => {
            relay::prune_unlinked(shared, &records);
            settle_ssh(shared, &records);
        }
        Err(e) => logged("settling the device records", &e),
    }
    // What the versions before kept beside the records.
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let name = entry.file_name();
        let old = name.to_str().is_some_and(|n| {
            n == "approvals.json" || (n.starts_with("route-preference-") && n.ends_with(".json"))
        });
        if old {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// Point every `ssh` setup where the records say: one a try left pointed
/// elsewhere goes back, one whose route was removed is dropped, and so is one
/// that was left for an end that was told.
fn settle_ssh(shared: &Shared, records: &[PeerStateRecord]) {
    let mut seen = BTreeSet::new();
    for route in records.iter().flat_map(|r| r.routes.values()) {
        if let Some(binding) = route
            .ssh
            .as_ref()
            .filter(|_| route.status != RouteStatus::Removed)
        {
            seen.insert(binding.route_id.clone());
            if let Err(e) = shared.ssh.rebind(&binding.route_id, Some(binding)) {
                applog::line(format!(
                    "at start: an ssh route is not set up: {}",
                    e.reason
                ));
            }
        }
    }
    for binding in records.iter().flat_map(tells_over_ssh) {
        if seen.insert(binding.route_id.clone()) {
            if let Err(e) = shared.ssh.leave(binding) {
                applog::line(format!(
                    "at start: the ssh route to tell a device over is not set up: {}",
                    e.reason
                ));
            }
        }
    }
    let left = shared.ssh.left();
    for binding in shared.ssh.bindings() {
        if seen.contains(&binding.route_id) {
            continue;
        }
        let address = crate::ssh::address(&binding.route_id);
        let done = if left.contains(&binding.route_id)
            || records.iter().any(|r| r.routes.contains_key(&address))
        {
            shared.ssh.forget(&binding.route_id)
        } else {
            shared.ssh.rebind(&binding.route_id, None).map(|_| ())
        };
        if let Err(e) = done {
            applog::line(format!(
                "at start: undoing an ssh route failed: {}",
                e.reason
            ));
        }
    }
}
