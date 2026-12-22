//! The route the owner chose for a device (`peer.route.choose`), and trying
//! one route on its own (`path.try`).
//!
//! The choice is kept in the device's record. It is tried before every
//! other route; while it does not answer, the device is reached as if none
//! was chosen. A route is chosen only once it answered: the try comes
//! first, and the choice is stored only if nothing about the device, its
//! routes, its ways or the network changed meanwhile.

use std::sync::Arc;
use std::time::Duration;

use mousse_net_core::identity::IdentityPublicKey;
use mousse_net_core::route_select::Way;
use mousse_net_io::peer_state::{PeerStateRecord, PreferredRoute, RouteError};
use mousse_net_io::pipe::LocalRoute;
use mousse_net_io::store::hex;
use mousse_net_io::{route_way, Caller, Connection, NetError};
use serde_json::{json, Map, Value};

use super::{devices, error, lock, paths, relay, select, Shared};
use paths::Via;

pub(super) const TRY_LIMIT: Duration = Duration::from_secs(10);
const PROBE_LIMIT: usize = 4;

/// One way to reach a device, as the owner chooses it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum Choice {
    /// Wherever the device is found on the LAN.
    Lan,
    /// One exact route of its own.
    Direct { address: String },
    /// One of its relays, as the app sees it.
    Relay { destination: String },
}

impl Choice {
    /// `"lan"`, a relay's destination or a route's canonical text. Direct
    /// QUIC is found through a relayed session, so it cannot be chosen.
    pub(super) fn parse(text: &str) -> Result<Self, String> {
        if text == "lan" {
            return Ok(Self::Lan);
        }
        if text == "quic" || text == paths::QUIC_ROUTE {
            return Err(
                "direct QUIC is used on its own whenever it works; it cannot be chosen".into(),
            );
        }
        if relay::is_relay_destination(text) {
            return Ok(Self::Relay {
                destination: text.to_owned(),
            });
        }
        let route = LocalRoute::parse(text).map_err(|e| e.to_string())?;
        if route.uri() != text {
            return Err("use the route's canonical text".into());
        }
        Ok(Self::Direct {
            address: text.to_owned(),
        })
    }

    fn of(preferred: &PreferredRoute) -> Option<Self> {
        match preferred {
            PreferredRoute::Lan => Some(Self::Lan),
            PreferredRoute::Destination(text) => Self::parse(text).ok(),
        }
    }

    /// As it is stored.
    fn stored(&self) -> PreferredRoute {
        match self {
            Self::Lan => PreferredRoute::Lan,
            Self::Direct { address: text } | Self::Relay { destination: text } => {
                PreferredRoute::Destination(text.clone())
            }
        }
    }

    /// The route it names, if it names one.
    fn destination(&self) -> Option<&str> {
        match self {
            Self::Lan => None,
            Self::Direct { address: text } | Self::Relay { destination: text } => Some(text),
        }
    }

    pub(super) fn matches_live(&self, shared: &Shared, no: u64) -> bool {
        let core = lock(&shared.core);
        core.conns
            .get(&no)
            .is_some_and(|entry| self.matches_entry(entry))
    }

    pub(super) fn matches_entry(&self, entry: &super::ConnEntry) -> bool {
        match self {
            Self::Lan => !entry.quic && entry.class.as_deref() == Some("lan"),
            Self::Direct { address } => {
                entry.class.as_deref() != Some("relay") && entry.address.as_deref() == Some(address)
            }
            Self::Relay { destination } => {
                entry.class.as_deref() == Some("relay")
                    && entry.address.as_deref() == Some(destination)
            }
        }
    }
}

/// The route the owner chose for `pin`, if one stands.
pub(super) fn preference(shared: &Shared, pin: &IdentityPublicKey) -> Option<Choice> {
    Choice::of(shared.record(pin)?.preferred.as_ref()?)
}

/// The way `choice` takes to `record`'s device, or why it cannot be used
/// now (an error code and its words).
fn usable(
    shared: &Shared,
    record: &PeerStateRecord,
    pin: &IdentityPublicKey,
    choice: &Choice,
) -> Result<Way, (&'static str, String)> {
    let off = |way: Way| {
        (
            "route_not_allowed",
            format!("{} is turned off for this device", way.name()),
        )
    };
    match choice {
        Choice::Lan if record.ways.contains(Way::Lan) => Ok(Way::Lan),
        Choice::Lan => Err(off(Way::Lan)),
        Choice::Direct { address } => {
            let policy = shared.caller.addr_policy();
            let found = paths::local_search(shared, record)
                .candidates
                .into_iter()
                .find(|route| route.uri() == *address);
            // A name counts as public until a dial finds where it leads.
            let way = |route: &LocalRoute| {
                record
                    .routes
                    .get(address)
                    .map(|r| r.way)
                    .or_else(|| route_way(policy, route))
                    .unwrap_or(Way::Public)
            };
            match (found, LocalRoute::parse(address)) {
                (Some(route), _) => Ok(way(&route)),
                (None, Ok(route)) if record.is_active(address) => Err(off(way(&route))),
                _ => Err(("bad_route", "this device has no such route".into())),
            }
        }
        Choice::Relay { destination } => {
            if relay::candidates(shared, pin)
                .iter()
                .any(|c| c.shown_destination() == *destination)
            {
                Ok(Way::Relay)
            } else if record.ways.contains(Way::Relay) {
                Err(("bad_route", "this device has no such relay".into()))
            } else {
                Err(off(Way::Relay))
            }
        }
    }
}

pub(super) async fn reach(
    shared: &Shared,
    record: &PeerStateRecord,
    pin: IdentityPublicKey,
    choice: &Choice,
    probe: Option<&Caller>,
) -> Result<(Connection, Via), NetError> {
    let caller = probe.unwrap_or(&shared.caller);
    let attempt = async {
        let mut search = match choice {
            Choice::Relay { destination } => {
                let (conn, candidate) =
                    relay::reach_destination(shared, &pin, destination, probe).await?;
                return Ok::<_, NetError>((conn, Via::Relay(Box::new(candidate))));
            }
            Choice::Lan => select::only(shared, paths::local_search(shared, record), &[Way::Lan]),
            Choice::Direct { address } => {
                let mut search = paths::local_search(shared, record);
                search.candidates.retain(|route| route.uri() == *address);
                search.later = None;
                search
            }
        };
        if *choice == Choice::Lan {
            let policy = caller.addr_policy().clone();
            let lan = move |route: &LocalRoute| route_way(&policy, route) == Some(Way::Lan);
            search.candidates.retain(&lan);
        }
        let (conn, reached) = caller.search(search, pin).await?;
        Ok((conn, Via::Local(reached)))
    };
    tokio::time::timeout(TRY_LIMIT, async {
        let (conn, via) = attempt.await?;
        if !select::proven(&conn).await {
            return Err(NetError::Timeout("authenticated route HELLO"));
        }
        Ok((conn, via))
    })
    .await
    .unwrap_or(Err(NetError::Timeout("preferred route")))
}

/// The best round trip on `conn`.
pub(super) async fn round_trip(conn: &Connection) -> Result<Duration, NetError> {
    let within = crate::limits::ms(crate::limits::get().net.io().wake_ping_ms());
    mousse_net_io::upgrade::round_trip(conn, within)
        .await
        .ok_or(NetError::Timeout("route measurement"))
}

/// Reach `choice` and measure it, within [`TRY_LIMIT`].
pub(super) async fn measured(
    shared: &Shared,
    record: &PeerStateRecord,
    pin: IdentityPublicKey,
    choice: &Choice,
    probe: Option<&Caller>,
) -> Result<(Connection, Via, u64), NetError> {
    tokio::time::timeout(TRY_LIMIT, async {
        let (conn, via) = reach(shared, record, pin, choice, probe).await?;
        let rtt = round_trip(&conn).await?;
        Ok((conn, via, millis(rtt)))
    })
    .await
    .unwrap_or(Err(NetError::Timeout("route try")))
}

pub(super) fn millis(rtt: Duration) -> u64 {
    u64::try_from(rtt.as_millis()).unwrap_or(u64::MAX)
}

/// Keep how the try of `destination` ended with its route.
pub(super) fn note_try(
    shared: &Shared,
    pin: &IdentityPublicKey,
    destination: Option<&str>,
    outcome: Result<u64, &NetError>,
) {
    let Some(destination) = destination else {
        return;
    };
    let now = crate::peer::now_secs();
    let outcome = outcome.map(Some).map_err(|e| route_error(e, now));
    note_outcome(shared, pin, destination, outcome, now);
}

/// Keep how a try of `destination` ended: the round trip when it was
/// measured, or why it failed.
pub(super) fn note_outcome(
    shared: &Shared,
    pin: &IdentityPublicKey,
    destination: &str,
    outcome: Result<Option<u64>, RouteError>,
    now: u64,
) {
    let identity = hex(pin.as_bytes());
    let noted = shared.peers().store().lock().and_then(|held| {
        let own = held
            .get(&identity)?
            .is_some_and(|r| r.routes.contains_key(destination));
        if own {
            held.note_try(&identity, destination, outcome, now)
        } else {
            Ok(shared.failures.note_named(pin, destination, outcome, now))
        }
    });
    if matches!(noted, Ok(true)) {
        paths::device_changed(shared, pin);
    }
}

/// `e` as it is kept with a route.
pub(super) fn route_error(e: &NetError, at: u64) -> RouteError {
    RouteError {
        code: crate::peer::reason_of(e),
        reason: crate::peer::describe(e),
        at,
        key_fp: None,
    }
}

/// The chosen route `choice` failed with `e`. When the device itself
/// refused it (its way is off there now, or another device answers there),
/// it is not the owner's choice any more: the route keeps why, and the
/// cheapest working one is used again. Anything else may pass.
pub(super) fn drop_refused(
    shared: &Shared,
    pin: &IdentityPublicKey,
    choice: &Choice,
    e: &NetError,
) {
    let why = crate::peer::reason_of(e);
    let Some(destination) = choice.destination() else {
        return;
    };
    if !matches!(why.as_str(), "route_not_allowed" | "pin_mismatch") {
        return;
    }
    let preferred = choice.stored();
    let now = crate::peer::now_secs();
    let identity = hex(pin.as_bytes());
    let dropped = shared.peers().store().lock().and_then(|held| {
        held.note_try(&identity, destination, Err(route_error(e, now)), now)?;
        held.edit(&identity, |record| {
            if record.preferred.as_ref() == Some(&preferred) {
                record.preferred = None;
            }
            Ok(())
        })
    });
    if dropped.is_ok() {
        paths::device_changed(shared, pin);
    }
}

/// `path.try {identity, destination}` → `{destination, route, ms}`: reach
/// the device on this one route and measure it. The path is closed again;
/// nothing is chosen and no live path is touched.
pub(super) async fn try_op(shared: Arc<Shared>, id: Value, map: Map<String, Value>) {
    let reply = try_route(&shared, &id, &map).await;
    shared.event(reply);
}

/// The device and the choice a request names.
fn asked(
    shared: &Shared,
    id: &Value,
    op: &str,
    map: &Map<String, Value>,
) -> Result<(IdentityPublicKey, PeerStateRecord, Option<Choice>), Value> {
    devices::only_fields(id, op, map, &["identity", "destination"])?;
    let pin = devices::read_pin(id, op, map)?;
    let choice = match map.get("destination") {
        Some(Value::Null) => None,
        Some(Value::String(text)) => {
            Some(Choice::parse(text).map_err(|why| error(id, "bad_route", why))?)
        }
        _ => return Err(error(id, "bad_request", format!("{op} needs destination"))),
    };
    let record = paths::find_peer(shared, &pin)
        .map_err(|_| error(id, "no_peer", "not paired with that identity"))?;
    Ok((pin, record, choice))
}

async fn try_route(shared: &Arc<Shared>, id: &Value, map: &Map<String, Value>) -> Value {
    let (pin, record, choice) = match asked(shared, id, "path.try", map) {
        Ok((pin, record, Some(choice))) => (pin, record, choice),
        Ok(_) => return error(id, "bad_request", "path.try needs destination"),
        Err(reply) => return reply,
    };
    if shared.removal.is_paused() {
        return error(id, "paused", "networking is paused");
    }
    shared.failures.asked(&pin);
    if let Err((code, why)) = usable(shared, &record, &pin, &choice) {
        return error(id, code, why);
    }
    let Ok(_permit) = shared.path_probes.try_acquire() else {
        return error(id, "busy", "too many route measurements in progress");
    };
    let before = Generations::now(shared, &pin, &record);
    let probe = shared.caller.isolated();
    let result = measured(shared, &record, pin, &choice, Some(&probe)).await;
    if !before.still(shared, &pin) {
        return stale(id);
    }
    note_try(
        shared,
        &pin,
        choice.destination(),
        result.as_ref().map(|(_, _, ms)| *ms),
    );
    match result {
        Ok((_, via, ms)) => json!({
            "re": id,
            "destination": map.get("destination"),
            "route": via.json(),
            "ms": ms,
        }),
        Err(e) => error(id, &crate::peer::reason_of(&e), crate::peer::describe(&e)),
    }
}

fn stale(id: &Value) -> Value {
    error(
        id,
        "stale_route",
        "the device, its routes or the network changed during the try",
    )
}

/// What must be the same after a try as before it: the device and its
/// routes and ways, as the record has them, and the network.
pub(super) struct Generations {
    record: (u64, u64, u64),
    peer: u64,
    routes: u64,
    net: u64,
}

impl Generations {
    pub(super) fn now(shared: &Shared, pin: &IdentityPublicKey, record: &PeerStateRecord) -> Self {
        Self {
            record: (record.peer_gen, record.route_gen, record.policy_gen),
            peer: shared.peer_gen(pin),
            routes: shared.caller.route_generation(pin),
            net: shared.net_gen(),
        }
    }

    pub(super) fn still(&self, shared: &Shared, pin: &IdentityPublicKey) -> bool {
        shared
            .record(pin)
            .is_some_and(|r| self.record == (r.peer_gen, r.route_gen, r.policy_gen))
            && shared.peer_gen(pin) == self.peer
            && shared.caller.route_generation(pin) == self.routes
            && shared.net_gen() == self.net
            && !shared.removal.is_paused()
    }
}

/// `peer.route.choose {identity, destination}` → `{preferred, conn?, route?,
/// ms?}`: use this route (`"lan"`: wherever it is found on the LAN) before
/// every other, or with `null` let the cheapest working one be used again.
///
/// The route is tried first and chosen only if it answered; the device
/// moves to it at once. A try that fails, or finds the device, a route, a
/// way or the network changed meanwhile, leaves the choice as it was.
pub(super) async fn choose_op(shared: Arc<Shared>, id: Value, map: Map<String, Value>) {
    let reply = choose(&shared, &id, &map).await;
    shared.event(reply);
}

async fn choose(shared: &Arc<Shared>, id: &Value, map: &Map<String, Value>) -> Value {
    let (pin, record, choice) = match asked(shared, id, "peer.route.choose", map) {
        Ok(asked) => asked,
        Err(reply) => return reply,
    };
    let before = Generations::now(shared, &pin, &record);
    let Some(choice) = choice else {
        if let Err(reply) = commit(shared, id, &pin, &before, None) {
            return reply;
        }
        if let Some(from) = paths::current_outbound(shared, &pin) {
            select::start(shared, pin, from, before.peer);
        }
        return json!({"re": id, "preferred": null});
    };
    if shared.removal.is_paused() {
        return error(id, "paused", "networking is paused");
    }
    shared.failures.asked(&pin);
    let way = match usable(shared, &record, &pin, &choice) {
        Ok(way) => way,
        Err((code, why)) => return error(id, code, why),
    };
    // In use already: measured where it is. A dial or a try of another
    // route under way ends with the choice.
    let live = paths::current_outbound(shared, &pin)
        .filter(|no| choice.matches_live(shared, *no))
        .and_then(|no| Some((no, lock(&shared.core).conns.get(&no)?.conn.clone())));
    if let Some((no, conn)) = live {
        if let Ok(rtt) = round_trip(&conn).await {
            if let Err(reply) = commit(shared, id, &pin, &before, Some((&choice, way))) {
                return reply;
            }
            note_try(shared, &pin, choice.destination(), Ok(millis(rtt)));
            select::start(shared, pin, no, before.peer);
            return json!({
                "re": id,
                "preferred": choice.stored(),
                "conn": no,
                "ms": millis(rtt),
            });
        }
    }
    // A dial under way takes its turn first; the owner's choice waits for it.
    let gate = shared.keep.lock_for(pin);
    let Ok(_dial) = tokio::time::timeout(TRY_LIMIT, gate.lock()).await else {
        return error(id, "busy", "a dial is already in progress");
    };
    let Some(_turn) = shared.caller.try_path_turn(&pin) else {
        return error(id, "busy", "a route change is already in progress");
    };
    let from = paths::current_outbound(shared, &pin);
    let (conn, via, ms) = match measured(shared, &record, pin, &choice, None).await {
        Ok(found) => found,
        Err(e) => {
            if before.still(shared, &pin) {
                note_try(shared, &pin, choice.destination(), Err(&e));
            }
            return error(id, &crate::peer::reason_of(&e), crate::peer::describe(&e));
        }
    };
    // Test hook: the route answered, and nothing is chosen yet.
    crate::peer::crash_point("route-probed");
    let routes = match commit(shared, id, &pin, &before, Some((&choice, way))) {
        Ok(routes) => routes,
        Err(reply) => {
            conn.close(mousse_net_core::ErrorCode::Cancelled);
            return reply;
        }
    };
    let route = via.json();
    let Some(no) = paths::publish_reached(
        shared,
        &record,
        from,
        (before.peer, super::RouteFence::Search(routes), before.net),
        conn,
        via,
    ) else {
        return stale(id);
    };
    note_try(shared, &pin, choice.destination(), Ok(ms));
    select::start(shared, pin, no, before.peer);
    json!({
        "re": id,
        "preferred": choice.stored(),
        "conn": no,
        "route": route,
        "ms": ms,
    })
}

/// Store the choice, if everything is still as in `before`: decided and
/// written under the peers lock. Dials and candidates that began on the old
/// choice end. Returns the caller's route generation for a path on the new
/// one, or the error reply.
fn commit(
    shared: &Shared,
    id: &Value,
    pin: &IdentityPublicKey,
    before: &Generations,
    choice: Option<(&Choice, Way)>,
) -> Result<u64, Value> {
    let (peer_gen, route_gen, policy_gen) = before.record;
    // Must-fail control (tests only): what changed during the try is not
    // looked at.
    let blind = cfg!(mousse_control = "choice-ignores-changes");
    if !blind && !before.still(shared, pin) {
        return Err(stale(id));
    }
    // An entry of its own only for a route that has none yet.
    let identity = hex(pin.as_bytes());
    let (peer_gen, route_gen, policy_gen) = match shared.record(pin).filter(|_| blind) {
        Some(r) => (r.peer_gen, r.route_gen, r.policy_gen),
        None => (peer_gen, route_gen, policy_gen),
    };
    shared
        .peers()
        .change(|store| {
            store.choose_preferred(
                &identity,
                choice.map(|(choice, _)| choice.stored()),
                choice.map(|(_, way)| way),
                peer_gen,
                route_gen,
                policy_gen,
            )
        })
        .map_err(|e| devices::state_error(id, e))?;
    let mut core = lock(&shared.core);
    shared.routes_edited(&mut core, pin);
    // A candidate on its way in on the old choice must not take over.
    for entry in core
        .conns
        .values()
        .filter(|entry| entry.identity == *pin && entry.reopen)
    {
        entry.conn.close(mousse_net_core::ErrorCode::Cancelled);
    }
    drop(core);
    shared.select.wake.notify_waiters();
    shared.keep.owner_changed(*pin);
    paths::device_changed(shared, pin);
    Ok(shared.caller.route_generation(pin))
}

pub(super) fn probe_slots() -> tokio::sync::Semaphore {
    tokio::sync::Semaphore::new(PROBE_LIMIT)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the owner may choose, as it is written and read back.
    #[test]
    fn a_choice_is_lan_a_route_or_a_relay() {
        let of = |text: &str| Choice::parse(text);
        assert_eq!(of("lan"), Ok(Choice::Lan));
        for text in [
            "tcp://192.168.1.7:38753",
            "wss://a.example:443/mousse-net/1",
        ] {
            let choice = of(text).unwrap();
            assert_eq!(choice.destination(), Some(text));
            assert_eq!(Choice::of(&choice.stored()), Some(choice));
        }
        let relay = of("relay://relay.example:443").unwrap();
        assert!(matches!(relay, Choice::Relay { .. }));
        assert_eq!(Choice::of(&relay.stored()), Some(relay));
        for text in [
            "quic",
            "quic://direct",
            "",
            "nowhere",
            "TCP://192.168.1.7:1",
        ] {
            assert!(of(text).is_err(), "{text:?}");
        }
    }
}
