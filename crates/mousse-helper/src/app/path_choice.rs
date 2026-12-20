use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use mousse_net_core::identity::IdentityPublicKey;
use mousse_net_io::pipe::LocalRoute;
use mousse_net_io::store::{hex, identity_from_hex, write_atomic_checked, PeerRecord};
use mousse_net_io::{route_way, Caller, Connection, NetError};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use super::{error, lock, paths, relay, select, Shared};
use paths::Via;

pub(super) const TRY_LIMIT: Duration = Duration::from_secs(10);
const PROBE_LIMIT: usize = 4;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "way", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Choice {
    Lan {
        #[serde(skip_serializing_if = "Option::is_none")]
        address: Option<String>,
    },
    Direct {
        address: String,
    },
    Relay {
        destination: String,
    },
}

impl Choice {
    fn parse(value: Value) -> Result<Self, String> {
        let choice: Self = serde_json::from_value(value).map_err(|error| error.to_string())?;
        match &choice {
            Self::Lan {
                address: Some(address),
            }
            | Self::Direct { address } => {
                let route = LocalRoute::parse(address).map_err(|error| error.to_string())?;
                if route.uri() != *address {
                    return Err("use the canonical route address".into());
                }
            }
            Self::Relay { destination } if destination.is_empty() || destination.len() > 512 => {
                return Err("invalid relay destination".into());
            }
            _ => {}
        }
        Ok(choice)
    }

    pub(super) fn matches_live(&self, shared: &Shared, no: u64) -> bool {
        let core = lock(&shared.core);
        core.conns
            .get(&no)
            .is_some_and(|entry| self.matches_entry(entry))
    }

    pub(super) fn matches_entry(&self, entry: &super::ConnEntry) -> bool {
        match self {
            Self::Lan { address } => {
                !entry.quic
                    && entry.class.as_deref() == Some("lan")
                    && address
                        .as_ref()
                        .is_none_or(|address| entry.address.as_ref() == Some(address))
            }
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

fn file(shared: &Shared, pin: &IdentityPublicKey) -> PathBuf {
    shared
        .info
        .state_dir
        .join(format!("route-preference-{}.json", hex(&pin.fingerprint())))
}

fn legacy_file(shared: &Shared, pin: &IdentityPublicKey) -> PathBuf {
    shared
        .info
        .state_dir
        .join(format!("route-preference-{}.json", hex(pin.as_bytes())))
}

pub(super) fn preference(shared: &Shared, pin: &IdentityPublicKey) -> Option<Choice> {
    let bytes = match std::fs::read(file(shared, pin)) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            std::fs::read(legacy_file(shared, pin)).ok()?
        }
        Err(_) => return None,
    };
    serde_json::from_slice(&bytes).ok()
}

pub(super) fn forget(shared: &Shared, pin: &IdentityPublicKey) {
    let _ = std::fs::remove_file(file(shared, pin));
    let _ = std::fs::remove_file(legacy_file(shared, pin));
}

fn save(
    shared: &Shared,
    pin: &IdentityPublicKey,
    choice: Option<&Choice>,
    (peer, routes): (u64, u64),
) -> Result<u64, NetError> {
    let mut core = lock(&shared.core);
    if core.peer_gen.get(pin).copied().unwrap_or(0) != peer
        || shared.caller.route_generation(pin) != routes
    {
        return Err(NetError::Refused("peer or routes changed".into()));
    }
    if preference(shared, pin).as_ref() == choice {
        return Ok(routes);
    }
    let bytes = serde_json::to_vec(&choice).map_err(|error| NetError::Store(error.to_string()))?;
    let result = match write_atomic_checked(&file(shared, pin), &bytes) {
        Ok(()) => Ok(()),
        Err(failure) if failure.in_place => Err(failure.error),
        Err(failure) => return Err(failure.error),
    };
    let _ = std::fs::remove_file(legacy_file(shared, pin));
    shared.routes_edited(&mut core, pin);
    // Publication and ACK take this same lock. A candidate published for
    // the old preference can no longer retire the working path.
    for entry in core
        .conns
        .values()
        .filter(|entry| entry.identity == *pin && entry.reopen)
    {
        entry.conn.close(mousse_net_core::ErrorCode::Cancelled);
    }
    shared.select.wake.notify_waiters();
    shared.keep.callback_changed(*pin);
    result.map(|()| shared.caller.route_generation(pin))
}

fn approved(
    shared: &Shared,
    record: &PeerRecord,
    pin: &IdentityPublicKey,
    choice: &Choice,
) -> bool {
    match choice {
        Choice::Lan { address: None } => true,
        Choice::Lan {
            address: Some(address),
        }
        | Choice::Direct { address } => {
            let policy = shared.caller.addr_policy();
            paths::local_search(shared, record, pin)
                .candidates
                .iter()
                .any(|route| {
                    route.uri() == *address
                        && (matches!(choice, Choice::Direct { .. })
                            || route_way(policy, route)
                                == Some(mousse_net_core::route_select::Way::Lan))
                })
        }
        Choice::Relay { destination } => relay::candidates(shared, pin)
            .iter()
            .any(|candidate| candidate.route.endpoint.destination() == *destination),
    }
}

pub(super) async fn reach(
    shared: &Shared,
    record: &PeerRecord,
    pin: IdentityPublicKey,
    choice: &Choice,
    probe: Option<&Caller>,
) -> Result<(Connection, Via), NetError> {
    let caller = probe.unwrap_or(&shared.caller);
    let attempt = async {
        if let Choice::Relay { destination } = choice {
            let (conn, candidate) =
                relay::reach_destination(shared, &pin, destination, probe).await?;
            return Ok::<_, NetError>((conn, Via::Relay(Box::new(candidate))));
        }
        let mut search = paths::local_search(shared, record, &pin);
        match choice {
            Choice::Lan { address } => {
                let policy = caller.addr_policy().clone();
                let address = address.clone();
                let lan = move |route: &LocalRoute| {
                    route_way(&policy, route) == Some(mousse_net_core::route_select::Way::Lan)
                        && address
                            .as_ref()
                            .is_none_or(|address| route.uri() == *address)
                };
                search.candidates.retain(&lan);
                search.later = search.later.map(|later| {
                    let filtered: mousse_net_io::caller::LaterCandidates =
                        Box::pin(async move { later.await.into_iter().filter(lan).collect() });
                    filtered
                });
            }
            Choice::Direct { address } => {
                search.candidates.retain(|route| route.uri() == *address);
                search.later = None;
            }
            Choice::Relay { .. } => unreachable!("relay handled above"),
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

fn read_pin(map: &Map<String, Value>) -> Result<IdentityPublicKey, &'static str> {
    let text = map
        .get("identity")
        .and_then(Value::as_str)
        .filter(|text| text.len() <= 132)
        .ok_or("needs a peer identity")?;
    identity_from_hex(text).map_err(|_| "invalid peer identity")
}

pub(super) async fn preference_op(shared: Arc<Shared>, id: Value, map: Map<String, Value>) {
    let reply = update_preference(&shared, &id, &map);
    shared.event(reply);
}

fn update_preference(shared: &Arc<Shared>, id: &Value, map: &Map<String, Value>) -> Value {
    let pin = match read_pin(map) {
        Ok(pin) => pin,
        Err(why) => return error(id, "bad_request", why),
    };
    if let Some(value) = map.get("preference") {
        let choice = match value {
            Value::Null => None,
            other => match Choice::parse(other.clone()) {
                Ok(choice) => Some(choice),
                Err(why) => return error(id, "bad_route", why),
            },
        };
        // A setting change never waits behind a long dial. Invalidate it at publication.
        if let Err(reply) = store_choice(shared, id, pin, choice.as_ref()) {
            return reply;
        }
    } else if paths::find_peer(shared, &pin).is_err() {
        return error(id, "no_peer", "not paired with that identity");
    }
    json!({"re": id, "preference": preference(shared, &pin)})
}

fn store_choice(
    shared: &Arc<Shared>,
    id: &Value,
    pin: IdentityPublicKey,
    choice: Option<&Choice>,
) -> Result<u64, Value> {
    let gen = shared.peer_gen(&pin);
    let routes = shared.caller.route_generation(&pin);
    let record = paths::find_peer(shared, &pin)
        .map_err(|_| error(id, "no_peer", "not paired with that identity"))?;
    if choice.is_some_and(|choice| !approved(shared, &record, &pin, choice)) {
        return Err(error(
            id,
            "bad_route",
            "route is not approved for this peer",
        ));
    }
    let generation = save(shared, &pin, choice, (gen, routes))
        .map_err(|reason| error(id, "store_failed", reason.to_string()))?;
    if let Some(from) = paths::current_outbound(shared, &pin) {
        select::start(shared, pin, from, gen);
    }
    Ok(generation)
}

pub(super) async fn try_op(shared: Arc<Shared>, id: Value, mut map: Map<String, Value>) {
    let reply = try_route(&shared, &id, &mut map).await;
    shared.event(reply);
}

async fn try_route(shared: &Arc<Shared>, id: &Value, map: &mut Map<String, Value>) -> Value {
    let pin = match read_pin(map) {
        Ok(pin) => pin,
        Err(why) => return error(id, "bad_request", why),
    };
    let Some(activate) = map.remove("activate").and_then(|value| value.as_bool()) else {
        return error(id, "bad_request", "path.try needs activate");
    };
    map.remove("op");
    map.remove("id");
    map.remove("identity");
    let choice = match Choice::parse(Value::Object(std::mem::take(map))) {
        Ok(choice) => choice,
        Err(why) => return error(id, "bad_route", why),
    };
    if shared.removal.is_paused() {
        return error(id, "paused", "networking is paused");
    }
    let peer_gen = shared.peer_gen(&pin);
    let net_gen = shared.net_gen();
    let Ok(record) = paths::find_peer(shared, &pin) else {
        return error(id, "no_peer", "not paired with that identity");
    };
    if !approved(shared, &record, &pin, &choice) {
        return error(id, "bad_route", "route is not approved for this peer");
    }
    let gate = shared.keep.lock_for(pin);
    let _dial = if activate {
        match gate.try_lock() {
            Ok(turn) => Some(turn),
            Err(_) => return error(id, "busy", "a dial is already in progress"),
        }
    } else {
        None
    };
    let _turn = if activate {
        match shared.caller.try_path_turn(&pin) {
            Some(turn) => Some(turn),
            None => return error(id, "busy", "a route change is already in progress"),
        }
    } else {
        None
    };
    let (route_gen, _permit) = if activate {
        match store_choice(shared, id, pin, Some(&choice)) {
            Ok(generation) => (generation, None),
            Err(reply) => return reply,
        }
    } else {
        match shared.path_probes.try_acquire() {
            Ok(permit) => (shared.caller.route_generation(&pin), Some(permit)),
            Err(_) => return error(id, "busy", "too many route measurements in progress"),
        }
    };
    let Ok(record) = paths::find_peer(shared, &pin) else {
        return error(id, "no_peer", "not paired with that identity");
    };
    let probe = (!activate).then(|| shared.caller.isolated());
    let from = paths::current_outbound(shared, &pin);
    let result = tokio::time::timeout(TRY_LIMIT, async {
        let (conn, via) = reach(shared, &record, pin, &choice, probe.as_ref()).await?;
        let within = crate::limits::ms(crate::limits::get().net.io().wake_ping_ms());
        let rtt = mousse_net_io::upgrade::round_trip(&conn, within)
            .await
            .ok_or(NetError::Timeout("route measurement"))?;
        Ok::<_, NetError>((conn, via, rtt))
    })
    .await;
    let (conn, via, rtt) = match result {
        Ok(Ok(found)) => found,
        Ok(Err(error_reason)) => {
            return error(
                id,
                &crate::peer::reason_of(&error_reason),
                error_reason.to_string(),
            )
        }
        Err(_) => return error(id, "timeout", "route try timed out"),
    };
    if shared.net_gen() != net_gen
        || shared.peer_gen(&pin) != peer_gen
        || shared.caller.route_generation(&pin) != route_gen
        || shared.removal.is_paused()
    {
        return error(
            id,
            "stale_route",
            "the peer or network changed during the try",
        );
    }
    let route = via.json();
    let ms = u64::try_from(rtt.as_millis()).unwrap_or(u64::MAX);
    if !activate {
        return json!({"re": id, "route": route, "ms": ms});
    }
    let Some(no) = paths::publish_reached(
        shared,
        &record,
        from,
        (peer_gen, super::RouteFence::Search(route_gen), net_gen),
        conn,
        via,
    ) else {
        return error(
            id,
            "stale_route",
            "the peer or network changed during the try",
        );
    };
    select::start(shared, pin, no, peer_gen);
    json!({"re": id, "route": route, "ms": ms, "conn": no})
}

pub(super) fn probe_slots() -> tokio::sync::Semaphore {
    tokio::sync::Semaphore::new(PROBE_LIMIT)
}
