//! Pairing both ways, grants and peers on the app channel (Phase 1a §2.3,
//! §5.1 and §5.4; "Send link", Phase 1b §5 and §7).
//!
//! - **Host:** `invite.create {kind: in_person|link, way, route?, role?}`,
//!   `invite.cancel`, `approval.answer {request, yes, role?}`; events
//!   `approval`, `invite.code` (a link's code, each time a new one shows),
//!   `enrolled` (with the grant's role), `invite.ended`. An invitation's
//!   role is `owner` unless `role` names another; an in-person answer may
//!   choose the role of its one grant (see [`roles`]).
//! - **The way** (`docs/pairing-flow-design.md` §2 and §3): `way` (lan,
//!   tailnet, public, tunnel or relay) is required. The ticket carries only
//!   that way's hints, or the one exact `route` of this computer's
//!   inventory (see [`availability`]), and its reply lists the `ways`
//!   carried. The invitation pairs over that way only (a joiner on another
//!   is refused with `route_not_allowed`), and its grant allows that way
//!   alone. No `way`, unknown fields, `way: null`, an unknown way or a
//!   selector of the wrong type are `bad_request`, and a selection with
//!   nothing to offer now is `way_unavailable` with its `reason`
//!   (`restart_required` first when the way's saved setting waits for a
//!   restart; `route_not_offered` when the way offers routes but not the
//!   exact `route`); it leaves no invitation, code or relay allow-set
//!   entry. A relay ticket takes a free allow-set slot under one lock with
//!   its creation, never one held by an open invitation or a recovery
//!   entry. `routes.available {}` reports each way's state, reason and
//!   routes.
//! - **Joiner:** `join {ticket, arrival: scan|link, confirmed?, approved,
//!   pinned}`,
//!   `join.code`, `join.cancel`, `join.status`, `join.ack`; events
//!   `join.progress`, `join.code_needed`, `join.attempt_failed`.
//!   `join.check {ticket, arrival}` reports what a join would refuse and
//!   what it would do with each hint, with no network traffic (see
//!   [`check`]); it shares its decisions with `join` ([`admit`],
//!   [`mousse_net_io::Caller::check_join`] and
//!   [`super::paths::hint_decision`]). `join.probe {ticket, arrival,
//!   approved?}` and `join.probe.cancel {probe}`
//!   report whether the ticket's host answers on a route a join would
//!   dial, pairing nothing (see [`probe`]). An
//!   in-person ticket needs `arrival: scan`, or `arrival: link` with
//!   `confirmed`: the host's short device id the person compared with the
//!   host's screen (see [`admit`]); `join.check` reports that id as
//!   `host_device`. A `pinned` in-person join is
//!   one the app recorded before it started: the ticket's host counts as
//!   pinned, and repeated past the ticket's expiry it learns whether a
//!   lost `PAIRED` enrolled it. A link join ignores `pinned` (see
//!   [`crate::peer::join_routes`]); a `PAIRED` for its ticket leaves a
//!   completion record that `join.status` replays and `join.ack` drops.
//!   `approved` lists the ticket's hints beyond the automatic rule that the
//!   owner approved at Connect (Phase 1b §1.3): only those and private
//!   literals are dialled, and a join that pairs stores them as `ticket`
//!   approvals (a link join through its completion record). A link join's
//!   record also holds its writes for the ticket's approved relay routes:
//!   the hints, their approvals and, when it went through a relay, the
//!   ticket's tag sealed for this endpoint, so a relay-only pairing that
//!   stopped part way is still reachable (pairing-flow design §9). They
//!   are replayed under the peers lock before the join or `join.status`
//!   reports it done; the tag only before the host's keys arrive, before
//!   it expires and from the host's newest record.
//! - **Grants:** `grants.list` (each with its role revision), `grant.add
//!   {role?}` (idempotent; a manual grant replaces automatic computer access),
//!   `grant.set_role` (an in-place role edit, see [`roles`]),
//!   `grant.remove` (journaled, see [`crate::revoke`]); events
//!   `grant.closed`, `grant.role_changed`, `store.failed`, `net.paused`
//!   and `net.resumed`. `grant.remove` also drops this computer's
//!   approvals, completion records and remembered routes for that
//!   identity. `grant.revoke_local` (see
//!   [`revoke_local`]) removes the grant through
//!   the same journal and keeps all of those: it ends only the peer's use
//!   of this computer, and this computer can still call the peer.
//! - **Asked for access:** `grant.add_connected {conn, name, role}` grants
//!   the peer of one of this channel's live connections, by the identity
//!   that connection authenticated (see [`connected`]).
//! - **Peers:** `peers.list`, `peer.add` (idempotent), `peer.forget`,
//!   `peer.addresses.set`, `approvals.list`, and `dial`, whose `conn.up`
//!   carries the role the peer gave this device and the route it came up on
//!   (see [`super::paths`]). `peer.add {offered}` keeps the routes a host
//!   offered beyond the automatic rule as suggestions.
//! - **Session:** `config.set {name}`.

use std::collections::HashMap;
use std::sync::{Arc, MutexGuard};

use mousse_net_core::grants::{Grant, GrantId, Role};
use mousse_net_core::pairing::{Arrival, InvitationId, InvitationKind, PairingCode, Ticket};
use mousse_net_core::ErrorCode;
use mousse_net_io::store::{
    hex, identity_from_hex, short_id, unhex, Approval, ApprovalStore, CompletionRecord,
    CompletionRelay, CompletionStore, PeerRecord, PeerStore, PeersLock, APPROVAL_SOURCE_TICKET,
};
use mousse_net_io::{ApprovalRequest, CodeEntry, HostEvent, NetError, NoCode};
use serde_json::{json, Map, Value};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use super::{error, Shared};
use crate::applog;
use crate::peer::{JoinRoute, JoinedVia};
use crate::revoke::Removed;

pub mod availability;
mod check;
mod connected;
mod direct;
mod probe;
mod revoke_local;
mod roles;

/// The requests this module answers.
pub const OPS: [&str; 29] = [
    "config.set",
    "invite.create",
    "routes.available",
    "join.check",
    "join.probe",
    "join.probe.cancel",
    "invite.cancel",
    "approval.answer",
    "join",
    "join.code",
    "join.cancel",
    "join.direct",
    "join.direct.cancel",
    "join.status",
    "join.ack",
    "grants.list",
    "grant.set_role",
    "grant.set_ways",
    "grant.add",
    "grant.remove",
    "grant.revoke_local",
    "peers.list",
    "peer.add",
    "peer.forget",
    "peer.addresses.set",
    "peer.route.remove",
    "grant.add_connected",
    "dial",
    "approvals.list",
];

/// Pairing state of one channel.
pub struct State {
    /// The device name sent in `PAIRED` and in joins.
    name: String,
    /// Invitations this channel made and has not seen end.
    invitations: Vec<InvitationId>,
    /// Approval questions waiting for an answer, by request id.
    approvals: HashMap<String, ApprovalRequest>,
    /// Joins running, by invitation (hex).
    joins: HashMap<String, Join>,
    /// Probes running (see [`probe`]).
    probes: Vec<probe::Probe>,
    /// Pair with IP, both sides (see [`direct`]).
    direct: direct::State,
}

/// A join running.
struct Join {
    /// The `join` request, answered when it ends.
    id: Value,
    task: JoinHandle<()>,
    /// Where `join.code` sends a link's code.
    codes: Option<mpsc::UnboundedSender<String>>,
}

impl State {
    pub fn new(name: String) -> Self {
        Self {
            name,
            invitations: Vec::new(),
            approvals: HashMap::new(),
            joins: HashMap::new(),
            probes: Vec::new(),
            direct: direct::State::default(),
        }
    }
}

fn state(shared: &Shared) -> MutexGuard<'_, State> {
    shared.pairing.lock().unwrap_or_else(|e| e.into_inner())
}

/// Set the device name: what `PAIRED` sends from now on, and what joins
/// send.
pub fn set_name(shared: &Shared, name: &str) -> Result<(), String> {
    shared.host.set_name(name).map_err(|e| e.to_string())?;
    state(shared).name = name.to_owned();
    Ok(())
}

/// A role as stored: older records hold its debug form (`Role("owner")`).
pub(super) fn role_text(stored: &str) -> String {
    stored
        .strip_prefix("Role(\"")
        .and_then(|r| r.strip_suffix("\")"))
        .unwrap_or(stored)
        .to_owned()
}

fn invitation_hex(id: &InvitationId) -> String {
    hex(&id.0)
}

fn parse_invitation(text: Option<&str>) -> Option<InvitationId> {
    let bytes = unhex(text?).ok()?;
    Some(InvitationId(bytes.try_into().ok()?))
}

/// The id of one approval question: the joining connection and the full
/// fingerprint of the device shown, so an answer never applies to another
/// device or a newer request.
fn request_id(req: &ApprovalRequest) -> String {
    format!("{}-{}", req.conn.0, hex(&req.joiner.fingerprint()))
}

fn grant_json(shared: &Shared, g: &Grant) -> Value {
    let mut row = json!({
        "relay": super::relay::grant_status(shared, g.id.0),
        "grant": g.id.0,
        // `account`: a device on this computer's Plus account
        // (docs/account-trust-design.md §8.2); `paired` otherwise.
        "source": match g.source {
            mousse_net_core::grants::GrantSource::Local => "paired",
            mousse_net_core::grants::GrantSource::Account { .. } => "account",
        },
        "identity": hex(g.identity.as_bytes()),
        "name": g.name,
        "role": g.role.as_str(),
        "ways": g.ways.names(),
        "revision": g.revision,
        "granted_at": g.granted_at.secs(),
        "expires_at": g.expires_at.map(|t| t.secs()),
        "receipt": g.enrolled_by.as_ref().map(invitation_hex),
        "connections": shared.host.connections_for(g.id),
        "version_refusal": version_refusal(shared, &hex(g.identity.as_bytes())),
    });
    if let mousse_net_core::grants::GrantSource::Account {
        account,
        endpoint,
        agreement,
        automatic: Some(local),
    } = g.source
    {
        use sha2::{Digest, Sha256};
        let mut binding = Sha256::new();
        binding.update(b"mousse-account-computer-binding-v1");
        binding.update(account.0);
        binding.update(local.0);
        binding.update(endpoint.0);
        binding.update(g.identity.as_bytes());
        binding.update(agreement.as_bytes());
        row["computer_binding"] = json!(hex(&binding.finalize()));
    }
    row
}

/// The device's last refusal for version (`docs/pair-with-ip-design.md`
/// §5), or null.
fn version_refusal(shared: &Shared, identity: &str) -> Value {
    shared
        .refusals
        .get(identity)
        .map_or(Value::Null, |r| r.json())
}

fn peer_json(shared: &Shared, p: &PeerRecord) -> Value {
    json!({
        "relay": p.pin().map(|pin| super::relay::peer_json(shared, &pin)).unwrap_or(Value::Null),
        "identity": p.identity,
        "name": p.name,
        "role": role_text(&p.role),
        "routes": p.routes,
        "addresses": p.addresses,
        "offered": p.offered,
        "last_route": p.last_route,
        "paired_at": p.paired_at,
        "version_refusal": version_refusal(shared, &p.identity),
    })
}

fn peers(shared: &Shared) -> PeerStore {
    PeerStore::in_dir(&shared.info.state_dir)
}

fn str_field<'a>(map: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    map.get(key).and_then(Value::as_str)
}

/// Answer one request in [`OPS`].
pub fn on_request(shared: &Arc<Shared>, id: Value, op: &str, map: &Map<String, Value>) {
    let reply = match op {
        "config.set" => match str_field(map, "name") {
            Some(name) => match set_name(shared, name) {
                Ok(()) => json!({"re": id}),
                Err(e) => error(&id, "bad_name", e),
            },
            None => error(&id, "bad_request", "config.set needs name"),
        },
        "invite.create" => invite(shared, &id, map),
        "routes.available" => availability::available(shared, &id, map),
        "join.check" => match check::check(shared, &id, map) {
            Some(reply) => reply,
            None => return,
        },
        "join.probe" => match probe::start(shared, &id, map) {
            Some(reply) => reply,
            None => return,
        },
        "join.probe.cancel" => match probe::cancel(shared, &id, map) {
            Some(reply) => reply,
            None => return,
        },
        "invite.cancel" => match parse_invitation(str_field(map, "invitation")) {
            Some(invitation) if direct::owns_invitation(shared, &invitation) => {
                direct::cancel_invitation(shared, &invitation);
                json!({"re": id})
            }
            Some(invitation) => {
                shared.host.cancel(&invitation);
                json!({"re": id})
            }
            None => error(&id, "bad_request", "invite.cancel needs invitation"),
        },
        "approval.answer" => answer(shared, &id, map),
        "join" => match start_join(shared, &id, map) {
            Some(reply) => reply,
            None => return,
        },
        "join.code" => submit_code(shared, &id, map),
        "join.cancel" => match cancel_join(shared, &id, map) {
            Some(reply) => reply,
            None => return,
        },
        "join.direct" => match direct::join(shared, &id, map) {
            Some(reply) => reply,
            None => return,
        },
        "join.direct.cancel" => match direct::cancel(shared, &id, map) {
            Some(reply) => reply,
            None => return,
        },
        // Without a ticket hash: the Pair with IP completions (1.2,
        // `docs/pair-with-ip-design.md` §4).
        "join.status" if !map.contains_key("ticket_hash") => direct::status(shared, &id, map),
        "join.status" => join_status(shared, &id, map),
        "join.ack" if map.contains_key("invitation") && !map.contains_key("ticket_hash") => {
            direct::ack(shared, &id, map)
        }
        "join.ack" => join_ack(shared, &id, map),
        "grants.list" => {
            let grants: Vec<Value> = shared
                .host
                .grants()
                .iter()
                .map(|g| grant_json(shared, g))
                .collect();
            json!({"re": id, "grants": grants})
        }
        "grant.set_role" => match roles::set_role(shared, &id, map) {
            Some(reply) => reply,
            None => return,
        },
        "grant.set_ways" => roles::set_ways(shared, &id, map),
        "grant.add" => add_grant(shared, &id, map),
        "grant.remove" => remove_grant(shared, &id, map),
        "grant.revoke_local" => revoke_local::revoke_local(shared, &id, map),
        "approvals.list" => super::paths::list_approvals(shared, &id, map),
        "peers.list" => match peers(shared).load() {
            Ok(list) => {
                json!({"re": id, "peers": list.iter().map(|p| peer_json(shared, p)).collect::<Vec<_>>()})
            }
            Err(e) => error(&id, "store_failed", e.to_string()),
        },
        "peer.add" => add_peer(shared, &id, map),
        "peer.forget" => forget_peer(shared, &id, map),
        "peer.addresses.set" => super::paths::set_addresses(shared, &id, map),
        "peer.route.remove" => super::paths::remove_route(shared, &id, map),
        "grant.add_connected" => connected::add_connected(shared, &id, map),
        "dial" => match str_field(map, "identity") {
            Some(_) if shared.removal.is_paused() => paused(shared, &id),
            Some(identity) => {
                tokio::spawn(super::paths::dial_op(
                    shared.clone(),
                    id,
                    identity.to_lowercase(),
                ));
                return;
            }
            None => error(&id, "bad_request", "dial needs identity"),
        },
        other => error(&id, "unknown_op", format!("unknown op {other:?}")),
    };
    shared.event(reply);
}

pub(super) fn paused(shared: &Shared, id: &Value) -> Value {
    let why = shared.removal.paused_reason().unwrap_or_default();
    error(
        id,
        "paused",
        format!("networking is paused until a removal is saved ({why})"),
    )
}

fn invite(shared: &Shared, id: &Value, map: &Map<String, Value>) -> Value {
    // Pair with IP: no ticket (see [`direct`]).
    if map.get("kind").and_then(Value::as_str) == Some("direct") {
        return direct::invite(shared, id, map);
    }
    invite_way(shared, id, map)
}

/// The reply to an `invite.create` that made `created` with `routes`,
/// which come from `ways`.
fn invite_reply(
    shared: &Shared,
    id: &Value,
    created: &mousse_net_core::pairing::CreatedInvitation,
    routes: &[String],
    ways: &[&str],
) -> Value {
    let invitation = created.ticket.invitation;
    state(shared).invitations.push(invitation);
    let mut reply = json!({
        "re": id,
        "invitation": invitation_hex(&invitation),
        "uri": created.fragment,
        "routes": routes,
        "expires_at": created.ticket.expires_at.secs(),
        "ways": ways,
    });
    // A link's first code. It is shown only to the owner, never logged, and
    // is not part of the link.
    if let Some((code, left)) = shared.host.invitation_code(&invitation) {
        reply["code"] = json!(code.as_str());
        reply["attempts_left"] = json!(left);
    }
    reply
}

/// `way_unavailable`, and why (a reason of `routes.available`).
fn way_unavailable(id: &Value, way: &str, reason: &str) -> Value {
    let mut reply = error(
        id,
        "way_unavailable",
        format!("this computer has nothing to offer for {way} now ({reason})"),
    );
    reply["reason"] = json!(reason);
    reply
}

/// `invite.create {kind?, way, route?, role?}`: a ticket that carries only the
/// chosen way's hints, or the one exact `route`, and pairs over that way
/// only: a joiner on another way is refused, and the grant it makes allows
/// that way alone. `way` is required. Every check comes before the
/// invitation exists, so a refusal leaves nothing behind.
fn invite_way(shared: &Shared, id: &Value, map: &Map<String, Value>) -> Value {
    if let Some(field) = map
        .keys()
        .find(|k| !matches!(k.as_str(), "id" | "op" | "kind" | "way" | "route" | "role"))
    {
        return error(
            id,
            "bad_request",
            format!("invite.create has no field {field:?}"),
        );
    }
    let kind = match map.get("kind") {
        None => InvitationKind::InPerson,
        Some(Value::String(k)) if k == "in_person" => InvitationKind::InPerson,
        Some(Value::String(k)) if k == "link" => InvitationKind::SendLink,
        Some(_) => return error(id, "bad_request", "kind is in_person or link"),
    };
    // Absent: owner.
    let role = match roles::optional_role(map) {
        Ok(role) => role.unwrap_or_else(Role::owner),
        Err(e) => return error(id, "bad_request", e),
    };
    // Must-fail control (tests only): a chosen way drops the role.
    let role = if cfg!(mousse_control = "way-invite-drops-role") {
        Role::owner()
    } else {
        role
    };
    let (way, pairs_over) = match map
        .get("way")
        .and_then(Value::as_str)
        .filter(|w| availability::WAYS.contains(w))
        .and_then(|w| Some((w, mousse_net_core::route_select::Way::from_name(w)?)))
    {
        Some(found) => found,
        None => {
            return error(
                id,
                "bad_request",
                "invite.create needs way: lan, tailnet, public, tunnel or relay",
            )
        }
    };
    let route = match map.get("route") {
        None => None,
        Some(Value::String(route)) => Some(route.as_str()),
        Some(_) => return error(id, "bad_request", "route is a hint text"),
    };
    if shared.removal.is_paused() {
        return way_unavailable(id, way, "paused");
    }
    let saved = match availability::saved_config(shared) {
        Ok(saved) => saved,
        Err(e) => return error(id, "store_failed", e),
    };
    let inventory = availability::inventory(shared);
    if way == "relay" {
        if let Some(e) = inventory.relay_store_failed() {
            return error(id, "store_failed", e.to_owned());
        }
    }
    // What the listener offers now is about to be replaced.
    if availability::restart_required(shared, &inventory, saved.as_ref(), way) {
        return way_unavailable(id, way, "restart_required");
    }
    let routes = availability::select(&inventory, way, route);
    if routes.is_empty() {
        let reason = if route.is_some() && !availability::select(&inventory, way, None).is_empty() {
            // The way offers routes, just not this one. For relay, capacity
            // and the grants store come before `route_not_offered`.
            if way == "relay" {
                match super::relay::slot_free(shared) {
                    Ok(true) => "route_not_offered",
                    Ok(false) => "relay_capacity",
                    Err(e) => return error(id, "store_failed", e),
                }
            } else {
                "route_not_offered"
            }
        } else {
            availability::unavailable_reason(shared, &inventory, saved.as_ref(), way)
        };
        return way_unavailable(id, way, reason);
    }
    let ways = availability::ways_of(&inventory, way, &routes);
    let carries_relay = routes
        .iter()
        .any(|r| mousse_net_core::relay_endpoint::RelayRoute::parse_hint(r).is_some());
    let made = if carries_relay {
        // The allow-set slot is checked and taken with the creation.
        super::relay::invite_with_slot(shared, || {
            shared
                .host
                .invite_as(kind, routes.clone(), pairs_over, role.clone())
        })
    } else {
        shared
            .host
            .invite_as(kind, routes.clone(), pairs_over, role)
            .map_err(super::relay::SlotRefused::Create)
    };
    match made {
        Ok(created) => invite_reply(shared, id, &created, &routes, &ways),
        Err(super::relay::SlotRefused::Full) => way_unavailable(id, way, "relay_capacity"),
        Err(super::relay::SlotRefused::Store(e)) => error(id, "store_failed", e),
        Err(super::relay::SlotRefused::Create(e)) => error(id, "refused", e.to_string()),
    }
}

fn answer(shared: &Shared, id: &Value, map: &Map<String, Value>) -> Value {
    let Some(request) = str_field(map, "request") else {
        return error(id, "bad_request", "approval.answer needs request");
    };
    let yes = map.get("yes").and_then(Value::as_bool).unwrap_or(false);
    // Checked before the request is taken, so a bad answer leaves it
    // waiting. A role only makes sense with yes.
    let role = match roles::optional_role(map) {
        Ok(Some(_)) if !yes => return error(id, "bad_request", "a role goes with yes only"),
        Ok(role) => role,
        Err(e) => return error(id, "bad_request", e),
    };
    // An account phone (docs/account-trust-design.md §15): allow with the
    // role, block with `deny`, or "Not now".
    if request.starts_with(crate::plus::account::ACCOUNT_REQUEST_PREFIX) {
        let deny = map.get("deny").and_then(Value::as_bool).unwrap_or(false);
        if deny && yes {
            return error(id, "bad_request", "deny goes with yes: false");
        }
        // `computers` (§16): the account's other computers that allow it
        // too, by endpoint (hex).
        let computers: Vec<[u8; 16]> = match map.get("computers") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(list)) => {
                let parsed: Option<Vec<[u8; 16]>> = list
                    .iter()
                    .map(|c| {
                        let bytes = mousse_net_io::store::unhex(c.as_str()?).ok()?;
                        <[u8; 16]>::try_from(bytes.as_slice()).ok()
                    })
                    .collect();
                match parsed {
                    Some(list) => list,
                    None => {
                        return error(id, "bad_request", "computers is a list of endpoints (hex)")
                    }
                }
            }
            Some(_) => return error(id, "bad_request", "computers is a list of endpoints (hex)"),
        };
        let Some(account) = shared.engine.account() else {
            return error(id, "no_request", "no such approval request is waiting");
        };
        return match account.answer(&shared.engine, request, yes, deny, role, &computers) {
            Ok(n) => json!({"re": id, "shared": n}),
            Err((code, why)) => error(id, code, why),
        };
    }
    // A Pair with IP request keeps its prompt until the host ends it.
    if let Some(reply) = direct::answer(shared, id, request, yes, role.clone()) {
        return reply;
    }
    let Some(req) = state(shared).approvals.remove(request) else {
        return error(id, "no_request", "no such approval request is waiting");
    };
    if !yes {
        shared.host.decline(&req.invitation);
        return json!({"re": id});
    }
    match shared.host.approve_as(&req, role) {
        Ok(()) => json!({"re": id}),
        Err(e) => error(id, "stale", e.to_string()),
    }
}

/// Start a join; `None` when the reply comes from the join itself.
fn start_join(shared: &Arc<Shared>, id: &Value, map: &Map<String, Value>) -> Option<Value> {
    let Some(text) = str_field(map, "ticket") else {
        return Some(error(id, "bad_request", "join needs ticket"));
    };
    let ticket = match crate::peer::parse_ticket(text) {
        Ok(t) => t,
        Err(e) => return Some(error(id, "bad_ticket", e)),
    };
    // 1.0 apps send no arrival: their tickets came from the in-app scanner.
    let came = match came_from(map, Some(Arrival::InAppScan)) {
        Ok(came) => came,
        Err(why) => return Some(error(id, "bad_request", why)),
    };
    let approved: Vec<String> = match map.get("approved") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(list)) => {
            match list.iter().map(Value::as_str).collect::<Option<Vec<_>>>() {
                Some(list) => list.into_iter().map(str::to_owned).collect(),
                None => return Some(error(id, "bad_request", "approved is a list of routes")),
            }
        }
        Some(_) => return Some(error(id, "bad_request", "approved is a list of routes")),
    };
    // A Mousse relay approved by its key stands for its fleet endpoints.
    let approved: Vec<String> = approved
        .into_iter()
        .flat_map(|a| match a.starts_with(super::relay::MOUSSE_RELAY_PREFIX) {
            true => super::relay::destinations(shared, &a).unwrap_or_default(),
            false => vec![a],
        })
        .collect();
    let arrival = match admit(shared, id, &ticket, &came) {
        Ok(arrival) => arrival,
        Err(reply) => return Some(reply),
    };
    let pinned = map.get("pinned").and_then(Value::as_bool).unwrap_or(false);
    let key = invitation_hex(&ticket.invitation);
    let mut st = state(shared);
    if st.joins.contains_key(&key) {
        return Some(error(id, "busy", "a join with this ticket is running"));
    }
    let (codes, typed) = match ticket.kind {
        InvitationKind::SendLink => {
            let (tx, rx) = mpsc::unbounded_channel();
            (Some(tx), Some(rx))
        }
        InvitationKind::InPerson => (None, None),
    };
    let task = tokio::spawn(join(
        shared.clone(),
        id.clone(),
        ticket,
        key.clone(),
        JoinAsk {
            arrival,
            pinned,
            approved,
            typed,
        },
        st.name.clone(),
    ));
    st.joins.insert(
        key,
        Join {
            id: id.clone(),
            task,
            codes,
        },
    );
    None
}

/// How a ticket reached this computer, as `join`, `join.check` and
/// `join.probe` take it: `arrival` (`scan` or `link`) and, with `link`, the
/// host's short device id the person `confirmed` against the host's screen.
pub(super) struct Came {
    pub arrival: Arrival,
    pub confirmed: Option<String>,
}

/// Reads `arrival` (`default` when absent; required when `None`) and
/// `confirmed`, or why they are malformed.
pub(super) fn came_from(
    map: &Map<String, Value>,
    default: Option<Arrival>,
) -> Result<Came, &'static str> {
    let arrival = match (str_field(map, "arrival"), default) {
        (Some("scan"), _) => Arrival::InAppScan,
        (Some("link"), _) => Arrival::Link,
        (None, Some(default)) if matches!(map.get("arrival"), None | Some(Value::Null)) => default,
        _ => return Err("arrival is scan or link"),
    };
    let confirmed = match map.get("confirmed") {
        None | Some(Value::Null) => None,
        Some(Value::String(id)) if arrival == Arrival::Link => Some(id.clone()),
        Some(Value::String(_)) => return Err("confirmed goes with arrival link"),
        Some(_) => return Err("confirmed is a short device id"),
    };
    Ok(Came { arrival, confirmed })
}

/// Whether `typed` names the short device id `id` (16 hex digits), however
/// it was spaced, dashed or cased as shown.
fn same_device(typed: &str, id: &str) -> bool {
    let typed: String = typed
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_lowercase())
        .collect();
    typed.len() == id.len() && typed == id
}

/// The refusals `join`, `join.check` and `join.probe` share before the
/// ticket's flow record is read: the arrival an in-person ticket needs,
/// and the pause. The arrival to join with, or the error reply.
///
/// An in-person ticket skips the code, so it pairs only when its host is
/// the one on the screen in front of the person: scanned from it, or a link
/// whose host short device id the person confirmed against that screen
/// (`confirmed`). A plain link, or one confirmed with another id, may have
/// been swapped and is refused before anything is dialled.
fn admit(shared: &Shared, id: &Value, ticket: &Ticket, came: &Came) -> Result<Arrival, Value> {
    let mut arrival = came.arrival;
    if ticket.kind == InvitationKind::InPerson && arrival == Arrival::Link {
        let host = short_id(&ticket.host_identity);
        let confirmed = came.confirmed.as_deref().is_some_and(|typed| {
            // Must-fail control: any confirmed id is taken as the host's.
            cfg!(mousse_control = "confirmed-link-any-id") || same_device(typed, &host)
        });
        // Must-fail control: the link is taken as a scan.
        if confirmed || cfg!(mousse_control = "link-accepts-kind1") {
            arrival = Arrival::InAppScan;
        } else if came.confirmed.is_some() {
            return Err(error(
                id,
                "pairing_failed",
                "the confirmed device id is not this link's host (PAIRING_FAILED)",
            ));
        } else {
            return Err(error(
                id,
                "pairing_failed",
                "an in-person ticket pairs only when scanned from the host's screen, or as a \
                 link with its host's device id confirmed (PAIRING_FAILED)",
            ));
        }
    }
    if shared.removal.is_paused() {
        return Err(paused(shared, id));
    }
    Ok(arrival)
}

/// What a join of `ticket` dials, in order: the ticket's private-range
/// hints and the ones the owner approved (§1.3), then its relay routes the
/// owner approved (Phase 3 B.7).
struct JoinPlan {
    /// `approved`, in canonical form.
    approved_routes: Vec<String>,
    /// The relay routes, with the invitation's tag.
    relays: Vec<(mousse_net_core::relay_endpoint::RelayRoute, [u8; 32])>,
    candidates: Vec<JoinRoute>,
}

fn join_plan(shared: &Shared, ticket: &Ticket, approved: &[String]) -> JoinPlan {
    let policy = shared.caller.addr_policy().clone();
    let approved_routes = super::paths::canonical_list(Some(&json!(approved)));
    let relays = super::relay::join_candidates(ticket, approved);
    let candidates: Vec<JoinRoute> =
        super::paths::ticket_candidates(&policy, &ticket.routes, &approved_routes)
            .into_iter()
            .map(JoinRoute::Local)
            .chain(relays.iter().map(|(route, tag)| JoinRoute::Relay {
                route: route.clone(),
                tag: *tag,
            }))
            .collect();
    JoinPlan {
        approved_routes,
        relays,
        candidates,
    }
}

/// What a `join` asked for.
struct JoinAsk {
    arrival: Arrival,
    pinned: bool,
    /// The ticket hints the owner approved at Connect.
    approved: Vec<String>,
    /// A link's codes, from `join.code`.
    typed: Option<mpsc::UnboundedReceiver<String>>,
}

/// Where a link join asks for its code: the app, through
/// `join.code_needed` (or `join.attempt_failed` after a wrong code), and
/// `join.code`.
struct ChannelCode {
    shared: Arc<Shared>,
    invitation: String,
    typed: mpsc::UnboundedReceiver<String>,
}

impl CodeEntry for ChannelCode {
    async fn code(&mut self, retry: Option<u8>) -> Option<String> {
        self.ask(retry.unwrap_or(0), retry.is_some()).await
    }

    async fn ask(&mut self, attempts_left: u8, retry: bool) -> Option<String> {
        // Every `join.code` is a code the owner submitted, so one sent
        // early is kept for this ask rather than dropped.
        let ev = if retry {
            "join.attempt_failed"
        } else {
            "join.code_needed"
        };
        self.shared.event(json!({
            "ev": ev,
            "invitation": self.invitation,
            "attempts_left": attempts_left,
        }));
        self.typed.recv().await
    }
}

async fn join(
    shared: Arc<Shared>,
    id: Value,
    ticket: Ticket,
    key: String,
    ask: JoinAsk,
    name: String,
) {
    let JoinAsk {
        arrival,
        pinned,
        approved,
        typed,
    } = ask;
    let JoinPlan {
        approved_routes,
        relays,
        mut candidates,
    } = join_plan(&shared, &ticket, &approved);
    // The ticket's relay routes are tried only once the ticket's tag is
    // sealed, so the way back through the relay can be stored
    // (pairing-flow design §9).
    let sealed = if relays.is_empty() {
        None
    } else {
        match super::relay::seal_join_tag(&shared, &ticket) {
            Ok(sealed) => Some(sealed),
            Err(e) => {
                applog::line(format!("sealing a ticket's relay tag failed: {e}"));
                None
            }
        }
    };
    let unsealed = sealed.is_none() && !relays.is_empty();
    if unsealed {
        candidates.retain(|c| !matches!(c, JoinRoute::Relay { .. }));
    }
    // A removal of the host while the join runs (`peer.forget`, or a
    // removal of its grant here) wins: the join stores nothing, or what it
    // stored goes with the removal.
    let pin = ticket.host_identity;
    // The path it opens is closed by a `peer.forget` only; a removal of the
    // grant here keeps the peer's paths but voids the join.
    let gen = shared.peer_gen(&pin);
    let joins = shared.join_gen(&pin);
    let wanted = || shared.join_gen(&pin) == joins;
    let result = if candidates.is_empty() && unsealed {
        Err(crate::peer::Failure {
            text: "the ticket's relay routes need its tag stored sealed, and sealing it failed"
                .into(),
            reason: "store".into(),
        })
    } else if candidates.is_empty() {
        Err(crate::peer::Failure {
            text: "the ticket has no private-range address and none it lists was approved".into(),
            reason: "no_route".into(),
        })
    } else {
        let progress = |route: &str| {
            shared.event(json!({
                "ev": "join.progress",
                "invitation": key,
                "step": "connecting",
                "route": route,
            }));
        };
        // A link join keeps its relay writes in its completion record and
        // makes them under the peers lock with the rest (pairing-flow
        // design §9).
        let replay = |held: &PeersLock<'_>, done: &CompletionRecord| {
            super::relay::replay_completion(&shared, held, done)
        };
        let prepare = |held: &PeersLock<'_>, at: u64, relay: Option<&mut CompletionRelay>| {
            super::relay::prepare_completion(&shared, held, &ticket, at, relay)
        };
        let link = (ticket.kind == InvitationKind::SendLink).then(|| crate::peer::LinkJoin {
            approved: approved.as_slice(),
            relay: super::relay::completion_relay(&ticket, &approved, sealed.as_deref()),
            prepare: &prepare,
            replay: &replay,
        });
        match typed {
            Some(typed) => {
                let mut codes = ChannelCode {
                    shared: shared.clone(),
                    invitation: key.clone(),
                    typed,
                };
                crate::peer::join_routes(
                    &shared.caller,
                    &peers(&shared),
                    &ticket,
                    arrival,
                    &name,
                    &candidates,
                    pinned,
                    link,
                    &mut codes,
                    progress,
                    wanted,
                )
                .await
            }
            None => {
                crate::peer::join_routes(
                    &shared.caller,
                    &peers(&shared),
                    &ticket,
                    arrival,
                    &name,
                    &candidates,
                    pinned,
                    link,
                    &mut NoCode,
                    progress,
                    wanted,
                )
                .await
            }
        }
    };
    // A cancel that came first has answered already.
    if state(&shared).joins.remove(&key).is_none() {
        if let Ok((conn, _, _, _)) = result {
            conn.close(ErrorCode::Cancelled);
        }
        return;
    }
    let reply = match result {
        Ok((conn, record, already, reached)) => {
            let role = (record.role != "unknown").then(|| role_text(&record.role));
            applog::line(format!(
                "joined {} ({})",
                short_id(&ticket.host_identity),
                if already { "already paired" } else { "paired" }
            ));
            let over = match &reached {
                JoinedVia::Local(reached) => reached.route.uri(),
                JoinedVia::Relay(route) => route.endpoint.destination(),
            };
            // A link join stored its approvals with its completion record.
            let linked = ticket.kind == InvitationKind::SendLink && !already;
            if !linked {
                let added =
                    mousse_net_core::route_select::added_at_pairing(&approved_routes, &over);
                store_ticket_approvals(&shared, &ticket, &over, if already { &[] } else { &added });
            }
            shared.forget_routes(&ticket.host_identity);
            if linked {
                crate::peer::crash_point("link-joined");
            }
            // A link join that paired made its relay writes with its
            // completion record, under the peers lock; others make them
            // now. Must-fail controls: they are made now as well, after the
            // lock was let go (so after a removal meanwhile too), or only
            // now.
            let after = !linked
                || cfg!(mousse_control = "relay-replay-after-forget")
                || cfg!(mousse_control = "completion-omits-relay-admission");
            let (route, via) = match reached {
                JoinedVia::Local(reached) => (super::paths::route_json(&reached), None),
                JoinedVia::Relay(route) => {
                    let kind = super::relay::relay_kind(&shared, &route.relay, &route.endpoint);
                    (super::relay::route_json(&route, kind, false), Some(route))
                }
            };
            if after {
                super::relay::after_join(
                    &shared,
                    &ticket,
                    &approved,
                    via.as_ref(),
                    sealed.as_deref(),
                    !already,
                );
            }
            let fields = json!({"dir": "out", "role": role, "route": route});
            match shared.add_outbound(conn, gen, fields) {
                Ok(no) => {
                    if let Some(route) = via {
                        shared.set_via(no, route);
                    }
                    json!({
                        "re": id,
                        "identity": hex(ticket.host_identity.as_bytes()),
                        "name": record.name,
                        "role": role,
                        "already": already,
                        "conn": no,
                        "ticket_hash": hex(&ticket.hash()),
                    })
                }
                Err(super::Stale::Paused) => paused(&shared, &id),
                // A join checks no route generation: never rerouted.
                Err(super::Stale::Forgotten | super::Stale::Rerouted) => error(
                    &id,
                    "forgotten",
                    "the host was removed while this device was joining it",
                ),
            }
        }
        Err(f) => error(&id, &f.reason, f.text),
    };
    shared.event(reply);
}

/// Stop a join; `None` when the reply comes once it has stopped. The
/// replies wait until the join has let go of its ticket, so a join of the
/// same ticket started after them is not refused as one in progress.
fn cancel_join(shared: &Arc<Shared>, id: &Value, map: &Map<String, Value>) -> Option<Value> {
    let Some(key) = str_field(map, "invitation").map(str::to_lowercase) else {
        return Some(error(id, "bad_request", "join.cancel needs invitation"));
    };
    let Some(join) = state(shared).joins.remove(&key) else {
        return Some(error(
            id,
            "no_join",
            "no join with that invitation is running",
        ));
    };
    join.task.abort();
    let (shared, id) = (shared.clone(), id.clone());
    tokio::spawn(async move {
        let _ = join.task.await;
        shared.event(error(&join.id, "cancelled", "the join was cancelled"));
        shared.event(json!({"re": id}));
    });
    None
}

/// `join.code {invitation, code}`: the code typed for a link join. A code
/// that is not six digits is `bad_code` and spends no attempt.
fn submit_code(shared: &Shared, id: &Value, map: &Map<String, Value>) -> Value {
    let Some(key) = str_field(map, "invitation").map(str::to_lowercase) else {
        return error(id, "bad_request", "join.code needs invitation");
    };
    let Some(text) = str_field(map, "code") else {
        return error(id, "bad_request", "join.code needs code");
    };
    let digits: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    if PairingCode::parse(&digits).is_none() {
        return error(id, "bad_code", "the code is six digits");
    }
    let st = state(shared);
    match st.joins.get(&key).and_then(|j| j.codes.as_ref()) {
        Some(codes) if codes.send(digits).is_ok() => json!({"re": id}),
        _ => error(
            id,
            "no_join",
            "no link join with that invitation is running",
        ),
    }
}

fn ticket_hash(map: &Map<String, Value>) -> Option<[u8; 32]> {
    unhex(str_field(map, "ticket_hash")?).ok()?.try_into().ok()
}

/// `join.status {ticket_hash}`: how a link join of that ticket stands. A
/// completion record is replayed first (Phase 1b §5.4): the host's row,
/// its approvals and the settled pending mark, so `done` is only answered
/// once all three are stored.
fn join_status(shared: &Shared, id: &Value, map: &Map<String, Value>) -> Value {
    let Some(hash) = ticket_hash(map) else {
        return error(id, "bad_request", "join.status needs ticket_hash (hex)");
    };
    let stale = Some((
        shared.caller.now().secs(),
        shared.limits.join_done_keep_secs(),
    ));
    // Must-fail control: recovery saves the pin alone.
    let full = !cfg!(mousse_control = "done-pin-only");
    let replay = |held: &PeersLock<'_>, done: &CompletionRecord| {
        super::relay::replay_completion(shared, held, done)
    };
    let done =
        match crate::peer::replay_completion(&shared.info.state_dir, &hash, full, stale, &replay) {
            Ok(done) => done,
            Err(e) => return error(id, "store_failed", e.to_string()),
        };
    if let Some(done) = &done {
        if let Err(e) = shared.caller.settle_stored(&hash) {
            return error(id, "store_failed", e.to_string());
        }
        if let Ok(identity) = identity_from_hex(&done.host_identity) {
            shared.keep.kick(super::paths::Kick::Reset(Some(identity)));
        }
    }
    let record = match shared.caller.flow_record(&hash) {
        Ok(record) => record,
        Err(e) => return error(id, "store_failed", e.to_string()),
    };
    json!({
        "re": id,
        "done": done.map(|d| json!({
            "identity": d.host_identity,
            "name": d.peer.name,
            "role": role_text(&d.peer.role),
        })),
        "pending": record.is_some_and(|r| r.outcome_pending),
        "attempts_left": record.map_or(shared.caller.attempts_per_flow(), |r| r.attempts_left),
    })
}

/// `join.ack {ticket_hash}`: the app stored the outcome; drop the
/// completion record.
fn join_ack(shared: &Shared, id: &Value, map: &Map<String, Value>) -> Value {
    let Some(hash) = ticket_hash(map) else {
        return error(id, "bad_request", "join.ack needs ticket_hash (hex)");
    };
    match CompletionStore::in_dir(&shared.info.state_dir).remove(&hash) {
        Ok(removed) => json!({"re": id, "removed": removed}),
        Err(e) => error(id, "store_failed", e.to_string()),
    }
}

/// Recover the kept Pair with IP records, at start, before the first
/// request is read.
pub fn resume_direct_now(shared: &Arc<Shared>) {
    direct::resume(shared);
}

/// Drop the completion records whose ticket expired more than
/// `JOIN_DONE_KEEP_SECS` ago. Runs once at start, after the channel is up.
pub async fn prune_completions(shared: Arc<Shared>) {
    let dir = shared.info.state_dir.clone();
    let now = shared.caller.now().secs();
    let keep = shared.limits.join_done_keep_secs();
    let pruned =
        tokio::task::spawn_blocking(move || CompletionStore::in_dir(&dir).prune(now, keep)).await;
    if let Ok(Err(e)) = pruned {
        applog::line(format!("dropping old link completion records failed: {e}"));
    }
}

/// A join with no completion record went over `over`, which is removed no
/// more, and the ticket's hints the owner approved become `ticket`
/// approvals for its host (§1.3). Private literals need none.
fn store_ticket_approvals(shared: &Shared, ticket: &Ticket, over: &str, approved: &[String]) {
    let policy = shared.caller.addr_policy().clone();
    let key = hex(ticket.host_identity.as_bytes());
    let at = crate::peer::now_secs();
    let approval = |destination: String| Approval {
        identity: key.clone(),
        destination,
        source: APPROVAL_SOURCE_TICKET.into(),
        at,
    };
    let entries: Vec<Approval> = super::paths::ticket_candidates(&policy, &ticket.routes, approved)
        .into_iter()
        .filter(|r| !policy.automatic(r) && approved.contains(&r.uri()))
        .map(|r| approval(r.uri()))
        .collect();
    let peers = peers(shared);
    let stored = peers.lock().and_then(|held| {
        let approvals = ApprovalStore::in_dir(&shared.info.state_dir);
        approvals.paired_over(&held, &approval(over.to_owned()))?;
        approvals.add(&held, &entries)
    });
    if let Err(e) = stored {
        applog::line(format!("saving approvals failed: {e}"));
    }
}

/// The host `identity` lost its grant here: no completion record may bring
/// it back (Phase 1b §5.4). Under the peers lock: the join generation a
/// join checks before it stores the host advances, so a join that has not
/// stored its record yet stores nothing; the host's pairings end on its
/// relay entry, so a record a failed delete leaves restores no relay
/// writes; and its records are deleted. The peer stays paired, so its
/// paths, their dials and renewals (`Core::peer_gen`) are left alone.
///
/// Returns the drop of its Pair with IP records (see
/// [`crate::peer::Dropped`]); the other failures are logged.
fn forget_completions(shared: &Shared, identity: &str) -> Result<(), NetError> {
    let peers = peers(shared);
    let held = peers.lock();
    if let Ok(pin) = identity_from_hex(identity) {
        super::lock(&shared.core).void_joins(pin);
    }
    let held = held?;
    if let Err(e) = super::relay::end_pairings(shared, &held, identity) {
        applog::line(format!(
            "ending the removed host's relay pairings failed: {e}"
        ));
    }
    let dropped = crate::peer::drop_completions(&shared.info.state_dir, &held, identity);
    drop(held);
    match dropped {
        Ok(dropped) => {
            settle(shared, &dropped.tickets);
            dropped.direct
        }
        Err(e) => {
            applog::line(format!("dropping link completion records failed: {e}"));
            Ok(())
        }
    }
}

/// Clear the pending marks of `tickets`, whose completion records a
/// removal dropped, so repeating their joins cannot pair again.
fn settle(shared: &Shared, tickets: &[[u8; 32]]) {
    for hash in tickets {
        if let Err(e) = shared.caller.settle_stored(hash) {
            applog::line(format!("clearing a pending pairing mark failed: {e}"));
        }
    }
}

fn add_grant(shared: &Arc<Shared>, id: &Value, map: &Map<String, Value>) -> Value {
    let identity = match str_field(map, "identity").map(identity_from_hex) {
        Some(Ok(identity)) => identity,
        _ => return error(id, "bad_request", "grant.add needs identity (hex)"),
    };
    let Some(name) = str_field(map, "name") else {
        return error(id, "bad_request", "grant.add needs name");
    };
    let receipt = match map.get("receipt") {
        None | Some(Value::Null) => None,
        Some(v) => match parse_invitation(v.as_str()) {
            Some(r) => Some(r),
            None => return error(id, "bad_request", "receipt is an invitation id (hex)"),
        },
    };
    let role = match roles::optional_role(map) {
        Ok(role) => role,
        Err(e) => return error(id, "bad_request", e),
    };
    // Required: the ways the device may come in on (SSH add gives `ssh`,
    // pairing back the ways it may use).
    let ways = match roles::optional_ways(map) {
        Ok(Some(ways)) => ways,
        Ok(None) => return error(id, "bad_request", "grant.add needs ways"),
        Err(e) => return error(id, "bad_request", e),
    };
    // Absent: owner for a new grant. An existing non-automatic grant
    // comes back with its own role and ways.
    match shared
        .host
        .add_grant_as(identity, name.to_owned(), receipt, role, ways)
    {
        Ok((grant, already)) => {
            super::relay::granted(shared, &identity);
            json!({
                "re": id,
                "grant": grant.id.0,
                "role": grant.role.as_str(),
                "ways": grant.ways.names(),
                "already": already,
            })
        }
        Err(e @ NetError::Store(_)) => error(
            id,
            "store_failed",
            format!("the grant is in effect but saving it failed ({e}); repeat grant.add"),
        ),
        Err(e) => error(id, "refused", e.to_string()),
    }
}

fn remove_grant(shared: &Shared, id: &Value, map: &Map<String, Value>) -> Value {
    let Some(grant) = map.get("grant").and_then(Value::as_u64) else {
        return error(id, "bad_request", "grant.remove needs grant");
    };
    // Looked up and removed, committed or provisional, in one host call:
    // what it removed names the device, unless the device keeps an older
    // committed grant, which stays with its records.
    let (removed, what) = match shared.removal.remove_detailed(GrantId(grant)) {
        Ok((removed, what)) => (Ok(removed), what),
        Err(e) => (Err(e), None),
    };
    if matches!(removed, Ok(Removed::Saved | Removed::Paused)) {
        super::reset_unserved(shared);
    }
    if let Some(what) = what.filter(|w| !w.still_granted) {
        // Its approvals go too (§1.3), with any completion record.
        let dropped = forget_completions(shared, &hex(what.identity.as_bytes()));
        shared.clear_route_cache_after_grant_removal(&what.identity);
        if let Err(e) = dropped {
            // The grant is gone; the records naming its device stay fenced
            // and are dropped on a later removal or at start.
            applog::line(format!(
                "dropping the Pair with IP records of a removed device failed: {e}"
            ));
            return error(
                id,
                "store_failed",
                "the grant is removed, but records naming its device could not be dropped yet; they stay blocked and are dropped later",
            );
        }
    }
    match removed {
        Ok(Removed::Gone) => json!({"re": id, "removed": false}),
        Ok(Removed::ManagedByAccount) => error(
            id,
            "managed_by_account",
            "this device gets access from your Mousse Plus account: unlink it there, or block it here",
        ),
        Ok(Removed::Saved) => json!({"re": id, "removed": true}),
        Ok(Removed::Paused) => json!({"re": id, "removed": true, "paused": true}),
        Err(e) => {
            applog::line(format!("journaling a removal failed: {}", e.0));
            error(id, "journal_failed", "Couldn't remove; try again")
        }
    }
}

fn add_peer(shared: &Arc<Shared>, id: &Value, map: &Map<String, Value>) -> Value {
    let identity = match str_field(map, "identity").map(identity_from_hex) {
        Some(Ok(identity)) => identity,
        _ => return error(id, "bad_request", "peer.add needs identity (hex)"),
    };
    let Some(name) = str_field(map, "name") else {
        return error(id, "bad_request", "peer.add needs name");
    };
    // The routes a host sends when it pairs back: private ranges only;
    // the others it offered are suggestions, never dialled (§1.3).
    let policy = shared.caller.addr_policy().clone();
    let routes = match super::paths::parse_routes(&policy, map.get("routes")) {
        Ok(routes) => routes,
        Err(e) => return error(id, "bad_route", e),
    };
    let offered = match super::paths::parse_offered(&policy, map.get("offered")) {
        Ok(offered) => offered,
        Err(e) => return error(id, "bad_route", e),
    };
    // 1a grants are owner grants (`grant.add` makes no other).
    let role = str_field(map, "role").unwrap_or("owner").to_owned();
    let mut already = false;
    let updated = peers(shared).update(|list| {
        let key = hex(identity.as_bytes());
        match list.iter_mut().find(|p| p.identity == key) {
            Some(p) => {
                already = true;
                p.name = name.to_owned();
                p.role = role.clone();
                for r in &routes {
                    if !p.routes.contains(r) {
                        p.routes.push(r.clone());
                    }
                }
                for r in &offered {
                    if !p.offered.contains(r) {
                        p.offered.push(r.clone());
                    }
                }
            }
            None => list.push(PeerRecord {
                name: name.to_owned(),
                identity: key,
                role: role.clone(),
                routes: routes.clone(),
                last_route: None,
                addresses: Vec::new(),
                offered: offered.clone(),
                paired_at: crate::peer::now_secs(),
            }),
        }
    });
    match updated {
        Ok(()) => {
            shared.keep.kick(super::paths::Kick::Reset(Some(identity)));
            super::relay::use_offers(shared, &identity);
            json!({"re": id, "already": already})
        }
        Err(e) => error(id, "store_failed", e.to_string()),
    }
}

fn forget_peer(shared: &Shared, id: &Value, map: &Map<String, Value>) -> Value {
    let identity = match str_field(map, "identity").map(identity_from_hex) {
        Some(Ok(identity)) => identity,
        _ => return error(id, "bad_request", "peer.forget needs identity (hex)"),
    };
    let key = hex(identity.as_bytes());
    let mut forgotten = false;
    // The row, its approvals and any completion record naming it go
    // together, under the peers lock.
    let store = peers(shared);
    let updated = store.lock().and_then(|held| {
        held.update(|list| {
            let before = list.len();
            list.retain(|p| p.identity != key);
            forgotten = list.len() != before;
        })?;
        // Under the peers lock, which a join checks the generation under
        // before it stores the host: it stores before this or not at all.
        {
            let mut core = super::lock(&shared.core);
            *core.peer_gen.entry(identity).or_default() += 1;
            core.void_joins(identity);
        }
        shared.select.forget(&identity);
        super::path_choice::forget(shared, &identity);
        let dir = &shared.info.state_dir;
        ApprovalStore::in_dir(dir).forget_identity(&held, &key)?;
        crate::peer::drop_completions(dir, &held, &key)
    });
    let direct = match updated {
        Ok(dropped) => {
            settle(shared, &dropped.tickets);
            dropped.direct
        }
        Err(e) => return error(id, "store_failed", e.to_string()),
    };
    shared.forget_routes(&identity);
    super::relay::forget_peer(shared, &identity);
    // Its outbound connections go with it, and so do those still opening:
    // a dial or renewal that started before publishes nothing.
    let core = super::lock(&shared.core);
    for entry in core.conns.values() {
        if !entry.inbound && entry.identity == identity {
            entry.conn.close(ErrorCode::Cancelled);
        }
    }
    drop(core);
    if let Err(e) = direct {
        // The host stays journaled, so fenced, until the drop finishes on a
        // later removal or at start.
        applog::line(format!(
            "dropping the Pair with IP records of a forgotten host failed: {e}"
        ));
        return error(
            id,
            "store_failed",
            "the device is forgotten, but records naming it could not be dropped yet; they stay blocked and are dropped later",
        );
    }
    json!({"re": id, "forgotten": forgotten})
}

/// A host event, as app events.
pub fn host_event(shared: &Shared, event: HostEvent) {
    let value = match event {
        HostEvent::ApprovalRequested(req) => {
            let mut st = state(shared);
            if !st.invitations.contains(&req.invitation) {
                drop(st);
                // Not an invitation of this channel: nobody can answer.
                shared.host.decline(&req.invitation);
                return;
            }
            let request = request_id(&req);
            let value = json!({
                "ev": "approval",
                "request": request,
                "invitation": invitation_hex(&req.invitation),
                "identity": hex(req.joiner.as_bytes()),
                "device": short_id(&req.joiner),
                "name": req.name,
            });
            st.approvals.insert(request, req);
            value
        }
        // A link's code, each time a new one shows (never logged).
        HostEvent::ShowCode {
            invitation,
            code,
            attempts_left,
        } => {
            if !state(shared).invitations.contains(&invitation) {
                return;
            }
            json!({
                "ev": "invite.code",
                "invitation": invitation_hex(&invitation),
                "code": code.as_str(),
                "attempts_left": attempts_left,
            })
        }
        HostEvent::Enrolled {
            invitation,
            grant,
            identity,
            role,
        } => {
            applog::line(format!(
                "enrolled grant {} {}",
                grant.0,
                short_id(&identity)
            ));
            super::relay::on_enrolled(shared, &invitation, grant.0);
            let mut st = state(shared);
            st.invitations.retain(|i| *i != invitation);
            st.approvals.retain(|_, r| r.invitation != invitation);
            json!({
                "ev": "enrolled",
                "invitation": invitation_hex(&invitation),
                "grant": grant.0,
                "identity": hex(identity.as_bytes()),
                "role": role.as_str(),
            })
        }
        HostEvent::RoleChanged {
            grant,
            role,
            revision,
        } => json!({
            "ev": "grant.role_changed",
            "grant": grant.0,
            "role": role.as_str(),
            "revision": revision,
        }),
        HostEvent::InvitationEnded { invitation, reason } => {
            super::relay::on_invitation_ended(shared, &invitation);
            let mut st = state(shared);
            st.invitations.retain(|i| *i != invitation);
            st.approvals.retain(|_, r| r.invitation != invitation);
            json!({
                "ev": "invite.ended",
                "invitation": invitation_hex(&invitation),
                "reason": reason.name(),
            })
        }
        HostEvent::ChannelsClosed { grant, connections } => json!({
            "ev": "grant.closed",
            "grant": grant.0,
            "connections": connections,
        }),
        HostEvent::StoreFailed(reason) => {
            applog::line(format!("saving grants failed: {reason}"));
            json!({"ev": "store.failed", "reason": reason})
        }
        HostEvent::Direct(event) => match direct::host_event(shared, event) {
            Some(value) => value,
            None => return,
        },
        // A device on a way its grant does not allow: logged, nothing to
        // tell the app (the dialing side skips the route).
        HostEvent::RouteRefused {
            identity,
            way,
            grant,
        } => {
            applog::line(crate::serve::route_refused_line(&identity, way, grant));
            return;
        }
    };
    shared.event(value);
}

/// Tell the app when networking pauses and resumes; a pause closes the
/// connections this channel opened (the host closes its own).
pub async fn watch_pause(shared: Arc<Shared>) {
    let mut changes = shared.removal.watch();
    // Paused before this watch began (a removal replay that failed at
    // startup): a Pair with IP flow that started stops at once. Must-fail
    // control (tests only): the pause at startup is not seen.
    if shared.removal.is_paused() && !cfg!(mousse_control = "direct-resume-while-paused") {
        direct::pause(&shared);
    }
    while changes.changed().await.is_ok() {
        let now = changes.borrow_and_update().clone();
        match now {
            Some(reason) => {
                {
                    let core = super::lock(&shared.core);
                    for entry in core.conns.values() {
                        entry.conn.close(ErrorCode::InternalError);
                    }
                }
                // Joins still running stop; each is answered `paused`.
                let joins: Vec<Join> = state(&shared).joins.drain().map(|(_, join)| join).collect();
                for join in joins {
                    join.task.abort();
                    shared.event(paused(&shared, &join.id));
                }
                direct::pause(&shared);
                shared.event(json!({"ev": "net.paused", "reason": reason}));
            }
            None => {
                shared.event(json!({"ev": "net.resumed"}));
                shared.keep.kick(super::paths::Kick::Reset(None));
                // The Pair with IP flows a pause stopped go on: the
                // removal's resume hook starts them.
            }
        }
    }
}
