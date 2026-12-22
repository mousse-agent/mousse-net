//! Reaching paired hosts (Phase 1a §5.3 and §6; Phase 1b §1.3 and §1.4).
//!
//! - **Who may supply what (§1.3).** A ticket hint or a route a host sends
//!   when it pairs back (`peer.add {routes}`) is dialled only under 1a's
//!   automatic rule: a `tcp` route to an IP literal of class `lan` (debug
//!   builds: loopback too). A ticket's other `tcp` and `wss` hints are
//!   dialled only when the owner approved them at Connect (`join
//!   {approved}`); its plain `ws` and `ssh` hints are skipped. Other
//!   pairback routes are kept as suggestions (`peer.add {offered}`), never
//!   dialled. The owner's own addresses (`peer.addresses.set`) may be of
//!   any kind; none may name a `forbidden` address.
//! - **Approvals.** `<state>/approvals.json` holds every destination
//!   dialled beyond the automatic rule, with its source: `ticket` (added
//!   when an approved join succeeds) or `owner` (`peer.addresses.set` adds
//!   its own and drops the ones it no longer lists). `peer.forget` and
//!   `grant.remove` drop the peer's. A store from 1.0 has no file, so its
//!   routes count only under the automatic rule.
//! - **Candidates**, built from the store for every search, renewals
//!   included: the last working route, the owner's addresses, the hints;
//!   each must pass the automatic rule or have an approval for that peer,
//!   the last working route too. The browse source (mDNS, cached) adds
//!   the hosts it found, under the automatic rule only: fresh cached
//!   results at once, a new browse's as they arrive.
//! - **Dialling** is [`Caller::search`](mousse_net_io::Caller::search):
//!   LAN first, then tailnet, public and tunnel, then SSH; the last
//!   working route only breaks ties within its class. A pin mismatch moves
//!   on, the host's own refusal stops the search.
//! - **Moving to the LAN** ([`super::lan`]): a host reached any other way
//!   is probed on its LAN candidates in the background, and a LAN path
//!   that answers as the host takes over. Any change to a host's addresses or approvals bumps the
//!   caller's route generation for it ([`Caller::forget_routes`]), and a
//!   last working route that lost its approval is dropped.
//! - **Keep connected.** Once the app said `hello`, the helper keeps one
//!   outbound path to every paired host. A host that cannot be reached is
//!   tried again after `KEEP_RETRY_FIRST_MS`, doubling up to
//!   `KEEP_RETRY_MAX_MS`; each failure is a `dial.failed` event. A host
//!   that refuses this device (`not_authorized`, `grant_revoked`) is not
//!   tried again until something changes: `dial`, `peer.add`,
//!   `peer.addresses.set`, networking resuming, a path to it coming up
//!   some other way, or a restart. Only a refusal from a dial that started
//!   after the last of those parks it: one from a dial already out when
//!   something changed is stale, and the host is tried again at once
//!   (`dial` itself waits for a dial already out and takes its outcome, so
//!   that one still parks). A
//!   host that shares no version with this computer
//!   (`unsupported_version`) is never parked: it is tried again at
//!   `KEEP_RETRY_MAX_MS`, so it is found once it updates, and `dial` tries
//!   it at once ("Check again"). Losing the last outbound path to a host
//!   makes it due again after `KEEP_RETRY_FIRST_MS` at most. Each host's
//!   place in this is one [`DialState`].
//! - **Browse file.** Debug builds read hosts from the file named by
//!   `MOUSSE_HELPER_BROWSE_FILE` instead of mDNS: one `ip:port` per line.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mousse_net_core::identity::IdentityPublicKey;
use mousse_net_core::pairing::Route;
use mousse_net_core::route_select::{Step, Way};
use mousse_net_io::caller::refused_at_alpn;
use mousse_net_io::discovery::{BrowseSource, CachedBrowse};
use mousse_net_io::pipe::{AddrPolicy, LocalRoute, RouteKind};
use mousse_net_io::store::{
    hex, identity_from_hex, short_id, Approval, ApprovalStore, PeerRecord, PeerStore,
    APPROVAL_SOURCE_OWNER, APPROVAL_SOURCE_REMOVED,
};
use mousse_net_io::{CandidateSource, Connection, NetError, Reached, Search};
use serde_json::{json, Map, Value};
use tokio::sync::mpsc;
use tokio::time::Instant;

use super::{error, Shared};
use crate::applog;

/// Whether a route a peer supplied (a ticket hint or a pairback route) may
/// be dialled without the owner's approval: 1a's automatic rule.
pub fn peer_route_ok(policy: &AddrPolicy, route: &LocalRoute) -> bool {
    if cfg!(mousse_control = "public-routes") {
        // The control build takes any TCP address.
        return matches!(route, LocalRoute::Tcp { .. });
    }
    if cfg!(mousse_control = "peer-ssh-routes") && route.kind() == RouteKind::Ssh {
        // The control build lets a peer name an ssh target.
        return true;
    }
    policy.automatic(route)
}

/// The routes in `approved` (`join {approved}`), in canonical form; text
/// that is not a route is left out.
pub fn canonical_list(value: Option<&Value>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for v in value.and_then(Value::as_array).into_iter().flatten() {
        if let Some(route) = v.as_str().and_then(|t| LocalRoute::parse(t).ok()) {
            if !out.contains(&route.uri()) {
                out.push(route.uri());
            }
        }
    }
    out
}

/// What a join does with one ticket hint (§1.3; `docs/pairing-flow-design.md`
/// §4). Every decision about a ticket's hints is this one: the routes a
/// join dials ([`ticket_candidates`], [`super::relay::join_candidates`]),
/// what `join.check` reports and what `join.probe` dials.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HintDecision {
    /// Dialled without approval: 1a's automatic rule.
    Automatic(LocalRoute),
    /// Dialled only once the owner approved its canonical text.
    Approval(LocalRoute),
    /// A relay route, dialled only once its destination
    /// (`relay://host:port`) is approved.
    Relay(mousse_net_core::relay_endpoint::RelayRoute),
    /// Never dialled from a ticket, and why: `reserved`, `unknown_scheme`,
    /// `malformed`, `forbidden_address` or `unsupported_transport` (a
    /// valid `mdns:` hint, which needs a browse).
    Skip(&'static str),
}

/// The decision for one ticket hint.
pub fn hint_decision(policy: &AddrPolicy, hint: &str) -> HintDecision {
    use mousse_net_core::pairing::RouteSkip;
    use mousse_net_core::relay_endpoint::RelayRoute;
    let route = match Route::parse(hint) {
        Ok(route) => match LocalRoute::from_route(route) {
            Some(route) => route,
            None => return HintDecision::Skip("unsupported_transport"),
        },
        Err(RouteSkip::Reserved) => {
            // Reserved on the wire's grammar, read by the helper's own.
            if let Some(relay) = RelayRoute::parse_hint(hint) {
                if !relay_literal_ok(policy, &relay) {
                    return HintDecision::Skip("forbidden_address");
                }
                return HintDecision::Relay(relay);
            }
            match LocalRoute::parse(hint) {
                // The control build reads a plain ws hint as an owner's route.
                Ok(route)
                    if cfg!(mousse_control = "plain-ws-from-ticket")
                        && route.kind() == RouteKind::Ws =>
                {
                    route
                }
                _ if hint.starts_with("relay:") => return HintDecision::Skip("malformed"),
                _ => return HintDecision::Skip(RouteSkip::Reserved.name()),
            }
        }
        Err(skip) => return HintDecision::Skip(skip.name()),
    };
    if peer_route_ok(policy, &route) {
        HintDecision::Automatic(route)
    } else if policy.names_forbidden(&route) {
        HintDecision::Skip("forbidden_address")
    } else {
        HintDecision::Approval(route)
    }
}

/// Whether the relay dialler would dial a ticket relay route's endpoint, as
/// far as that is known without a lookup: a literal address goes through
/// the rule the dialler applies to a peer's relay (public or tailnet; in
/// debug builds loopback too). A name stays unresolved and passes.
fn relay_literal_ok(
    policy: &AddrPolicy,
    route: &mousse_net_core::relay_endpoint::RelayRoute,
) -> bool {
    use mousse_net_core::relay_endpoint::EndpointHost;
    if matches!(route.endpoint.host, EndpointHost::Dns(_)) {
        return true;
    }
    let Ok(ip) = route.endpoint.host_text().parse::<std::net::IpAddr>() else {
        // The dialler finds no address to dial either.
        return false;
    };
    let addr = std::net::SocketAddr::new(ip, route.endpoint.port);
    mousse_net_io::relay::RelayScope::Peer.allows(
        policy.class_of(addr),
        addr.ip().to_canonical().is_loopback(),
    )
}

/// The hints of a ticket this helper may dial (§1.3): those under the
/// automatic rule, and `tcp` or `wss` hints the owner approved at Connect
/// that name no forbidden address. Plain `ws` and `ssh` hints are reserved
/// on the wire and skipped.
pub fn ticket_candidates(
    policy: &AddrPolicy,
    hints: &[String],
    approved: &[String],
) -> Vec<LocalRoute> {
    let mut out: Vec<LocalRoute> = Vec::new();
    for hint in hints {
        let route = match hint_decision(policy, hint) {
            HintDecision::Automatic(route) => route,
            HintDecision::Approval(route)
                if approved.contains(&route.uri())
                    // The control build dials any TCP hint without approval.
                    || (cfg!(mousse_control = "unapproved-public")
                        && route.kind() == RouteKind::Tcp) =>
            {
                route
            }
            _ => continue,
        };
        if !out.contains(&route) {
            out.push(route);
        }
    }
    out
}

/// A list of route texts from the app channel, each parsed.
fn route_list(value: Option<&Value>) -> Result<Vec<LocalRoute>, String> {
    let list = match value {
        None | Some(Value::Null) => return Ok(Vec::new()),
        Some(Value::Array(list)) => list,
        Some(_) => return Err("routes is a list of route hints".into()),
    };
    let mut out: Vec<LocalRoute> = Vec::new();
    for r in list {
        let route = r
            .as_str()
            .and_then(|t| LocalRoute::parse(t).ok())
            .ok_or_else(|| format!("not a route: {r}"))?;
        if !out.contains(&route) {
            out.push(route);
        }
    }
    Ok(out)
}

/// The routes a host sends when it pairs back (`peer.add {routes}`): 1a's
/// automatic rule only. The error names the first that is not.
pub fn parse_routes(policy: &AddrPolicy, value: Option<&Value>) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for route in route_list(value)? {
        if !peer_route_ok(policy, &route) {
            return Err(format!(
                "{} is not a private-range address (10/8, 172.16/12, 192.168/16, \
                 169.254/16 or fc00::/7)",
                route.uri()
            ));
        }
        out.push(route.uri());
    }
    Ok(out)
}

/// The other routes a host offered when it paired back (`peer.add
/// {offered}`): `tcp` or `wss` naming no forbidden address, kept as
/// suggestions. A peer never names a plain `ws` or an `ssh` route.
pub fn parse_offered(policy: &AddrPolicy, value: Option<&Value>) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for route in route_list(value)? {
        let kind_ok = matches!(route, LocalRoute::Tcp { .. } | LocalRoute::Wss { .. })
            || (cfg!(mousse_control = "peer-ssh-routes") && route.kind() == RouteKind::Ssh);
        if !kind_ok {
            return Err(format!(
                "{} is not a route a peer may offer (tcp or wss only)",
                route.uri()
            ));
        }
        if policy.names_forbidden(&route) {
            return Err(format!(
                "{} names an address that is never dialled",
                route.uri()
            ));
        }
        out.push(route.uri());
    }
    Ok(out)
}

/// The owner's addresses (`peer.addresses.set`): any kind, none naming a
/// forbidden address. The error is `(error, reason)`.
pub fn parse_owner_routes(
    policy: &AddrPolicy,
    value: Option<&Value>,
) -> Result<Vec<String>, (&'static str, String)> {
    let mut out = Vec::new();
    for route in route_list(value).map_err(|e| ("bad_route", e))? {
        if policy.names_forbidden(&route) {
            return Err((
                "forbidden_address",
                format!("{} names an address that is never dialled", route.uri()),
            ));
        }
        out.push(route.uri());
    }
    Ok(out)
}

/// What may be dialled for one peer beyond the automatic rule.
pub(super) struct Allowed {
    approvals: Vec<Approval>,
    /// The control build counts a 1.0 store's routes as approved.
    trust_stored: bool,
}

impl Allowed {
    pub(super) fn load(dir: &Path) -> Self {
        let store = ApprovalStore::in_dir(dir);
        Self {
            approvals: store.load().unwrap_or_default(),
            trust_stored: cfg!(mousse_control = "upgrade-trusts-routes") && !store.exists(),
        }
    }

    /// Whether the owner removed `destination` for the peer `identity`.
    /// A removed route is never dialled, whoever supplies it again: a new
    /// manifest, a pairing, the browse or the last working route.
    pub(super) fn removed(&self, identity: &str, destination: &str) -> bool {
        self.approvals.iter().any(|a| {
            a.identity == identity
                && a.destination == destination
                && a.source == APPROVAL_SOURCE_REMOVED
        })
    }

    /// Whether `route` may be dialled for the peer `identity`.
    fn allows(&self, policy: &AddrPolicy, identity: &str, route: &LocalRoute) -> bool {
        let uri = route.uri();
        if self.removed(identity, &uri) {
            return false;
        }
        if policy.automatic(route) {
            return true;
        }
        if policy.names_forbidden(route) {
            return false;
        }
        self.trust_stored
            || self.approvals.iter().any(|a| {
                a.identity == identity
                    && a.destination == uri
                    && a.source != APPROVAL_SOURCE_REMOVED
            })
    }
}

/// Recheck the reached route and remember it while approval edits are locked out.
pub(super) fn record_reached_route(
    shared: &Shared,
    core: &mut super::Core,
    held: &mousse_net_io::store::PeersLock<'_>,
    pin: &IdentityPublicKey,
    route: LocalRoute,
) -> bool {
    let identity = hex(pin.as_bytes());
    if !Allowed::load(&shared.info.state_dir).allows(shared.caller.addr_policy(), &identity, &route)
    {
        return false;
    }
    let uri = route.uri();
    let mut stored = false;
    let _ = held.update(|peers| {
        if let Some(peer) = peers.iter_mut().find(|peer| peer.identity == identity) {
            peer.last_route = Some(uri.clone());
            stored = true;
        }
    });
    if !stored && core.automatic.contains_key(pin) {
        core.automatic_last_route.insert(*pin, uri);
    }
    true
}

/// A stored route: an owner's address of any kind, or a hint by the
/// wire's grammar.
fn stored_route(text: &str, owner: bool) -> Option<LocalRoute> {
    if owner {
        LocalRoute::parse(text).ok()
    } else {
        Route::parse(text).ok().and_then(LocalRoute::from_route)
    }
}

/// The search for `record`'s host from the store as it is now, without
/// the browse: the last working route, the owner's addresses, the hints,
/// each allowed by the automatic rule or an approval. The caller dials
/// them by class, so this order counts only within a class.
pub fn stored_search(policy: &AddrPolicy, dir: &Path, record: &PeerRecord) -> Search {
    let allowed = Allowed::load(dir);
    let may = |route: &LocalRoute| allowed.allows(policy, &record.identity, route);
    let last = record
        .last_route
        .as_deref()
        .and_then(|r| stored_route(r, true))
        // The control build dials the last working route unchecked.
        .filter(|r| cfg!(mousse_control = "unapproved-last-route") || may(r));
    let mut out: Vec<LocalRoute> = last.into_iter().collect();
    if cfg!(mousse_control = "no-rediscovery") && !out.is_empty() {
        // The control build tries only the last working route. A pairing
        // that has none yet (its first dial) still uses its addresses, so
        // the control breaks finding a host that moved and nothing else.
        return Search::of(out);
    }
    let owner = record.addresses.iter().map(|r| (r, true));
    let hints = record.routes.iter().map(|r| (r, false));
    for (text, is_owner) in owner.chain(hints) {
        if let Some(route) = stored_route(text, is_owner) {
            if may(&route) && !out.contains(&route) {
                out.push(route);
            }
        }
    }
    Search::of(out)
}

/// Add the browse to `search`: fresh cached results now, as candidates,
/// and a new browse's as they arrive. Only hosts under the automatic rule
/// (a LAN address) count. Without a browse source (LAN off, or a loopback
/// helper) nothing is browsed.
pub(super) fn with_browse(
    mut search: Search,
    policy: &AddrPolicy,
    browse: Option<&Arc<CachedBrowse>>,
    allowed: &Allowed,
    identity: &str,
) -> Search {
    let Some(browse) = browse.filter(|_| !cfg!(mousse_control = "no-rediscovery")) else {
        return search;
    };
    for addr in browse.cached().unwrap_or_default() {
        let route = LocalRoute::tcp(addr);
        if allowed.allows(policy, identity, &route) && !search.candidates.contains(&route) {
            search.candidates.push(route);
        }
    }
    let removed: Vec<String> = allowed
        .approvals
        .iter()
        .filter(|a| a.identity == identity && a.source == APPROVAL_SOURCE_REMOVED)
        .map(|a| a.destination.clone())
        .collect();
    let (browse, policy) = (browse.clone(), policy.clone());
    search.later = Some(Box::pin(async move {
        match browse.addresses().await {
            Ok(found) => found
                .into_iter()
                .map(LocalRoute::tcp)
                .filter(|r| policy.automatic(r) && !removed.contains(&r.uri()))
                .collect(),
            Err(e) => {
                applog::line(format!("browse failed: {e}"));
                Vec::new()
            }
        }
    }));
    search
}

/// Renewals build their search from the store, as every dial does, with
/// the browse.
pub struct StoreCandidates {
    pub dir: PathBuf,
    pub policy: AddrPolicy,
    pub browse: Option<Arc<CachedBrowse>>,
}

impl CandidateSource for StoreCandidates {
    fn search(&self, pin: &IdentityPublicKey) -> Search {
        let key = hex(pin.as_bytes());
        let stored = PeerStore::in_dir(&self.dir)
            .load()
            .ok()
            .and_then(|peers| peers.into_iter().find(|p| p.identity == key))
            .map(|record| stored_search(&self.policy, &self.dir, &record));
        match stored {
            Some(search) => with_browse(
                search,
                &self.policy,
                self.browse.as_ref(),
                &Allowed::load(&self.dir),
                &key,
            ),
            // Not paired any more: nothing to dial.
            None => Search::default(),
        }
    }
}

/// After the approvals of `identity` changed: drop its last working route
/// if that lost its approval, and bump the caller's route generation.
pub(super) fn approvals_changed(shared: &Shared, identity: &IdentityPublicKey) {
    let dir = &shared.info.state_dir;
    let policy = shared.caller.addr_policy().clone();
    let allowed = Allowed::load(dir);
    let key = hex(identity.as_bytes());
    let _ = PeerStore::in_dir(dir).update(|list| {
        if let Some(p) = list.iter_mut().find(|p| p.identity == key) {
            // The control build keeps a last route that lost its approval.
            let keep = cfg!(mousse_control = "unapproved-last-route")
                || p.last_route
                    .as_deref()
                    .and_then(|r| stored_route(r, true))
                    .is_some_and(|r| allowed.allows(&policy, &key, &r));
            if !keep {
                p.last_route = None;
            }
        }
    });
    if !cfg!(mousse_control = "unapproved-last-route") {
        let mut core = super::lock(&shared.core);
        let keep = core
            .automatic_last_route
            .get(identity)
            .and_then(|r| stored_route(r, true))
            .is_some_and(|r| allowed.allows(&policy, &key, &r));
        if !keep {
            core.automatic_last_route.remove(identity);
        }
    }
    shared.forget_routes(identity);
}

/// How a dial reached its host.
pub(super) enum Via {
    Local(Reached),
    Relay(Box<super::relay::Candidate>),
}

impl Via {
    pub(super) fn json(&self) -> Value {
        match self {
            Self::Local(used) => route_json(used),
            Self::Relay(candidate) => candidate.route_json(),
        }
    }
}

/// Publish the selected connection and identify its actual outbound predecessor.
pub(super) fn publish_reached(
    shared: &Arc<Shared>,
    record: &PeerRecord,
    from: Option<u64>,
    (peer, routes, network): (u64, super::RouteFence, u64),
    conn: Connection,
    via: Via,
) -> Option<u64> {
    let pin = *conn.peer();
    let route = via.json();
    let (last_route, relay, reached) = match via {
        Via::Local(used) => (Some(used.route), None, None),
        Via::Relay(candidate) => {
            crate::peer::crash_point("relay-publish");
            (None, Some(candidate.route), candidate.reached)
        }
    };
    let role = super::pairing::role_text(&record.role);
    let fields = json!({"dir": "out", "role": role, "route": route});
    if conn.is_closing() {
        return None;
    }
    let no = shared
        .publish(
            conn,
            false,
            Some(peer),
            super::PathPublication {
                routes: Some(routes),
                network: Some(network),
                via: relay,
                reached,
                last_route,
                paired: Some(by_pairing(record)),
            },
            fields,
        )
        .ok()?;
    let mut core = super::lock(&shared.core);
    if core
        .conns
        .get(&no)
        .is_some_and(|entry| entry.reopen && !entry.conn.is_closing())
    {
        core.out.json(&json!({
            "ev": "path.reopen",
            "identity": hex(pin.as_bytes()),
            "from": from,
            "conn": no,
        }));
        shared.queued(&core);
    }
    Some(no)
}

pub(super) fn current_outbound(shared: &Shared, pin: &IdentityPublicKey) -> Option<u64> {
    super::lock(&shared.core)
        .conns
        .iter()
        .filter_map(|(no, entry)| {
            (!entry.inbound && !entry.reopen && entry.identity == *pin && !entry.conn.is_closing())
                .then_some(*no)
        })
        .max()
}

/// Reach `record`'s host on its ways in cost order
/// ([`super::select`]): its own routes as one search (which dials them
/// cheapest class first), then its relay routes, then once more after its
/// directory slot was read (a moved relay, Phase 4 §B.12). Ways backing
/// off after a failure are skipped while another is due. A refusal by the
/// host itself ends it. While the relay is tried, a LAN that failed just
/// before is tried again ([`lan_returns`]). `routes_gen` is the caller's
/// route generation from before `record` was read, so a change of the
/// routes since then shows.
pub(super) async fn reach(
    shared: &Shared,
    record: &PeerRecord,
    routes_gen: u64,
) -> Result<(Connection, Via), NetError> {
    let pin = record.pin()?;
    let relay_first = shared.select.take_relay_recovery(&pin);
    // The chosen path's failure, when it has one: reported if it tells
    // more than what the other ways found ([`NetError::telling`]).
    let mut chosen = None;
    if let Some(choice) = super::path_choice::preference(shared, &pin) {
        match super::path_choice::reach(shared, record, pin, &choice, None).await {
            Ok(found) => return Ok(found),
            Err(error) if super::relay::host_refused(&error) => return Err(error),
            Err(error) => chosen = Some(error),
        }
    }
    let reached = match reach_automatic(shared, record, pin, routes_gen, relay_first).await {
        Err(e) if !super::relay::host_refused(&e) => Err(NetError::more_telling(chosen, e)),
        other => other,
    };
    if let Err(e) = &reached {
        if refused_at_alpn(e) {
            shared.alpn_refused(&pin);
        }
    }
    reached
}

async fn reach_automatic(
    shared: &Shared,
    record: &PeerRecord,
    pin: IdentityPublicKey,
    routes_gen: u64,
    relay_first: bool,
) -> Result<(Connection, Via), NetError> {
    let mut read_slot = false;
    // The most telling failure of every way, every round
    // ([`NetError::telling`]): another major version's ALPN is reported
    // over a timeout of another way, and never ends the dial (it came
    // before step 1).
    let mut found: Option<NetError> = None;
    // The host's LAN routes were tried in this dial and none answered.
    let mut lan_silent = false;
    loop {
        let local = local_search(shared, record, &pin);
        let lan = super::select::lan_routes(shared, &local);
        let ways = super::select::ways(shared, record, &local);
        let now = super::select::now_ms();
        let order = shared
            .select
            .with(pin, ways, super::select::backoff(shared), |s| {
                match s.step(now) {
                    Step::Dial(order) => order,
                    // An explicit dial or the keeper's retry: every way.
                    _ => s
                        .allowed()
                        .iter()
                        .copied()
                        .filter(|w| w.dialled())
                        .collect(),
                }
            });
        let failed = |ways: &[Way]| {
            let now = super::select::now_ms();
            shared.select.update(&pin, |s| {
                for way in ways {
                    s.failed(*way, now);
                }
            });
        };
        let direct: Vec<Way> = order.iter().copied().filter(|w| *w != Way::Relay).collect();
        let mut local =
            (!direct.is_empty() && !read_slot).then(|| super::select::only(shared, local, &direct));
        // For this recovery only, keep the proven relay ahead of rediscovery.
        // Once up, the selector can still move to a cheaper direct route.
        let relay_first = relay_first && !read_slot;
        for try_relay in [relay_first, !relay_first] {
            if try_relay {
                if !order.contains(&Way::Relay) {
                    continue;
                }
                let relayed = async {
                    let (conn, route) = super::relay::reach(shared, &pin).await?;
                    Ok((conn, Via::Relay(Box::new(route))))
                };
                let reached = if lan_silent && !lan.is_empty() {
                    let again = lan_returns(shared, pin, lan.clone(), routes_gen, &mut found);
                    tokio::select! {
                        reached = relayed => reached,
                        reached = again => reached,
                    }
                } else {
                    relayed.await
                };
                match reached {
                    Ok(found) => return Ok(found),
                    Err(e) if super::relay::host_refused(&e) => return Err(e),
                    Err(e) => {
                        failed(&[Way::Relay]);
                        found = Some(NetError::more_telling(found.take(), e));
                    }
                }
            } else if let Some(search) = local.take() {
                match shared.caller.search(search, pin).await {
                    Ok((conn, used)) => return Ok((conn, Via::Local(used))),
                    // Another major version's ALPN: not the host's answer
                    // (before step 1); the relay is still tried.
                    Err(e) if refused_at_alpn(&e) => {
                        failed(&direct);
                        found = Some(NetError::more_telling(found.take(), e));
                    }
                    // The host's own answer ends the dial; a refusal of the
                    // direct ways only (`ROUTE_NOT_ALLOWED`) leaves the relay.
                    Err(e @ (NetError::Closed(_) | NetError::Version { .. }))
                        if !mousse_net_io::caller::route_refused(&e) =>
                    {
                        return Err(e)
                    }
                    Err(e) => {
                        failed(&direct);
                        lan_silent =
                            direct.contains(&Way::Lan) && !mousse_net_io::caller::route_refused(&e);
                        found = Some(NetError::more_telling(found.take(), e));
                    }
                }
            }
        }
        // Every way failed: the host's directory slot may hold a newer
        // manifest (a rotated handle or a moved relay, Phase 4 §B.12).
        if read_slot || !super::relay::hosted::from_slot(shared, &pin).await {
            return Err(found.unwrap_or_else(|| NetError::Refused("no route to try".into())));
        }
        read_slot = true;
    }
}

/// Try the LAN routes `lan` of the host `pin` again and again,
/// `KEEP_RETRY_FIRST_MS` apart, until one answers: runs beside a relay try,
/// which can take many seconds to fail (a relay that never answers), so a
/// LAN that was away for a moment is used as soon as it is back. Stops
/// dialling once the owner changed the host's routes (`routes_gen` is their
/// generation from before the host's record was read): a removed one is never tried. Dials
/// nothing while networking is paused. Ends with a path or the host's own
/// refusal, never because the LAN stays silent; a failure that tells more
/// than those before it is left in `found` for the dial to report.
async fn lan_returns(
    shared: &Shared,
    pin: IdentityPublicKey,
    lan: Vec<LocalRoute>,
    routes_gen: u64,
    found: &mut Option<NetError>,
) -> Result<(Connection, Via), NetError> {
    loop {
        tokio::time::sleep(crate::limits::ms(shared.limits.keep_retry_first_ms())).await;
        if shared.caller.route_generation(&pin) != routes_gen {
            return std::future::pending().await;
        }
        if shared.removal.is_paused() {
            continue;
        }
        match shared.caller.search(Search::of(lan.clone()), pin).await {
            Ok((conn, used)) => return Ok((conn, Via::Local(used))),
            Err(e) if super::relay::host_refused(&e) => return Err(e),
            Err(e) => {
                // Its answer on this way will not change: leave it to the
                // relay.
                let last = refused_at_alpn(&e) || mousse_net_io::caller::route_refused(&e);
                *found = Some(NetError::more_telling(found.take(), e));
                if last {
                    return std::future::pending().await;
                }
            }
        }
    }
}

/// `peer.route.remove {identity, destination}`: the owner removes a route
/// for good. Its approvals and the address go, and a tombstone keeps every
/// other source (a new manifest, a pairing, the browse, the last working
/// route) from bringing it back, restarts included. Only setting it again
/// with `peer.addresses.set` lifts it. `destination` is canonical, as
/// `approvals.list` shows it (`"quic"` for direct QUIC).
/// Debug builds: saving `peers.json` in `peer.route.remove` fails while the
/// file named by `MOUSSE_HELPER_TEST_PEERS_SAVE_FAILS` exists.
fn peers_save_fails_for_tests() -> bool {
    #[cfg(debug_assertions)]
    if let Some(marker) = std::env::var_os("MOUSSE_HELPER_TEST_PEERS_SAVE_FAILS") {
        return std::path::Path::new(&marker).exists();
    }
    false
}

pub fn remove_route(shared: &Arc<Shared>, id: &Value, map: &Map<String, Value>) -> Value {
    let identity = match map
        .get("identity")
        .and_then(Value::as_str)
        .map(identity_from_hex)
    {
        Some(Ok(identity)) => identity,
        _ => return error(id, "bad_request", "peer.route.remove needs identity (hex)"),
    };
    let Some(destination) = map.get("destination").and_then(Value::as_str) else {
        return error(id, "bad_request", "peer.route.remove needs destination");
    };
    // A Mousse relay's key stands for every endpoint its fleet entry lists.
    let all: Vec<String> = if destination == "quic" {
        vec![QUIC_ROUTE.to_owned()]
    } else if destination.starts_with(super::relay::MOUSSE_RELAY_PREFIX) {
        match super::relay::destinations(shared, destination) {
            Some(all) => all,
            None => return error(id, "bad_request", "no relay with that key in the fleet"),
        }
    } else {
        vec![destination.to_owned()]
    };
    let shown = destination.to_owned();
    let key = hex(identity.as_bytes());
    let dir = &shared.info.state_dir;
    let at = crate::peer::now_secs();
    let store = PeerStore::in_dir(dir);
    let account = account_link(shared, &identity);
    let changed = store.lock().and_then(|held| {
        if !account && !held.load()?.iter().any(|p| p.identity == key) {
            return Ok(false);
        }
        ApprovalStore::in_dir(dir).update(&held, |list| {
            for destination in &all {
                list.retain(|a| a.identity != key || a.destination != *destination);
                list.push(Approval {
                    identity: key.clone(),
                    destination: destination.clone(),
                    source: APPROVAL_SOURCE_REMOVED.into(),
                    at,
                });
            }
        })?;
        if peers_save_fails_for_tests() {
            return Err(NetError::Store("peers.json: test failure".into()));
        }
        held.update(|list| {
            if let Some(p) = list.iter_mut().find(|p| p.identity == key) {
                p.addresses.retain(|a| !all.contains(a));
                if p.last_route.as_ref().is_some_and(|r| all.contains(r)) {
                    p.last_route = None;
                }
            }
        })?;
        Ok(true)
    });
    match changed {
        Err(e) => {
            // The approvals may be saved already: a dial out now must not
            // use what it read before.
            shared.forget_routes(&identity);
            error(id, "store_failed", e.to_string())
        }
        Ok(false) => error(id, "no_peer", "not paired with that identity"),
        Ok(true) => {
            approvals_changed(shared, &identity);
            let core = super::lock(&shared.core);
            for entry in core.conns.values().filter(|entry| {
                entry.identity == identity && entry.reopen && all.iter().any(|d| on_route(entry, d))
            }) {
                entry.conn.close(mousse_net_core::ErrorCode::Cancelled);
            }
            drop(core);
            for destination in &all {
                tokio::spawn(move_off(shared.clone(), identity, destination.clone()));
            }
            shared.keep.kick(Kick::Reset(Some(identity)));
            json!({"re": id, "removed": shown})
        }
    }
}

fn on_route(entry: &super::ConnEntry, destination: &str) -> bool {
    if destination == QUIC_ROUTE {
        entry.quic
    } else {
        entry.address.as_deref() == Some(destination)
            || entry
                .via
                .as_ref()
                .is_some_and(|via| via.endpoint.destination() == destination)
    }
}

/// Move `pin`'s live paths off the removed route `destination`: dial its
/// other routes (the removed one is never a candidate any more) and hand each
/// path over as any cheaper path is (`path.reopen`), so the computer stays
/// reachable. With no other route, the path on the removed route closes.
async fn move_off(shared: Arc<Shared>, pin: IdentityPublicKey, destination: String) {
    let gen = shared.peer_gen(&pin);
    let keeper = shared.keep.lock_for(pin);
    let (_dial, _turn, removed) = loop {
        let ready = shared.select.wake.notified();
        tokio::pin!(ready);
        ready.as_mut().enable();
        let dial = keeper.lock().await;
        if shared.peer_gen(&pin) != gen {
            return;
        }
        let Some(removed) = current_outbound(&shared, &pin) else {
            return;
        };
        let reopening = {
            let core = super::lock(&shared.core);
            if !core
                .conns
                .get(&removed)
                .is_some_and(|entry| on_route(entry, &destination))
            {
                return;
            }
            core.conns
                .values()
                .any(|entry| entry.identity == pin && entry.reopen && !entry.conn.is_closing())
        };
        if let Some(turn) = shared.caller.try_path_turn(&pin) {
            // An ACK can arrive between the snapshot and taking the turn.
            if current_outbound(&shared, &pin) != Some(removed) {
                return;
            }
            break (dial, turn, removed);
        }
        // The candidate's ACK will close the old path after the app drains
        // it. If the candidate fails first, try another route.
        drop(dial);
        if reopening {
            ready.await;
        } else {
            // An unpublished or closing candidate can still hold the turn.
            tokio::select! {
                () = &mut ready => {}
                () = tokio::time::sleep(Duration::from_millis(100)) => {}
            }
        }
    };
    let routes_gen = shared.caller.route_generation(&pin);
    let fence = (gen, super::RouteFence::Search(routes_gen), shared.net_gen());
    let moved = match find_peer(&shared, &pin) {
        Ok(record) => match reach(&shared, &record, routes_gen).await {
            Ok((conn, via)) => {
                let from = current_outbound(&shared, &pin);
                publish_reached(&shared, &record, from, fence, conn, via)
            }
            Err(e) => {
                applog::line(format!(
                    "no other route to {} after removing {destination}: {e}",
                    short_id(&pin)
                ));
                None
            }
        },
        Err(_) => None,
    };
    if let Some(no) = moved {
        super::select::start(&shared, pin, no, gen);
    } else if let Some(entry) = super::lock(&shared.core).conns.get(&removed) {
        entry.conn.close(mousse_net_core::ErrorCode::Cancelled);
    }
}

/// The approval that stands for an added direct QUIC way.
pub(super) use mousse_net_core::route_select::QUIC_ROUTE;

/// Whether the owner added direct QUIC (`"quic"` in `peer.addresses.set`)
/// for `record`'s host.
/// A punch learns public addresses through a live relayed session, so an
/// added QUIC route needs a relay route too.
pub(super) fn quic_added(shared: &Shared, record: &PeerRecord) -> bool {
    Allowed::load(&shared.info.state_dir)
        .approvals
        .iter()
        .any(|a| {
            a.identity == record.identity
                && a.source == APPROVAL_SOURCE_OWNER
                && a.destination == QUIC_ROUTE
        })
}

/// The search for `record`'s host on its own routes and the browse.
pub(super) fn local_search(
    shared: &Shared,
    record: &PeerRecord,
    pin: &IdentityPublicKey,
) -> Search {
    let _ = pin;
    let policy = shared.caller.addr_policy();
    with_browse(
        stored_search(policy, &shared.info.state_dir, record),
        policy,
        shared.info.browse.as_ref(),
        &Allowed::load(&shared.info.state_dir),
        &record.identity,
    )
}

/// `{kind, class, address}` for `conn.up` and `path.direct`: `address` is
/// the exact route dialled, as the host's stored candidates write it.
pub fn route_json(reached: &Reached) -> Value {
    json!({
        "kind": reached.route.kind().name(),
        "class": reached.class.name(),
        "address": reached.route.uri(),
    })
}

/// `approvals.list {identity?}`.
pub fn list_approvals(shared: &Shared, id: &Value, map: &Map<String, Value>) -> Value {
    let only = map
        .get("identity")
        .and_then(Value::as_str)
        .map(str::to_lowercase);
    match ApprovalStore::in_dir(&shared.info.state_dir).load() {
        Ok(list) => {
            // A Mousse relay's endpoints show once, under its key.
            let mut out: Vec<Value> = Vec::new();
            for a in list
                .into_iter()
                .filter(|a| only.as_ref().is_none_or(|i| *i == a.identity))
            {
                let destination = super::relay::shown_approval(shared, &a.destination);
                if out.iter().any(|o| {
                    o["identity"] == a.identity.as_str() && o["destination"] == destination.as_str()
                }) {
                    continue;
                }
                out.push(json!({
                    "identity": a.identity,
                    "destination": destination,
                    "source": a.source,
                    "at": a.at,
                }));
            }
            json!({"re": id, "approvals": out})
        }
        Err(e) => error(id, "store_failed", e.to_string()),
    }
}

/// Why a dial ended without a new connection.
pub enum DialError {
    NoPeer(String),
    Paused,
    Failed(NetError),
    /// Another dial to the host ended this way while this one waited its
    /// turn.
    Same(Failure),
}

/// How a dial failed, kept for the dials that waited behind it.
#[derive(Clone, Debug)]
pub struct Failure {
    pub why: String,
    pub reason: String,
    /// Refused for version (at `HELLO` or at the TLS ALPN): an update is
    /// required.
    pub version: bool,
    /// Refused for version at `HELLO`: the newest minor version the host
    /// speaks.
    pub peer_minor: Option<u64>,
}

impl Failure {
    fn of(e: &NetError) -> Self {
        Failure {
            why: crate::peer::reason_of(e),
            reason: crate::peer::describe(e),
            version: matches!(e, NetError::Version { .. }),
            peer_minor: peer_minor_of(e),
        }
    }
}

/// The newest minor version of a host that refused for version.
fn peer_minor_of(e: &NetError) -> Option<u64> {
    match e {
        NetError::Version { peer_minor, .. } => *peer_minor,
        _ => None,
    }
}

/// A failed dial's reply: `unsupported_version` when the host shares no
/// version with this computer (with `peer_minor` when its `HELLO` named
/// one; none when it was refused at the TLS ALPN, another major version),
/// else `unreachable`.
fn dial_failed(id: &Value, f: Failure) -> Value {
    let mut reply = json!({
        "re": id,
        "error": if f.version { "unsupported_version" } else { "unreachable" },
        "reason": f.reason,
        "why": f.why,
    });
    if let Some(peer_minor) = f.peer_minor {
        reply["peer_minor"] = json!(peer_minor);
    }
    reply
}

/// What a dial gave.
pub struct Dialled {
    /// The connection's number.
    pub conn: u64,
    /// It was up already (opened by another dial meanwhile).
    pub already: bool,
}

/// One dial at a time per host, so the keeper and `dial` never open two
/// paths at once.
pub struct Keep {
    locks: Mutex<HashMap<IdentityPublicKey, Arc<tokio::sync::Mutex<()>>>>,
    kicks: mpsc::UnboundedSender<Kick>,
    callbacks_changed: tokio::sync::Notify,
    /// Per host: how many dials have ended, and how the last one failed.
    ends: Mutex<HashMap<IdentityPublicKey, (u64, Option<Failure>)>>,
}

/// Something the keeper should look at.
#[derive(Clone, Copy, Debug)]
pub enum Kick {
    /// The app completed hello, so the keeper can start dialing.
    Start,
    /// Something changed: try now and start the waits over, one host or
    /// all of them. A refusal from a dial already out is stale.
    Reset(Option<IdentityPublicKey>),
    /// The app's `dial`: try now and start the waits over. A dial already
    /// out is the app's dial too (it waits for it and takes its outcome),
    /// so its refusal still parks the host.
    Retry(IdentityPublicKey),
    /// An outbound path to the host came up, by any dial.
    PathUp(IdentityPublicKey),
    /// An outbound path to the host closed.
    PathLost(IdentityPublicKey),
}

impl Keep {
    pub fn new() -> (Self, mpsc::UnboundedReceiver<Kick>) {
        let (kicks, receiver) = mpsc::unbounded_channel();
        (
            Self {
                locks: Mutex::default(),
                kicks,
                callbacks_changed: tokio::sync::Notify::new(),
                ends: Mutex::default(),
            },
            receiver,
        )
    }

    pub(super) fn lock_for(&self, pin: IdentityPublicKey) -> Arc<tokio::sync::Mutex<()>> {
        self.locks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(pin)
            .or_default()
            .clone()
    }

    fn ended(&self, pin: IdentityPublicKey) -> (u64, Option<Failure>) {
        self.ends
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&pin)
            .cloned()
            .unwrap_or((0, None))
    }

    fn note_end(&self, pin: IdentityPublicKey, failure: Option<Failure>) {
        let mut ends = self.ends.lock().unwrap_or_else(|e| e.into_inner());
        let entry = ends.entry(pin).or_insert((0, None));
        *entry = (entry.0 + 1, failure);
    }

    /// Recheck availability both while waiting and during a keeper dial.
    pub(super) fn callback_changed(&self, pin: IdentityPublicKey) {
        self.callbacks_changed.notify_waiters();
        self.kick(Kick::Reset(Some(pin)));
    }

    /// Queue work for the keeper, including the first hello before it runs.
    pub fn kick(&self, kick: Kick) {
        let _ = self.kicks.send(kick);
    }
}

/// The app has proved that this inbound direct path can carry calls back.
pub(super) fn set_callback(
    shared: &Shared,
    core: &mut super::Core,
    id: &Value,
    map: &Map<String, Value>,
) -> Value {
    let (Some(no), Some(ready)) = (
        map.get("conn").and_then(Value::as_u64),
        map.get("ready").and_then(Value::as_bool),
    ) else {
        return error(id, "bad_request", "path.callback needs conn and ready");
    };
    let Some(entry) = core.conns.get_mut(&no).filter(|e| !e.conn.is_closing()) else {
        return error(id, "no_conn", "no such live connection");
    };
    if !entry.inbound
        || !(entry.quic || matches!(entry.class.as_deref(), Some("lan" | "tailnet" | "public")))
        || entry.conn.minor().is_none()
        || !entry.conn.status().is_live()
    {
        return error(
            id,
            "bad_route",
            "path.callback needs an inbound direct path",
        );
    }
    if entry.callback_ready != ready {
        entry.callback_ready = ready;
        shared.keep.callback_changed(entry.identity);
        shared.select.wake.notify_waiters();
    }
    json!({"re": id, "ready": ready})
}

/// Checked under the core lock to serialize readiness, preference and publication.
pub(super) fn callback_ready(shared: &Shared, core: &super::Core, pin: &IdentityPublicKey) -> bool {
    let gen = core.peer_gen.get(pin).copied().unwrap_or(0);
    core.conns
        .values()
        .any(|e| e.identity == *pin && e.gen == gen && e.callback_ready && !e.conn.is_closing())
        && super::path_choice::preference(shared, pin).is_none()
}

async fn wait_for_callback(shared: &Shared, pin: &IdentityPublicKey) {
    loop {
        let changed = shared.keep.callbacks_changed.notified();
        tokio::pin!(changed);
        changed.as_mut().enable();
        if callback_ready(shared, &super::lock(&shared.core), pin) {
            return;
        }
        changed.await;
    }
}

/// The outbound connections to `pin`, by number.
/// The outbound connections to `pin`, oldest first: while a renewed path
/// waits for `path.reopened`, the older one is still current.
fn outbound(shared: &Shared, pin: &IdentityPublicKey) -> Vec<u64> {
    let mut out: Vec<u64> = super::lock(&shared.core)
        .conns
        .iter()
        .filter(|(_, e)| !e.inbound && e.identity == *pin)
        .map(|(no, _)| *no)
        .collect();
    out.sort_unstable();
    out
}

/// The active tunnel, including an owner's loopback WebSocket tunnel.
pub(super) fn live_tunnel(shared: &Shared, pin: &IdentityPublicKey) -> Option<u64> {
    super::lock(&shared.core)
        .conns
        .iter()
        .find(|(_, e)| {
            !e.inbound
                && !e.reopen
                && e.identity == *pin
                && e.class.as_deref() == Some("tunnel")
                && !e.conn.is_closing()
        })
        .map(|(no, _)| *no)
}

/// Mirror only the identities of live computer grants. Their grant ids
/// fence paths opened under a previous sign-in, including renewals.
pub(super) fn sync_automatic(shared: &Shared) {
    use mousse_net_core::grants::GrantSource;
    if shared.limits.account_computers() == 0 {
        return;
    }
    let current: HashMap<_, _> = shared
        .host
        .grants()
        .into_iter()
        .filter(|g| {
            matches!(
                g.source,
                GrantSource::Account {
                    automatic: Some(_),
                    ..
                }
            )
        })
        .map(|g| (g.identity, g.id))
        .collect();
    let paired: HashSet<IdentityPublicKey> = PeerStore::in_dir(&shared.info.state_dir)
        .load()
        .unwrap_or_default()
        .iter()
        .filter_map(|p| p.pin().ok())
        .collect();
    let mut core = super::lock(&shared.core);
    if core.automatic == current {
        return;
    }
    let old = std::mem::replace(&mut core.automatic, current);
    for (pin, id) in &old {
        if core.automatic.get(pin) != Some(id) {
            core.automatic_last_route.remove(pin);
            // A paired peer keeps its pairing's paths and dials: only what
            // was dialled under the account link ends with it.
            if !paired.contains(pin) {
                *core.peer_gen.entry(*pin).or_default() += 1;
            }
            for path in core.conns.values().filter(|p| p.account == Some(*id)) {
                path.conn.close(mousse_net_core::ErrorCode::Cancelled);
            }
        }
    }
    let added: Vec<_> = core
        .automatic
        .iter()
        .filter(|(pin, id)| old.get(*pin) != Some(*id))
        .map(|(pin, _)| *pin)
        .collect();
    drop(core);
    for pin in added {
        shared.keep.kick(Kick::Reset(Some(pin)));
    }
}

/// Whether this computer is paired with the host `pin` (it may dial it
/// whatever the account says). A store that cannot be read counts as
/// paired: a pairing's credentials are never swapped for the account's.
pub(super) fn paired(shared: &Shared, pin: &IdentityPublicKey) -> bool {
    let key = hex(pin.as_bytes());
    PeerStore::in_dir(&shared.info.state_dir)
        .load()
        .map_or(true, |list| list.iter().any(|p| p.identity == key))
}

/// Whether this computer dials `pin` under the account link: they share an
/// account and are not paired. A pairing's own credentials come first.
pub(super) fn automatic(shared: &Shared, pin: &IdentityPublicKey) -> bool {
    account_link(shared, pin) && !paired(shared, pin)
}

/// Whether the computer `pin` is linked to this one through the account
/// now, paired as well or not.
pub(super) fn account_link(shared: &Shared, pin: &IdentityPublicKey) -> bool {
    shared.limits.account_computers() == 1
        && shared.host.live_account(pin).is_some_and(|g| {
            matches!(
                g.source,
                mousse_net_core::grants::GrantSource::Account {
                    automatic: Some(_),
                    ..
                }
            )
        })
}

/// Whether [`find_peer`] read `record` from the pairings, not from the
/// account's link, which has no time of pairing.
fn by_pairing(record: &PeerRecord) -> bool {
    record.paired_at != 0
}

pub(super) fn find_peer(shared: &Shared, pin: &IdentityPublicKey) -> Result<PeerRecord, DialError> {
    let key = hex(pin.as_bytes());
    PeerStore::in_dir(&shared.info.state_dir)
        .load()
        .map_err(|e| DialError::NoPeer(e.to_string()))?
        .into_iter()
        .find(|p| p.identity == key)
        .or_else(|| {
            let core = super::lock(&shared.core);
            let grant = core.automatic.get(pin).copied()?;
            let last_route = core.automatic_last_route.get(pin).cloned();
            drop(core);
            let g = shared.host.served_grant(grant)?;
            // The role is a label here: direct QUIC follows the ways, and
            // an account computer's grant has `quic` by default.
            Some(PeerRecord {
                identity: key,
                name: g.name,
                role: "work".into(),
                routes: vec![],
                addresses: vec![],
                offered: vec![],
                last_route,
                paired_at: 0,
            })
        })
        .ok_or_else(|| DialError::NoPeer("not paired with that identity".into()))
}

/// Open an outbound path to the paired host `pin` and announce it with
/// `conn.up`. `fresh`: the app asked (`dial`), so a path is opened even if
/// one is up, unless another dial opened one while this one waited its
/// turn; if that other dial failed instead, its failure is the answer (it
/// ended after the app asked, and a host that refuses this device makes
/// each dial wait out its proof window: dialing again would double the
/// wait). Otherwise (the keeper) any outbound path will do.
pub async fn dial(
    shared: &Arc<Shared>,
    pin: IdentityPublicKey,
    fresh: bool,
) -> Result<Dialled, DialError> {
    // Read before the stored record: a forget after this point keeps the
    // path this dial opens from being published.
    let gen = shared.peer_gen(&pin);
    let before: HashSet<u64> = outbound(shared, &pin).into_iter().collect();
    let ended_before = shared.keep.ended(pin).0;
    let lock = shared.keep.lock_for(pin);
    let _turn = lock.lock().await;
    let now = outbound(shared, &pin);
    let reuse = if fresh {
        now.into_iter().find(|no| !before.contains(no))
    } else {
        now.into_iter().next()
    };
    if let Some(conn) = reuse {
        return Ok(Dialled {
            conn,
            already: true,
        });
    }
    if fresh && !cfg!(mousse_control = "dial-again-behind") {
        if let (ended, Some(failure)) = shared.keep.ended(pin) {
            if ended > ended_before {
                return Err(DialError::Same(failure));
            }
        }
    }
    if shared.removal.is_paused() {
        return Err(DialError::Paused);
    }
    let route_gen = shared.dial_route_generation(&pin);
    let routes = if fresh {
        super::RouteFence::Dial(route_gen)
    } else {
        super::RouteFence::KeeperDial(route_gen)
    };
    let fence = (gen, routes, shared.net_gen());
    let routes_gen = shared.caller.route_generation(&pin);
    let record = find_peer(shared, &pin)?;
    if super::path_choice::preference(shared, &pin).is_none() {
        if let Some(conn) = live_tunnel(shared, &pin) {
            return Ok(Dialled {
                conn,
                already: true,
            });
        }
    }
    let Some(_path) = shared.caller.try_path_turn(&pin) else {
        return outbound(shared, &pin)
            .into_iter()
            .next()
            .map(|conn| Dialled {
                conn,
                already: true,
            })
            .ok_or_else(|| {
                DialError::Failed(NetError::Refused("route change in progress".into()))
            });
    };
    let from = current_outbound(shared, &pin);
    let reached = reach(shared, &record, routes_gen).await;
    shared
        .keep
        .note_end(pin, reached.as_ref().err().map(Failure::of));
    let (conn, used) = reached.map_err(DialError::Failed)?;
    let conn_id = conn.conn_id();
    let display = match &used {
        Via::Local(reached) => format!("at {}", reached.route),
        Via::Relay(candidate) => format!("through relay {}", candidate.route.endpoint),
    };
    let no = publish_reached(shared, &record, from, fence, conn, used).ok_or_else(|| {
        DialError::Failed(NetError::Refused(
            "peer or routes changed while the path opened".into(),
        ))
    })?;
    applog::line(format!(
        "connected {} (out) {display} conn_id={conn_id}",
        short_id(&pin)
    ));
    super::select::start(shared, pin, no, gen);
    Ok(Dialled {
        conn: no,
        already: false,
    })
}

/// Why a try to move a relayed path to a direct one ended without moving
/// (`path.direct`).
pub(super) struct DirectMiss {
    /// `direct` (the host's own routes) or `quic` (a punched path).
    pub kind: &'static str,
    /// A short code: [`crate::peer::reason_of`]'s, or `slower` (the direct
    /// path answered, the relay was quicker), or one of the QUIC codes.
    pub why: String,
    /// The same in words, for the log and a tooltip.
    pub reason: String,
    /// The direct path's best round trip, when it came up.
    pub direct: Option<Duration>,
    /// The relayed path's best round trip, when it was measured.
    pub relay: Option<Duration>,
    /// The route that answered (`{kind, class}`, as in `conn.up`), when
    /// one did.
    pub route: Option<Value>,
}

impl DirectMiss {
    /// A try that failed on `e`.
    pub fn of(kind: &'static str, e: &NetError) -> Self {
        Self {
            kind,
            why: crate::peer::reason_of(e),
            reason: crate::peer::describe(e),
            direct: None,
            relay: None,
            route: None,
        }
    }
}

/// Tell the app why the host `pin`, reached through the relayed path
/// `relay`, stays on it for now: `path.direct {identity, conn, kind, why,
/// reason, direct_ms?, relay_ms?, route?}`. Raised after every such try; the next
/// one, or a `conn.up` for a direct path, supersedes it.
pub(super) fn direct_missed(
    shared: &Shared,
    pin: &IdentityPublicKey,
    relay: u64,
    net_gen: u64,
    miss: DirectMiss,
) {
    let mut event = json!({
        "ev": "path.direct",
        "identity": hex(pin.as_bytes()),
        "conn": relay,
        "kind": miss.kind,
        "why": miss.why,
        "reason": miss.reason,
    });
    if let Some(d) = miss.direct {
        event["direct_ms"] = json!(d.as_millis() as u64);
    }
    if let Some(r) = miss.relay {
        event["relay_ms"] = json!(r.as_millis() as u64);
    }
    if let Some(route) = miss.route {
        event["route"] = route;
    }
    // A try that began before a network change says nothing about now.
    shared.event_at(net_gen, event);
}

/// Whether an outbound path to `pin` waits for `path.reopened`.
pub(super) fn candidate_waiting(shared: &Shared, pin: &IdentityPublicKey) -> bool {
    super::lock(&shared.core)
        .conns
        .values()
        .any(|e| !e.inbound && e.identity == *pin && e.reopen)
}

/// Announce a punched path and ask the app to move its streams to it.
#[allow(clippy::too_many_arguments)]
pub(super) fn announce(
    shared: &Arc<Shared>,
    pin: IdentityPublicKey,
    from: u64,
    (peer, routes, network): (u64, super::RouteFence, u64),
    conn: Connection,
    route: Value,
    shown: &str,
    record: &PeerRecord,
) -> Option<u64> {
    let role = super::pairing::role_text(&record.role);
    let fields = json!({"dir": "out", "role": role, "route": route});
    let no = shared
        .publish(
            conn,
            false,
            Some(peer),
            super::PathPublication {
                routes: Some(routes),
                network: Some(network),
                paired: Some(by_pairing(record)),
                ..Default::default()
            },
            fields,
        )
        .ok()?;
    applog::line(format!(
        "moving {} from conn {from} to {shown} (conn {no})",
        short_id(&pin),
    ));
    let mut core = super::lock(&shared.core);
    // Published as the caller's candidate: the app reopens on it.
    if core
        .conns
        .get(&no)
        .is_some_and(|entry| entry.reopen && !entry.conn.is_closing())
    {
        core.out.json(&json!({
            "ev": "path.reopen",
            "identity": hex(pin.as_bytes()),
            "from": from,
            "conn": no,
        }));
        shared.queued(&core);
    }
    Some(no)
}

/// `dial {identity}`.
pub async fn dial_op(shared: Arc<Shared>, id: Value, identity: String) {
    let reply = match identity_from_hex(&identity) {
        Err(_) => error(&id, "bad_request", "dial needs identity (hex)"),
        Ok(pin) => {
            shared.keep.kick(Kick::Retry(pin));
            match dial(&shared, pin, true).await {
                Ok(d) => json!({"re": id, "conn": d.conn, "already": d.already}),
                Err(DialError::NoPeer(why)) => error(&id, "no_peer", why),
                Err(DialError::Paused) => super::pairing::paused(&shared, &id),
                Err(DialError::Failed(e)) => dial_failed(&id, Failure::of(&e)),
                Err(DialError::Same(f)) => dial_failed(&id, f),
            }
        }
    };
    shared.event(reply);
}

/// `peer.addresses.set {identity, routes}`: the addresses the owner added
/// for a paired host, in place of the ones before. Any route kind; none
/// may name a forbidden address. Each becomes an `owner` approval, and the
/// owner approvals it no longer lists go.
pub fn set_addresses(shared: &Shared, id: &Value, map: &Map<String, Value>) -> Value {
    let identity = match map
        .get("identity")
        .and_then(Value::as_str)
        .map(identity_from_hex)
    {
        Some(Ok(identity)) => identity,
        _ => return error(id, "bad_request", "peer.addresses.set needs identity (hex)"),
    };
    // An SSH address set up by `ssh.resolve` comes as `{route_id,
    // selector, shell}` (§7); it is stored as its route's own alias,
    // `ssh://mousse-<route_id>`, which the ssh tier's dialer opens.
    // `"quic"` adds direct QUIC (a way with no address of its own).
    let mut quic = false;
    let given = match map.get("routes") {
        Some(Value::Array(list)) => {
            let mut out = Vec::with_capacity(list.len());
            for entry in list {
                match entry {
                    Value::String(way) if way == "quic" || way == QUIC_ROUTE => quic = true,
                    Value::Object(fields) => match shared.ssh.bind(fields) {
                        Ok(uri) => out.push(Value::String(uri)),
                        Err(f) => return error(id, f.error, f.reason),
                    },
                    other => out.push(other.clone()),
                }
            }
            Some(Value::Array(out))
        }
        other => other.cloned(),
    };
    let routes = match parse_owner_routes(shared.caller.addr_policy(), given.as_ref()) {
        Ok(routes) => routes,
        Err((code, e)) => return error(id, code, e),
    };
    // A punch learns public addresses through a relayed session: direct QUIC
    // needs a relay route to go with it.
    if quic && super::relay::candidates(shared, &identity).is_empty() {
        return error(id, "needs_relay", super::quic::NEEDS_RELAY);
    }
    let key = hex(identity.as_bytes());
    let dir = &shared.info.state_dir;
    let at = crate::peer::now_secs();
    let mut approved = routes.clone();
    if quic {
        approved.push(QUIC_ROUTE.to_owned());
    }
    let routes = approved;
    // The row and its owner approvals change together, under the peers
    // lock.
    let store = PeerStore::in_dir(dir);
    let changed = store.lock().and_then(|held| {
        if !held.load()?.iter().any(|p| p.identity == key) {
            return Ok(false);
        }
        ApprovalStore::in_dir(dir).update(&held, |list| {
            // Setting an address lifts its tombstone ([`remove_route`]).
            list.retain(|a| {
                a.identity != key
                    || match a.source.as_str() {
                        APPROVAL_SOURCE_OWNER => routes.contains(&a.destination),
                        APPROVAL_SOURCE_REMOVED => !routes.contains(&a.destination),
                        _ => true,
                    }
            });
            for r in &routes {
                let has = list.iter().any(|a| {
                    a.identity == key && a.source == APPROVAL_SOURCE_OWNER && a.destination == *r
                });
                if !has {
                    list.push(Approval {
                        identity: key.clone(),
                        destination: r.clone(),
                        source: APPROVAL_SOURCE_OWNER.into(),
                        at,
                    });
                }
            }
        })?;
        held.update(|list| {
            if let Some(p) = list.iter_mut().find(|p| p.identity == key) {
                p.addresses = routes
                    .iter()
                    .filter(|r| *r != QUIC_ROUTE)
                    .cloned()
                    .collect();
            }
        })?;
        Ok(true)
    });
    match changed {
        Err(e) => error(id, "store_failed", e.to_string()),
        Ok(false) => error(id, "no_peer", "not paired with that identity"),
        Ok(true) => {
            approvals_changed(shared, &identity);
            shared.keep.kick(Kick::Reset(Some(identity)));
            let quic = routes.iter().any(|r| r == QUIC_ROUTE);
            let routes: Vec<&String> = routes.iter().filter(|r| *r != QUIC_ROUTE).collect();
            json!({"re": id, "routes": routes, "quic": quic})
        }
    }
}

/// Where the keeper is with one paired host. Every change is a
/// [`DialState::step`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DialState {
    /// Dial once `due` comes and the host has no outbound path; the next
    /// failure waits `wait`.
    Waiting { due: Instant, wait: Duration },
    /// Dial `attempt` is out. `changed`: something changed since it
    /// started (a reset, a path coming up), so a refusal it brings is
    /// stale and can't park the host. `wait` as in `Waiting`.
    Dialling {
        attempt: u64,
        wait: Duration,
        changed: bool,
    },
    /// The host refused this device on a dial that started after the last
    /// change: not dialled until something changes.
    Parked,
}

/// How a keeper's dial ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DialEnd {
    /// It found a path, or one was up already.
    Up,
    /// A ready inbound callback displaced the dial.
    Callback,
    /// The host refused this device ([`refused`]).
    Refused,
    /// The host shares no version with this computer.
    Version,
    /// Anything else: unreachable, timed out.
    Failed,
}

/// Something that moves a host's [`DialState`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DialEvent {
    /// The keeper looks at the host; `has_path`: it has an outbound path
    /// now (a successor that is ready, or one `dial` opened).
    Look { has_path: bool },
    /// Dial `attempt` ended.
    Ended { attempt: u64, end: DialEnd },
    /// Something changed: try now and start the waits over
    /// (`Kick::Reset`).
    Reset,
    /// Try now and start the waits over, joining a dial already out
    /// (`Kick::Retry`).
    Retry,
    /// An outbound path to the host came up, by any dial.
    PathUp,
    /// An outbound path to the host closed.
    PathLost,
}

/// What the keeper does after a step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DialAction {
    /// Nothing.
    None,
    /// Start dial `attempt`.
    Dial(u64),
    /// Report the failed dial (`dial.failed`), with the wait before the
    /// next try (`None`: parked).
    Report(Option<Duration>),
}

/// The keeper's waits (`KEEP_RETRY_FIRST_MS`, `KEEP_RETRY_MAX_MS`).
#[derive(Clone, Copy, Debug)]
pub(crate) struct Waits {
    pub first: Duration,
    pub longest: Duration,
}

impl DialState {
    /// A host the keeper has not dialled yet: due now.
    pub(crate) fn new(now: Instant, waits: Waits) -> Self {
        Self::Waiting {
            due: now,
            wait: waits.first,
        }
    }

    /// When the keeper must look again, if it waits for a time.
    pub(crate) fn due(&self) -> Option<Instant> {
        match self {
            Self::Waiting { due, .. } => Some(*due),
            Self::Dialling { .. } | Self::Parked => None,
        }
    }

    /// A dial is out.
    pub(crate) fn dialling(&self) -> bool {
        matches!(self, Self::Dialling { .. })
    }

    /// The state after `event` at `now`, and what to do. `next_attempt` is
    /// the number a new dial takes.
    pub(crate) fn step(
        self,
        event: DialEvent,
        now: Instant,
        waits: Waits,
        next_attempt: u64,
    ) -> (Self, DialAction) {
        use DialAction as A;
        use DialEvent as E;
        let reset = Self::Waiting {
            due: now,
            wait: waits.first,
        };
        match (self, event) {
            (Self::Waiting { due, wait }, E::Look { has_path: false }) if now >= due => (
                Self::Dialling {
                    attempt: next_attempt,
                    wait,
                    changed: false,
                },
                A::Dial(next_attempt),
            ),
            (
                Self::Dialling {
                    attempt,
                    wait,
                    changed,
                },
                E::Ended {
                    attempt: ended,
                    end,
                },
            ) if ended == attempt => {
                match end {
                    // Up: if it drops, the next try is after the first wait.
                    DialEnd::Up => (
                        Self::Waiting {
                            due: now + waits.first,
                            wait: waits.first,
                        },
                        A::None,
                    ),
                    // If the callback was lost before this result arrived,
                    // the next look can start recovery immediately.
                    DialEnd::Callback => (reset, A::None),
                    DialEnd::Refused if !changed => (Self::Parked, A::Report(None)),
                    // Refused before something changed: try again at once.
                    DialEnd::Refused => (reset, A::Report(Some(Duration::ZERO))),
                    // Refused for version: never parked, so the host is
                    // found once it updates, but tried at the longest wait
                    // only (a `dial` tries at once).
                    DialEnd::Version => (
                        Self::Waiting {
                            due: now + waits.longest,
                            wait: waits.longest,
                        },
                        A::Report(Some(waits.longest)),
                    ),
                    DialEnd::Failed => (
                        Self::Waiting {
                            due: now + wait,
                            wait: (wait * 2).min(waits.longest),
                        },
                        A::Report(Some(wait)),
                    ),
                }
            }
            // A dial out while something changes: its refusal is stale.
            (Self::Dialling { attempt, .. }, E::Reset | E::PathUp) => (
                Self::Dialling {
                    attempt,
                    wait: waits.first,
                    changed: true,
                },
                A::None,
            ),
            (
                Self::Dialling {
                    attempt, changed, ..
                },
                E::Retry,
            ) => (
                Self::Dialling {
                    attempt,
                    wait: waits.first,
                    changed,
                },
                A::None,
            ),
            (Self::Waiting { .. } | Self::Parked, E::Reset | E::Retry) => (reset, A::None),
            // A path came up some other way: the host takes this device
            // again.
            (Self::Parked, E::PathUp) => (
                Self::Waiting {
                    due: now + waits.first,
                    wait: waits.first,
                },
                A::None,
            ),
            // The last path closing makes the host due within the first
            // wait; a later due date belongs to failures before the path.
            (Self::Waiting { due, .. }, E::PathLost) => (
                Self::Waiting {
                    due: due.min(now + waits.first),
                    wait: waits.first,
                },
                A::None,
            ),
            (state, _) => (state, A::None),
        }
    }
}

/// Whether to wait for something to change before trying again: the host
/// itself refused this device, or an SSH login failed in a way only the
/// owner can fix (`auth_denied`, `host_key_changed`, `host_key_unknown`;
/// Phase 1b §1.4). Repeated denied logins trip fail2ban and `ufw limit`.
fn refused(e: &NetError, shared: &Shared, pin: &IdentityPublicKey) -> bool {
    if let NetError::Ssh { reason, .. } = e {
        return reason.needs_owner();
    }
    // The other computer may still be loading its roster. While the
    // account links us, use the bounded retry delay: nothing here need
    // change when the other computer becomes ready.
    matches!(
        crate::peer::reason_of(e).as_str(),
        "not_authorized" | "grant_revoked"
    ) && !account_link(shared, pin)
}

/// Keep a path for calls to every paired host (§6). Runs from the first
/// `hello` until the channel ends.
pub async fn keep_connected(shared: Arc<Shared>, mut kicks: mpsc::UnboundedReceiver<Kick>) {
    let limits = shared.limits;
    let waits = Waits {
        first: crate::limits::ms(limits.keep_retry_first_ms()),
        longest: crate::limits::ms(limits.keep_retry_max_ms()),
    };
    let (done_tx, mut done) =
        mpsc::unbounded_channel::<(IdentityPublicKey, u64, Result<DialEnd, NetError>)>();
    let mut hosts: HashMap<IdentityPublicKey, DialState> = HashMap::new();
    let mut attempts: u64 = 0;
    // Other background work can signal before the app completes hello.
    loop {
        match kicks.recv().await {
            Some(Kick::Start) => break,
            Some(_) => {}
            None => return,
        }
    }
    loop {
        let now = Instant::now();
        if !shared.removal.is_paused() {
            let peers = PeerStore::in_dir(&shared.info.state_dir)
                .load()
                .unwrap_or_default();
            let mut pins: Vec<IdentityPublicKey> =
                peers.iter().filter_map(|p| p.pin().ok()).collect();
            pins.extend(super::lock(&shared.core).automatic.keys().copied());
            hosts.retain(|pin, r| r.dialling() || pins.contains(pin));
            for pin in pins {
                let state = *hosts.entry(pin).or_insert(DialState::new(now, waits));
                if state.due().is_none_or(|due| now < due) {
                    continue;
                }
                let has_path = !outbound(&shared, &pin).is_empty()
                    || callback_ready(&shared, &super::lock(&shared.core), &pin);
                let (state, action) =
                    state.step(DialEvent::Look { has_path }, now, waits, attempts + 1);
                hosts.insert(pin, state);
                let DialAction::Dial(attempt) = action else {
                    continue;
                };
                attempts = attempt;
                let (shared, done_tx) = (shared.clone(), done_tx.clone());
                tokio::spawn(async move {
                    let result = tokio::select! {
                        biased;
                        () = wait_for_callback(&shared, &pin) => Ok(DialEnd::Callback),
                        result = dial(&shared, pin, false) => {
                            if callback_ready(&shared, &super::lock(&shared.core), &pin) {
                                Ok(DialEnd::Callback)
                            } else {
                                // Paused or forgotten meanwhile: nothing to report.
                                match result {
                                    Err(DialError::Failed(e)) => Err(e),
                                    _ => Ok(DialEnd::Up),
                                }
                            }
                        }
                    };
                    let _ = done_tx.send((pin, attempt, result));
                });
            }
        }
        let next = hosts
            .values()
            .filter_map(DialState::due)
            .filter(|due| *due > now)
            .min();
        let sleep = async {
            match next {
                Some(due) => tokio::time::sleep_until(due).await,
                None => std::future::pending().await,
            }
        };
        // A step that starts no dial: those happen above.
        let move_host = |hosts: &mut HashMap<IdentityPublicKey, DialState>,
                         pin: &IdentityPublicKey,
                         event: DialEvent| {
            if let Some(state) = hosts.get_mut(pin) {
                *state = state.step(event, Instant::now(), waits, attempts + 1).0;
            }
        };
        tokio::select! {
            kick = kicks.recv() => match kick {
                None => return,
                Some(Kick::Start) => {}
                Some(Kick::Reset(which)) => {
                    let pins: Vec<_> = hosts
                        .keys()
                        .filter(|pin| which.is_none_or(|w| w == **pin))
                        .copied()
                        .collect();
                    for pin in pins {
                        move_host(&mut hosts, &pin, DialEvent::Reset);
                    }
                }
                Some(Kick::Retry(pin)) => move_host(&mut hosts, &pin, DialEvent::Retry),
                Some(Kick::PathUp(pin)) => move_host(&mut hosts, &pin, DialEvent::PathUp),
                Some(Kick::PathLost(pin)) => move_host(&mut hosts, &pin, DialEvent::PathLost),
            },
            Some((pin, attempt, result)) = done.recv() => {
                let Some(state) = hosts.get(&pin).copied() else { continue };
                let end = match &result {
                    Ok(end) => *end,
                    Err(e) if refused(e, &shared, &pin) => DialEnd::Refused,
                    Err(NetError::Version { .. }) => DialEnd::Version,
                    Err(_) => DialEnd::Failed,
                };
                let (state, action) = state.step(
                    DialEvent::Ended { attempt, end },
                    Instant::now(),
                    waits,
                    attempts + 1,
                );
                hosts.insert(pin, state);
                if let (Err(e), DialAction::Report(retry)) = (result, action) {
                        let retry_ms = retry.map(|wait| wait.as_millis() as u64);
                        applog::line(format!("dial {} failed: {e}", short_id(&pin)));
                        let mut event = json!({
                            "ev": "dial.failed",
                            "identity": hex(pin.as_bytes()),
                            "why": crate::peer::reason_of(&e),
                            "reason": crate::peer::describe(&e),
                            "retry_ms": retry_ms,
                        });
                        if let Some(peer_minor) = peer_minor_of(&e) {
                            event["peer_minor"] = json!(peer_minor);
                        }
                        shared.event(event);
                }
            }
            () = sleep => {}
        }
    }
}

#[cfg(debug_assertions)]
struct FileBrowse(std::path::PathBuf);

#[cfg(debug_assertions)]
impl BrowseSource for FileBrowse {
    fn browse(&self, _wait: Duration) -> mousse_net_io::discovery::BrowseFuture<'_> {
        Box::pin(async move {
            let text = std::fs::read_to_string(&self.0).unwrap_or_default();
            Ok(text
                .lines()
                .map(|l| l.trim().trim_start_matches("tcp://"))
                .filter_map(|l| l.parse().ok())
                .collect())
        })
    }
}

/// The browse source: in debug builds the file named by
/// `MOUSSE_HELPER_BROWSE_FILE` if set, else when `mdns` (never on a
/// loopback-only helper) the app through `front`, or mDNS without one,
/// else none.
pub fn browse_source(
    mdns: bool,
    front: Option<Arc<crate::front::Front>>,
) -> Option<Arc<dyn BrowseSource>> {
    #[cfg(debug_assertions)]
    if let Some(path) = std::env::var_os("MOUSSE_HELPER_BROWSE_FILE") {
        return Some(Arc::new(FileBrowse(path.into())));
    }
    if !mdns {
        return None;
    }
    Some(match front {
        Some(front) => Arc::new(crate::front::FrontBrowse(front)),
        None => Arc::new(mousse_net_io::discovery::MdnsBrowse),
    })
}

/// `ssh.forget`: the route's address `uri` leaves every peer's owner
/// addresses, and its approvals go with it (§1.3).
pub(super) fn forget_address(shared: &Shared, uri: &str) -> Result<(), NetError> {
    let dir = &shared.info.state_dir;
    let mut touched: Vec<String> = Vec::new();
    PeerStore::in_dir(dir).lock().and_then(|held| {
        ApprovalStore::in_dir(dir).update(&held, |list| {
            list.retain(|a| {
                if a.destination == uri {
                    touched.push(a.identity.clone());
                    false
                } else {
                    true
                }
            });
            // Test hook: between this change's load and its save.
            crate::peer::crash_point("ssh-forget-approvals");
        })?;
        held.update(|list| {
            for p in list.iter_mut() {
                if p.addresses.iter().any(|a| a == uri) {
                    p.addresses.retain(|a| a != uri);
                    touched.push(p.identity.clone());
                }
            }
        })
    })?;
    touched.sort();
    touched.dedup();
    for key in touched {
        if let Ok(identity) = identity_from_hex(&key) {
            approvals_changed(shared, &identity);
        }
    }
    Ok(())
}

#[cfg(test)]
mod dial_state_tests {
    use super::{DialAction as A, DialEnd, DialEvent as E, DialState as S, Waits};
    use std::time::Duration;
    use tokio::time::Instant;

    const W: Waits = Waits {
        first: Duration::from_secs(1),
        longest: Duration::from_secs(60),
    };

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    /// Every step of a host's dial state, from each state, as a table:
    /// the state before, the event, the state after and what to do. `now`
    /// is `t`; the next dial would be attempt 8.
    #[test]
    fn every_step_of_the_dial_state() {
        let t = Instant::now();
        let waiting = |due: Instant, wait: u64| S::Waiting {
            due,
            wait: secs(wait),
        };
        let dialling = |attempt: u64, wait: u64, changed: bool| S::Dialling {
            attempt,
            wait: secs(wait),
            changed,
        };
        let ended = |attempt: u64, end: DialEnd| E::Ended { attempt, end };
        let free = E::Look { has_path: false };
        let held = E::Look { has_path: true };
        #[rustfmt::skip]
        let table: &[(&str, S, E, S, A)] = &[
            ("due, no path: dial", waiting(t, 4), free, dialling(8, 4, false), A::Dial(8)),
            ("due, a path is up: nothing", waiting(t, 4), held, waiting(t, 4), A::None),
            ("not due yet", waiting(t + secs(2), 4), free, waiting(t + secs(2), 4), A::None),
            ("up", dialling(7, 4, false), ended(7, DialEnd::Up), waiting(t + secs(1), 1), A::None),
            ("failed: back off", dialling(7, 4, false), ended(7, DialEnd::Failed), waiting(t + secs(4), 8), A::Report(Some(secs(4)))),
            ("failed at the longest wait", dialling(7, 60, false), ended(7, DialEnd::Failed), waiting(t + secs(60), 60), A::Report(Some(secs(60)))),
            ("version: the longest wait, never parked", dialling(7, 1, false), ended(7, DialEnd::Version), waiting(t + secs(60), 60), A::Report(Some(secs(60)))),
            ("refused: parked", dialling(7, 4, false), ended(7, DialEnd::Refused), S::Parked, A::Report(None)),
            ("a refusal after a reset is stale: at once", dialling(7, 1, true), ended(7, DialEnd::Refused), waiting(t, 1), A::Report(Some(Duration::ZERO))),
            ("an end of another attempt is ignored", dialling(7, 4, false), ended(6, DialEnd::Refused), dialling(7, 4, false), A::None),
            ("a reset while dialling", dialling(7, 8, false), E::Reset, dialling(7, 1, true), A::None),
            ("the app's dial joins a dial out: its refusal still parks", dialling(7, 8, false), E::Retry, dialling(7, 1, false), A::None),
            ("the app's dial keeps an earlier change", dialling(7, 8, true), E::Retry, dialling(7, 1, true), A::None),
            ("the app's dial while waiting", waiting(t + secs(30), 32), E::Retry, waiting(t, 1), A::None),
            ("the app's dial unparks", S::Parked, E::Retry, waiting(t, 1), A::None),
            ("a path up while dialling", dialling(7, 8, false), E::PathUp, dialling(7, 1, true), A::None),
            ("a path lost while dialling", dialling(7, 8, false), E::PathLost, dialling(7, 8, false), A::None),
            ("no look while dialling", dialling(7, 8, false), free, dialling(7, 8, false), A::None),
            ("a reset while waiting", waiting(t + secs(30), 32), E::Reset, waiting(t, 1), A::None),
            ("a reset unparks", S::Parked, E::Reset, waiting(t, 1), A::None),
            ("a path up some other way unparks", S::Parked, E::PathUp, waiting(t + secs(1), 1), A::None),
            ("parked: no look dials", S::Parked, free, S::Parked, A::None),
            ("parked: a path lost changes nothing", S::Parked, E::PathLost, S::Parked, A::None),
            ("a path lost: due within the first wait", waiting(t + secs(30), 32), E::PathLost, waiting(t + secs(1), 1), A::None),
            ("a path lost keeps an earlier due date", waiting(t, 4), E::PathLost, waiting(t, 1), A::None),
            ("a path up while waiting", waiting(t + secs(2), 4), E::PathUp, waiting(t + secs(2), 4), A::None),
        ];
        for (name, before, event, after, action) in table {
            assert_eq!(before.step(*event, t, W, 8), (*after, *action), "{name}");
        }
    }

    /// The race behind a pairing left on "connecting": the keeper's dial is
    /// held by a host that doesn't take this device yet; the pairing ends
    /// (a reset) while it is out; the stale refusal then comes back. The
    /// host is tried again at once instead of parked, and once a path is up
    /// and later closes (replaced, while an inbound link stays), it is due
    /// again within the first wait.
    #[test]
    fn a_refusal_after_a_reset_and_a_close_after_a_successor() {
        let t = Instant::now();
        let s = S::new(t, W);
        let (s, a) = s.step(E::Look { has_path: false }, t, W, 1);
        assert_eq!(a, A::Dial(1));
        let (s, _) = s.step(E::Reset, t, W, 2);
        let (s, a) = s.step(
            E::Ended {
                attempt: 1,
                end: DialEnd::Refused,
            },
            t,
            W,
            2,
        );
        assert_eq!(a, A::Report(Some(Duration::ZERO)));
        let (s, a) = s.step(E::Look { has_path: false }, t, W, 2);
        assert_eq!(a, A::Dial(2), "dialled again at once, not parked");
        let (s, _) = s.step(
            E::Ended {
                attempt: 2,
                end: DialEnd::Up,
            },
            t,
            W,
            3,
        );
        // A successor is ready when the old path closes: nothing to dial.
        let later = t + secs(5);
        let (s, _) = s.step(E::PathLost, later, W, 3);
        assert_eq!(s.step(E::Look { has_path: true }, later, W, 3).1, A::None);
        // The last path closes: dialled again.
        assert_eq!(
            s.step(E::Look { has_path: false }, later, W, 3).1,
            A::Dial(3)
        );
    }
}
