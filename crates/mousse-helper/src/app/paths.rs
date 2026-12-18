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
use mousse_net_io::discovery::{BrowseSource, CachedBrowse};
use mousse_net_io::pipe::{AddrPolicy, LocalRoute, RouteKind};
use mousse_net_io::store::{
    hex, identity_from_hex, short_id, Approval, ApprovalStore, PeerRecord, PeerStore,
    APPROVAL_SOURCE_OWNER,
};
use mousse_net_io::upgrade::{direct_wins, round_trip};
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
    super::relay::relay_class_ok(
        policy.class_of(addr),
        false,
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
struct Allowed {
    approvals: Vec<Approval>,
    /// The control build counts a 1.0 store's routes as approved.
    trust_stored: bool,
}

impl Allowed {
    fn load(dir: &Path) -> Self {
        let store = ApprovalStore::in_dir(dir);
        Self {
            approvals: store.load().unwrap_or_default(),
            trust_stored: cfg!(mousse_control = "upgrade-trusts-routes") && !store.exists(),
        }
    }

    /// Whether `route` may be dialled for the peer `identity`.
    fn allows(&self, policy: &AddrPolicy, identity: &str, route: &LocalRoute) -> bool {
        if policy.automatic(route) {
            return true;
        }
        if policy.names_forbidden(route) {
            return false;
        }
        let uri = route.uri();
        self.trust_stored
            || self
                .approvals
                .iter()
                .any(|a| a.identity == identity && a.destination == uri)
    }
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
pub fn with_browse(
    mut search: Search,
    policy: &AddrPolicy,
    browse: Option<&Arc<CachedBrowse>>,
) -> Search {
    let Some(browse) = browse.filter(|_| !cfg!(mousse_control = "no-rediscovery")) else {
        return search;
    };
    for addr in browse.cached().unwrap_or_default() {
        let route = LocalRoute::tcp(addr);
        if policy.automatic(&route) && !search.candidates.contains(&route) {
            search.candidates.push(route);
        }
    }
    let (browse, policy) = (browse.clone(), policy.clone());
    search.later = Some(Box::pin(async move {
        match browse.addresses().await {
            Ok(found) => found
                .into_iter()
                .map(LocalRoute::tcp)
                .filter(|r| policy.automatic(r))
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
    /// A host whose LAN keeps dropping dials it after its tailnet.
    pub flaps: Arc<super::LanFlaps>,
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
            Some(search) => Search {
                lan_demoted: self.flaps.cooling(pin),
                ..with_browse(search, &self.policy, self.browse.as_ref())
            },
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
    shared.forget_routes(identity);
}

/// How a dial reached its host.
enum Via {
    Local(Reached),
    Relay(super::relay::Candidate),
}

/// Reach `record`'s host. Relay first: a host with a relay route is
/// reached through the relay, which comes up quickly and reliably, and
/// [`upgrade`] then tries its own routes in the background. A relay that
/// has not passed step 1 within `RELAY_HEAD_START_MS` races the host's
/// own routes ([`relay_first`]). Without a relay route, or if every relay
/// route fails, its own routes and the browse, then its relay routes again
/// once its directory slot was read (Phase 3 B.6, B.11). A refusal by the
/// host itself ends it.
async fn reach(shared: &Shared, record: &PeerRecord) -> Result<(Connection, Via), NetError> {
    let pin = record.pin()?;
    if let Some(result) = preferred_tunnel(shared, record, pin).await {
        match result {
            Ok((conn, reached)) => return Ok((conn, Via::Local(reached))),
            Err(e @ (NetError::Closed(_) | NetError::Version { .. })) => return Err(e),
            Err(_) => {}
        }
    }
    let mut searched = None;
    // Whether the relay routes were tried just now.
    let mut skip_relay = false;
    if !super::relay::candidates(shared, &pin).is_empty() {
        match relay_first(shared, record, pin).await {
            Raced::Up(up) => return Ok(*up),
            Raced::Refused(e) => return Err(e),
            Raced::Failed { local, relay_done } => {
                searched = local;
                skip_relay = relay_done;
            }
        }
    }
    let local = match searched {
        Some(e) => Err(e),
        None => reach_local(shared, record).await,
    };
    let first = match local {
        Ok((conn, used)) => return Ok((conn, Via::Local(used))),
        Err(e @ (NetError::Closed(_) | NetError::Version { .. })) => return Err(e),
        Err(e) => e,
    };
    let mut read_slot = false;
    loop {
        if !std::mem::take(&mut skip_relay) && !super::relay::candidates(shared, &pin).is_empty() {
            match super::relay::reach(shared, &pin).await {
                Ok((conn, route)) => return Ok((conn, Via::Relay(route))),
                Err(e) if super::relay::host_refused(&e) => return Err(e),
                Err(_) => {}
            }
        }
        // Every route failed: the host's directory slot may hold a newer
        // manifest (a rotated handle or a moved relay, Phase 4 §B.12).
        if read_slot || !super::relay::hosted::from_slot(shared, &pin).await {
            return Err(first);
        }
        read_slot = true;
    }
}

/// An approved WSS route gets its own attempt before any relay or punch
/// can become current. Try LAN TCP first even if the stored tunnel is the
/// last path that worked.
pub(super) async fn preferred_tunnel(
    shared: &Shared,
    record: &PeerRecord,
    pin: IdentityPublicKey,
) -> Option<Result<(Connection, Reached), NetError>> {
    let policy = shared.caller.addr_policy();
    let search = local_search(shared, record, &pin);
    let (mut lan, tunnels) = preferred_routes(policy, search.candidates);
    if tunnels.is_empty() {
        return None;
    }
    if !search.lan_demoted {
        lan.later = search.later;
        if !lan.candidates.is_empty() || lan.later.is_some() {
            match shared.caller.search(lan, pin).await {
                ok @ Ok(_) => return Some(ok),
                Err(e @ (NetError::Closed(_) | NetError::Version { .. })) => return Some(Err(e)),
                Err(_) => {}
            }
        }
    }
    Some(shared.caller.search(Search::of(tunnels), pin).await)
}

fn preferred_routes(policy: &AddrPolicy, routes: Vec<LocalRoute>) -> (Search, Vec<LocalRoute>) {
    let mut lan = Vec::new();
    let mut tunnels = Vec::new();
    for route in routes {
        if policy.automatic(&route) {
            lan.push(route);
        } else if matches!(route, LocalRoute::Wss { .. }) {
            tunnels.push(route);
        }
    }
    (Search::of(lan), tunnels)
}

/// Local paths that keep priority over either relayed or punched traffic.
pub(super) fn prefers_local(used: &Reached) -> bool {
    used.class == mousse_net_io::RouteClass::Lan || matches!(used.route, LocalRoute::Wss { .. })
}

/// Reach `record`'s host on its own routes: the stored candidates, with
/// what the browse source finds joining as it arrives. Returns the live
/// connection and how it was reached.
async fn reach_local(
    shared: &Shared,
    record: &PeerRecord,
) -> Result<(Connection, Reached), NetError> {
    let pin = record.pin()?;
    shared
        .caller
        .search(local_search(shared, record, &pin), pin)
        .await
}

/// [`reach_local`], and on failure how many candidates it took to dial:
/// `Some(0)` when the search ran and had nothing to try, `None` when it
/// failed before it could start.
async fn reach_local_tried(
    shared: &Shared,
    record: &PeerRecord,
) -> Result<(Connection, Reached), (NetError, Option<usize>)> {
    let pin = record.pin().map_err(|e| (e, None))?;
    shared
        .caller
        .search_tried(local_search(shared, record, &pin), pin)
        .await
}

/// The search for `record`'s host on its own routes and the browse.
fn local_search(shared: &Shared, record: &PeerRecord, pin: &IdentityPublicKey) -> Search {
    let policy = shared.caller.addr_policy();
    Search {
        // A LAN that keeps dropping is dialled after the tailnet.
        lan_demoted: shared.info.lan_flaps.cooling(pin),
        ..with_browse(
            stored_search(policy, &shared.info.state_dir, record),
            policy,
            shared.info.browse.as_ref(),
        )
    }
}

/// How the relay-first race ended.
enum Raced {
    Up(Box<(Connection, Via)>),
    /// The host itself refused: nothing else is tried.
    Refused(NetError),
    /// No path came up. `local`: how the search on the host's own routes
    /// ended, if it ran; `relay_done`: every relay route was tried.
    Failed {
        local: Option<NetError>,
        relay_done: bool,
    },
}

/// What woke the relay-first race. It lives for one turn of the race, on
/// its stack.
#[allow(clippy::large_enum_variant)]
enum Woke {
    Relay(
        super::relay::RelayTries,
        Result<super::relay::RelayPassed, NetError>,
    ),
    Start,
    Local(Result<mousse_net_io::Found, NetError>),
}

/// Relay first, with a head start: the relay routes alone for
/// `RELAY_HEAD_START_MS` (at once once they are done), then the host's own
/// routes too, the usual search. Both go only up to step 1, pinned to the
/// host, and the first to pass it is the one path let in (`HELLO`); the
/// other's tries end there, closing what they opened, before it sends
/// anything more. A relayed pipe that passes step 1 and is not let in
/// lets the relay go on with its next address while the search starts
/// again; one the search found that is not let in ends the race, and the
/// relay routes are tried after it as before. A relay that refuses for
/// the host ends it at once.
async fn relay_first(shared: &Shared, record: &PeerRecord, pin: IdentityPublicKey) -> Raced {
    let head = crate::limits::ms(shared.limits.relay_head_start_ms());
    let next = move |mut tries: super::relay::RelayTries| async move {
        let tried = tries.next(shared, &pin).await;
        (tries, tried)
    };
    let search = || {
        Box::pin(
            shared
                .caller
                .search_step1(local_search(shared, record, &pin), pin),
        )
    };
    let mut relay = Some(Box::pin(next(super::relay::RelayTries::new(shared, &pin))));
    let mut local_at = Some(Instant::now() + head);
    let mut local = None;
    let mut searched = None;
    loop {
        // The relay is done: the host's own routes wait no longer.
        if relay.is_none() && local_at.take().is_some() {
            local = Some(search());
        }
        if relay.is_none() && local.is_none() {
            return Raced::Failed {
                local: searched,
                relay_done: true,
            };
        }
        let woke = tokio::select! {
            // The relay, when both passed at once.
            biased;
            (tries, tried) = async {
                match relay.as_mut() {
                    Some(tries) => tries.await,
                    None => std::future::pending().await,
                }
            }, if relay.is_some() => Woke::Relay(tries, tried),
            found = async {
                match local.as_mut() {
                    Some(search) => search.await,
                    None => std::future::pending().await,
                }
            }, if local.is_some() => Woke::Local(found),
            () = async {
                match local_at {
                    Some(at) => tokio::time::sleep_until(at).await,
                    None => std::future::pending().await,
                }
            }, if local_at.is_some() => Woke::Start,
        };
        match woke {
            Woke::Start => {
                local_at = None;
                local = Some(search());
            }
            Woke::Local(Ok(found)) => {
                // The relay's tries end here, before this path is let in.
                drop(relay.take());
                drop(local.take());
                return match shared.caller.search_passed(found).await {
                    Ok((conn, used)) => Raced::Up(Box::new((conn, Via::Local(used)))),
                    Err(e @ (NetError::Closed(_) | NetError::Version { .. })) => Raced::Refused(e),
                    Err(e) => Raced::Failed {
                        local: Some(e),
                        relay_done: false,
                    },
                };
            }
            Woke::Local(Err(e)) => {
                local = None;
                searched = Some(e);
            }
            Woke::Relay(mut tries, Ok(relayed)) => {
                // The search's tries end here.
                let restart = local.take().is_some() || local_at.take().is_some();
                let route = relayed.candidate().clone();
                match super::relay::admit(shared, relayed).await {
                    Ok(conn) => return Raced::Up(Box::new((conn, Via::Relay(route)))),
                    Err(e) => {
                        if let Err(e) = tries.failed(e) {
                            return Raced::Refused(e);
                        }
                    }
                }
                relay = Some(Box::pin(next(tries)));
                // The relay had its head start.
                if restart {
                    local = Some(search());
                }
            }
            Woke::Relay(_, Err(e)) => {
                relay = None;
                if super::relay::host_refused(&e) {
                    return Raced::Refused(e);
                }
            }
        }
    }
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
            let list: Vec<Value> = list
                .into_iter()
                .filter(|a| only.as_ref().is_none_or(|i| *i == a.identity))
                .map(|a| {
                    json!({
                        "identity": a.identity,
                        "destination": a.destination,
                        "source": a.source,
                        "at": a.at,
                    })
                })
                .collect();
            json!({"re": id, "approvals": list})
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
    /// Refused for version: the newest minor version the host speaks.
    pub peer_minor: Option<u64>,
}

impl Failure {
    fn of(e: &NetError) -> Self {
        Failure {
            why: crate::peer::reason_of(e),
            reason: crate::peer::describe(e),
            peer_minor: peer_minor_of(e),
        }
    }
}

/// The newest minor version of a host that refused for version.
fn peer_minor_of(e: &NetError) -> Option<u64> {
    match e {
        NetError::Version { peer_minor, .. } => Some(*peer_minor),
        _ => None,
    }
}

/// A failed dial's reply: `unsupported_version {peer_minor}` when the host
/// shares no version with this computer, else `unreachable`.
fn dial_failed(id: &Value, f: Failure) -> Value {
    let mut reply = json!({
        "re": id,
        "error": "unreachable",
        "reason": f.reason,
        "why": f.why,
    });
    if let Some(peer_minor) = f.peer_minor {
        reply["error"] = json!("unsupported_version");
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
    /// Per host: how many dials have ended, and how the last one failed.
    ends: Mutex<HashMap<IdentityPublicKey, (u64, Option<Failure>)>>,
    /// Hosts reached through a relay whose direct routes are being tried
    /// ([`upgrade`]).
    pub(super) upgrading: Mutex<HashSet<IdentityPublicKey>>,
    /// Moving hosts reached off the LAN to it ([`super::lan`]).
    pub(super) lan: super::lan::Lan,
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
                ends: Mutex::default(),
                upgrading: Mutex::default(),
                lan: super::lan::Lan::default(),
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

    /// Queue work for the keeper, including the first hello before it runs.
    /// The LAN probes look again too.
    pub fn kick(&self, kick: Kick) {
        let _ = self.kicks.send(kick);
        self.lan.wake();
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

/// The role the stored record of `pin` names, as `conn.up` shows it.
pub(super) fn stored_role(shared: &Shared, pin: &IdentityPublicKey) -> Value {
    find_peer(shared, pin)
        .map(|record| json!(super::pairing::role_text(&record.role)))
        .unwrap_or(Value::Null)
}

pub(super) fn find_peer(shared: &Shared, pin: &IdentityPublicKey) -> Result<PeerRecord, DialError> {
    let key = hex(pin.as_bytes());
    PeerStore::in_dir(&shared.info.state_dir)
        .load()
        .map_err(|e| DialError::NoPeer(e.to_string()))?
        .into_iter()
        .find(|p| p.identity == key)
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
    let record = find_peer(shared, &pin)?;
    if let Some(conn) = live_tunnel(shared, &pin) {
        return Ok(Dialled {
            conn,
            already: true,
        });
    }
    let reached = reach(shared, &record).await;
    shared
        .keep
        .note_end(pin, reached.as_ref().err().map(Failure::of));
    let (conn, used) = reached.map_err(DialError::Failed)?;
    let role = super::pairing::role_text(&record.role);
    let (route, via) = match used {
        Via::Local(used) => {
            // Only the route is noted, on the record as stored now.
            let _ = PeerStore::in_dir(&shared.info.state_dir).note_route(&pin, used.route.uri());
            applog::line(format!(
                "connected {} (out) at {} conn_id={}",
                short_id(&pin),
                used.route,
                conn.conn_id()
            ));
            (route_json(&used), None)
        }
        Via::Relay(candidate) => {
            applog::line(format!(
                "connected {} (out) through relay {} conn_id={}",
                short_id(&pin),
                candidate.route.endpoint,
                conn.conn_id()
            ));
            (candidate.route_json(), Some(candidate.route))
        }
    };
    let fields = json!({"dir": "out", "role": role, "route": route});
    let no = match shared.add_outbound(conn, gen, fields) {
        Ok(no) => no,
        Err(super::Stale::Paused) => return Err(DialError::Paused),
        // A dial checks no route generation: never rerouted.
        Err(super::Stale::Forgotten | super::Stale::Rerouted) => {
            return Err(DialError::NoPeer("forgotten while the path opened".into()))
        }
    };
    if let Some(route) = via {
        shared.set_via(no, route);
        tokio::spawn(upgrade(shared.clone(), pin, no, gen));
        // Direct QUIC, if it is on (Phase 7 §5.3).
        super::quic::upgrade(shared, pin, no, gen);
    }
    Ok(Dialled {
        conn: no,
        already: false,
    })
}

/// Relay first, then direct if it is faster: with the relayed path `relay`
/// to `pin` up, try the host's own routes (the usual tiers) in the
/// background. A direct path that comes up is a candidate, as any dial
/// while a path is current (Phase 1a §2): unless the relayed path's round
/// trip is shorter by more than `RELAY_SWITCH_MARGIN_MS`, it is announced
/// with `conn.up` and `path.reopen {from: relay}`, and the app moves its
/// streams with `path.reopened`; otherwise it is closed. The tries repeat
/// on the keeper's waits while the relayed path stays up and the host is
/// not forgotten (`gen`). If the direct path drops later, the keeper dials
/// again, relay first.
async fn upgrade(shared: Arc<Shared>, pin: IdentityPublicKey, relay: u64, gen: u64) {
    if !shared
        .keep
        .upgrading
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(pin)
    {
        return;
    }
    struct Done<'a>(&'a Keep, IdentityPublicKey);
    impl Drop for Done<'_> {
        fn drop(&mut self) {
            self.0
                .upgrading
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&self.1);
        }
    }
    let _done = Done(&shared.keep, pin);
    let limits = shared.limits;
    let longest = crate::limits::ms(limits.keep_retry_max_ms());
    let margin = crate::limits::ms(limits.relay_switch_margin_ms());
    let mut wait = crate::limits::ms(limits.keep_retry_first_ms());
    loop {
        let relayed = super::lock(&shared.core)
            .conns
            .get(&relay)
            .map(|e| e.conn.clone());
        let Some(relayed) = relayed else { return };
        if shared.peer_gen(&pin) != gen || shared.removal.is_paused() {
            return;
        }
        let Ok(record) = find_peer(&shared, &pin) else {
            return;
        };
        let net_gen = shared.net_gen();
        let tried = {
            // One dial at a time per host, the keeper's and `dial`'s too.
            let lock = shared.keep.lock_for(pin);
            let _turn = lock.lock().await;
            // A candidate path (a QUIC or LAN move) waits for
            // `path.reopened`: a new search would replace and close it.
            if candidate_waiting(&shared, &pin) {
                None
            } else {
                let tried = match preferred_tunnel(&shared, &record, pin).await {
                    Some(ok @ Ok(_)) => ok.map_err(|e| (e, None)),
                    Some(Err(e @ (NetError::Closed(_) | NetError::Version { .. }))) => {
                        Err((e, None))
                    }
                    _ => reach_local_tried(&shared, &record).await,
                };
                Some(tried)
            }
        };
        let Some(tried) = tried else {
            tokio::time::sleep(wait).await;
            continue;
        };
        match tried {
            Ok((conn, used)) => {
                let within = crate::limits::ms(crate::limits::get().net.io().wake_ping_ms());
                if prefers_local(&used) {
                    switch_to(&shared, pin, relay, (gen, None), conn, &used, &record);
                    return;
                }
                let direct = round_trip(&conn, within).await;
                let through = round_trip(&relayed, within).await;
                if direct_wins(direct, through, margin) {
                    switch_to(&shared, pin, relay, (gen, None), conn, &used, &record);
                    return;
                }
                applog::line(format!(
                    "kept the relay to {}: {} answers in {direct:?}, the relay in {through:?}",
                    short_id(&pin),
                    used.route
                ));
                direct_missed(
                    &shared,
                    &pin,
                    relay,
                    net_gen,
                    DirectMiss {
                        kind: "direct",
                        why: kept_why(direct).into(),
                        reason: kept_reason(&used.route.to_string(), direct),
                        direct,
                        relay: through,
                        route: Some(route_json(&used)),
                    },
                );
                conn.close(mousse_net_core::ErrorCode::NoError);
            }
            // Nothing to try (no stored candidate, nothing browsed): not a
            // failed try, so nothing is said about any route.
            Err((e, Some(0))) => {
                applog::line(format!(
                    "no direct route to {} to try yet ({e}); trying again in {wait:?}",
                    short_id(&pin)
                ));
                direct_missed(
                    &shared,
                    &pin,
                    relay,
                    net_gen,
                    DirectMiss {
                        kind: "direct",
                        why: "no_candidates".into(),
                        reason: "no direct route to try".into(),
                        direct: None,
                        relay: None,
                        route: None,
                    },
                );
            }
            // The host itself refused this device: nothing to move to.
            Err((e @ (NetError::Closed(_) | NetError::Version { .. }), _)) => {
                applog::line(format!(
                    "no direct path to {}: {e}; staying on the relay",
                    short_id(&pin)
                ));
                direct_missed(&shared, &pin, relay, net_gen, DirectMiss::of("direct", &e));
                return;
            }
            Err((e, _)) => {
                applog::line(format!(
                    "no direct path to {} yet: {e}; trying again in {wait:?}",
                    short_id(&pin)
                ));
                direct_missed(&shared, &pin, relay, net_gen, DirectMiss::of("direct", &e));
            }
        }
        tokio::time::sleep(wait).await;
        wait = (wait * 2).min(longest);
    }
}

/// Why a direct path that came up did not take over: `slower` when it
/// answered, `silent` when its pings did not (not `no_answer`, a punch
/// that got no UDP reply at all).
pub(super) fn kept_why(direct: Option<Duration>) -> &'static str {
    if direct.is_some() {
        "slower"
    } else {
        "silent"
    }
}

/// [`kept_why`] in words, for `path`.
pub(super) fn kept_reason(path: &str, direct: Option<Duration>) -> String {
    if direct.is_some() {
        format!("{path} answers slower than the relay")
    } else {
        format!("{path} came up but did not answer pings in time")
    }
}

/// Why a try to move a relayed path to a direct one ended without moving
/// (`path.direct`, feature `direct-status`).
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
fn candidate_waiting(shared: &Shared, pin: &IdentityPublicKey) -> bool {
    super::lock(&shared.core)
        .conns
        .values()
        .any(|e| !e.inbound && e.identity == *pin && e.reopen)
}

/// Announce the path `conn` and ask the app to move its streams to it from
/// the path `from` (relayed, or on the LAN probe any other). If `from`
/// went meanwhile, `conn` is simply the host's path: `conn.up` says so.
/// `fence` is the peer generation and, if given, the route generation the
/// search started at.
pub(super) fn switch_to(
    shared: &Arc<Shared>,
    pin: IdentityPublicKey,
    from: u64,
    fence: (u64, Option<u64>),
    conn: Connection,
    used: &Reached,
    record: &PeerRecord,
) {
    let _ = PeerStore::in_dir(&shared.info.state_dir).note_route(&pin, used.route.uri());
    announce(
        shared,
        pin,
        from,
        fence,
        conn,
        route_json(used),
        &used.route.to_string(),
        record,
    );
}

/// [`switch_to`] for a path with the route `route` (`conn.up`'s), shown in
/// the log as `shown`. Returns its number, if it was published.
#[allow(clippy::too_many_arguments)]
pub(super) fn announce(
    shared: &Arc<Shared>,
    pin: IdentityPublicKey,
    from: u64,
    (gen, routes): (u64, Option<u64>),
    conn: Connection,
    route: Value,
    shown: &str,
    record: &PeerRecord,
) -> Option<u64> {
    let role = super::pairing::role_text(&record.role);
    let fields = json!({"dir": "out", "role": role, "route": route});
    // Checks the pause and the generation, as every new outbound path,
    // and the route generation the search started at, if given.
    let added = match routes {
        Some(routes) => shared.add_outbound_routed(conn, gen, routes, fields),
        None => shared.add_outbound(conn, gen, fields),
    };
    let no = added.ok()?;
    applog::line(format!(
        "moving {} from conn {from} to {shown} (conn {no})",
        short_id(&pin),
    ));
    let mut core = super::lock(&shared.core);
    // Published as the caller's candidate: the app reopens on it.
    if core.conns.get(&no).is_some_and(|entry| entry.reopen) {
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
    let given = match map.get("routes") {
        Some(Value::Array(list)) => {
            let mut out = Vec::with_capacity(list.len());
            for entry in list {
                match entry {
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
    let key = hex(identity.as_bytes());
    let dir = &shared.info.state_dir;
    let at = crate::peer::now_secs();
    // The row and its owner approvals change together, under the peers
    // lock.
    let store = PeerStore::in_dir(dir);
    let changed = store.lock().and_then(|held| {
        if !held.load()?.iter().any(|p| p.identity == key) {
            return Ok(false);
        }
        ApprovalStore::in_dir(dir).update(&held, |list| {
            list.retain(|a| {
                a.identity != key
                    || a.source != APPROVAL_SOURCE_OWNER
                    || routes.contains(&a.destination)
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
                p.addresses = routes.clone();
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
            json!({"re": id, "routes": routes})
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
fn refused(e: &NetError) -> bool {
    if let NetError::Ssh { reason, .. } = e {
        return reason.needs_owner();
    }
    matches!(
        crate::peer::reason_of(e).as_str(),
        "not_authorized" | "grant_revoked"
    )
}

/// Keep one outbound path to every paired host (§6). Runs from the first
/// `hello` until the channel ends.
pub async fn keep_connected(shared: Arc<Shared>, mut kicks: mpsc::UnboundedReceiver<Kick>) {
    let limits = shared.limits;
    let waits = Waits {
        first: crate::limits::ms(limits.keep_retry_first_ms()),
        longest: crate::limits::ms(limits.keep_retry_max_ms()),
    };
    let (done_tx, mut done) =
        mpsc::unbounded_channel::<(IdentityPublicKey, u64, Result<(), NetError>)>();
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
    tokio::spawn(super::lan::run(shared.clone()));
    loop {
        let now = Instant::now();
        if !shared.removal.is_paused() {
            let peers = PeerStore::in_dir(&shared.info.state_dir)
                .load()
                .unwrap_or_default();
            let pins: Vec<IdentityPublicKey> = peers.iter().filter_map(|p| p.pin().ok()).collect();
            hosts.retain(|pin, r| r.dialling() || pins.contains(pin));
            for pin in pins {
                let state = *hosts.entry(pin).or_insert(DialState::new(now, waits));
                if state.due().is_none_or(|due| now < due) {
                    continue;
                }
                let has_path = !outbound(&shared, &pin).is_empty();
                let (state, action) =
                    state.step(DialEvent::Look { has_path }, now, waits, attempts + 1);
                hosts.insert(pin, state);
                let DialAction::Dial(attempt) = action else {
                    continue;
                };
                attempts = attempt;
                let (shared, done_tx) = (shared.clone(), done_tx.clone());
                tokio::spawn(async move {
                    // Paused or forgotten meanwhile: nothing to report.
                    let result = match dial(&shared, pin, false).await {
                        Err(DialError::Failed(e)) => Err(e),
                        _ => Ok(()),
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
                    Ok(()) => DialEnd::Up,
                    Err(e) if refused(e) => DialEnd::Refused,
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

#[cfg(test)]
mod kept_tests {
    use super::{kept_reason, kept_why};
    use std::time::Duration;

    #[test]
    fn a_path_that_answered_is_slower_and_a_silent_one_is_not_a_punch_miss() {
        let measured = Some(Duration::from_millis(80));
        assert_eq!(kept_why(measured), "slower");
        assert_eq!(kept_why(None), "silent");
        assert_ne!(kept_why(None), "no_answer");
        assert!(kept_reason("direct QUIC", None).contains("did not answer pings"));
        assert!(kept_reason("tcp://10.0.0.2:1", measured).contains("slower"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approved_wss_and_lan_are_preferred_before_the_fallback_race() {
        let policy = AddrPolicy::default();
        let wss = LocalRoute::parse("wss://tunnel.example/mousse-net/1").unwrap();
        let lan = LocalRoute::parse("tcp://192.168.1.10:1234").unwrap();
        let public = LocalRoute::parse("tcp://8.8.8.8:1234").unwrap();
        let (first, second) = preferred_routes(&policy, vec![wss.clone(), public, lan.clone()]);
        assert_eq!(first.candidates, vec![lan]);
        assert_eq!(second, vec![wss]);
    }

    #[test]
    fn a_live_wss_outranks_faster_relay_and_unproven_quic() {
        let reached = Reached {
            route: LocalRoute::parse("wss://tunnel.example/mousse-net/1").unwrap(),
            class: mousse_net_io::RouteClass::Tunnel,
        };
        assert!(prefers_local(&reached));
        assert!(!direct_wins(
            Some(Duration::from_millis(100)),
            Some(Duration::from_millis(1)),
            Duration::ZERO,
        ));
    }
}
