//! Reaching paired hosts (Phase 1a §5.3 and §6; Phase 1b §1.3 and §1.4).
//!
//! - **Who may supply what (§1.3).** A ticket hint or a route a host sends
//!   when it pairs back (`peer.add {routes}`) is dialled only under 1a's
//!   automatic rule: a `tcp` route to an IP literal of class `lan` (debug
//!   builds: loopback too). A ticket's other `tcp` and `wss` hints are
//!   dialled only when the owner approved them at Connect (`join
//!   {approved}`); its plain `ws` and `ssh` hints are skipped. Other
//!   pairback routes are kept as offers (`peer.add {offered}`), never
//!   dialled until the owner uses one. The owner's own routes
//!   (`peer.route.add`) may be of any kind; none may name a `forbidden`
//!   address.
//! - **One record.** What may be dialled for a device is its record in
//!   `peers.json` ([`crate::peers`]), read for every search, renewals
//!   included: its routes in use, the one that worked last first, and the
//!   ways the owner allows for it. A route the owner removed is never
//!   dialled again, whoever names it. The browse source (mDNS, cached)
//!   adds the hosts it found, under the automatic rule only: fresh cached
//!   results at once, a new browse's as they arrive.
//! - **Dialling** is [`Caller::search`](mousse_net_io::Caller::search):
//!   LAN first, then tailnet, public and tunnel, then SSH; the last
//!   working route only breaks ties within its class. A pin mismatch moves
//!   on, the host's own refusal stops the search.
//! - **Moving to the LAN** ([`super::lan`]): a host reached any other way
//!   is probed on its LAN candidates in the background, and a LAN path
//!   that answers as the host takes over. Any change to a host's routes or
//!   ways bumps the caller's route generation for it
//!   ([`Caller::forget_routes`]).
//! - **Keep connected.** Once the app said `hello`, the helper keeps one
//!   outbound path to every paired host. A host that cannot be reached is
//!   tried again after `KEEP_RETRY_FIRST_MS`, doubling up to
//!   `KEEP_RETRY_MAX_MS`; each failure is a `dial.failed` event. A host
//!   that refuses this device (`not_authorized`, `grant_revoked`) is not
//!   tried again until something changes: `dial`, `peer.add`, a change of
//!   its routes or ways, the network, networking resuming, an outbound
//!   path to it coming up some other way, or a restart. The device calling
//!   in is not one of those: it says nothing about whether it takes this
//!   computer. The refusal is kept with the device and shown until it does,
//!   or the two pair again. Only a refusal from a dial that started
//!   after the last of those parks it: one from a dial already out when
//!   something changed is stale, and the host is tried again at once
//!   (`dial` itself waits for a dial already out and takes its outcome, so
//!   that one still parks). A
//!   host that shares no version with this computer
//!   (`unsupported_version`) is never parked: it is tried again at
//!   `KEEP_RETRY_MAX_MS`, so it is found once it updates, and `dial` tries
//!   it at once ("Check again"). Where another device answers at every
//!   route of a host and no relay is left, the host counts as parked too:
//!   those routes are left alone ([`super::failures`]), and only the LAN is
//!   looked over at `KEEP_RETRY_MAX_MS`. Losing the last outbound path to a host
//!   makes it due again after `KEEP_RETRY_FIRST_MS` at most. Each host's
//!   place in this is one [`DialState`]. A host with every way off is not
//!   dialled at all, until one is on again.
//! - **Browse file.** Debug builds read hosts from the file named by
//!   `MOUSSE_HELPER_BROWSE_FILE` instead of mDNS: one `ip:port` per line.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mousse_net_core::identity::IdentityPublicKey;
use mousse_net_core::pairing::Route;
use mousse_net_core::route_select::{Step, Way, WaySet};
use mousse_net_io::caller::{refused_at_alpn, StillAllowed};
use mousse_net_io::discovery::{BrowseSource, CachedBrowse};
use mousse_net_io::peer_state::{
    PeerStateLock, PeerStateRecord, PeerStateStore, RouteSource, RouteStatus,
};
use mousse_net_io::pipe::{AddrPolicy, LocalRoute, RouteKind};
use mousse_net_io::store::{hex, identity_from_hex, short_id};
use mousse_net_io::{CandidateSource, Connection, NetError, Reached, Search};
use serde_json::{json, Map, Value};
use tokio::sync::mpsc;
use tokio::time::Instant;

use super::{ending, error, failures, Shared};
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
    /// A relay route, dialled without a question: the ticket's own computer
    /// named it.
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

/// Whether `route` may be dialled for the device of `record`: one of its
/// routes in use, or one the automatic rule allows, on a way that is on,
/// and never one the owner removed or a forbidden address. A name's way is
/// known only once it resolved; the search checks it then
/// ([`Search::ways`]).
pub(super) fn may_dial(policy: &AddrPolicy, record: &PeerStateRecord, route: &LocalRoute) -> bool {
    let uri = route.uri();
    if record.is_off(&uri)
        || mousse_net_io::route_way(policy, route).is_some_and(|way| !record.ways.contains(way))
    {
        return false;
    }
    policy.automatic(route) || (!policy.names_forbidden(route) && record.is_active(&uri))
}

/// Recheck the route a path came up on and remember it, while changes of
/// the records are locked out by `held`. `false`: it may not be used any
/// more.
pub(super) fn record_reached_route(
    shared: &Shared,
    held: &PeerStateLock<'_>,
    pin: &IdentityPublicKey,
    route: &LocalRoute,
    way: Way,
) -> bool {
    let identity = hex(pin.as_bytes());
    let Ok(Some(mut record)) = held.get(&identity) else {
        return false;
    };
    // Must-fail control (tests only): a way turned off since the dial
    // started still counts as on.
    if cfg!(mousse_control = "ways-leave-dials") {
        record.ways = WaySet::ALL;
    }
    if !dialable(shared, &record, pin)
        || !record.ways.contains(way)
        || !may_dial(shared.caller.addr_policy(), &record, route)
    {
        return false;
    }
    if let Err(e) = held.note_reached(&identity, &route.uri(), way, crate::peer::now_secs()) {
        applog::line(format!("remembering a working route failed: {e}"));
    }
    true
}

/// A route as stored: the owner's may be of any kind, any other is read by
/// the wire's grammar.
fn stored_route(text: &str, owner: bool) -> Option<LocalRoute> {
    if owner {
        LocalRoute::parse(text).ok()
    } else {
        Route::parse(text).ok().and_then(LocalRoute::from_route)
    }
}

/// The search for `record`'s host from the record alone, without the
/// browse: the route that worked last, the owner's, then the others, each
/// one it may use. The caller dials them by class, so this order counts
/// only within a class.
///
/// Routes in `left_out` are not dialled.
pub(crate) fn stored_search(
    policy: &AddrPolicy,
    record: &PeerStateRecord,
    left_out: &HashSet<String>,
) -> Search {
    let last = record
        .last_route
        .as_deref()
        .and_then(|r| stored_route(r, true))
        .filter(|r| may_dial(policy, record, r));
    let mut out: Vec<LocalRoute> = last.into_iter().collect();
    // The control build tries only the last working route. A pairing that
    // has none yet (its first dial) still uses its addresses, so the
    // control breaks finding a host that moved and nothing else.
    if !cfg!(mousse_control = "no-rediscovery") || out.is_empty() {
        for owner in [true, false] {
            let routes = record.routes.iter().filter(|(_, r)| {
                r.status == RouteStatus::Active && (r.source == RouteSource::Owner) == owner
            });
            for (text, _) in routes {
                if let Some(route) = stored_route(text, owner) {
                    if may_dial(policy, record, &route) && !out.contains(&route) {
                        out.push(route);
                    }
                }
            }
        }
    }
    // Must-fail control (tests only): a route where another device answered
    // is dialled again on its own.
    if !cfg!(mousse_control = "mismatch-redialled") {
        out.retain(|route| !left_out.contains(&route.uri()));
    }
    let mut search = Search::of(out);
    search.ways = Some(record.ways);
    search
}

/// Whether a route may be dialled by what the device's record says at the
/// moment it is asked: a candidate that waited its turn is checked again.
/// `record`: what the dial goes by. The last call to a device, only to tell
/// it that this pairing ended, goes on; no other does once it ended.
fn still_allowed(dir: &Path, policy: &AddrPolicy, record: &PeerStateRecord) -> StillAllowed {
    let (dir, policy, identity) = (dir.to_path_buf(), policy.clone(), record.identity.clone());
    let peer_gen = record.peer_gen;
    Arc::new(move |route| {
        // Must-fail control (tests only): as it was when the search began.
        cfg!(mousse_control = "queued-route-unchecked")
            || PeerStateStore::in_dir(&dir)
                .get(&identity)
                .ok()
                .flatten()
                .and_then(|now| match now.can_dial() {
                    true => Some(now),
                    false => now.to_tell().filter(|_| now.peer_gen == peer_gen),
                })
                .is_some_and(|record| may_dial(&policy, &record, route))
    })
}

/// Add the browse to `search`: fresh cached results now, as candidates,
/// and a new browse's as they arrive. Only hosts under the automatic rule
/// (a LAN address) count. Without a browse source ([`browse_source`]) nothing
/// is browsed, nor with the LAN off for this device.
pub(super) fn with_browse(
    mut search: Search,
    policy: &AddrPolicy,
    browse: Option<&Arc<CachedBrowse>>,
    record: &PeerStateRecord,
    left_out: &HashSet<String>,
) -> Search {
    let Some(browse) = browse
        .filter(|_| record.ways.contains(Way::Lan) && !cfg!(mousse_control = "no-rediscovery"))
    else {
        return search;
    };
    for addr in browse.cached().unwrap_or_default() {
        let route = LocalRoute::tcp(addr);
        if policy.automatic(&route)
            && may_dial(policy, record, &route)
            && !left_out.contains(&route.uri())
            && !search.candidates.contains(&route)
        {
            search.candidates.push(route);
        }
    }
    let (browse, policy, record) = (browse.clone(), policy.clone(), record.clone());
    let left_out = left_out.clone();
    search.later = Some(Box::pin(async move {
        match browse.addresses().await {
            Ok(found) => found
                .into_iter()
                .map(LocalRoute::tcp)
                .filter(|r| policy.automatic(r) && may_dial(&policy, &record, r))
                .filter(|r| !left_out.contains(&r.uri()))
                .collect(),
            Err(e) => {
                applog::line(format!("browse failed: {e}"));
                Vec::new()
            }
        }
    }));
    search
}

/// Renewals build their search from the record, as every dial does, with
/// the browse.
pub struct StoreCandidates {
    pub dir: PathBuf,
    pub policy: AddrPolicy,
    pub browse: Option<Arc<CachedBrowse>>,
}

impl CandidateSource for StoreCandidates {
    fn search(&self, pin: &IdentityPublicKey) -> Search {
        let record = PeerStateStore::in_dir(&self.dir)
            .get(&hex(pin.as_bytes()))
            .ok()
            .flatten()
            .filter(PeerStateRecord::can_dial);
        match record {
            Some(record) => {
                let out = record.mismatched().into_iter().map(str::to_owned).collect();
                let mut search = with_browse(
                    stored_search(&self.policy, &record, &out),
                    &self.policy,
                    self.browse.as_ref(),
                    &record,
                    &out,
                );
                search.still = Some(still_allowed(&self.dir, &self.policy, &record));
                search
            }
            // Not paired any more: nothing to dial.
            None => Search::default(),
        }
    }
}

/// The routes or the ways of `pin` changed: dials and renewals built on
/// what they were end unpublished, and the app reads the device again.
pub(super) fn routes_changed(shared: &Shared, pin: &IdentityPublicKey) {
    shared.forget_routes(pin);
    device_changed(shared, pin);
}

/// What `peers.list` says about `pin` changed: the app reads it again.
pub(super) fn device_changed(shared: &Shared, pin: &IdentityPublicKey) {
    shared.event(changed_event(pin));
}

pub(super) fn changed_event(pin: &IdentityPublicKey) -> Value {
    json!({"ev": "peer.routes.changed", "identity": hex(pin.as_bytes())})
}

/// A path to `pin` came up through the relay the app knows as `shown`:
/// what the relay failed with before, and a refusal of this computer, stand
/// no more.
pub(super) fn note_relayed(
    shared: &Shared,
    held: &PeerStateLock<'_>,
    pin: &IdentityPublicKey,
    shown: Option<&str>,
) {
    let now = crate::peer::now_secs();
    let identity = hex(pin.as_bytes());
    if let Err(e) = held.note_accepted(&identity, shown, now) {
        applog::line(format!("remembering a working relay failed: {e}"));
    }
    if let Some(shown) = shown {
        shared.failures.note_named(pin, shown, Ok(None), now);
    }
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
    record: &PeerStateRecord,
    from: Option<u64>,
    (peer, routes, network): (u64, super::RouteFence, u64),
    conn: Connection,
    via: Via,
) -> Option<u64> {
    let pin = *conn.peer();
    let route = via.json();
    let (last_route, relay, reached) = match via {
        Via::Local(used) => (Some((used.route, used.class.way())), None, None),
        Via::Relay(candidate) => {
            crate::peer::crash_point("relay-publish");
            (None, Some(candidate.route), candidate.reached)
        }
    };
    let role = role_of(record);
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
                paired: Some(record.paired),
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
    record: &PeerStateRecord,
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
            Err(error) => {
                super::path_choice::drop_refused(shared, &pin, &choice, &error);
                if super::relay::host_refused(&error) {
                    return Err(error);
                }
                chosen = Some(error);
            }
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
    record: &PeerStateRecord,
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
        let local = local_search(shared, record);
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
            return Err(found.unwrap_or(NetError::NoRoutes));
        }
        read_slot = true;
    }
}

/// Try the LAN routes `lan` of the host `pin` again and again,
/// `KEEP_RETRY_FIRST_MS` apart, until one answers: runs beside a relay try,
/// which can take many seconds to fail (a relay that never answers), so a
/// LAN that was away for a moment is used as soon as it is back. Stops
/// dialling once the owner changed the host's routes (`routes_gen` is their
/// generation from before the host's record was read), and calls only what
/// the record allows at that moment, leaving out an address where another
/// device answered. Dials nothing while networking is paused. Ends with a
/// path or the host's own refusal, never because the LAN stays silent; a
/// failure that tells more than those before it is left in `found` for the
/// dial to report.
async fn lan_returns(
    shared: &Shared,
    pin: IdentityPublicKey,
    mut lan: Vec<LocalRoute>,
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
        // The generation follows a change of the record a moment later:
        // each round calls only what the record allows now. A device whose
        // pairing ended, one that is only being told so included, is not
        // called again here, nor an address where another device answered.
        let Ok(record) = find_peer(shared, &pin) else {
            continue;
        };
        let out = failures::left_out(shared, &record, &pin);
        lan.retain(|route| !out.contains(&route.uri()));
        if lan.is_empty() {
            return std::future::pending().await;
        }
        let mut now = lan.clone();
        // Must-fail control (tests only): what the record allowed when the
        // dial began.
        if !cfg!(mousse_control = "lan-retry-unchecked") {
            let policy = shared.caller.addr_policy();
            now.retain(|route| may_dial(policy, &record, route));
        }
        if now.is_empty() {
            continue;
        }
        let mut search = Search::of(now);
        search.failed = Some(failures::watch(shared, &record, pin));
        let policy = shared.caller.addr_policy();
        search.still = Some(still_allowed(&shared.info.state_dir, policy, &record));
        match shared.caller.search(search, pin).await {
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

/// Take `pin`'s traffic off the routes `gone`, which were just removed:
/// a path being handed over on one of them ends, and the live paths on them
/// move to another route, or close when there is none.
pub(super) fn leave_routes(shared: &Arc<Shared>, pin: IdentityPublicKey, gone: &[String]) {
    let core = super::lock(&shared.core);
    for entry in core.conns.values().filter(|entry| {
        entry.identity == pin && entry.reopen && gone.iter().any(|d| on_route(entry, d))
    }) {
        entry.conn.close(mousse_net_core::ErrorCode::Cancelled);
    }
    drop(core);
    for destination in gone {
        tokio::spawn(move_off(shared.clone(), pin, destination.clone()));
    }
    shared.keep.kick(Kick::Reset(Some(pin)));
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

/// The route that stands for direct QUIC, which has no address of its own.
pub(super) use mousse_net_core::route_select::QUIC_ROUTE;

/// The search for `record`'s host on its own routes and the browse, without
/// the routes where another device answered ([`failures::left_out`]). How
/// each route fails is kept with it.
pub(super) fn local_search(shared: &Shared, record: &PeerStateRecord) -> Search {
    let policy = shared.caller.addr_policy();
    let Ok(pin) = record.pin() else {
        return Search::default();
    };
    let out = failures::left_out(shared, record, &pin);
    let mut search = with_browse(
        stored_search(policy, record, &out),
        policy,
        shared.info.browse.as_ref(),
        record,
        &out,
    );
    search.failed = Some(failures::watch(shared, record, pin));
    search.still = Some(still_allowed(&shared.info.state_dir, policy, record));
    search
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

/// Why a dial ended without a new connection.
pub enum DialError {
    NoPeer(String),
    Paused,
    Failed(Failure),
    /// The device said that nothing links the two any more, and its entry
    /// is gone (`peer.ended`).
    Over(Failure),
    /// The device was paired again meanwhile: how this dial ended is about
    /// the pairing before.
    Stale,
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
    /// Nothing could be tried (`no_routes`): what is missing for a route.
    pub missing: Vec<&'static str>,
    /// The routes that were tried.
    pub routes_tried: Vec<String>,
    pub end: DialEnd,
}

impl Failure {
    pub(super) fn of(e: &NetError, end: DialEnd) -> Self {
        Failure {
            why: crate::peer::reason_of(e),
            reason: crate::peer::describe(e),
            version: matches!(e, NetError::Version { .. }),
            peer_minor: peer_minor_of(e),
            missing: Vec::new(),
            routes_tried: Vec::new(),
            end,
        }
    }

    /// `why`, `reason` and what goes with them, into an event or a reply.
    pub(super) fn describe(&self, out: &mut Value) {
        out["why"] = json!(self.why);
        out["reason"] = json!(self.reason);
        if let Some(minor) = self.peer_minor {
            out["peer_minor"] = json!(minor);
        }
        if self.why == "no_routes" {
            out["missing"] = json!(self.missing);
        }
        if !self.routes_tried.is_empty() {
            out["routes_tried"] = json!(self.routes_tried);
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
fn dial_failed(id: &Value, f: &Failure) -> Value {
    let mut reply = json!({
        "re": id,
        "error": if f.version { "unsupported_version" } else { "unreachable" },
    });
    f.describe(&mut reply);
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
    /// The hosts this computer is pairing with ([`Keep::pairing`]), and how
    /// many times over.
    pairings: Mutex<HashMap<IdentityPublicKey, usize>>,
    pairing_began: tokio::sync::Notify,
    /// Per host: how its dials ended.
    ends: Mutex<HashMap<IdentityPublicKey, Ended>>,
    /// Where the keeper is with each host, as `peers.list` shows it.
    states: Mutex<HashMap<IdentityPublicKey, DialState>>,
}

/// How the dials to one host ended.
#[derive(Clone, Default)]
struct Ended {
    /// How many have.
    dials: u64,
    /// How the last one failed.
    failure: Option<Failure>,
    /// The generation of the host's routes the last one went by.
    routes: u64,
}

/// Something the keeper should look at.
#[derive(Clone, Copy, Debug)]
pub enum Kick {
    /// The app completed hello, so the keeper can start dialing.
    Start,
    /// Something changed: try now and start the waits over, one host or
    /// all of them. A refusal from a dial already out is stale.
    Reset(Option<IdentityPublicKey>),
    /// The device calls in on a path that can carry calls back, or does no
    /// more: whether one is up is looked at again.
    Callback(IdentityPublicKey),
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
                pairings: Mutex::default(),
                pairing_began: tokio::sync::Notify::new(),
                ends: Mutex::default(),
                states: Mutex::default(),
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

    fn ended(&self, pin: IdentityPublicKey) -> Ended {
        self.ends
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&pin)
            .cloned()
            .unwrap_or_default()
    }

    fn note_end(&self, pin: IdentityPublicKey, routes: u64, failure: Option<Failure>) {
        let mut ends = self.ends.lock().unwrap_or_else(|e| e.into_inner());
        let entry = ends.entry(pin).or_default();
        *entry = Ended {
            dials: entry.dials + 1,
            failure,
            routes,
        };
    }

    /// Where the keeper is with `pin`, and how the last dial failed.
    pub(super) fn state_of(&self, pin: &IdentityPublicKey) -> (Option<DialState>, Option<Failure>) {
        let states = self.states.lock().unwrap_or_else(|e| e.into_inner());
        (states.get(pin).copied(), self.ended(*pin).failure)
    }

    /// Recheck availability both while waiting and during a keeper dial.
    pub(super) fn callback_changed(&self, pin: IdentityPublicKey) {
        self.callbacks_changed.notify_waiters();
        self.kick(Kick::Callback(pin));
    }

    /// The owner changed what `pin` may be reached on.
    pub(super) fn owner_changed(&self, pin: IdentityPublicKey) {
        self.callbacks_changed.notify_waiters();
        self.kick(Kick::Reset(Some(pin)));
    }

    fn pairings(&self) -> std::sync::MutexGuard<'_, HashMap<IdentityPublicKey, usize>> {
        self.pairings.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Whether a pairing with `pin` is under way.
    pub(super) fn is_pairing(&self, pin: &IdentityPublicKey) -> bool {
        // Must-fail control (tests only): the dials go on beside it.
        self.pairings().contains_key(pin) && !cfg!(mousse_control = "dials-over-pairing")
    }

    /// A pairing with `pin` began: until [`Keep::pairing_over`] nothing
    /// else dials it, and a dial that is out ends. A device keeps one new
    /// path to a host at a time, so a dial would take the pairing's place;
    /// and a host that does not know this device any more leaves each dial
    /// waiting for the proof of a pairing.
    pub(super) fn pairing(&self, pin: IdentityPublicKey) {
        *self.pairings().entry(pin).or_default() += 1;
        self.pairing_began.notify_waiters();
    }

    /// The pairing with `pin` ended, either way.
    pub(super) fn pairing_over(&self, pin: IdentityPublicKey) {
        let mut pairings = self.pairings();
        if let Some(n) = pairings.get_mut(&pin) {
            *n -= 1;
            if *n == 0 {
                pairings.remove(&pin);
            }
        }
        drop(pairings);
        self.kick(Kick::Reset(Some(pin)));
    }

    /// Once a pairing with `pin` is under way.
    async fn until_pairing(&self, pin: &IdentityPublicKey) {
        loop {
            let began = self.pairing_began.notified();
            tokio::pin!(began);
            began.as_mut().enable();
            if self.is_pairing(pin) {
                return;
            }
            began.await;
        }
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
/// waits for the app to take it over, the older one is still current.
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
    let paired: HashSet<IdentityPublicKey> = shared
        .peers()
        .listed()
        .unwrap_or_default()
        .iter()
        .filter(|p| p.paired)
        .filter_map(|p| p.pin().ok())
        .collect();
    let mut core = super::lock(&shared.core);
    if core.automatic == current {
        return;
    }
    let old = std::mem::replace(&mut core.automatic, current);
    for (pin, id) in &old {
        if core.automatic.get(pin) != Some(id) {
            // A paired peer keeps its pairing's paths and dials: only what
            // was dialled under the account link ends with it.
            if !paired.contains(pin) {
                *core.peer_gen.entry(*pin).or_default() += 1;
                // A dial out now stops trying its addresses.
                shared.routes_edited(&mut core, pin);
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
/// whatever the account says). A record that cannot be read counts as
/// paired: a pairing's credentials are never swapped for the account's.
pub(super) fn paired(shared: &Shared, pin: &IdentityPublicKey) -> bool {
    shared
        .peers()
        .store()
        .get(&hex(pin.as_bytes()))
        .map_or(true, |p| p.is_some_and(|p| p.paired && p.is_listed()))
}

/// Whether this computer may dial the device of `record` now: they are
/// paired, or the account links them at this moment; and it is neither
/// blocked nor being removed.
pub(super) fn dialable(shared: &Shared, record: &PeerStateRecord, pin: &IdentityPublicKey) -> bool {
    !record.blocked && !record.is_leaving() && (record.paired || account_link(shared, pin))
}

/// The role shown with a path to the device: the one it gave this computer
/// when they paired. An account computer's is a label only: what it lets
/// this computer do is its own to decide.
pub(super) fn role_of(record: &PeerStateRecord) -> String {
    match &record.role {
        Some(role) => role.clone(),
        None if record.account && !record.paired => "work".into(),
        None => record.role_name().to_owned(),
    }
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

/// The record of a device this computer may dial.
pub(super) fn find_peer(
    shared: &Shared,
    pin: &IdentityPublicKey,
) -> Result<PeerStateRecord, DialError> {
    shared
        .peers()
        .store()
        .get(&hex(pin.as_bytes()))
        .map_err(|e| DialError::NoPeer(e.to_string()))?
        .filter(|p| dialable(shared, p, pin))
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
    let ended_before = shared.keep.ended(pin).dials;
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
    // A route the owner wants tried once more was not in that other dial.
    let due = || {
        find_peer(shared, &pin).is_ok_and(|record| failures::mismatch_due(shared, &record, &pin))
    };
    if fresh && !cfg!(mousse_control = "dial-again-behind") && !due() {
        // Nor were routes added while it was out.
        let last = shared.keep.ended(pin);
        if let Some(failure) = last.failure {
            if last.dials > ended_before && last.routes == shared.dial_route_generation(&pin) {
                // Removed meanwhile: that is what it says, not how the
                // other dial went.
                find_peer(shared, &pin)?;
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
                let e = NetError::Refused("route change in progress".into());
                DialError::Failed(Failure::of(&e, DialEnd::Failed))
            });
    };
    let from = current_outbound(shared, &pin);
    shared.failures.begin(&pin);
    let endpoint = shared.engine.account().and_then(|a| a.endpoint_of(&pin));
    let reached = tokio::select! {
        biased;
        () = shared.keep.until_pairing(&pin) => {
            let e = NetError::Refused("a pairing with the device is under way".into());
            return Err(DialError::Failed(Failure::of(&e, DialEnd::Callback)));
        }
        reached = reach(shared, &record, routes_gen) => reached,
    };
    let (conn, used) = match reached {
        Ok(reached) => {
            shared.keep.note_end(pin, route_gen, None);
            reached
        }
        Err(e) => {
            crate::peer::crash_point("dial-failed");
            return Err(dial_ended(shared, &pin, &record, route_gen, endpoint, &e));
        }
    };
    let conn_id = conn.conn_id();
    let display = match &used {
        Via::Local(reached) => format!("at {}", reached.route),
        Via::Relay(candidate) => format!("through relay {}", candidate.route.endpoint),
    };
    crate::peer::crash_point("dial-publish");
    let no = publish_reached(shared, &record, from, fence, conn, used).ok_or_else(|| {
        let e = NetError::Refused("peer or routes changed while the path opened".into());
        DialError::Failed(Failure::of(&e, DialEnd::Failed))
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

/// The dial of the device of `record` failed with `e`: what is kept and
/// told of it.
fn dial_ended(
    shared: &Arc<Shared>,
    pin: &IdentityPublicKey,
    record: &PeerStateRecord,
    route_gen: u64,
    endpoint: Option<[u8; 16]>,
    e: &NetError,
) -> DialError {
    // The device says that nothing links the two any more. That is about
    // the pairing and the membership this computer knew when it called.
    if let Some(code) = ending::over(e) {
        if code == mousse_net_core::ErrorCode::SignedOut {
            if let (Some(account), Some(endpoint)) = (shared.engine.account(), endpoint) {
                account.note_left(&shared.engine, pin, endpoint);
            }
        }
        if code == mousse_net_core::ErrorCode::KeptOut {
            failures::note_kept_out(shared, pin, (record.peer_gen, record.grant), e);
        }
        // Must-fail control (tests only): this side keeps its half.
        if !cfg!(mousse_control = "end-not-heard") {
            ending::heard(
                shared,
                pin,
                (record.peer_gen, record.grant),
                None,
                code,
                None,
            );
        }
    }
    let now = match find_peer(shared, pin) {
        Ok(now) => now,
        Err(_) if ending::over(e).is_some() => {
            return DialError::Over(Failure::of(e, DialEnd::Refused));
        }
        Err(gone) => return gone,
    };
    // Must-fail control (tests only): the refusal of an earlier pairing
    // counts against the new one.
    if now.peer_gen != record.peer_gen && !cfg!(mousse_control = "late-refusal-sticks") {
        applog::line(format!(
            "dial {} ended after it was paired again: {e}",
            short_id(pin)
        ));
        return DialError::Stale;
    }
    let end = if refused(e, shared, pin) {
        DialEnd::Refused
    } else if matches!(e, NetError::Version { .. }) {
        DialEnd::Version
    } else {
        DialEnd::Failed
    };
    let mut failure = failures::failure(shared, &now, pin, e, end);
    // The Mousse ID links the two, so nothing ended: the device has only
    // not heard of this computer yet.
    if ending::over(e) == Some(mousse_net_core::ErrorCode::NotPaired) && !now.is_paired() {
        failure.why = "not_authorized".into();
        failure.reason =
            "the other device does not know this one from the Mousse ID yet; it is tried again"
                .into();
    }
    if end == DialEnd::Refused && !matches!(e, NetError::Ssh { .. }) {
        failures::note_refused(shared, pin, record.peer_gen, &failure);
    }
    shared.keep.note_end(*pin, route_gen, Some(failure.clone()));
    DialError::Failed(failure)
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

/// Whether an outbound path to `pin` waits for the app to take it over.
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
    record: &PeerStateRecord,
) -> Option<u64> {
    let role = role_of(record);
    let fields = json!({"dir": "out", "role": role, "route": route});
    let no = shared
        .publish(
            conn,
            false,
            Some(peer),
            super::PathPublication {
                routes: Some(routes),
                network: Some(network),
                paired: Some(record.paired),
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
            shared.failures.asked(&pin);
            shared.keep.kick(Kick::Retry(pin));
            let mut done = dial(&shared, pin, true).await;
            if matches!(done, Err(DialError::Stale)) {
                // Under the new pairing.
                done = dial(&shared, pin, true).await;
            }
            super::recheck::refused(&shared, pin);
            match done {
                Ok(d) => json!({"re": id, "conn": d.conn, "already": d.already}),
                Err(DialError::NoPeer(why)) => error(&id, "no_peer", why),
                Err(DialError::Paused) => super::pairing::paused(&shared, &id),
                Err(DialError::Failed(f) | DialError::Same(f) | DialError::Over(f)) => {
                    dial_failed(&id, &f)
                }
                Err(DialError::Stale) => {
                    error(&id, "stale_route", "the device was paired again meanwhile")
                }
            }
        }
    };
    shared.event(reply);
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
    /// A ready inbound callback, or a pairing, displaced the dial.
    Callback,
    /// The host refused this device ([`refused`]).
    Refused,
    /// The host shares no version with this computer.
    Version,
    /// Another device answers at every route, and no relay is left.
    Mismatch,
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
    /// The device calls in, or does no more (`Kick::Callback`).
    Callback,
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
                    // Its routes are not dialled again on their own; it may
                    // still turn up elsewhere on the LAN.
                    DialEnd::Mismatch if changed => (reset, A::None),
                    DialEnd::Mismatch => (
                        Self::Waiting {
                            due: now + waits.longest,
                            wait: waits.longest,
                        },
                        A::Report(None),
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
            (Self::Waiting { .. }, E::Callback) => (reset, A::None),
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
        "not_authorized" | "grant_revoked" | "not_paired" | "signed_out" | "kept_out"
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
        mpsc::unbounded_channel::<(IdentityPublicKey, u64, Result<DialEnd, Failure>)>();
    let mut hosts: HashMap<IdentityPublicKey, DialState> = HashMap::new();
    let mut attempts: u64 = 0;
    // What `peers.list` last said about each host's dials.
    let mut shown: HashMap<IdentityPublicKey, (String, String)> = HashMap::new();
    // The hosts reported as answered by another device, once each.
    let mut mismatched: HashSet<IdentityPublicKey> = HashSet::new();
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
            let peers: Vec<(IdentityPublicKey, bool)> = shared
                .peers()
                .listed()
                .unwrap_or_default()
                .iter()
                .filter_map(|p| Some((p.pin().ok()?, p)))
                .filter(|(pin, p)| dialable(&shared, p, pin))
                .map(|(pin, p)| (pin, p.ways.is_empty()))
                .collect();
            hosts.retain(|pin, r| r.dialling() || peers.iter().any(|(p, _)| p == pin));
            for (pin, off) in peers {
                let state = *hosts.entry(pin).or_insert(DialState::new(now, waits));
                // Every way off: nothing is dialled until one is on again,
                // which resets the wait.
                if off {
                    if !state.dialling() {
                        hosts.insert(pin, DialState::Parked);
                    }
                    continue;
                }
                if state.due().is_none_or(|due| now < due) {
                    continue;
                }
                let has_path = shared.keep.is_pairing(&pin)
                    || !outbound(&shared, &pin).is_empty()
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
                                    // A pairing took its place.
                                    Err(DialError::Failed(f)) if f.end == DialEnd::Callback => {
                                        Ok(DialEnd::Callback)
                                    }
                                    Err(DialError::Failed(f)) => Err(f),
                                    // Dialled again at once, as a new pairing.
                                    Err(DialError::Stale) => Ok(DialEnd::Callback),
                                    _ => Ok(DialEnd::Up),
                                }
                            }
                        }
                    };
                    let _ = done_tx.send((pin, attempt, result));
                });
            }
        }
        shared
            .keep
            .states
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone_from(&hosts);
        tell_states(&shared, &hosts, &mut shown);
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
                Some(Kick::Retry(pin)) => {
                    mismatched.remove(&pin);
                    move_host(&mut hosts, &pin, DialEvent::Retry);
                }
                Some(Kick::Callback(pin)) => move_host(&mut hosts, &pin, DialEvent::Callback),
                Some(Kick::PathUp(pin)) => move_host(&mut hosts, &pin, DialEvent::PathUp),
                Some(Kick::PathLost(pin)) => move_host(&mut hosts, &pin, DialEvent::PathLost),
            },
            Some((pin, attempt, result)) = done.recv() => {
                let Some(state) = hosts.get(&pin).copied() else { continue };
                let end = match &result {
                    Ok(end) => *end,
                    Err(failure) => failure.end,
                };
                let (state, action) = state.step(
                    DialEvent::Ended { attempt, end },
                    Instant::now(),
                    waits,
                    attempts + 1,
                );
                hosts.insert(pin, state);
                let again = if end == DialEnd::Mismatch {
                    !mismatched.insert(pin)
                } else {
                    mismatched.remove(&pin);
                    false
                };
                if let (Err(failure), DialAction::Report(retry), false) = (result, action, again) {
                    let retry_ms = retry.map(|wait| wait.as_millis() as u64);
                    applog::line(format!(
                        "dial {} failed: {}",
                        short_id(&pin),
                        failure.reason
                    ));
                    let mut event = json!({
                        "ev": "dial.failed",
                        "identity": hex(pin.as_bytes()),
                        "retry_ms": retry_ms,
                    });
                    failure.describe(&mut event);
                    shared.event(event);
                }
            }
            () = sleep => {}
        }
    }
}

/// Tell the app to read the devices whose `dial_state` says something else
/// than in `shown`.
fn tell_states(
    shared: &Shared,
    hosts: &HashMap<IdentityPublicKey, DialState>,
    shown: &mut HashMap<IdentityPublicKey, (String, String)>,
) {
    shown.retain(|pin, _| hosts.contains_key(pin));
    for pin in hosts.keys() {
        let Some(record) = shared.record(pin) else {
            continue;
        };
        let state = super::devices::dial_state(shared, &record, pin);
        let word = |key: &str| state[key].as_str().unwrap_or("").to_owned();
        let now = (word("state"), word("why"));
        if shown.get(pin) != Some(&now) {
            // The first look at a device is no change.
            if shown.insert(*pin, now).is_some() {
                device_changed(shared, pin);
            }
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

/// The browse source, or none on a helper that listens on loopback alone and
/// has no routes of its own set (`lan`: what `routes.json` says of the LAN).
/// Looking for a device does not depend on being reachable: with this
/// computer's own LAN route off it still finds the others there, though it
/// neither advertises nor listens. In debug builds the file named by
/// `MOUSSE_HELPER_BROWSE_FILE` is read instead. Must-fail control (tests
/// only): a computer looks only where it is reachable itself.
pub fn browse_source(
    mdns: bool,
    lan: Option<bool>,
    loopback: bool,
    front: Option<Arc<crate::front::Front>>,
) -> Option<Arc<dyn BrowseSource>> {
    if cfg!(mousse_control = "browse-needs-lan-on") && lan == Some(false) {
        return None;
    }
    #[cfg(debug_assertions)]
    if let Some(path) = std::env::var_os("MOUSSE_HELPER_BROWSE_FILE") {
        return Some(Arc::new(FileBrowse(path.into())));
    }
    if !mdns || (lan.is_none() && loopback) {
        return None;
    }
    Some(match front {
        Some(front) => Arc::new(crate::front::FrontBrowse(front)),
        None => Arc::new(mousse_net_io::discovery::MdnsBrowse),
    })
}

#[cfg(test)]
mod browse_tests {
    use super::browse_source;

    /// Who looks for devices on the LAN: every computer but one started on
    /// loopback alone, or without mDNS.
    #[test]
    fn a_computer_looks_on_the_lan_also_with_its_own_route_there_off() {
        let looks = |mdns, lan, loopback| browse_source(mdns, lan, loopback, None).is_some();
        assert!(looks(true, Some(true), false));
        assert!(looks(true, Some(false), false));
        assert!(looks(true, Some(false), true));
        assert!(looks(true, None, false));
        assert!(!looks(true, None, true));
        assert!(!looks(false, Some(true), false));
    }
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
            ("another device answers: the longest wait, told once", dialling(7, 1, false), ended(7, DialEnd::Mismatch), waiting(t + secs(60), 60), A::Report(None)),
            ("another device answered before a change: at once", dialling(7, 1, true), ended(7, DialEnd::Mismatch), waiting(t, 1), A::None),
            ("the device calls in while waiting: look again", waiting(t + secs(30), 32), E::Callback, waiting(t, 1), A::None),
            ("the device calls in: a refusal stands", S::Parked, E::Callback, S::Parked, A::None),
            ("the device calls in while dialling: a refusal still parks", dialling(7, 8, false), E::Callback, dialling(7, 8, false), A::None),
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
