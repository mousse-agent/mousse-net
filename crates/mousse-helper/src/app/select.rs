//! Which path a host is reached on: one ranked list and one loop
//! ([`mousse_net_core::route_select`], the same code the phone runs).
//!
//! - **Ways.** A host's ways are what its candidates allow, of those the
//!   owner has on for it: its routes in use, LAN from the browse, a relay
//!   when it names one, and direct QUIC whenever it names a relay or the
//!   owner added `quic://` (unless the owner removed it). Each way's cost
//!   and health live in a [`Selector`] per host.
//! - **Dialling** ([`super::paths::reach`]): the host's own routes as one
//!   search, which dials them in cost order, then the relay. A way that
//!   failed is skipped until its backoff ends, unless nothing else is due.
//! - **Climbing** ([`climb`]): while a host's path is not on its cheapest
//!   way, one loop per host tries the cheaper ways as they come due. A
//!   path found is proven by its authenticated `HELLO`, then announced (`conn.up`,
//!   `path.reopen {from}`); the old path closes only once the app moved.
//!   A failed try backs that way off and never touches the live path.
//! - **Health.** A path that dies backs its way off, unless it was
//!   replaced or cancelled. A network change makes every way due again.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mousse_net_core::identity::IdentityPublicKey;
use mousse_net_core::route_select::{Backoff, Selector, Step, Way, WaySet};
use mousse_net_io::peer_state::PeerStateRecord;
use mousse_net_io::pipe::LocalRoute;
use mousse_net_io::punch::Denied;
use mousse_net_io::store::short_id;
use mousse_net_io::{route_way, NetError, Search};
use tokio::time::Instant;

use super::{paths, quic, Shared};
use crate::applog;

/// Every host's [`Selector`].
#[derive(Default)]
pub struct Book {
    hosts: Mutex<HashMap<IdentityPublicKey, Selector>>,
    /// Hosts whose [`climb`] runs.
    climbing: Mutex<std::collections::HashSet<IdentityPublicKey>>,
    /// A dead QUIC path can recover through relay without waiting for discovery.
    relay_recoveries: Mutex<std::collections::HashSet<IdentityPublicKey>>,
    pub(super) wake: tokio::sync::Notify,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Milliseconds on the helper's monotonic clock.
pub fn now_ms() -> u64 {
    static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    let start = *START.get_or_init(Instant::now);
    u64::try_from(Instant::now().duration_since(start).as_millis()).unwrap_or(u64::MAX)
}

impl Book {
    /// Run `f` on `pin`'s selector, its ways set to `ways` first.
    pub fn with<R>(
        &self,
        pin: IdentityPublicKey,
        ways: Vec<Way>,
        backoff: Backoff,
        f: impl FnOnce(&mut Selector) -> R,
    ) -> R {
        let mut hosts = lock(&self.hosts);
        let selector = hosts
            .entry(pin)
            .or_insert_with(|| Selector::new(Vec::new(), backoff));
        selector.set_allowed(ways);
        f(selector)
    }

    /// Run `f` on `pin`'s selector as it is, if it has one.
    pub fn update(&self, pin: &IdentityPublicKey, f: impl FnOnce(&mut Selector)) {
        if let Some(selector) = lock(&self.hosts).get_mut(pin) {
            f(selector);
        }
    }

    pub(super) fn recover_via_relay(&self, pin: IdentityPublicKey) {
        lock(&self.relay_recoveries).insert(pin);
    }

    pub(super) fn take_relay_recovery(&self, pin: &IdentityPublicKey) -> bool {
        lock(&self.relay_recoveries).remove(pin)
    }

    /// Every way is due again: a network change.
    pub fn network_changed(&self) {
        lock(&self.relay_recoveries).clear();
        for selector in lock(&self.hosts).values_mut() {
            selector.network_changed();
        }
    }

    /// Forget `pin`.
    pub fn forget(&self, pin: &IdentityPublicKey) {
        lock(&self.hosts).remove(pin);
        lock(&self.relay_recoveries).remove(pin);
    }
}

/// The selector's backoff: the keeper's waits.
pub fn backoff(shared: &Shared) -> Backoff {
    Backoff {
        first_ms: shared.limits.keep_retry_first_ms(),
        max_ms: shared.limits.keep_retry_max_ms(),
    }
}

/// The ways `record`'s host may be reached on, cheapest first, given the
/// search on its own routes.
pub fn ways(shared: &Shared, record: &PeerStateRecord, local: &Search) -> Vec<Way> {
    ways_and_quic(shared, record, local).0
}

/// [`ways`], with the [`quic_policy`] decision that put direct QUIC among
/// them or left it out.
fn ways_and_quic(
    shared: &Shared,
    record: &PeerStateRecord,
    local: &Search,
) -> (Vec<Way>, Result<(), Denied>) {
    let Ok(pin) = record.pin() else {
        return (
            Vec::new(),
            Err(Denied::new("no_peer", "no pinned identity")),
        );
    };
    let policy = shared.caller.addr_policy();
    let mut ways = vec![Way::Lan];
    for route in &local.candidates {
        // A name may resolve to any class: it counts once it has.
        if let Some(way) = route_way(policy, route) {
            ways.push(way);
        }
    }
    let has_relay = !super::relay::candidates(shared, &pin).is_empty();
    if has_relay {
        ways.push(Way::Relay);
    }
    let quic = quic_policy(shared, record, &pin, has_relay);
    if quic.is_ok() {
        ways.push(Way::Quic);
    }
    ways.retain(|way| record.ways.contains(*way));
    ways.sort();
    ways.dedup();
    (ways, quic)
}

/// Whether this device may use direct QUIC to `record`'s host now, and if
/// not why. The one caller-side decision: the puncher's policy for the
/// peer (the switch, a removed `quic://direct`, the way off), then a way to set a punch
/// up (a relay it may use, `has_relay`, or an added `quic://`). The
/// host's own grant check is its side of the same rule.
pub(super) fn quic_policy(
    shared: &Shared,
    record: &PeerStateRecord,
    pin: &IdentityPublicKey,
    has_relay: bool,
) -> Result<(), Denied> {
    let peer = match shared.quic.puncher() {
        Some(puncher) => puncher.peer_policy(pin),
        None => Err(Denied::new(
            "off",
            "direct QUIC is off here (MOUSSE_NET_QUIC=0)",
        )),
    };
    quic_way(peer, has_relay, || record.is_active(paths::QUIC_ROUTE))
}

/// Direct QUIC is a way when the peer's policy allows it and a relay can
/// set the punch up, or the owner added `quic://`.
fn quic_way(
    peer: Result<(), Denied>,
    has_relay: bool,
    added: impl FnOnce() -> bool,
) -> Result<(), Denied> {
    peer?;
    if has_relay || added() {
        Ok(())
    } else {
        Err(Denied::new(
            "needs_relay",
            "no relay route, and no quic:// added",
        ))
    }
}

/// [`ways`] for `record`'s host now.
fn ways_now(shared: &Shared, record: &PeerStateRecord) -> Vec<Way> {
    ways(shared, record, &paths::local_search(shared, record))
}

/// The way a published outbound path is on.
pub fn way_of(quic: bool, relayed: bool, class: Option<&str>) -> Option<Way> {
    if quic {
        return Some(Way::Quic);
    }
    if relayed {
        return Some(Way::Relay);
    }
    Some(match class? {
        "lan" => Way::Lan,
        "tailnet" => Way::Tailscale,
        "public" => Way::Public,
        "tunnel" => Way::Tunnel,
        "ssh" => Way::Ssh,
        "relay" => Way::Relay,
        _ => return None,
    })
}

/// `search` without the routes of ways not in `only`. The browse joins
/// only when LAN is in it; a name, whose way is known only once it
/// resolved, stays when any of the host's own ways is.
pub fn only(shared: &Shared, mut search: Search, only: &[Way]) -> Search {
    let policy = shared.caller.addr_policy();
    search
        .candidates
        .retain(|route| match route_way(policy, route) {
            Some(way) => only.contains(&way),
            None => only.iter().any(|w| w.dialled() && *w != Way::Relay),
        });
    if !only.contains(&Way::Lan) {
        search.later = None;
    }
    // A name is known to be on one of them only once it resolved.
    let asked = only.iter().fold(WaySet::EMPTY, |set, way| set.with(*way));
    search.ways = Some(search.ways.map_or(asked, |ways| ways.intersect(asked)));
    search
}

/// The routes of `search` known to lead over the LAN (a name's way is
/// known only once it resolved: left out).
pub(super) fn lan_routes(shared: &Shared, search: &Search) -> Vec<LocalRoute> {
    let policy = shared.caller.addr_policy();
    search
        .candidates
        .iter()
        .filter(|route| route_way(policy, route) == Some(Way::Lan))
        .cloned()
        .collect()
}

/// Start `pin`'s climb from the outbound path `from` (published at peer
/// generation `gen`), unless one runs.
pub fn start(shared: &Arc<Shared>, pin: IdentityPublicKey, _from: u64, gen: u64) {
    if !lock(&shared.select.climbing).insert(pin) {
        return;
    }
    tokio::spawn(climb(shared.clone(), pin, gen));
}

/// The way and liveness of the outbound path `no` to `pin`.
fn path_way(shared: &Shared, no: u64) -> Option<(Way, Arc<mousse_net_io::Connection>)> {
    let core = super::lock(&shared.core);
    let entry = core.conns.get(&no)?;
    if entry.conn.is_closing() {
        return None;
    }
    let way = way_of(entry.quic, entry.via.is_some(), entry.class.as_deref())?;
    Some((way, entry.conn.clone()))
}

/// The one loop: while `pin`'s path is up and not on its cheapest way, try
/// the cheaper ways as they come due, and move to the first proven.
async fn climb(shared: Arc<Shared>, pin: IdentityPublicKey, gen: u64) {
    struct Done<'a>(&'a Book, IdentityPublicKey);
    impl Drop for Done<'_> {
        fn drop(&mut self) {
            lock(&self.0.climbing).remove(&self.1);
        }
    }
    let _done = Done(&shared.select, pin);
    let longest = Duration::from_millis(backoff(&shared).max_ms);
    let mut previous_preference = None;
    let mut network = shared.net_gen();
    let mut retry_at = Instant::now();
    let mut logged_quic_skip = None;
    loop {
        let wake = shared.select.wake.notified();
        tokio::pin!(wake);
        wake.as_mut().enable();
        if shared.peer_gen(&pin) != gen || shared.removal.is_paused() {
            return;
        }
        let Ok(record) = paths::find_peer(&shared, &pin) else {
            return;
        };
        let Some(from) = paths::current_outbound(&shared, &pin) else {
            return;
        };
        let Some((on, current)) = path_way(&shared, from) else {
            return;
        };
        // A preference edit after this policy read also supersedes any
        // QUIC fallback the climb begins on the old preference.
        let routes = super::RouteFence::Dial(shared.dial_route_generation(&pin));
        let preferred = super::path_choice::preference(&shared, &pin);
        if preferred != previous_preference || network != shared.net_gen() {
            network = shared.net_gen();
            retry_at = Instant::now();
            previous_preference = preferred.clone();
        }
        if let Some(choice) = &preferred {
            if choice.matches_live(&shared, from) {
                tokio::select! {
                    () = &mut wake => {}
                    _ = current.closed() => {}
                }
                continue;
            }
            if Instant::now() >= retry_at {
                let gate = shared.keep.lock_for(pin);
                if let Ok(_dial) = gate.try_lock() {
                    if let Some(_turn) = shared.caller.try_path_turn(&pin) {
                        let fence = (
                            gen,
                            super::RouteFence::Search(shared.caller.route_generation(&pin)),
                            shared.net_gen(),
                        );
                        // The setting may have changed after the first read.
                        if super::path_choice::preference(&shared, &pin).as_ref() != Some(choice) {
                            continue;
                        }
                        let result = tokio::select! {
                            _ = current.closed() => continue,
                            result = super::path_choice::reach(&shared, &record, pin, choice, None) => result,
                        };
                        retry_at = Instant::now() + longest;
                        if let Ok((conn, via)) = result {
                            if paths::publish_reached(
                                &shared,
                                &record,
                                Some(from),
                                fence,
                                conn,
                                via,
                            )
                            .is_some()
                            {
                                continue;
                            }
                        }
                    }
                };
            }
        }
        if preferred.is_none()
            && callback_pauses_upgrade(
                false,
                on,
                paths::callback_ready(&shared, &super::lock(&shared.core), &pin),
            )
        {
            tokio::select! {
                () = &mut wake => {}
                _ = current.closed() => {}
            }
            continue;
        }
        let local = paths::local_search(&shared, &record);
        let (mut ways, quic) = ways_and_quic(&shared, &record, &local);
        // Once per change: why direct QUIC is not one of the ways now.
        let quic_skip = (on != Way::Quic).then_some(quic.err()).flatten();
        if quic_skip != logged_quic_skip {
            if let Some(denied) = &quic_skip {
                applog::line(format!(
                    "skipping direct QUIC to {}: {denied}",
                    short_id(&pin)
                ));
            }
            logged_quic_skip = quic_skip;
        }
        // The live path's own way counts while it is up, even when what
        // listed it changed since (a relay a newer manifest left out).
        if !ways.contains(&on) {
            ways.push(on);
            ways.sort();
        }
        // Test hook: the path ends here, after its way was read.
        #[cfg(debug_assertions)]
        crate::peer::crash_point(&format!("climb-on-{}", on.name()));
        let now = now_ms();
        let step = shared.select.with(pin, ways, backoff(&shared), |s| {
            if s.current() != Some(on) {
                // What is up counts, not what was noted: a path that ended
                // just as this loop noted it would otherwise stay the
                // current one, and no cheaper way be tried again.
                if let Some(gone) = s.current() {
                    s.closed(gone);
                }
                s.proven(on);
            }
            s.step(now)
        });
        let until_preferred = || {
            preferred.as_ref().map_or(longest, |_| {
                retry_at
                    .saturating_duration_since(Instant::now())
                    .max(Duration::from_millis(500))
            })
        };
        let wait = match step {
            Step::Upgrade(tries) => {
                // Once the current path ends, release the dial turn so
                // recovery does not wait for a background discovery attempt.
                tokio::select! {
                    _ = current.closed() => continue,
                    _ = try_cheaper(&shared, pin, from, (gen, routes), &record, local, &tries, on) => {}
                }
                Duration::from_millis(500)
            }
            Step::Wait { at: Some(at) } => Duration::from_millis(at.saturating_sub(now))
                .min(longest)
                .min(until_preferred()),
            Step::Wait { at: None } | Step::Dial(_) => until_preferred(),
        };
        tokio::select! {
            () = tokio::time::sleep(wait) => {}
            () = &mut wake => {}
            _ = current.closed() => {}
        }
    }
}

/// One round of [`climb`]: the host's own cheaper routes as one search,
/// then direct QUIC. Returns the path that took over.
#[allow(clippy::too_many_arguments)]
async fn try_cheaper(
    shared: &Arc<Shared>,
    pin: IdentityPublicKey,
    from: u64,
    (gen, routes): (u64, super::RouteFence),
    record: &PeerStateRecord,
    local: Search,
    tries: &[Way],
    on: Way,
) -> Option<u64> {
    let backoff = backoff(shared);
    let failed = |ways: &[Way]| {
        let now = now_ms();
        shared.select.update(&pin, |s| {
            for way in ways {
                s.failed(*way, now);
            }
        });
    };
    let direct: Vec<Way> = tries
        .iter()
        .copied()
        .filter(|w| w.dialled() && *w != Way::Relay)
        // Must-fail control (`no-lan-upgrade`): a host reached another way
        // never moves to the LAN.
        .filter(|w| !(cfg!(mousse_control = "no-lan-upgrade") && *w == Way::Lan))
        .collect();
    if !direct.is_empty() {
        let lock = shared.keep.lock_for(pin);
        let turn = lock.try_lock();
        let Ok(_turn) = turn else {
            return None;
        };
        let _path = shared.caller.try_path_turn(&pin)?;
        if paths::candidate_waiting(shared, &pin) {
            return None;
        }
        let routes_gen = shared.caller.route_generation(&pin);
        // Paused, forgotten, or its addresses or approvals edited meanwhile.
        let fenced = |shared: &Shared| {
            shared.removal.is_paused()
                || shared.peer_gen(&pin) != gen
                || shared.caller.route_generation(&pin) != routes_gen
        };
        let search = only(shared, local, &direct);
        let net_gen = shared.net_gen();
        match shared.caller.search_tried(search, pin).await {
            Ok((conn, used)) => {
                let way = used.class.way();
                if fenced(shared) || !direct.contains(&way) {
                    applog::line(format!(
                        "a {} path to {} came up while its routes changed: closed",
                        way.name(),
                        short_id(&pin)
                    ));
                    conn.close(mousse_net_core::ErrorCode::Cancelled);
                    return None;
                }
                if !proven(&conn).await {
                    conn.close(mousse_net_core::ErrorCode::NoError);
                    failed(&[way]);
                } else if shared
                    .select
                    .with(pin, ways_now(shared, record), backoff, |s| {
                        s.takes_over(way)
                    })
                    && !fenced(shared)
                {
                    // Test hook: a route edit lands here, after the last check.
                    crate::peer::crash_point("lan-publish");
                    // Published only if the routes are still those it was found
                    // on: an edit bumps their generation under the lock this
                    // checks it under.
                    return paths::publish_reached(
                        shared,
                        record,
                        Some(from),
                        (gen, super::RouteFence::Search(routes_gen), net_gen),
                        conn,
                        paths::Via::Local(used),
                    );
                } else {
                    conn.close(mousse_net_core::ErrorCode::Cancelled);
                }
            }
            Err((e @ (NetError::Closed(_) | NetError::Version { .. }), _)) => {
                // The host refused this device: nothing to move to.
                paths::direct_missed(
                    shared,
                    &pin,
                    from,
                    net_gen,
                    paths::DirectMiss::of("direct", &e),
                );
                failed(&direct);
            }
            Err((e, tried)) => {
                let miss = direct_search_miss(&e, tried);
                applog::line(format!(
                    "no direct path to {} cheaper than {} yet: {}",
                    short_id(&pin),
                    on.name(),
                    miss.reason
                ));
                paths::direct_missed(shared, &pin, from, net_gen, miss);
                failed(&direct);
            }
        }
    }
    if tries.contains(&Way::Quic) {
        match quic::attempt(shared, pin, from, (gen, routes), on, record).await {
            quic::Tried::Moved(no) => return Some(no),
            quic::Tried::Later => return None,
            quic::Tried::Failed => failed(&[Way::Quic]),
        }
    }
    None
}

/// A new path is proven once its authenticated `HELLO` came back: the
/// handshake already crossed the path both ways, so no extra round trip.
pub async fn proven(conn: &mousse_net_io::Connection) -> bool {
    conn.hello_minor().await.is_some() && !conn.is_closing()
}

/// Whether an inbound direct path that already carries callbacks should pause
/// background upgrade dials while this computer's outbound path is on a relay.
fn callback_pauses_upgrade(has_preference: bool, on: Way, callback_ready: bool) -> bool {
    !has_preference && on == Way::Relay && callback_ready
}

#[cfg(test)]
mod quic_way_tests {
    use super::{callback_pauses_upgrade, quic_way, Denied};
    use mousse_net_core::route_select::Way;

    /// The peer's policy decides first: a removed `quic://direct` stays
    /// removed on any relay and with `quic://` added; otherwise a relay or
    /// an added route makes QUIC a way, and the denial says which.
    #[test]
    fn a_removed_quic_route_stays_removed_on_any_relay() {
        let removed = || Err(Denied::new("route_removed", "removed"));
        let why = |r: Result<(), Denied>| r.err().map(|d| d.why);
        assert_eq!(why(quic_way(Ok(()), true, || false)), None);
        assert_eq!(why(quic_way(Ok(()), false, || true)), None);
        assert_eq!(
            why(quic_way(removed(), true, || false)),
            Some("route_removed")
        );
        assert_eq!(
            why(quic_way(removed(), false, || true)),
            Some("route_removed")
        );
        assert_eq!(why(quic_way(Ok(()), false, || false)), Some("needs_relay"));
    }

    #[test]
    fn an_inbound_direct_callback_pauses_relay_upgrade_dials() {
        assert!(callback_pauses_upgrade(false, Way::Relay, true));
        assert!(!callback_pauses_upgrade(true, Way::Relay, true));
        assert!(!callback_pauses_upgrade(false, Way::Relay, false));
        assert!(!callback_pauses_upgrade(false, Way::Lan, true));
    }
}

fn direct_search_miss(error: &NetError, tried: Option<usize>) -> paths::DirectMiss {
    let mut miss = paths::DirectMiss::of("direct", error);
    if tried == Some(0) && matches!(error, NetError::Refused(_)) {
        miss.why = "no_candidates".into();
        miss.reason = "No eligible local or direct address was found".into();
    }
    miss
}

#[test]
fn only_an_empty_search_reports_no_candidates() {
    let error = NetError::Refused("empty search".into());
    let pending = NetError::Timeout("search");
    assert_eq!(
        direct_search_miss(&pending, Some(0)).why,
        paths::DirectMiss::of("direct", &pending).why
    );
    assert_eq!(direct_search_miss(&error, Some(0)).why, "no_candidates");
    for count in [None, Some(1)] {
        assert_eq!(
            direct_search_miss(&error, count).why,
            paths::DirectMiss::of("direct", &error).why
        );
    }
}
