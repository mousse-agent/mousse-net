//! [`RelayDialer`]: the one way this process reaches relays.
//!
//! It owns one [`EndpointPool`] keyed by (relay id, socket address). For a
//! set of relay routes it resolves every endpoint's addresses, drops the
//! ones the address policy forbids, drops repeats, orders the rest with the
//! pool and races them with the pool's stagger: a caller's `CALL` through
//! `SPLICED` ([`RelayDialer::call`]), a host's registration
//! ([`RelayDialer::register`]), a bare handshake to time a relay
//! ([`RelayDialer::probe`]), or any attempt of the caller's own
//! ([`RelayDialer::race`]). Calls always offer relay version 2, so the
//! winning pipe carries its leg's observe token and the relay's UDP address.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use futures_util::stream::{FuturesUnordered, StreamExt};
use mousse_net_core::relay::{Class, RelayClientKey, RelayId};
use mousse_net_core::relay_endpoint::{EndpointHost, RelayEndpoint, RelayRoute};
use tokio::time::Instant;

use super::outer::{RelayAddr, RelayLink, WsPipe};
use super::target::{Proof, TargetLink};
use super::{dial_call, RelayError};
use crate::pipe::{test_egress, AddrClass, AddrPolicy, Resolver, SystemResolver};
use crate::pool::{Ended, EndpointPool, Failure, RaceError, Won, STAGGER};

/// What the relay pool keys its health by: a relay and one of its
/// addresses.
pub type RelayKey = (RelayId, SocketAddr);

/// Which relay addresses may be dialled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayScope {
    /// A relay someone else named: a peer's route or a Plus relay. Public
    /// and tailnet addresses only (debug builds also take loopback), so a
    /// route cannot point this device at its LAN.
    Peer,
    /// The owner's own configured relay: LAN addresses too.
    Own,
}

impl RelayScope {
    /// Whether an address of `class` may be dialled (`loopback`: it is a
    /// loopback address).
    pub fn allows(self, class: AddrClass, loopback: bool) -> bool {
        match class {
            AddrClass::Forbidden => false,
            AddrClass::Public | AddrClass::Tailnet => true,
            AddrClass::Lan => self == Self::Own || (loopback && cfg!(debug_assertions)),
        }
    }
}

/// One address of one relay route.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RelayTarget {
    /// The route: relay, endpoint and handle.
    pub route: RelayRoute,
    /// The address dialled, with the name it came from.
    pub addr: RelayAddr,
}

impl RelayTarget {
    /// Its pool key.
    pub fn key(&self) -> RelayKey {
        (self.route.relay, self.addr.addr)
    }
}

/// How a race over relay targets ended.
pub type RelayRace<C, E = RelayError> = Result<Won<RelayTarget, C>, RaceError<RelayTarget, E>>;

/// See the module docs. Cheap to clone; clones share the pool.
#[derive(Clone)]
pub struct RelayDialer {
    pool: EndpointPool<RelayKey>,
    policy: AddrPolicy,
    resolver: Arc<dyn Resolver>,
}

impl std::fmt::Debug for RelayDialer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RelayDialer")
    }
}

/// Whether a relay's error is the relay failing (it cools off) or its
/// answer for this request (health stays).
pub fn relay_failure(e: RelayError) -> Failure<RelayError> {
    match e {
        RelayError::Unreachable | RelayError::Refused(_) => Failure::Answer(e),
        _ => Failure::Target(e),
    }
}

impl RelayDialer {
    /// A dialer with the system resolver.
    pub fn new(policy: AddrPolicy) -> Self {
        Self::with_resolver(policy, Arc::new(SystemResolver))
    }

    /// A dialer with its own resolver (tests map names to loopback).
    pub fn with_resolver(policy: AddrPolicy, resolver: Arc<dyn Resolver>) -> Self {
        Self {
            pool: EndpointPool::new(),
            policy,
            resolver,
        }
    }

    /// The pool: each relay address's health.
    pub fn pool(&self) -> &EndpointPool<RelayKey> {
        &self.pool
    }

    /// The address policy.
    pub fn policy(&self) -> &AddrPolicy {
        &self.policy
    }

    /// A connection a race made, ready at `established`, ended `how`.
    pub fn ended(&self, target: &RelayTarget, established: Instant, how: Ended) {
        self.pool.ended(&target.key(), established, how);
    }

    /// Every address of `routes` that `scope` allows, without repeats, in
    /// the pool's order. Names are looked up together; once one answered,
    /// slower ones get [`STAGGER`] more, and none more than `within`.
    pub async fn targets(
        &self,
        routes: &[RelayRoute],
        scope: RelayScope,
        within: Duration,
    ) -> Vec<RelayTarget> {
        let deadline = Instant::now() + within;
        let mut lookups = FuturesUnordered::new();
        for (i, route) in routes.iter().enumerate() {
            let resolver = self.resolver.clone();
            let endpoint = route.endpoint.clone();
            lookups.push(async move { (i, lookup(&*resolver, &endpoint).await) });
        }
        let mut found: Vec<(usize, Vec<SocketAddr>)> = Vec::new();
        let mut cut = deadline;
        while !lookups.is_empty() {
            tokio::select! {
                Some((i, addrs)) = lookups.next() => {
                    if !addrs.is_empty() && found.iter().all(|(_, a)| a.is_empty()) {
                        cut = cut.min(Instant::now() + STAGGER);
                    }
                    found.push((i, addrs));
                }
                () = tokio::time::sleep_until(cut) => break,
            }
        }
        found.sort_by_key(|(i, _)| *i);
        let mut out: Vec<RelayTarget> = Vec::new();
        for (i, addrs) in found {
            let route = &routes[i];
            let name = match &route.endpoint.host {
                EndpointHost::Dns(name) => Some(name.clone()),
                _ => None,
            };
            for addr in addrs {
                let class = self.policy.class_of(addr);
                let loopback = addr.ip().to_canonical().is_loopback();
                if !scope.allows(class, loopback)
                    || test_egress::check_ip(addr.ip(), addr.port()).is_err()
                {
                    continue;
                }
                let dup = out.iter().any(|t| {
                    t.route.relay == route.relay
                        && t.route.handle == route.handle
                        && t.addr.addr == addr
                });
                if !dup {
                    out.push(RelayTarget {
                        route: route.clone(),
                        addr: RelayAddr {
                            addr,
                            name: name.clone(),
                        },
                    });
                }
            }
        }
        // Relay UDP observation (for the direct QUIC punch) is IPv4 only:
        // among equally healthy addresses IPv4 goes first, IPv6 after.
        out.sort_by_key(|t| t.addr.addr.is_ipv6());
        self.pool.order_by(out, RelayTarget::key)
    }

    /// Race every address of `routes` with `attempt`, all within `budget`
    /// (lookups included). `attempt` gets the target and the race's
    /// deadline. "Ready" is whatever `attempt` returns `Ok` for.
    pub async fn race<C, E, F, Fut>(
        &self,
        routes: &[RelayRoute],
        scope: RelayScope,
        budget: Duration,
        attempt: F,
    ) -> RelayRace<C, E>
    where
        F: FnMut(RelayTarget, Instant) -> Fut,
        Fut: Future<Output = Result<C, Failure<E>>>,
    {
        let deadline = Instant::now() + budget;
        let targets = self.targets(routes, scope, budget).await;
        let left = deadline.saturating_duration_since(Instant::now());
        self.race_targets(targets, left, attempt).await
    }

    /// [`RelayDialer::race`] of targets already looked up
    /// ([`RelayDialer::targets`]), for example the ones left after a winner
    /// whose later setup failed.
    pub async fn race_targets<C, E, F, Fut>(
        &self,
        targets: Vec<RelayTarget>,
        budget: Duration,
        mut attempt: F,
    ) -> RelayRace<C, E>
    where
        F: FnMut(RelayTarget, Instant) -> Fut,
        Fut: Future<Output = Result<C, Failure<E>>>,
    {
        let deadline = Instant::now() + budget;
        self.pool
            .race_by(targets, RelayTarget::key, budget, |t| attempt(t, deadline))
            .await
    }

    /// `CALL` each route's handle with `key` for `class`, racing every
    /// address of every route (a peer's routes: [`RelayScope::Peer`]); ready
    /// is `SPLICED`. Relay version 2 is always offered: on a relay with
    /// observation on, the winning pipe carries its observe token.
    pub async fn call(
        &self,
        routes: &[RelayRoute],
        key: &RelayClientKey,
        class: Class,
        budget: Duration,
    ) -> RelayRace<WsPipe> {
        self.race(routes, RelayScope::Peer, budget, |t, deadline| async move {
            let left = deadline.saturating_duration_since(Instant::now());
            dial_call(&t.addr, t.route.relay, t.route.handle, key, class, left)
                .await
                .map_err(relay_failure)
        })
        .await
    }

    /// Register `key` with `proof` on `relay`: race its `endpoints` up to
    /// `RELAY_HELLO`, then register on the winning connection only.
    pub async fn register(
        &self,
        relay: RelayId,
        endpoints: &[RelayEndpoint],
        scope: RelayScope,
        key: Arc<RelayClientKey>,
        proof: Proof,
        budget: Duration,
    ) -> RelayRace<TargetLink> {
        let started = Instant::now();
        let routes = routes_of(relay, endpoints, key.handle(&relay));
        // Only the outer connection is raced; `REGISTER` goes out on the
        // winner alone, so a slower attempt's `REGISTER` can never reach
        // the relay after it and replace the winning registration.
        let won = self
            .race(&routes, scope, budget, |t, deadline| async move {
                let left = deadline.saturating_duration_since(Instant::now());
                RelayLink::connect(&t.addr, t.route.relay, left)
                    .await
                    .map_err(relay_failure)
            })
            .await?;
        match TargetLink::register_on(won.conn, &won.target.addr, key, proof, budget, started).await
        {
            Ok(link) => Ok(Won {
                target: won.target,
                conn: link,
                rtt: won.rtt,
                established: won.established,
            }),
            Err(e) => {
                // A refusal is the relay's answer; anything else, its failure.
                if !matches!(e, RelayError::Unreachable | RelayError::Refused(_)) {
                    self.ended(&won.target, won.established, Ended::Failed);
                }
                Err(RaceError::Failed {
                    errors: vec![(won.target, e)],
                    timed_out: false,
                })
            }
        }
    }

    /// Time `relay`: race its `endpoints` up to `RELAY_HELLO` (TCP, the
    /// pinned TLS and the upgrade) and give the winner's time. The link is
    /// closed again.
    pub async fn probe(
        &self,
        relay: RelayId,
        endpoints: &[RelayEndpoint],
        scope: RelayScope,
        budget: Duration,
    ) -> Result<Duration, RaceError<RelayTarget, RelayError>> {
        let routes = routes_of(relay, endpoints, [0; 32]);
        let won = self
            .race(&routes, scope, budget, |t, deadline| async move {
                let left = deadline.saturating_duration_since(Instant::now());
                RelayLink::connect(&t.addr, t.route.relay, left)
                    .await
                    .map_err(relay_failure)
            })
            .await?;
        let mut link = won.conn;
        link.close(1000).await;
        Ok(won.rtt)
    }
}

fn routes_of(relay: RelayId, endpoints: &[RelayEndpoint], handle: [u8; 32]) -> Vec<RelayRoute> {
    endpoints
        .iter()
        .map(|endpoint| RelayRoute {
            endpoint: endpoint.clone(),
            relay,
            handle,
        })
        .collect()
}

/// An endpoint's addresses: an IP literal as is, a name looked up (a
/// check's egress fence resolves no name). A failed lookup is no address.
async fn lookup(resolver: &dyn Resolver, endpoint: &RelayEndpoint) -> Vec<SocketAddr> {
    match &endpoint.host {
        EndpointHost::Dns(name) => {
            if test_egress::check_name(name, endpoint.port).is_err() {
                return Vec::new();
            }
            resolver
                .resolve(name, endpoint.port)
                .await
                .unwrap_or_default()
        }
        EndpointHost::Ipv4(ip) => vec![SocketAddr::new((*ip).into(), endpoint.port)],
        EndpointHost::Ipv6(ip) => vec![SocketAddr::new((*ip).into(), endpoint.port)],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pipe::ResolveFuture;
    use crate::pool::TargetHealth;
    use std::collections::HashMap;

    struct Names(HashMap<String, Vec<SocketAddr>>, Option<String>);

    impl Resolver for Names {
        fn resolve<'a>(&'a self, name: &'a str, _port: u16) -> ResolveFuture<'a> {
            Box::pin(async move {
                if self.1.as_deref() == Some(name) {
                    std::future::pending::<()>().await;
                }
                Ok(self.0.get(name).cloned().unwrap_or_default())
            })
        }
    }

    fn route(text: &str, relay: u8, handle: u8) -> RelayRoute {
        RelayRoute {
            endpoint: RelayEndpoint::parse(text).unwrap(),
            relay: RelayId([relay; 32]),
            handle: [handle; 32],
        }
    }

    fn dialer(names: &[(&str, &[&str])], stall: Option<&str>) -> RelayDialer {
        let map = names
            .iter()
            .map(|(n, a)| {
                (
                    n.to_string(),
                    a.iter().map(|a| a.parse().unwrap()).collect(),
                )
            })
            .collect();
        RelayDialer::with_resolver(
            AddrPolicy::release(),
            Arc::new(Names(map, stall.map(str::to_string))),
        )
    }

    #[tokio::test(start_paused = true)]
    async fn targets_resolve_filter_dedupe_and_order() {
        let d = dialer(
            &[
                (
                    "r1.example",
                    &["9.9.9.9:443", "[2606:4700::1111]:443", "192.168.1.9:443"],
                ),
                ("r2.example", &["8.8.8.8:443", "9.9.9.9:443"]),
            ],
            None,
        );
        let routes = [
            route("r1.example:443", 1, 1),
            route("r2.example:443", 2, 1),
            // The same relay and handle under another name: no repeat.
            route("9.9.9.9:443", 1, 1),
        ];
        // A peer's relay never takes a LAN address.
        let t = d.targets(&routes, RelayScope::Peer, STAGGER).await;
        let got: Vec<_> = t
            .iter()
            .map(|t| (t.route.relay.0[0], t.addr.addr))
            .collect();
        // IPv4 first, for observation; IPv6 stays as a fallback.
        assert_eq!(
            got,
            vec![
                (1, "9.9.9.9:443".parse().unwrap()),
                (2, "8.8.8.8:443".parse().unwrap()),
                (2, "9.9.9.9:443".parse().unwrap()),
                (1, "[2606:4700::1111]:443".parse().unwrap()),
            ]
        );
        assert_eq!(t[0].addr.name.as_deref(), Some("r1.example"));
        // The owner's own relay does.
        let own = d.targets(&routes[..1], RelayScope::Own, STAGGER).await;
        assert_eq!(own.len(), 3);
        // The pool orders: a healthy address first, a degraded one last.
        d.pool()
            .degrade(&(RelayId([1; 32]), "9.9.9.9:443".parse().unwrap()));
        d.pool().ready(
            &(RelayId([2; 32]), "8.8.8.8:443".parse().unwrap()),
            Duration::from_millis(5),
        );
        let t = d.targets(&routes, RelayScope::Peer, STAGGER).await;
        assert_eq!(t[0].addr.addr, "8.8.8.8:443".parse().unwrap());
        assert_eq!(t[3].addr.addr, "9.9.9.9:443".parse().unwrap());
        assert_eq!(t[3].route.relay, RelayId([1; 32]));
    }

    #[test]
    fn a_peer_s_relay_route_dials_only_public_or_tailnet_addresses() {
        for scope in [RelayScope::Peer, RelayScope::Own] {
            assert!(scope.allows(AddrClass::Public, false));
            assert!(scope.allows(AddrClass::Tailnet, false));
            assert!(!scope.allows(AddrClass::Forbidden, true));
        }
        assert!(!RelayScope::Peer.allows(AddrClass::Lan, false));
        assert!(RelayScope::Own.allows(AddrClass::Lan, false));
        assert_eq!(
            RelayScope::Peer.allows(AddrClass::Lan, true),
            cfg!(debug_assertions)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_stalled_lookup_does_not_hold_the_others_up() {
        let d = dialer(&[("r1.example", &["9.9.9.9:443"])], Some("slow.example"));
        let t0 = Instant::now();
        let t = d
            .targets(
                &[
                    route("slow.example:443", 1, 1),
                    route("r1.example:443", 2, 1),
                ],
                RelayScope::Peer,
                Duration::from_secs(10),
            )
            .await;
        assert_eq!(t.len(), 1);
        assert_eq!(Instant::now() - t0, STAGGER);
    }

    #[tokio::test(start_paused = true)]
    async fn refusals_keep_a_relay_healthy() {
        let d = dialer(&[], None);
        let routes = [route("9.9.9.9:443", 1, 1), route("1.1.1.1:443", 2, 1)];
        let err = d
            .race(
                &routes,
                RelayScope::Peer,
                Duration::from_secs(5),
                |t, _| async move {
                    if t.route.relay == RelayId([1; 32]) {
                        Err::<(), _>(relay_failure(RelayError::Unreachable))
                    } else {
                        Err(relay_failure(RelayError::Timeout))
                    }
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(err.last(), Some(RelayError::Timeout)));
        let one = (RelayId([1; 32]), "9.9.9.9:443".parse().unwrap());
        let two = (RelayId([2; 32]), "1.1.1.1:443".parse().unwrap());
        assert_eq!(d.pool().health(&one), TargetHealth::Untried);
        assert!(matches!(
            d.pool().health(&two),
            TargetHealth::Degraded { .. }
        ));
    }
}
