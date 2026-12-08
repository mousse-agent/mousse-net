//! Direct QUIC (Phase 7 §5.3, §5.4): a host reached through a relay is
//! punched to, and a QUIC path that comes up takes over.
//!
//! - **Kill switch.** `MOUSSE_NET_QUIC` (default 0). Off: no [`Puncher`],
//!   no UDP socket, `mousse-punch` streams are refused (the engine resets
//!   them), no attempts. On: one [`Puncher`] for the helper; won host-side
//!   connections are served as any inbound connection.
//! - **When.** An attempt starts only once the relayed session is live.
//!   The first goes at once, then after waits that double from
//!   `PUNCH_RETRY_FIRST_MS` to `PUNCH_RETRY_MAX_MS`, each within a fifth
//!   either way, at most `PUNCH_ATTEMPTS_PER_NETWORK` per network. A
//!   network change or a wake starts them over.
//! - **Which path.** The LAN wins outright (its probes treat a QUIC path as
//!   off the LAN). A QUIC path takes over unless the relay's round trip is
//!   shorter by more than `PUNCH_SWITCH_MARGIN_MS`.
//! - **Switching.** As every candidate path: `conn.up`, `path.reopen
//!   {from}`, the app reopens from its cursors with `path.reopened`, and
//!   only then does the relayed path close with `PATH_REPLACED`. The QUIC
//!   path has no relay route, so bulk rides it; the relay's bulk companion
//!   ends with the relayed path. When the QUIC path dies the keeper redials
//!   relay first, and bulk goes back to a companion.
//! - **Flaps.** A QUIC path that ends within `LAN_STABLE_MS` holds
//!   attempts off as LAN flaps do (`LAN_FLAP_COOLDOWN_MS` doubling up to
//!   `LAN_FLAP_COOLDOWN_MAX_MS`), tracked apart from the LAN.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use mousse_net_core::identity::IdentityPublicKey;
use mousse_net_core::punch::{
    classify, AddrClass, Candidate, LanInterface, LanScope, PUNCH_MIN_MINOR,
};
use mousse_net_core::ErrorCode;
use mousse_net_io::punch::{PunchError, Puncher, ViewFn};
use mousse_net_io::quic::{Socket, SocketConfig};
use mousse_net_io::store::short_id;
use mousse_net_io::upgrade::{
    self, direct_wins, jitter, round_trip, FlapLimits, PathFlaps, PathKind,
};
use mousse_net_io::watch::NetChange;
use mousse_net_io::{Connection, RouteClass};
use serde_json::json;
use tokio::sync::watch;
use tokio::time::Instant;

use super::{paths, Shared};
use crate::applog;
use crate::limits::{ms, HelperLimits};

/// Whether direct QUIC is on. Must-fail control
/// (`punch-ignores-kill-switch`): it is on whatever the switch says.
pub fn switched_on(limits: &HelperLimits) -> bool {
    limits.quic() == 1 || cfg!(mousse_control = "punch-ignores-kill-switch")
}

/// The helper's direct QUIC state.
pub struct Quic {
    puncher: Option<Arc<Puncher>>,
    flaps: PathFlaps,
    /// The network generation: a change or a wake bumps it.
    network: watch::Sender<u64>,
    /// Hosts an attempt loop runs for.
    running: Mutex<HashSet<IdentityPublicKey>>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Quic {
    /// The state for `limits`: with the switch on, a [`Puncher`] on a UDP
    /// socket bound on first use. `loopback`: the route policy dials
    /// loopback (debug builds only), which then stands in for the LAN.
    /// Local-network punching follows `MOUSSE_NET_QUIC_LAN`, not the TCP
    /// `lan` route. Needs a tokio runtime when on.
    pub fn new(limits: &HelperLimits, loopback: bool) -> Self {
        let puncher = switched_on(limits).then(|| {
            let (socket, inbound) = Socket::new(SocketConfig::default());
            let puncher = Puncher::start(
                socket,
                inbound.punch,
                Arc::new(mousse_net_io::SystemClock::new()),
                punch_view(limits, loopback && cfg!(debug_assertions), interfaces),
            );
            puncher.attach_observe(inbound.observe);
            puncher
        });
        Self {
            puncher,
            flaps: PathFlaps::default(),
            network: watch::channel(0).0,
            running: Mutex::default(),
        }
    }

    /// The puncher, while the switch is on.
    pub fn puncher(&self) -> Option<&Arc<Puncher>> {
        self.puncher.as_ref()
    }

    /// A network change or a wake (§5.4): new socket, attempts cancelled,
    /// and every host's attempts start over.
    pub async fn on_change(&self, change: NetChange) {
        if let Some(puncher) = &self.puncher {
            match change {
                NetChange::Interfaces => puncher.network_changed(),
                NetChange::Wake { .. } => {
                    puncher.suspend();
                    if let Err(e) = puncher.resume().await {
                        applog::line(format!("direct QUIC after a wake: {e}"));
                    }
                }
            }
        }
        self.network.send_modify(|g| *g += 1);
    }

    /// A QUIC path to `pin` ended after `lasted`.
    pub fn down(
        &self,
        pin: IdentityPublicKey,
        lasted: Duration,
        replaced: bool,
        limits: &HelperLimits,
    ) {
        // Replaced by a newer path (a LAN path wins over QUIC): not a
        // flap, so no hold-off, and the log says what happened.
        if replaced {
            applog::line(format!(
                "QUIC path to {} ended after {lasted:?}: replaced by a newer path",
                short_id(&pin),
            ));
            return;
        }
        // Must-fail control (`punch-no-flap-holdoff`): a flapping QUIC path
        // is punched again at once.
        if cfg!(mousse_control = "punch-no-flap-holdoff") {
            return;
        }
        let limits = FlapLimits {
            stable: ms(limits.lan_stable_ms()),
            first: ms(limits.lan_flap_cooldown_ms()),
            longest: ms(limits.lan_flap_cooldown_max_ms()),
        };
        if let Some(hold) = self
            .flaps
            .down(pin, PathKind::Quic, lasted, limits, Instant::now)
        {
            applog::line(format!(
                "QUIC path to {} ended after {lasted:?}: no punch for {hold:?}",
                short_id(&pin),
            ));
        }
    }

    fn held_off(&self, pin: &IdentityPublicKey, now: Instant) -> Option<Instant> {
        self.flaps.held_off(pin, PathKind::Quic, now)
    }
}

/// One local IPv4 interface address, as the punch view reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Iface {
    ip: Ipv4Addr,
    prefix: u8,
    up: bool,
}

/// This computer's IPv4 interface addresses. Debug builds read the file
/// named by `MOUSSE_HELPER_INTERFACES_FILE` instead, if set (lines `name
/// address up|down`, as the network watcher lists them; prefix /24), so
/// single-machine tests can hide the real interfaces.
fn interfaces() -> Vec<Iface> {
    #[cfg(debug_assertions)]
    if let Some(path) = std::env::var_os("MOUSSE_HELPER_INTERFACES_FILE") {
        return std::fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .filter_map(|l| {
                let mut w = l.split_whitespace();
                let ip = w.nth(1)?.parse().ok()?;
                Some(Iface {
                    ip,
                    prefix: 24,
                    up: w.next() != Some("down"),
                })
            })
            .collect();
    }
    if_addrs::get_if_addrs()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|i| match &i.addr {
            if_addrs::IfAddr::V4(v4) => Some(Iface {
                ip: v4.ip,
                prefix: v4.prefixlen,
                up: i.is_oper_up(),
            }),
            if_addrs::IfAddr::V6(_) => None,
        })
        .collect()
}

/// The punch view on `port` from `interfaces` (design §3). The UDP socket
/// is bound on all interfaces, so local-network punching depends only on
/// `lan_on` (`MOUSSE_NET_QUIC_LAN`), never on the TCP listen address or
/// the TCP `lan` route. Only interfaces that are up with a private (`lan`
/// class) address, not link-local, become candidates and the on-link
/// scope. Where loopback stands in for the LAN (debug builds), it comes
/// first, beside the real interfaces; with the local network off there is
/// neither.
fn lan_view(
    port: u16,
    interfaces: &[Iface],
    loopback: bool,
    lan_on: bool,
) -> (Vec<Candidate>, LanScope) {
    let mut candidates = Vec::new();
    let mut scope = Vec::new();
    if lan_on {
        if loopback {
            candidates.push(Candidate::new(SocketAddr::from((
                Ipv4Addr::LOCALHOST,
                port,
            ))));
        }
        for i in interfaces {
            let ip = IpAddr::V4(i.ip);
            if !i.up || i.ip.is_link_local() || classify(ip) != AddrClass::Lan {
                continue;
            }
            scope.push(LanInterface {
                addr: ip,
                prefix: i.prefix,
            });
            candidates.push(Candidate::new(SocketAddr::new(ip, port)));
        }
    }
    (
        candidates,
        LanScope {
            lan_way: lan_on,
            interfaces: scope,
            // Loopback stands in for a LAN only in debug builds, and only
            // with the local network on.
            loopback: loopback && lan_on,
        },
    )
}

/// This device's punch view: its LAN interfaces' IPv4 addresses on the
/// bound port, and loopback first where it stands in for the LAN. Only the
/// QUIC settings decide it; the TCP listener plays no part.
fn punch_view(limits: &HelperLimits, loopback: bool, ifaces: fn() -> Vec<Iface>) -> ViewFn {
    let lan_on = limits.quic_lan() == 1;
    Arc::new(move |port| {
        let ifaces = if lan_on { ifaces() } else { Vec::new() };
        lan_view(port, &ifaces, loopback, lan_on)
    })
}

/// Serve the host side: won connections are announced as any inbound one.
pub fn serve_host(shared: &Arc<Shared>) {
    let Some(puncher) = shared.quic.puncher() else {
        return;
    };
    let weak: Weak<Shared> = Arc::downgrade(shared);
    puncher.serve_host(
        shared.host.clone(),
        Arc::new(move |conn: Connection| {
            let Some(shared) = weak.upgrade() else {
                conn.close(ErrorCode::Cancelled);
                return;
            };
            tokio::spawn(async move {
                let app = super::App { shared };
                app.inbound_on(conn, json!({"kind": "quic"})).await;
            });
        }),
    );
}

/// Whether the inbound `mousse-punch` stream on `conn` goes to the puncher;
/// otherwise the engine refuses it.
pub fn takes_punch(shared: &Shared, conn: &Connection) -> bool {
    shared.quic.puncher().is_some() && conn.minor().unwrap_or(0) >= PUNCH_MIN_MINOR
}

/// The longest a host's busy answer holds the next attempt off.
pub(super) const BUSY_WAIT_MAX: Duration = Duration::from_secs(300);

/// A busy answer's `retry_after`, at least a second and at most
/// [`BUSY_WAIT_MAX`].
fn busy_wait(retry_after: u64) -> Duration {
    Duration::from_secs(retry_after.clamp(1, BUSY_WAIT_MAX.as_secs()))
}

/// Whether this device punches to a host where its grant has `role` (as
/// stored). Until the per-peer "connect directly" setting exists, only
/// the owner's own devices do: addresses go to no one else.
pub(super) fn punches_for(role: &str) -> bool {
    super::pairing::role_text(role) == "owner"
}

/// When the next attempt for one host may go.
#[derive(Debug)]
pub(super) struct Schedule {
    first: Duration,
    longest: Duration,
    per_network: u64,
    wait: Duration,
    /// No attempt before this; `None`: at once.
    next: Option<Instant>,
    tries: u64,
    /// The relayed session is live.
    live: bool,
}

impl Schedule {
    pub(super) fn new(limits: &HelperLimits) -> Self {
        let first = ms(limits.punch_retry_first_ms());
        Self {
            first,
            longest: ms(limits.punch_retry_max_ms()).max(first),
            per_network: limits.punch_attempts_per_network(),
            wait: first,
            next: None,
            tries: 0,
            live: false,
        }
    }

    /// The relayed session is live.
    pub(super) fn live(&mut self) {
        self.live = true;
    }

    /// When the next attempt may go, or `None` while none may: the relayed
    /// session is not live yet, or this network's attempts are used up.
    /// Must-fail control (`punch-races-dial`): an attempt may go before the
    /// relayed session is live.
    pub(super) fn due(&self, now: Instant) -> Option<Instant> {
        if !self.live && !cfg!(mousse_control = "punch-races-dial") {
            return None;
        }
        if self.tries >= self.per_network {
            return None;
        }
        Some(self.next.unwrap_or(now))
    }

    /// An attempt ended without a path at `now`.
    pub(super) fn failed(&mut self, now: Instant) {
        self.tries += 1;
        self.next = Some(now + jitter(self.wait));
        self.wait = upgrade::next_wait(self.wait, self.longest);
    }

    /// Something else held the host's path turn: no offer went, so this
    /// is not counted; look again after `wait`.
    pub(super) fn later(&mut self, now: Instant, wait: Duration) {
        self.next = Some(now + wait);
    }

    /// The host answered busy, asking for `retry_after` seconds (from the
    /// wire: capped at [`BUSY_WAIT_MAX`]). The offer went, so it counts.
    pub(super) fn busy(&mut self, now: Instant, retry_after: u64) {
        self.tries += 1;
        self.next = Some(now + busy_wait(retry_after));
    }

    /// A network change or a wake: start over.
    pub(super) fn rearm(&mut self) {
        self.tries = 0;
        self.wait = self.first;
        self.next = None;
    }
}

/// How one attempt ended.
enum Tried {
    /// The host is moving to the QUIC path.
    Moved,
    /// No path: try again on the schedule.
    Failed,
    /// Something else was changing the path: look again after this.
    Later(Duration),
    /// The host answered busy, with its `retry_after` in seconds.
    Busy(u64),
    /// Nothing to punch for (the host has it off, or is too old).
    Stop,
}

/// The relayed path `relay` to `pin`, while it is the one carrying the
/// host: no direct path to it is up.
fn relayed(shared: &Shared, pin: &IdentityPublicKey, relay: u64) -> Option<Arc<Connection>> {
    let core = super::lock(&shared.core);
    let direct = core
        .conns
        .values()
        .any(|e| !e.inbound && e.identity == *pin && e.via.is_none());
    if direct {
        return None;
    }
    core.conns.get(&relay).map(|e| e.conn.clone())
}

/// Punch to `pin` while the relayed path `relay` carries it (published at
/// peer generation `gen`), on the [`Schedule`].
pub async fn upgrade(shared: Arc<Shared>, pin: IdentityPublicKey, relay: u64, gen: u64) {
    let Some(puncher) = shared.quic.puncher().cloned() else {
        return;
    };
    if !lock(&shared.quic.running).insert(pin) {
        return;
    }
    struct Done<'a>(&'a Quic, IdentityPublicKey);
    impl Drop for Done<'_> {
        fn drop(&mut self) {
            lock(&self.0.running).remove(&self.1);
        }
    }
    let _done = Done(&shared.quic, pin);
    let mut schedule = Schedule::new(&shared.limits);
    let Some(conn) = relayed(&shared, &pin, relay) else {
        return;
    };
    // Live: the host's `HELLO` came back on the relayed session.
    if cfg!(mousse_control = "punch-races-dial") || conn.hello_minor().await.is_some() {
        schedule.live();
    }
    drop(conn);
    let mut network = shared.quic.network.subscribe();
    network.borrow_and_update();
    loop {
        if shared.peer_gen(&pin) != gen || shared.removal.is_paused() {
            return;
        }
        let Some(conn) = relayed(&shared, &pin, relay) else {
            return;
        };
        let now = Instant::now();
        let held = shared.quic.held_off(&pin, now);
        let at = match (schedule.due(now), held) {
            (Some(due), Some(held)) => Some(due.max(held)),
            (due, _) => due,
        };
        if at.is_none_or(|at| at > now) {
            drop(conn);
            let sleep = async {
                match at {
                    Some(at) => tokio::time::sleep_until(at).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                changed = network.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    schedule.rearm();
                }
                () = sleep => {}
                // Look again now and then: the relayed path may be gone.
                () = tokio::time::sleep(Duration::from_secs(1)) => {}
            }
            continue;
        }
        match attempt(&shared, &puncher, pin, relay, &conn, gen).await {
            Tried::Moved | Tried::Stop => return,
            Tried::Failed => schedule.failed(Instant::now()),
            Tried::Later(wait) => schedule.later(Instant::now(), jitter(wait)),
            Tried::Busy(secs) => schedule.busy(Instant::now(), secs),
        }
    }
}

/// One attempt over the relayed path `relay` (`relayed`).
async fn attempt(
    shared: &Arc<Shared>,
    puncher: &Puncher,
    pin: IdentityPublicKey,
    relay: u64,
    relayed: &Connection,
    gen: u64,
) -> Tried {
    let busy = Tried::Later(Duration::from_millis(500));
    // One path change at a time: the keeper's dials, renewals, the LAN
    // probes and the relay's own upgrade.
    let Ok(_dial) = shared.keep.lock_for(pin).try_lock_owned() else {
        return busy;
    };
    let Some(_turn) = shared.caller.try_path_turn(&pin) else {
        return busy;
    };
    let Ok(record) = paths::find_peer(shared, &pin) else {
        return Tried::Stop;
    };
    if !punches_for(&record.role) {
        return Tried::Stop;
    }
    let (conn, reached) = match puncher.punch(&shared.caller, relayed, pin).await {
        Ok(won) => won,
        Err(PunchError::Busy(secs)) => return Tried::Busy(secs),
        Err(e @ (PunchError::Disabled | PunchError::HostDisabled | PunchError::Unsupported)) => {
            applog::line(format!("no direct QUIC to {}: {e}", short_id(&pin)));
            return Tried::Stop;
        }
        Err(e) => {
            applog::line(format!("no direct QUIC to {} yet: {e}", short_id(&pin)));
            return Tried::Failed;
        }
    };
    let within = ms(crate::limits::get().net.io().wake_ping_ms());
    let margin = ms(shared.limits.punch_switch_margin_ms());
    let direct = round_trip(&conn, within).await;
    let through = round_trip(relayed, within).await;
    if !direct_wins(direct, through, margin) {
        applog::line(format!(
            "kept the relay to {}: QUIC answers in {direct:?}, the relay in {through:?}",
            short_id(&pin)
        ));
        conn.close(ErrorCode::NoError);
        return Tried::Failed;
    }
    if relayed_route(shared, relay).is_none() {
        // The relayed path went meanwhile: the keeper redials.
        conn.close(ErrorCode::Cancelled);
        return Tried::Stop;
    }
    let policy = shared.caller.addr_policy();
    let class = RouteClass::of_tcp(policy.class_of(reached.addr));
    let route = json!({"kind": "quic", "class": class.name()});
    let shown = format!("quic://{}", reached.addr);
    let Some(no) = paths::announce(
        shared,
        pin,
        relay,
        (gen, None),
        conn,
        route,
        &shown,
        &record,
    ) else {
        return Tried::Stop;
    };
    // Must-fail control (`punch-bulk-stays-on-relay`): bulk on the QUIC
    // path still goes through the relay's companion.
    if cfg!(mousse_control = "punch-bulk-stays-on-relay") {
        if let Some(route) = relayed_route(shared, relay) {
            shared.set_via(no, route);
        }
    }
    // Must-fail control (`punch-switch-before-reopen`): the QUIC path is
    // made current, closing the relayed one, before the app reopened.
    if cfg!(mousse_control = "punch-switch-before-reopen") {
        let mut core = super::lock(&shared.core);
        let current = core.conns.get_mut(&no).map(|entry| {
            entry.reopen = false;
            entry.conn.clone()
        });
        drop(core);
        if let Some(conn) = current {
            let _ = shared.caller.reopened(&conn);
        }
    }
    Tried::Moved
}

/// The relay route of the relayed path `relay`, while it is up.
fn relayed_route(
    shared: &Shared,
    relay: u64,
) -> Option<mousse_net_core::relay_endpoint::RelayRoute> {
    super::lock(&shared.core)
        .conns
        .get(&relay)
        .and_then(|e| e.via.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> HelperLimits {
        crate::limits::Limits::default().helper
    }

    /// No attempt before the relayed session is live. Fails under
    /// `punch-races-dial`.
    fn home() -> Vec<Iface> {
        let i = |a: [u8; 4], prefix, up| Iface {
            ip: Ipv4Addr::from(a),
            prefix,
            up,
        };
        vec![
            i([127, 0, 0, 1], 8, true),
            i([192, 168, 1, 5], 24, true),
            i([10, 0, 0, 2], 8, false),
            i([100, 100, 1, 1], 10, true),
            i([169, 254, 3, 4], 16, true),
            i([8, 8, 8, 8], 24, true),
            i([172, 16, 0, 9], 12, true),
        ]
    }

    fn quic_limits(lan: &str) -> HelperLimits {
        let vars = [("MOUSSE_NET_QUIC", "1"), ("MOUSSE_NET_QUIC_LAN", lan)];
        crate::limits::Limits::from_vars(|k| {
            vars.iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| std::ffi::OsString::from(v))
        })
        .expect("limits")
        .helper
    }

    /// A helper whose TCP listener is loopback only (the default, no
    /// `routes.json`) still offers its LAN addresses for direct QUIC:
    /// nothing about the TCP listener reaches the punch view.
    #[test]
    fn a_loopback_only_tcp_listener_still_offers_lan_udp_candidates() {
        let view = punch_view(&quic_limits("1"), false, home);
        let (candidates, scope) = view(40_000);
        assert!(scope.lan_way, "the LAN way is off for QUIC");
        assert!(
            candidates.contains(&Candidate::new(SocketAddr::from((
                [192, 168, 1, 5],
                40_000
            )))),
            "no LAN candidate: {candidates:?}"
        );
    }

    /// Only interfaces that are up with a private address, not link-local,
    /// loopback, tailnet or public, become candidates and the on-link
    /// scope.
    #[test]
    fn only_up_private_interfaces_are_lan_candidates() {
        let (candidates, scope) = lan_view(40_000, &home(), false, true);
        let want = [[192, 168, 1, 5], [172, 16, 0, 9]];
        assert_eq!(
            candidates,
            want.map(|a| Candidate::new(SocketAddr::from((a, 40_000))))
        );
        let addrs: Vec<IpAddr> = scope.interfaces.iter().map(|i| i.addr).collect();
        assert_eq!(addrs, want.map(|a| IpAddr::V4(Ipv4Addr::from(a))));
    }

    /// `MOUSSE_NET_QUIC_LAN=0` turns the local network off for punching:
    /// no LAN candidate is offered and the peer's are not pinged.
    #[test]
    fn the_quic_lan_switch_turns_the_local_network_off() {
        let view = punch_view(&quic_limits("0"), false, home);
        let (candidates, scope) = view(40_000);
        assert!(candidates.is_empty(), "{candidates:?}");
        assert!(!scope.lan_way);
        assert!(scope.interfaces.is_empty());
    }

    /// Where loopback stands in for the LAN (every debug build), the real
    /// LAN interfaces are still offered after it, so debug builds on two
    /// real machines punch over the LAN.
    #[test]
    fn loopback_stand_in_comes_first_beside_the_real_lan() {
        let view = punch_view(&quic_limits("1"), true, home);
        let (candidates, scope) = view(40_000);
        let want = [[127, 0, 0, 1], [192, 168, 1, 5], [172, 16, 0, 9]];
        assert_eq!(
            candidates,
            want.map(|a| Candidate::new(SocketAddr::from((a, 40_000))))
        );
        let addrs: Vec<IpAddr> = scope.interfaces.iter().map(|i| i.addr).collect();
        assert_eq!(
            addrs,
            [[192, 168, 1, 5], [172, 16, 0, 9]].map(|a| IpAddr::V4(Ipv4Addr::from(a)))
        );
        assert!(scope.lan_way && scope.loopback);
    }

    /// `MOUSSE_NET_QUIC_LAN=0` holds in debug builds too: no loopback
    /// stand-in either.
    #[test]
    fn the_quic_lan_switch_holds_with_the_loopback_stand_in() {
        let view = punch_view(&quic_limits("0"), true, home);
        let (candidates, scope) = view(40_000);
        assert!(candidates.is_empty(), "{candidates:?}");
        assert!(!scope.lan_way);
        assert!(!scope.loopback);
    }

    #[test]
    fn attempts_back_off_and_stop_per_network() {
        let l = limits();
        let now = Instant::now();
        let mut s = Schedule::new(&l);
        s.live();
        let first = ms(l.punch_retry_first_ms());
        s.failed(now);
        let due = s.due(now).unwrap();
        assert!(due >= now + first * 4 / 5 && due <= now + first * 6 / 5);
        s.failed(now);
        let due = s.due(now).unwrap();
        assert!(due >= now + first * 2 * 4 / 5 && due <= now + first * 2 * 6 / 5);
        for _ in 2..l.punch_attempts_per_network() {
            s.failed(now);
        }
        assert_eq!(s.due(now), None, "more than the network's attempts");
        s.rearm();
        assert_eq!(s.due(now), Some(now));
    }

    #[test]
    fn waits_stop_doubling_at_the_longest() {
        let l = limits();
        let now = Instant::now();
        let mut s = Schedule::new(&l);
        s.live();
        for _ in 0..20 {
            s.failed(now);
            s.rearm_tries_only();
        }
        let due = s.due(now).unwrap();
        let longest = ms(l.punch_retry_max_ms());
        assert!(due <= now + longest * 6 / 5);
        assert!(due >= now + longest * 4 / 5);
    }

    /// A QUIC path that flaps holds attempts off, apart from the LAN.
    /// Fails under `punch-no-flap-holdoff`.
    #[test]
    fn a_flapping_quic_path_is_held_off() {
        let l = limits();
        let quic = Quic {
            puncher: None,
            flaps: PathFlaps::default(),
            network: watch::channel(0).0,
            running: Mutex::default(),
        };
        let pin =
            mousse_net_core::identity::SoftwareKey::generate(&mut mousse_net_io::rng::os_rng())
                .public_key();
        quic.down(pin, Duration::from_millis(10), false, &l);
        let now = Instant::now();
        let held = quic.held_off(&pin, now).expect("no hold-off after a flap");
        assert!(held >= now + ms(l.lan_flap_cooldown_ms()) - Duration::from_secs(1));
        assert_eq!(quic.flaps.held_off(&pin, PathKind::Lan, now), None);
        // A stable path forgets it.
        quic.down(pin, ms(l.lan_stable_ms()), false, &l);
        assert_eq!(quic.held_off(&pin, now), None);
    }

    /// A busy answer's wait is capped (a huge `retry_after` from the wire
    /// cannot overflow) and counts against the network's attempts.
    #[test]
    fn busy_answers_are_capped_and_counted() {
        let l = limits();
        let now = Instant::now();
        let mut s = Schedule::new(&l);
        s.live();
        s.busy(now, u64::MAX);
        let due = s.due(now).unwrap();
        assert!(due <= now + BUSY_WAIT_MAX && due > now);
        s.busy(now, 0);
        assert_eq!(s.due(now), Some(now + Duration::from_secs(1)));
        for _ in 2..l.punch_attempts_per_network() {
            s.busy(now, 1);
        }
        assert_eq!(s.due(now), None, "busy answers were not counted");
    }

    #[test]
    fn only_owner_grants_punch() {
        assert!(punches_for("owner"));
        assert!(punches_for("Role(\"owner\")"));
        assert!(!punches_for("member"));
        assert!(!punches_for("viewer"));
    }

    #[test]
    fn the_switch_is_off_by_default() {
        if !cfg!(mousse_control = "punch-ignores-kill-switch") {
            assert!(!switched_on(&limits()));
        }
    }

    impl Schedule {
        fn rearm_tries_only(&mut self) {
            self.tries = 0;
        }
    }
}
