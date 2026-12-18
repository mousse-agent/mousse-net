//! Direct QUIC (Phase 7 §5.3, §5.4): a host reached through a relay is
//! punched to, and a QUIC path that comes up takes over.
//!
//! - **Kill switch.** `MOUSSE_NET_QUIC` (default 1; 0 is the emergency
//!   kill switch, not a user setting). Off: no [`Puncher`],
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

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use mousse_net_core::identity::IdentityPublicKey;
use mousse_net_core::punch::{
    classify, AddrClass, Candidate, LanInterface, LanScope, PunchFailure, PUNCH_MIN_MINOR,
};
use mousse_net_core::ErrorCode;
use mousse_net_io::punch::{Leg, Ports, PunchError, PunchReport, Puncher, ViewFn};
use mousse_net_io::quic::{CloseSummary, Socket, SocketConfig};
use mousse_net_io::store::short_id;
use mousse_net_io::upgrade::{
    jitter, round_trip, FlapLimits, PathFlaps, PathKind, PunchBudgets, PunchLimits,
};
use mousse_net_io::watch::NetChange;
use mousse_net_io::{Connection, NetError, RouteClass};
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

/// Hands a worker the newest relayed path: `(conn, peer generation)`.
type Handoff = watch::Sender<(u64, u64)>;

/// The helper's direct QUIC state.
pub struct Quic {
    puncher: Option<Arc<Puncher>>,
    flaps: PathFlaps,
    /// The network generation: a change or a wake bumps it.
    network: watch::Sender<u64>,
    /// Each host's punch budget, kept across relay reconnects.
    budgets: PunchBudgets,
    /// Each host's punch worker: the newest relayed path `(conn, peer
    /// generation)` goes to it, tagged with the worker's id.
    workers: Mutex<HashMap<IdentityPublicKey, (u64, Handoff)>>,
    next_worker: std::sync::atomic::AtomicU64,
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
            let (socket, inbound) = Socket::new(socket_config(test_loopback()));
            let puncher = Puncher::start(
                socket,
                inbound.punch,
                Arc::new(mousse_net_io::SystemClock::new()),
                punch_view(limits, loopback && cfg!(debug_assertions), interfaces),
            );
            puncher.attach_observe(inbound.observe);
            puncher.set_report_sink(Some(Arc::new(|r: PunchReport| {
                applog::line(report_line(&r));
            })));
            puncher
                .socket()
                .set_close_sink(Some(Arc::new(|s: &CloseSummary| {
                    applog::line(s.to_string());
                })));
            for (family, ipv6) in [("IPv4", false), ("IPv6", true)] {
                match puncher.socket().buffer_sizes(ipv6) {
                    Ok((receive, send)) => applog::line(format!(
                        "direct QUIC {family} UDP buffers: receive={receive} send={send} bytes"
                    )),
                    Err(error) => applog::line(format!(
                        "direct QUIC {family} UDP buffers unavailable: {error}"
                    )),
                }
            }
            #[cfg(debug_assertions)]
            test_cut_file(puncher.socket().clone());
            puncher
        });
        match &puncher {
            None => applog::line("direct QUIC off: MOUSSE_NET_QUIC=0 (kill switch), no UDP socket"),
            Some(_) => applog::line(format!(
                "direct QUIC on; local network {}; {}",
                if limits.quic_lan() == 1 { "on" } else { "off" },
                view_summary(&interfaces()),
            )),
        }
        Self {
            puncher,
            flaps: PathFlaps::default(),
            network: watch::channel(0).0,
            budgets: PunchBudgets::default(),
            workers: Mutex::default(),
            next_worker: Default::default(),
        }
    }

    /// The puncher, while the switch is on.
    pub fn puncher(&self) -> Option<&Arc<Puncher>> {
        self.puncher.as_ref()
    }

    /// A network change or a wake (§5.4): new socket, attempts cancelled,
    /// and every host's attempts start over.
    pub async fn on_change(&self, change: NetChange) {
        // The generation moves first: a path that ends from here on ended
        // with the old network, not as a flap.
        self.network.send_modify(|g| *g += 1);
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
            // Logged once the old attempts are cancelled and the socket is
            // new, so a slow log never holds that back.
            applog::line(format!(
                "direct QUIC after the change: {}",
                view_summary(&interfaces())
            ));
        }
    }

    /// The network generation: a change or a wake bumps it.
    pub fn network_gen(&self) -> u64 {
        *self.network.borrow()
    }

    /// A QUIC path to `pin` ended after `lasted`.
    pub fn down(
        &self,
        pin: IdentityPublicKey,
        lasted: Duration,
        replaced: bool,
        net_gen: u64,
        why: &str,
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
        // Published before a local network change or wake: the change
        // ended it, not the path, so no hold-off on the new network.
        // Control (tests only): it counts as a flap.
        if net_gen != self.network_gen() && !cfg!(mousse_control = "punch-flap-on-net-change") {
            applog::line(format!(
                "QUIC path to {} ended after {lasted:?} ({why}): the network changed, no hold-off",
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
        match self
            .flaps
            .down(pin, PathKind::Quic, lasted, limits, Instant::now)
        {
            Some(hold) => applog::line(format!(
                "QUIC path to {} ended after {lasted:?} ({why}): no punch for {hold:?}",
                short_id(&pin),
            )),
            None => applog::line(format!(
                "QUIC path to {} ended after {lasted:?} ({why}): no hold-off",
                short_id(&pin),
            )),
        }
    }

    fn held_off(&self, pin: &IdentityPublicKey, now: Instant) -> Option<Instant> {
        self.flaps.held_off(pin, PathKind::Quic, now)
    }
}

/// One log line for a punch attempt's report: which side, the peer by its
/// number in this run only (no identity, address or token), how it ended
/// and what it saw (counts and reasons only).
fn report_line(r: &PunchReport) -> String {
    let side = match r.leg {
        Leg::Caller => "to",
        Leg::Host => "from",
    };
    format!(
        "direct QUIC attempt {side} peer {}: {}; {r}",
        r.peer_label, r.outcome
    )
}

/// Where the QUIC socket binds: every interface, or with the debug test
/// hook `MOUSSE_HELPER_TEST_LOOPBACK=1` loopback only (as the TCP
/// listener), so nothing a test starts listens beyond this computer.
fn socket_config(loopback_only: bool) -> SocketConfig {
    if loopback_only {
        SocketConfig {
            v4: (Ipv4Addr::LOCALHOST, 0).into(),
            v6: (std::net::Ipv6Addr::LOCALHOST, 0).into(),
        }
    } else {
        SocketConfig::default()
    }
}

/// The debug test hook `MOUSSE_HELPER_TEST_LOOPBACK=1`; never in release
/// builds.
fn test_loopback() -> bool {
    cfg!(debug_assertions) && std::env::var("MOUSSE_HELPER_TEST_LOOPBACK").as_deref() == Ok("1")
}

/// Tests (debug builds only): while the file `MOUSSE_HELPER_TEST_UDP_CUT_FILE`
/// names exists, every UDP send of the QUIC socket is dropped, as through
/// a black hole.
#[cfg(debug_assertions)]
fn test_cut_file(socket: Arc<Socket>) {
    let Some(path) = std::env::var_os("MOUSSE_HELPER_TEST_UDP_CUT_FILE") else {
        return;
    };
    let path = std::path::PathBuf::from(path);
    tokio::spawn(async move {
        let mut cut = false;
        loop {
            let now = path.exists();
            if now != cut {
                cut = now;
                socket.test_cut(cut);
                applog::line(format!("test: UDP cut {}", if cut { "on" } else { "off" }));
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });
}

/// One local interface address, as the punch view reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Iface {
    ip: IpAddr,
    prefix: u8,
    up: bool,
    /// An IPv6 temporary (privacy) address, where the OS says so.
    temporary: bool,
}

/// This computer's interface addresses. IPv6 addresses the OS marks
/// deprecated, tentative or failed are left out (Linux). Debug builds read
/// the file named by `MOUSSE_HELPER_INTERFACES_FILE` instead, if set
/// (lines `name address up|down`, as the network watcher lists them;
/// prefix /24, or /64 for IPv6), so single-machine tests can hide the
/// real interfaces.
fn interfaces() -> Vec<Iface> {
    #[cfg(debug_assertions)]
    if let Some(path) = std::env::var_os("MOUSSE_HELPER_INTERFACES_FILE") {
        return std::fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .filter_map(|l| {
                let mut w = l.split_whitespace();
                let ip: IpAddr = w.nth(1)?.parse().ok()?;
                Some(Iface {
                    ip,
                    prefix: if ip.is_ipv6() { 64 } else { 24 },
                    up: w.next() != Some("down"),
                    temporary: false,
                })
            })
            .collect();
    }
    let flags = v6_flags();
    if_addrs::get_if_addrs()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|i| match &i.addr {
            if_addrs::IfAddr::V4(v4) => Some(Iface {
                ip: IpAddr::V4(v4.ip),
                prefix: v4.prefixlen,
                up: i.is_oper_up(),
                temporary: false,
            }),
            if_addrs::IfAddr::V6(v6) => {
                let f = flags.get(&v6.ip).copied().unwrap_or(0);
                // IFA_F_DADFAILED | IFA_F_DEPRECATED | IFA_F_TENTATIVE
                if f & (0x08 | 0x20 | 0x40) != 0 {
                    return None;
                }
                Some(Iface {
                    ip: IpAddr::V6(v6.ip),
                    prefix: v6.prefixlen,
                    up: i.is_oper_up(),
                    // IFA_F_TEMPORARY
                    temporary: f & 0x01 != 0,
                })
            }
        })
        .collect()
}

/// The kernel's flags of each IPv6 address (Linux `/proc/net/if_inet6`);
/// empty elsewhere, where no address is known to be temporary.
fn v6_flags() -> std::collections::HashMap<std::net::Ipv6Addr, u32> {
    let mut map = std::collections::HashMap::new();
    #[cfg(target_os = "linux")]
    for line in std::fs::read_to_string("/proc/net/if_inet6")
        .unwrap_or_default()
        .lines()
    {
        let w: Vec<&str> = line.split_whitespace().collect();
        let (Some(hex), Some(flags)) = (w.first(), w.get(4)) else {
            continue;
        };
        let (Ok(bits), Ok(flags)) = (
            u128::from_str_radix(hex, 16),
            u32::from_str_radix(flags, 16),
        ) else {
            continue;
        };
        map.insert(std::net::Ipv6Addr::from(bits), flags);
    }
    map
}

/// What this computer could offer for direct QUIC now, without addresses:
/// how many interfaces have an up, private, non-link-local IPv4 address
/// (LAN candidates) and a global IPv6 address, and how many are up at all.
fn view_summary(interfaces: &[Iface]) -> String {
    let lan = interfaces
        .iter()
        .filter(|i| match i.ip {
            IpAddr::V4(v4) => i.up && !v4.is_link_local() && classify(i.ip) == AddrClass::Lan,
            IpAddr::V6(_) => false,
        })
        .count();
    let v6 = interfaces
        .iter()
        .filter(|i| i.up && global_v6(i.ip))
        .count();
    let up = interfaces.iter().filter(|i| i.up).count();
    format!("{lan} LAN IPv4, {v6} global IPv6 of {up} up address(es)")
}

/// At most this many IPv6 candidates, after the IPv4 ones (design §3).
const MAX_V6_CANDIDATES: usize = 2;

/// Whether `ip` may be offered as an IPv6 candidate: global unicast
/// (`2000::/3`) that the §3 rules class as public. Link-local, ULA,
/// loopback, multicast, tailnet and documentation addresses never are.
fn global_v6(ip: IpAddr) -> bool {
    let IpAddr::V6(v6) = ip else { return false };
    // Must-fail control (`punch-any-ipv6`): every IPv6 address is offered.
    if cfg!(mousse_control = "punch-any-ipv6") {
        return true;
    }
    v6.segments()[0] & 0xe000 == 0x2000 && classify(ip) == AddrClass::Public
}

/// The punch view on `ports` from `interfaces` (design §3). The UDP
/// sockets are bound on all interfaces, so local-network punching depends
/// only on `lan_on` (`MOUSSE_NET_QUIC_LAN`), never on the TCP listen
/// address or the TCP `lan` route. Only IPv4 interfaces that are up with a
/// private (`lan` class) address, not link-local, become LAN candidates
/// and the on-link scope. Where loopback stands in for the LAN (debug
/// builds), it comes first, beside the real interfaces; with the local
/// network off there is neither. After them, with an IPv6 socket, come at
/// most [`MAX_V6_CANDIDATES`] global IPv6 addresses, temporary ones first.
fn lan_view(
    ports: Ports,
    interfaces: &[Iface],
    loopback: bool,
    lan_on: bool,
) -> (Vec<Candidate>, LanScope) {
    let mut candidates = Vec::new();
    let mut scope = Vec::new();
    if let (true, Some(port)) = (lan_on, ports.v4) {
        if loopback {
            candidates.push(Candidate::new(SocketAddr::from((
                Ipv4Addr::LOCALHOST,
                port,
            ))));
        }
        for i in interfaces {
            let IpAddr::V4(v4) = i.ip else { continue };
            if !i.up || v4.is_link_local() || classify(i.ip) != AddrClass::Lan {
                continue;
            }
            scope.push(LanInterface {
                addr: i.ip,
                prefix: i.prefix,
            });
            candidates.push(Candidate::new(SocketAddr::new(i.ip, port)));
        }
    }
    if let Some(port) = ports.v6 {
        let mut v6: Vec<&Iface> = interfaces
            .iter()
            .filter(|i| i.up && global_v6(i.ip))
            .collect();
        // Temporary (privacy) addresses first; stable order otherwise.
        v6.sort_by_key(|i| !i.temporary);
        let mut seen = Vec::new();
        for i in v6 {
            if seen.len() == MAX_V6_CANDIDATES {
                break;
            }
            if !seen.contains(&i.ip) {
                seen.push(i.ip);
                candidates.push(Candidate::new(SocketAddr::new(i.ip, port)));
            }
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
/// IPv4 port, loopback first where it stands in for the LAN, then its
/// global IPv6 addresses on the IPv6 port. Only the QUIC settings decide
/// it; the TCP listener plays no part.
fn punch_view(limits: &HelperLimits, loopback: bool, ifaces: fn() -> Vec<Iface>) -> ViewFn {
    let lan_on = limits.quic_lan() == 1;
    Arc::new(move |ports: Ports| {
        let ifaces = if lan_on || ports.v6.is_some() {
            ifaces()
        } else {
            Vec::new()
        };
        lan_view(ports, &ifaces, loopback, lan_on)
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

/// Whether this device punches to a host where its grant has `role` (as
/// stored). Only the owner's own devices do (there is no per-peer
/// setting): addresses go to no one else.
pub(super) fn punches_for(role: &str) -> bool {
    super::pairing::role_text(role) == "owner"
}

/// The punch schedule's limits.
fn punch_limits(limits: &HelperLimits) -> PunchLimits {
    PunchLimits {
        first: ms(limits.punch_retry_first_ms()),
        longest: ms(limits.punch_retry_max_ms()),
        per_network: limits.punch_attempts_per_network(),
    }
}

/// Whether an attempt may go on a relayed session: only once it is live.
/// Must-fail control (`punch-races-dial`): an attempt may go before the
/// relayed session is live.
fn may_attempt(live: bool) -> bool {
    live || cfg!(mousse_control = "punch-races-dial")
}

/// How one attempt ended.
#[derive(Debug)]
pub(super) enum Tried {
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
        .any(|e| !e.inbound && e.identity == *pin && e.via.is_none() && !e.conn.is_closing());
    if direct {
        return None;
    }
    core.conns.get(&relay).map(|e| e.conn.clone())
}

/// What a host's punch worker needs from the helper; tests stand in for it.
pub(super) trait Env: Clone + Send + Sync + 'static {
    /// A relayed path.
    type Relay: Send + Sync + 'static;
    /// The direct QUIC state.
    fn quic(&self) -> &Quic;
    /// The punch schedule's limits.
    fn limits(&self) -> PunchLimits;
    /// The relayed path `relay` to `pin`, while it carries the host at peer
    /// generation `gen` and punching may go (not paused).
    fn relayed(&self, pin: &IdentityPublicKey, relay: u64, gen: u64) -> Option<Self::Relay>;
    /// Whether the relayed session came live (the host's `HELLO`).
    fn live(&self, relay: &Self::Relay) -> impl Future<Output = bool> + Send;
    /// Ends when the relayed path closes.
    fn closed(&self, relay: &Self::Relay) -> impl Future<Output = ()> + Send;
    /// One attempt over `conn`, the relayed path `relay`.
    fn attempt(
        &self,
        pin: IdentityPublicKey,
        relay: u64,
        gen: u64,
        conn: &Self::Relay,
    ) -> impl Future<Output = Tried> + Send;
}

impl Env for Arc<Shared> {
    type Relay = Arc<Connection>;

    fn quic(&self) -> &Quic {
        &self.quic
    }

    fn limits(&self) -> PunchLimits {
        punch_limits(&self.limits)
    }

    fn relayed(&self, pin: &IdentityPublicKey, relay: u64, gen: u64) -> Option<Arc<Connection>> {
        if self.peer_gen(pin) != gen || self.removal.is_paused() {
            return None;
        }
        relayed(self, pin, relay)
    }

    async fn live(&self, relay: &Arc<Connection>) -> bool {
        relay.hello_minor().await.is_some()
    }

    async fn closed(&self, relay: &Arc<Connection>) {
        relay.closed().await;
    }

    async fn attempt(
        &self,
        pin: IdentityPublicKey,
        relay: u64,
        gen: u64,
        conn: &Arc<Connection>,
    ) -> Tried {
        let Some(puncher) = self.quic.puncher().cloned() else {
            return Tried::Stop;
        };
        attempt(self, &puncher, pin, relay, conn, gen).await
    }
}

/// Punch to `pin` while the relayed path `relay` carries it (published at
/// peer generation `gen`). One worker runs per host: a newer relayed path
/// is handed to the running one, which moves to it.
pub fn upgrade(shared: &Arc<Shared>, pin: IdentityPublicKey, relay: u64, gen: u64) {
    if shared.quic.puncher().is_some() {
        on_relayed(shared, pin, relay, gen);
    }
}

/// Hand the relayed path `(relay, gen)` to `pin`'s worker, starting one if
/// none runs.
pub(super) fn on_relayed<E: Env>(env: &E, pin: IdentityPublicKey, relay: u64, gen: u64) {
    let quic = env.quic();
    let mut workers = lock(&quic.workers);
    if let Some((_, tx)) = workers.get(&pin) {
        tx.send_replace((relay, gen));
        return;
    }
    let id = quic
        .next_worker
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let (tx, rx) = watch::channel((relay, gen));
    workers.insert(pin, (id, tx));
    drop(workers);
    tokio::spawn(work(env.clone(), pin, id, rx));
}

/// The worker `id` for `pin` ends, unless a newer relayed path was handed
/// to it meanwhile: checked under the registry lock, so a handoff is never
/// lost between the check and the exit.
fn may_end(
    quic: &Quic,
    pin: &IdentityPublicKey,
    id: u64,
    rx: &watch::Receiver<(u64, u64)>,
) -> bool {
    let mut workers = lock(&quic.workers);
    if rx.has_changed().unwrap_or(false) {
        return false;
    }
    if workers.get(pin).is_some_and(|(i, _)| *i == id) {
        workers.remove(pin);
    }
    true
}

/// One host's punch worker, on the [`PunchSchedule`] kept in
/// [`Quic::budgets`].
///
/// [`PunchSchedule`]: mousse_net_io::upgrade::PunchSchedule
async fn work<E: Env>(
    env: E,
    pin: IdentityPublicKey,
    id: u64,
    mut rx: watch::Receiver<(u64, u64)>,
) {
    // Whatever way the worker ends (even a panic), its entry goes.
    struct Done<'a>(&'a Quic, IdentityPublicKey, u64);
    impl Drop for Done<'_> {
        fn drop(&mut self) {
            let mut workers = lock(&self.0.workers);
            if workers.get(&self.1).is_some_and(|(i, _)| *i == self.2) {
                workers.remove(&self.1);
            }
        }
    }
    let quic = env.quic();
    let _done = Done(quic, pin, id);
    let limits = env.limits();
    let mut network = quic.network.subscribe();
    'relay: loop {
        let (relay, gen) = *rx.borrow_and_update();
        // Waits on this relayed path until it ends, then may hand over.
        'path: {
            let Some(conn) = env.relayed(&pin, relay, gen) else {
                break 'path;
            };
            // Under `punch-races-dial` nothing waits for the `HELLO`.
            let live = if may_attempt(false) {
                false
            } else {
                tokio::select! {
                    live = env.live(&conn) => live,
                    () = env.closed(&conn) => break 'path,
                    _ = rx.changed() => continue 'relay,
                }
            };
            loop {
                // The relayed leg may have gone, or a direct path come up,
                // while we waited.
                if env.relayed(&pin, relay, gen).is_none() {
                    break 'path;
                }
                let now = Instant::now();
                let net = *network.borrow_and_update();
                let due = if may_attempt(live) {
                    quic.budgets
                        .with(pin, net, limits, |s| s.due(now))
                        .flatten()
                } else {
                    None
                };
                let at = match (due, quic.held_off(&pin, now)) {
                    (Some(due), Some(held)) => Some(due.max(held)),
                    (due, _) => due,
                };
                if at.is_none_or(|at| at > now) {
                    let sleep = async {
                        match at {
                            Some(at) => tokio::time::sleep_until(at).await,
                            None => std::future::pending().await,
                        }
                    };
                    tokio::select! {
                        // A newer network: its budget starts over.
                        _ = network.changed() => {}
                        () = sleep => {}
                        () = env.closed(&conn) => break 'path,
                        _ = rx.changed() => continue 'relay,
                    }
                    continue;
                }
                let tried = env.attempt(pin, relay, gen, &conn).await;
                let now = Instant::now();
                quic.budgets.with(pin, net, limits, |s| match tried {
                    Tried::Moved => s.moved(),
                    Tried::Failed => s.failed(now),
                    Tried::Later(wait) => s.later(now, jitter(wait)),
                    Tried::Busy(secs) => s.busy(now, secs),
                    Tried::Stop => {}
                });
                match tried {
                    Tried::Moved | Tried::Stop => break 'path,
                    // A newer relayed path came during the attempt.
                    _ if rx.has_changed().unwrap_or(false) => continue 'relay,
                    _ => {}
                }
            }
        }
        if may_end(quic, &pin, id, &rx) {
            return;
        }
    }
}

/// Why a punch found no QUIC path, as `path.direct` names it: `off` (off
/// here), `host_off`, `unsupported` (the host is too old), `no_answer`
/// (no UDP reply before the deadline: a firewall or NAT that drops it),
/// `quic_timeout` (the deadline passed without proof UDP went unanswered:
/// the host answered but the QUIC connection wasn't up in time, or no
/// ping could be sent at all), `no_path` (no address either side could try), `refused` (the host said
/// no), or a connection error's own code.
pub(super) fn punch_miss(e: &PunchError) -> paths::DirectMiss {
    let why: String = match e {
        PunchError::Disabled => "off".into(),
        PunchError::HostDisabled => "host_off".into(),
        PunchError::Unsupported => "unsupported".into(),
        PunchError::Busy(_) => "busy".into(),
        // The one positive case: pings were sent and none was answered.
        PunchError::Unanswered => "no_answer".into(),
        // Any other deadline says nothing about UDP.
        PunchError::TimedOut | PunchError::Failed(PunchFailure::Deadline) => "quic_timeout".into(),
        PunchError::Failed(PunchFailure::NoPath) => "no_path".into(),
        PunchError::Failed(PunchFailure::Refused(_)) => "refused".into(),
        PunchError::Failed(PunchFailure::WrongAttempt) => "error".into(),
        PunchError::Net(e) => crate::peer::reason_of(e),
    };
    paths::DirectMiss {
        kind: "quic",
        why,
        reason: e.to_string(),
        direct: None,
        relay: None,
        route: None,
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
    if self::relayed(shared, &pin, relay).is_none() {
        return Tried::Stop;
    }
    // If the explicit route became reachable since the relay connected,
    // publish it before spending the punch budget.
    match paths::preferred_tunnel(shared, &record, pin).await {
        Some(Ok((conn, used))) => {
            paths::switch_to(shared, pin, relay, (gen, None), conn, &used, &record);
            return Tried::Stop;
        }
        Some(Err(NetError::Closed(_) | NetError::Version { .. })) => return Tried::Stop,
        _ => {}
    }
    let net_gen = shared.net_gen();
    let (conn, reached) = match puncher.punch(&shared.caller, relayed, pin).await {
        Ok(won) => won,
        Err(e @ PunchError::Busy(secs)) => {
            // The host answered that it is busy: this try ended, the next
            // comes when it said.
            paths::direct_missed(shared, &pin, relay, net_gen, punch_miss(&e));
            return Tried::Busy(secs);
        }
        Err(e @ (PunchError::Disabled | PunchError::HostDisabled | PunchError::Unsupported)) => {
            applog::line(format!("no direct QUIC to {}: {e}", short_id(&pin)));
            paths::direct_missed(shared, &pin, relay, net_gen, punch_miss(&e));
            return Tried::Stop;
        }
        Err(e) => {
            applog::line(format!("no direct QUIC to {} yet: {e}", short_id(&pin)));
            paths::direct_missed(shared, &pin, relay, net_gen, punch_miss(&e));
            return Tried::Failed;
        }
    };
    let within = ms(crate::limits::get().net.io().wake_ping_ms());
    // Step 1 and HELLO are followed by three fresh round trips on the
    // candidate. Keep the relay current throughout that proof.
    if round_trip(&conn, within).await.is_none() || conn.is_closing() {
        paths::direct_missed(
            shared,
            &pin,
            relay,
            net_gen,
            paths::DirectMiss {
                kind: "quic",
                why: "no_answer".into(),
                reason: paths::kept_reason("direct QUIC", None),
                direct: None,
                relay: None,
                route: Some(json!({"kind": "quic", "class": "quic"})),
            },
        );
        conn.close(ErrorCode::NoError);
        return Tried::Failed;
    }
    if self::relayed(shared, &pin, relay).is_none() || shared.net_gen() != net_gen {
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

    fn home() -> Vec<Iface> {
        let i = |a: [u8; 4], prefix, up| Iface {
            ip: IpAddr::V4(Ipv4Addr::from(a)),
            prefix,
            up,
            temporary: false,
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

    /// An IPv4 socket on 40000, no IPv6 socket.
    const V4: Ports = Ports {
        v4: Some(40_000),
        v6: None,
    };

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
        let (candidates, scope) = view(V4);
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
        let (candidates, scope) = lan_view(V4, &home(), false, true);
        let want = [[192, 168, 1, 5], [172, 16, 0, 9]];
        assert_eq!(
            candidates,
            want.map(|a| Candidate::new(SocketAddr::from((a, 40_000))))
        );
        let addrs: Vec<IpAddr> = scope.interfaces.iter().map(|i| i.addr).collect();
        assert_eq!(addrs, want.map(|a| IpAddr::V4(Ipv4Addr::from(a))));
    }

    /// A computer like the Mac in the field: Wi-Fi on a private /24, a
    /// split VPN on a shared-space (100.64/10) /32 that routes a private
    /// subnet elsewhere, IPv6 link-local only, sockets for both families.
    /// In either interface order it offers its Wi-Fi address alone and
    /// takes only the Wi-Fi /24 as on-link: the VPN address is never a
    /// candidate and link-local IPv6 never is. A phone on the same /24 is
    /// pinged; one on another subnet, or on the subnet the VPN routes, is
    /// not (`off_link`), so no punch goes into the VPN and the VPN's routes
    /// stay as they are; that pairing stays on the relay unless observed
    /// public addresses work.
    #[test]
    fn a_split_vpn_and_link_local_only_ipv6_offer_the_wifi_address_alone() {
        use mousse_net_core::punch::{filter_candidates, CandidateDrop};
        let v4 = |a: [u8; 4], prefix| Iface {
            ip: IpAddr::V4(Ipv4Addr::from(a)),
            prefix,
            up: true,
            temporary: false,
        };
        let v6 = |text: &str| Iface {
            ip: text.parse().unwrap(),
            prefix: 64,
            up: true,
            temporary: false,
        };
        let vpn_first = vec![
            v4([100, 101, 2, 3], 32),
            v6("fe80::b4"),
            v4([192, 168, 77, 20], 24),
            v6("fe80::a8"),
            v6("fe80::c1"),
        ];
        let mut wifi_first = vpn_first.clone();
        wifi_first.reverse();
        for ifaces in [vpn_first, wifi_first] {
            let (candidates, scope) = lan_view(BOTH, &ifaces, false, true);
            assert_eq!(
                candidates,
                [Candidate::new(SocketAddr::from((
                    [192, 168, 77, 20],
                    40_000
                )))]
            );
            assert_eq!(
                scope.interfaces,
                [LanInterface {
                    addr: IpAddr::V4(Ipv4Addr::new(192, 168, 77, 20)),
                    prefix: 24
                }]
            );
            assert!(scope.lan_way);
            let phone = |a: [u8; 4]| [Candidate::new(SocketAddr::from((a, 50_000)))];
            // Same Wi-Fi: pinged.
            assert_eq!(
                filter_candidates(&phone([192, 168, 77, 31]), &scope)
                    .accepted
                    .len(),
                1
            );
            // Another subnet, or the one the VPN routes: never pinged.
            for other in [[192, 168, 1, 31], [10, 20, 0, 5]] {
                let f = filter_candidates(&phone(other), &scope);
                assert_eq!(f.dropped[0].1, CandidateDrop::OffLink, "{other:?}");
            }
            // A peer on the VPN's own range is not a candidate at all.
            let f = filter_candidates(&phone([100, 101, 2, 9]), &scope);
            assert_eq!(f.dropped[0].1.name(), "tailnet");
        }
    }

    /// `MOUSSE_NET_QUIC_LAN=0` turns the local network off for punching:
    /// no LAN candidate is offered and the peer's are not pinged.
    #[test]
    fn the_quic_lan_switch_turns_the_local_network_off() {
        let view = punch_view(&quic_limits("0"), false, home);
        let (candidates, scope) = view(V4);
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
        let (candidates, scope) = view(V4);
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
        let (candidates, scope) = view(V4);
        assert!(candidates.is_empty(), "{candidates:?}");
        assert!(!scope.lan_way);
        assert!(!scope.loopback);
    }

    fn v6(ip: &str, up: bool, temporary: bool) -> Iface {
        Iface {
            ip: ip.parse().unwrap(),
            prefix: 64,
            up,
            temporary,
        }
    }

    /// Both sockets bound: IPv4 on 40000, IPv6 on 40001.
    const BOTH: Ports = Ports {
        v4: Some(40_000),
        v6: Some(40_001),
    };

    /// Only up global unicast IPv6 addresses are offered, at most two,
    /// temporary ones first, all after the IPv4 candidates. Link-local,
    /// ULA, loopback, multicast, tailnet and documentation addresses never
    /// are. Fails under `punch-any-ipv6` or without the IPv6 candidates.
    #[test]
    fn only_global_ipv6_follows_the_ipv4_candidates() {
        let mut ifaces = home();
        ifaces.extend([
            v6("fe80::1", true, false),
            v6("fd12:3456::9", true, false),
            v6("::1", true, false),
            v6("ff02::1", true, false),
            v6("fd7a:115c:a1e0::1", true, false),
            v6("2001:db8::1", true, false),
            v6("2606:4700::99", false, true),
            v6("2606:4700::1", true, false),
            v6("2606:4700::2", true, true),
            v6("2606:4700::3", true, false),
        ]);
        let (candidates, _) = lan_view(BOTH, &ifaces, false, true);
        let got: Vec<SocketAddr> = candidates
            .iter()
            .map(|c| SocketAddr::new(c.ip, c.port))
            .collect();
        let want: Vec<SocketAddr> = [
            "192.168.1.5:40000",
            "172.16.0.9:40000",
            "[2606:4700::2]:40001",
            "[2606:4700::1]:40001",
        ]
        .map(|a| a.parse().unwrap())
        .to_vec();
        assert_eq!(got, want);
    }

    /// No IPv6 socket (its bind failed): no IPv6 candidate, and the IPv4
    /// ones are as before.
    #[test]
    fn no_ipv6_socket_offers_only_ipv4() {
        let mut ifaces = home();
        ifaces.push(v6("2606:4700::1", true, false));
        let (candidates, _) = lan_view(V4, &ifaces, false, true);
        assert!(candidates.iter().all(|c| c.ip.is_ipv4()), "{candidates:?}");
        assert_eq!(candidates.len(), 2);
    }

    /// Global IPv6 is not a local-network address: it is offered with
    /// `MOUSSE_NET_QUIC_LAN=0` too.
    #[test]
    fn global_ipv6_does_not_need_the_local_network() {
        let (candidates, scope) = lan_view(BOTH, &[v6("2606:4700::1", true, false)], false, false);
        assert!(!scope.lan_way);
        assert_eq!(
            candidates,
            vec![Candidate::new("[2606:4700::1]:40001".parse().unwrap())]
        );
    }

    /// No attempt before the relayed session is live. Fails under
    /// `punch-races-dial`.
    #[test]
    fn no_attempt_before_the_relayed_session_is_live() {
        assert!(!may_attempt(false), "an attempt raced the relayed dial");
        assert!(may_attempt(true));
    }

    #[test]
    fn punch_limits_follow_the_helper_limits() {
        let l = limits();
        let p = punch_limits(&l);
        assert_eq!(p.first, ms(l.punch_retry_first_ms()));
        assert_eq!(p.longest, ms(l.punch_retry_max_ms()));
        assert_eq!(p.per_network, l.punch_attempts_per_network());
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
            budgets: PunchBudgets::default(),
            workers: Mutex::default(),
            next_worker: Default::default(),
        };
        let pin =
            mousse_net_core::identity::SoftwareKey::generate(&mut mousse_net_io::rng::os_rng())
                .public_key();
        quic.down(pin, Duration::from_millis(10), false, 0, "unresponsive", &l);
        let now = Instant::now();
        let held = quic.held_off(&pin, now).expect("no hold-off after a flap");
        assert!(held >= now + ms(l.lan_flap_cooldown_ms()) - Duration::from_secs(1));
        assert_eq!(quic.flaps.held_off(&pin, PathKind::Lan, now), None);
        // A stable path forgets it.
        quic.down(pin, ms(l.lan_stable_ms()), false, 0, "unresponsive", &l);
        assert_eq!(quic.held_off(&pin, now), None);
    }

    /// A QUIC path that ends because of a local network change (or a
    /// wake) is not a flap: no hold-off on the new network. One that ends
    /// on the same network still is. Fails under
    /// `punch-flap-on-net-change`.
    #[tokio::test]
    async fn a_network_change_drop_records_no_flap() {
        let l = limits();
        let quic = Quic {
            puncher: None,
            flaps: PathFlaps::default(),
            network: watch::channel(0).0,
            budgets: PunchBudgets::default(),
            workers: Mutex::default(),
            next_worker: Default::default(),
        };
        let pin =
            mousse_net_core::identity::SoftwareKey::generate(&mut mousse_net_io::rng::os_rng())
                .public_key();
        let published = quic.network_gen();
        quic.on_change(NetChange::Interfaces).await;
        quic.down(
            pin,
            Duration::from_millis(10),
            false,
            published,
            "unresponsive",
            &l,
        );
        let now = Instant::now();
        assert_eq!(
            quic.held_off(&pin, now),
            None,
            "a network change counted as a flap"
        );
        // A path published on the new network that flaps is held off.
        quic.down(
            pin,
            Duration::from_millis(10),
            false,
            quic.network_gen(),
            "unresponsive",
            &l,
        );
        assert!(quic.held_off(&pin, now).is_some());
    }

    #[test]
    fn only_owner_grants_punch() {
        assert!(punches_for("owner"));
        assert!(punches_for("Role(\"owner\")"));
        assert!(!punches_for("member"));
        assert!(!punches_for("viewer"));
    }

    /// Under the test hook the QUIC socket binds loopback only; otherwise
    /// every interface.
    #[test]
    fn the_test_hook_binds_the_quic_socket_on_loopback() {
        let test = socket_config(true);
        assert!(test.v4.ip().is_loopback() && test.v6.ip().is_loopback());
        let prod = socket_config(false);
        assert!(prod.v4.ip().is_unspecified() && prod.v6.ip().is_unspecified());
    }

    /// On by default; 0 is the kill switch. Fails under
    /// `punch-ignores-kill-switch` (the 0 is ignored).
    #[test]
    fn the_switch_is_on_by_default_and_zero_turns_it_off() {
        assert!(switched_on(&limits()));
        let off = limits().with_overrides(&[("QUIC", 0)]).unwrap();
        assert!(!switched_on(&off));
    }

    /// Stands in for the helper: relayed paths that can be opened and
    /// closed, a `HELLO` that takes 2 s, and attempts that fail and are
    /// logged.
    #[derive(Clone)]
    struct Stub(Arc<StubState>);

    struct StubState {
        quic: Quic,
        limits: PunchLimits,
        paths: Mutex<HashMap<u64, watch::Sender<bool>>>,
        attempts: Mutex<Vec<(Instant, u64)>>,
        /// Calls to `relayed`: the worker looks once per wakeup.
        looks: std::sync::atomic::AtomicU64,
        /// The worker looked far more often than a schedule allows: it
        /// spun, and was stopped.
        spun: std::sync::atomic::AtomicBool,
    }

    const HELLO: Duration = Duration::from_secs(2);

    impl Stub {
        fn new(limits: PunchLimits) -> Self {
            Self(Arc::new(StubState {
                quic: Quic {
                    puncher: None,
                    flaps: PathFlaps::default(),
                    network: watch::channel(0).0,
                    budgets: PunchBudgets::default(),
                    workers: Mutex::default(),
                    next_worker: Default::default(),
                },
                limits,
                paths: Mutex::default(),
                attempts: Mutex::default(),
                looks: Default::default(),
                spun: Default::default(),
            }))
        }

        fn up(&self, relay: u64) {
            lock(&self.0.paths).insert(relay, watch::channel(true).0);
        }

        fn down(&self, relay: u64) {
            if let Some(tx) = lock(&self.0.paths).remove(&relay) {
                tx.send_replace(false);
            }
        }

        fn spun(&self) -> bool {
            self.0.spun.load(std::sync::atomic::Ordering::Relaxed)
        }

        fn attempts(&self) -> Vec<(Instant, u64)> {
            lock(&self.0.attempts).clone()
        }
    }

    impl Env for Stub {
        type Relay = watch::Receiver<bool>;

        fn quic(&self) -> &Quic {
            &self.0.quic
        }

        fn limits(&self) -> PunchLimits {
            self.0.limits
        }

        fn relayed(&self, _: &IdentityPublicKey, relay: u64, _: u64) -> Option<Self::Relay> {
            use std::sync::atomic::Ordering;
            // A worker that never waits would spin forever under the paused
            // clock: past the bound, end it (a panic here would be lost).
            if self.0.looks.fetch_add(1, Ordering::Relaxed) >= 100 {
                self.0.spun.store(true, Ordering::Relaxed);
                return None;
            }
            lock(&self.0.paths)
                .get(&relay)
                .map(watch::Sender::subscribe)
        }

        async fn live(&self, _: &Self::Relay) -> bool {
            tokio::time::sleep(HELLO).await;
            true
        }

        async fn closed(&self, relay: &Self::Relay) {
            let mut relay = relay.clone();
            let _ = relay.wait_for(|up| !*up).await;
        }

        async fn attempt(
            &self,
            _: IdentityPublicKey,
            relay: u64,
            _: u64,
            _: &Self::Relay,
        ) -> Tried {
            lock(&self.0.attempts).push((Instant::now(), relay));
            Tried::Failed
        }
    }

    fn pin() -> IdentityPublicKey {
        mousse_net_core::identity::SoftwareKey::generate(&mut mousse_net_io::rng::os_rng())
            .public_key()
    }

    const HOUR: Duration = Duration::from_secs(3600);

    /// The gaps between `attempts` are the doubling waits `expected`
    /// (seconds), each within a fifth either way.
    fn assert_gaps(attempts: &[(Instant, u64)], expected: &[u64]) {
        assert_eq!(attempts.len(), expected.len() + 1, "{attempts:?}");
        for (pair, secs) in attempts.windows(2).zip(expected) {
            let gap = pair[1].0 - pair[0].0;
            let want = Duration::from_secs(*secs);
            assert!(
                gap >= want * 4 / 5 && gap <= want * 6 / 5,
                "gap {gap:?}, expected {want:?} within a fifth"
            );
        }
    }

    /// With the default limits: the first attempt once the relayed session
    /// is live, then 30 s doubling, at most 5 per network, also across a
    /// relay reconnect; a network change starts over at once.
    #[tokio::test(start_paused = true)]
    async fn retries_back_off_and_stop_at_the_cap() {
        let l = limits();
        let stub = Stub::new(punch_limits(&l));
        let pin = pin();
        let start = Instant::now();
        stub.up(1);
        on_relayed(&stub, pin, 1, 0);
        tokio::time::sleep(HOUR).await;
        assert!(!stub.spun(), "the worker spun without waiting");
        let attempts = stub.attempts();
        assert_eq!(attempts[0].0, start + HELLO, "not at once once live");
        assert_gaps(&attempts, &[30, 60, 120, 240]);
        // The relay reconnects: a new worker, the same budget.
        stub.down(1);
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(lock(&stub.0.quic.workers).is_empty(), "the worker stayed");
        stub.up(2);
        on_relayed(&stub, pin, 2, 0);
        tokio::time::sleep(HOUR).await;
        assert!(!stub.spun(), "the worker spun without waiting");
        assert_eq!(stub.attempts().len(), 5, "a reconnect reset the budget");
        // A network change starts over at once.
        let changed = Instant::now();
        stub.0.quic.on_change(NetChange::Interfaces).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        let attempts = stub.attempts();
        assert_eq!(attempts.len(), 6);
        assert_eq!(attempts[5], (changed, 2));
    }

    /// Waits stop doubling at `PUNCH_RETRY_MAX_MS`.
    #[tokio::test(start_paused = true)]
    async fn retries_wait_at_most_the_longest() {
        let stub = Stub::new(PunchLimits {
            first: Duration::from_secs(120),
            longest: Duration::from_secs(300),
            per_network: 5,
        });
        stub.up(1);
        on_relayed(&stub, pin(), 1, 0);
        tokio::time::sleep(HOUR).await;
        assert!(!stub.spun(), "the worker spun without waiting");
        assert_gaps(&stub.attempts(), &[120, 240, 300, 300]);
    }

    /// A relay that reconnects at once, before the old worker noticed,
    /// hands over to the running worker, which keeps the backoff.
    #[tokio::test(start_paused = true)]
    async fn a_rapid_reconnect_moves_the_worker_to_the_new_relay() {
        let stub = Stub::new(punch_limits(&limits()));
        let pin = pin();
        stub.up(1);
        on_relayed(&stub, pin, 1, 0);
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert_eq!(stub.attempts().len(), 1);
        stub.down(1);
        stub.up(2);
        on_relayed(&stub, pin, 2, 0);
        tokio::time::sleep(HOUR).await;
        assert!(!stub.spun(), "the worker spun without waiting");
        let attempts = stub.attempts();
        assert_eq!(attempts.len(), 5, "{attempts:?}");
        assert!(attempts[1..].iter().all(|(_, relay)| *relay == 2));
        // The backoff carried on: the second attempt waited ~30 s, not 0.
        assert!(attempts[1].0 - attempts[0].0 >= Duration::from_secs(24));
    }
}

#[cfg(test)]
mod miss_tests {
    use super::*;

    /// No UDP reply and a QUIC connection that ran out of time are told
    /// apart; neither is the silence of a path that came up.
    #[test]
    fn a_deadline_after_a_reply_is_a_quic_timeout() {
        let silent = punch_miss(&PunchError::Unanswered);
        assert_eq!(silent.why, "no_answer");
        // A bare deadline carries no proof of a sent ping.
        let bare = punch_miss(&PunchError::Failed(PunchFailure::Deadline));
        assert_eq!(bare.why, "quic_timeout");
        let late = punch_miss(&PunchError::TimedOut);
        assert_eq!(late.why, "quic_timeout");
        assert_eq!(late.reason, "the direct QUIC connection timed out");
        assert_ne!(late.why, paths::kept_why(None));
        assert_ne!(silent.why, paths::kept_why(None));
    }
}
