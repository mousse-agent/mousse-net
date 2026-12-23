//! Direct QUIC (Phase 7 §5.3, §5.4): one way of the ranked list
//! ([`super::select`]), cost 2, punched through a live relayed session.
//!
//! - **Kill switch.** `MOUSSE_NET_QUIC` (default 1; 0 is the emergency
//!   kill switch, not a user setting). Off: no [`Puncher`], no UDP socket,
//!   `mousse-punch` streams are refused, no attempts. On: one [`Puncher`] for the helper; won host-side
//!   connections are served as any inbound connection.
//! - **Who.** A peer punches when direct QUIC is one of its ways: on the
//!   caller, an approved relay route or an added `quic://`, never one
//!   removed; on the host, a live grant whose `ways` include `quic` and no
//!   `quic://direct` removed for that peer. The grant's role plays no part,
//!   and neither does Plus. Each skip and refusal logs its reason.
//! - **When.** [`super::select::climb`] asks for one [`attempt`] while the
//!   host is on a dearer way and QUIC is due; a failure backs QUIC off
//!   there, as any way. A punch learns public addresses through the live
//!   relayed session, so it needs one: on any other path it fails, with
//!   that reason.
//! - **Switching.** As every candidate path: proven by its authenticated `HELLO`,
//!   `conn.up`, `path.reopen {from}`, the app reopens with
//!   `path.reopened`, and only then does the relayed path close with
//!   `PATH_REPLACED`. The QUIC path has no relay route, so bulk rides it.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Weak};
use std::time::Duration;

use mousse_net_core::identity::IdentityPublicKey;
use mousse_net_core::punch::{
    classify, AddrClass, Candidate, LanInterface, LanScope, PunchFailure, PUNCH_MIN_MINOR,
};
use mousse_net_core::route_select::Way;
use mousse_net_core::ErrorCode;
use mousse_net_io::conn::MuxStream;
use mousse_net_io::punch::{
    Denied, Leg, Ports, PunchError, PunchRefusal, PunchReport, Puncher, ViewFn, PUNCH_FEATURE,
};
use mousse_net_io::quic::{CloseSummary, Socket, SocketConfig};
use mousse_net_io::store::PeerRecord;
use mousse_net_io::store::{short_id, PeerStore};
use mousse_net_io::watch::NetChange;
use mousse_net_io::{Connection, RouteClass};
use serde_json::json;

use super::{paths, Shared};
use crate::applog;
use crate::limits::HelperLimits;

/// Whether direct QUIC is on. Must-fail control
/// (`punch-ignores-kill-switch`): it is on whatever the switch says.
pub fn switched_on(limits: &HelperLimits) -> bool {
    limits.quic() == 1 || cfg!(mousse_control = "punch-ignores-kill-switch")
}

/// The helper's direct QUIC state.
pub struct Quic {
    puncher: Option<Arc<Puncher>>,
    /// The inbound QUIC paths published, by peer. A peer's are marked
    /// closing under this lock in the step that denies it direct QUIC
    /// ([`Quic::deny`]), and a new path is admitted under it only while
    /// its peer is allowed ([`Quic::admit`]).
    inbound: std::sync::Mutex<Vec<(IdentityPublicKey, Weak<Connection>)>>,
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
            puncher.set_refusal_sink(Some(Arc::new(|r: &PunchRefusal| {
                applog::line(refusal_line(r));
            })));
            puncher
                .socket()
                .set_close_sink(Some(Arc::new(|s: &CloseSummary| {
                    applog::line(s.to_string());
                })));
            #[cfg(debug_assertions)]
            test_cut_file(puncher.socket().clone());
            puncher
        });
        match &puncher {
            None => applog::line("direct QUIC off: MOUSSE_NET_QUIC=0 (kill switch), no UDP socket"),
            Some(puncher) => {
                let buffers = |ipv6| match puncher.socket().buffer_sizes(ipv6) {
                    Ok((receive, send)) => format!("receive={receive} send={send} bytes"),
                    Err(error) => format!("unavailable ({error})"),
                };
                applog::line(format!(
                    "direct QUIC on; local network {}; {}; UDP buffers IPv4 {}, IPv6 {}",
                    if limits.quic_lan() == 1 { "on" } else { "off" },
                    view_summary(&interfaces()),
                    buffers(false),
                    buffers(true),
                ));
            }
        }
        Self {
            puncher,
            inbound: std::sync::Mutex::new(Vec::new()),
        }
    }

    /// The puncher, while the switch is on.
    pub fn puncher(&self) -> Option<&Arc<Puncher>> {
        self.puncher.as_ref()
    }

    /// Admit the new QUIC path `conn` with `peer` if the peer's policy
    /// allows direct QUIC now ([`Puncher::peer_policy`]); an inbound one is
    /// kept so that a later denial marks it closing.
    pub(super) fn admit(
        &self,
        peer: &IdentityPublicKey,
        conn: &Arc<Connection>,
        inbound: bool,
    ) -> Result<(), Denied> {
        let Some(puncher) = &self.puncher else {
            return Err(Denied::new("off", "direct QUIC is off here"));
        };
        let mut paths = self
            .inbound
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        puncher.peer_policy(peer)?;
        paths.retain(|(_, path)| path.upgrade().is_some_and(|c| !c.is_closing()));
        if inbound {
            paths.push((*peer, Arc::downgrade(conn)));
        }
        Ok(())
    }

    /// Deny direct QUIC to exactly the peers in `removed`, and in the same
    /// step mark the inbound QUIC paths of each newly denied peer closing:
    /// from then on they take no new stream and carry no data, and their
    /// teardown is the connection's own. Only those paths, the ones
    /// published before this step, are touched: a path published after a
    /// later re-enable is a new admission.
    fn deny(&self, removed: std::collections::HashSet<IdentityPublicKey>) {
        let Some(puncher) = &self.puncher else {
            return;
        };
        let mut paths = self
            .inbound
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let denied = puncher.set_blocked_peers(removed);
        paths.retain(|(peer, path)| {
            let Some(conn) = path.upgrade() else {
                return false;
            };
            if denied.contains(peer) {
                conn.close(ErrorCode::RouteNotAllowed);
                return false;
            }
            !conn.is_closing()
        });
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
            // Logged once the old attempts are cancelled and the socket is
            // new, so a slow log never holds that back.
            applog::line(format!(
                "direct QUIC after the change: {}",
                view_summary(&interfaces())
            ));
        }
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
    let map = std::collections::HashMap::new();
    #[cfg(target_os = "linux")]
    let mut map = map;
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

/// Make the puncher's policy ([`Puncher::peer_policy`]) follow the
/// approvals `list`: every peer with a `quic://direct` tombstone there is
/// denied direct QUIC, and no other. The approvals store calls this with
/// each list it saves, under the peers lock every change is made under, so
/// the policy follows the saves in their order and an older list never
/// replaces a newer one ([`follow_saved_approvals`]). A newly denied
/// peer's armed attempts end at once and its inbound QUIC paths are marked
/// closing before this returns ([`Quic::deny`]).
fn follow_approvals(shared: &Arc<Shared>, list: &[mousse_net_io::store::Approval]) {
    let removed = list
        .iter()
        .filter(|a| {
            a.destination == paths::QUIC_ROUTE
                && a.source == mousse_net_io::store::APPROVAL_SOURCE_REMOVED
        })
        .filter_map(|a| mousse_net_io::store::identity_from_hex(&a.identity).ok())
        .collect();
    shared.quic.deny(removed);
}

/// Make the approvals store the one source of the QUIC policy: it tells
/// [`follow_approvals`] each list it saves, and the list as it is now,
/// both under the peers lock. Nothing else loads approvals to apply them.
fn follow_saved_approvals(shared: &Arc<Shared>) {
    let dir = &shared.info.state_dir;
    let store = mousse_net_io::store::ApprovalStore::in_dir(dir);
    let weak = Arc::downgrade(shared);
    store.set_follower(Some(Arc::new(
        move |list: &[mousse_net_io::store::Approval]| {
            if let Some(shared) = weak.upgrade() {
                follow_approvals(&shared, list);
            }
        },
    )));
    let published = PeerStore::in_dir(dir)
        .lock()
        .and_then(|held| store.publish(&held));
    if let Err(e) = published {
        applog::line(format!("direct QUIC: reading the approvals failed: {e}"));
    }
}

/// Serve the host side: won connections are announced as any inbound one.
pub fn serve_host(shared: &Arc<Shared>) {
    let Some(puncher) = shared.quic.puncher() else {
        return;
    };
    follow_saved_approvals(shared);
    let weak: Weak<Shared> = Arc::downgrade(shared);
    puncher.serve_host(
        shared.host.clone(),
        Arc::new(move |conn: Connection| {
            let Some(shared) = weak.upgrade() else {
                conn.close(ErrorCode::Cancelled);
                return;
            };
            tokio::spawn(async move {
                // Test hook: a won path, before it is published.
                let held = crate::peer::crash_point("quic-inbound");
                let _done = crate::peer::HoldDone::new("quic-inbound", held);
                let app = super::App { shared };
                app.inbound_on(conn, json!({"kind": "quic"})).await;
            });
        }),
    );
}

/// Why direct QUIC is off on `conn` for its agreed minor, while it is on
/// here: the session is below the ready step's minor.
pub(super) fn minor_gate(shared: &Shared, conn: &Connection) -> Option<String> {
    shared.quic.puncher()?;
    conn.minor_gate_reason(PUNCH_FEATURE, PUNCH_MIN_MINOR)
}

/// One log line for a refused inbound `mousse-punch` stream.
fn refusal_line(r: &PunchRefusal) -> String {
    format!(
        "refused direct QUIC from {}: {} ({})",
        short_id(&r.peer),
        r.why,
        r.detail
    )
}

/// Serve the inbound `mousse-punch` stream on `conn`: the puncher answers
/// it, or with the switch off it is refused here. Either way a refusal is
/// logged with its reason.
pub fn serve_punch(shared: &Arc<Shared>, conn: Arc<Connection>, stream: MuxStream) {
    let Some(puncher) = shared.quic.puncher().cloned() else {
        applog::line(refusal_line(&PunchRefusal {
            peer: *conn.peer(),
            why: "off",
            detail: "MOUSSE_NET_QUIC=0 (kill switch)".into(),
        }));
        stream.writer.reset(ErrorCode::RefusedStream);
        return;
    };
    let shared = shared.clone();
    tokio::spawn(async move {
        puncher.serve_punch(&shared.host, &conn, stream).await;
    });
}

/// How one attempt ended.
#[derive(Debug)]
pub(super) enum Tried {
    /// The host is moving to the QUIC path, published as this number.
    Moved(u64),
    /// No path: QUIC backs off.
    Failed,
    /// Something else was changing the path: look again shortly.
    Later,
}

/// The relayed path `relay` to `pin`, while it is the one carrying the
/// host: no direct path to it is up. And whether it joined there with the
/// invitation ([`super::ConnEntry::joined`]).
fn relayed(
    shared: &Shared,
    pin: &IdentityPublicKey,
    relay: u64,
) -> Option<(Arc<Connection>, bool)> {
    let core = super::lock(&shared.core);
    let direct = core
        .conns
        .values()
        .any(|e| !e.inbound && e.identity == *pin && e.via.is_none() && !e.conn.is_closing());
    if direct {
        return None;
    }
    core.conns.get(&relay).map(|e| (e.conn.clone(), e.joined))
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
        PunchError::Unsupported => "peer_minor_too_old".into(),
        PunchError::Busy(_) => "busy".into(),
        // The one positive case: pings were sent and none was answered.
        PunchError::Unanswered => "no_answer".into(),
        // Any other deadline says nothing about UDP.
        PunchError::TimedOut | PunchError::Failed(PunchFailure::Deadline) => "quic_timeout".into(),
        PunchError::Failed(PunchFailure::NoPath) => "no_path".into(),
        PunchError::Failed(PunchFailure::Refused(_)) => "refused".into(),
        PunchError::Failed(PunchFailure::WrongAttempt) => "error".into(),
        PunchError::Net(e) => crate::peer::reason_of(e),
        PunchError::Denied(denied) => denied.why.into(),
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

/// The reason an added QUIC route shows when no relayed session carries the
/// host: a punch learns this computer's and the host's public addresses
/// through one.
pub const NEEDS_RELAY: &str =
    "Direct QUIC needs a relay route to find public addresses; add a relay route too";

/// One attempt from the path `from` to `pin` (on `on`). Publish only if
/// the peer and the route policy still match the climb's decision.
pub(super) async fn attempt(
    shared: &Arc<Shared>,
    pin: IdentityPublicKey,
    from: u64,
    (gen, routes): (u64, super::RouteFence),
    on: Way,
    record: &PeerRecord,
) -> Tried {
    let net_gen = shared.net_gen();
    let miss = |why: &str, reason: &str| paths::DirectMiss {
        kind: "quic",
        why: why.into(),
        reason: reason.into(),
        direct: None,
        relay: None,
        route: None,
    };
    // The one caller-side decision ([`super::select::quic_policy`]), taken
    // again at each step below.
    let policy = || {
        let has_relay = on == Way::Relay || !super::relay::candidates(shared, &pin).is_empty();
        super::select::quic_policy(shared, record, &pin, has_relay)
    };
    if let Err(denied) = policy() {
        applog::line(format!(
            "skipping direct QUIC to {}: {denied}",
            short_id(&pin)
        ));
        paths::direct_missed(
            shared,
            &pin,
            from,
            net_gen,
            miss(denied.why, &denied.detail),
        );
        return Tried::Failed;
    }
    let Some(puncher) = shared.quic.puncher().cloned() else {
        return Tried::Failed;
    };
    // One path change at a time: the keeper's dials, renewals and the
    // climb's own searches. Taken before a setup leg opens, which is no
    // path of its own.
    let Ok(_dial) = shared.keep.lock_for(pin).try_lock_owned() else {
        return Tried::Later;
    };
    let Some(_turn) = shared.caller.try_path_turn(&pin) else {
        return Tried::Later;
    };
    // On the relay, its own session carries the punch, unless it joined
    // with the invitation, as the first one after pairing does: a relay
    // tells such a circuit no public address. Then, and on a cheaper path
    // (a tunnel, say), a relay leg is opened only to set the punch up, and
    // closed once it ends: it is never published, so nothing else rides it.
    let own = if on == Way::Relay {
        match self::relayed(shared, &pin, from) {
            Some(own) => Some(own),
            None => return Tried::Later,
        }
    } else {
        None
    };
    let (relayed, _setup_leg) = if let Some((conn, false)) = own {
        (conn, None)
    } else if own.is_none() && super::relay::candidates(shared, &pin).is_empty() {
        applog::line(format!(
            "skipping direct QUIC to {}: needs_relay (no approved relay route)",
            short_id(&pin)
        ));
        paths::direct_missed(
            shared,
            &pin,
            from,
            net_gen,
            miss("needs_relay", NEEDS_RELAY),
        );
        return Tried::Failed;
    } else {
        // On a caller of its own, so the leg is never a candidate path of
        // the helper's caller (the QUIC path is).
        let mut side = mousse_net_io::Caller::new(
            shared.info.signer.clone(),
            shared.caller.clock(),
            crate::limits::get().net,
        );
        side.use_addr_policy(shared.caller.addr_policy().clone());
        match super::relay::setup_leg(shared, &side, &pin).await {
            Ok(conn) => {
                let conn = Arc::new(conn);
                (conn.clone(), Some(SetupLeg(conn)))
            }
            Err(e) => {
                applog::line(format!(
                    "no relay leg to set up direct QUIC to {}: {e}",
                    short_id(&pin)
                ));
                // The joined session still finds addresses on the same
                // network.
                match own {
                    Some((conn, _)) => (conn, None),
                    None => return Tried::Failed,
                }
            }
        }
    };
    let from_up = |shared: &Shared| {
        if on != Way::Relay {
            super::lock(&shared.core)
                .conns
                .get(&from)
                .is_some_and(|e| !e.conn.is_closing())
        } else {
            self::relayed(shared, &pin, from).is_some()
        }
    };
    // Live: the host's `HELLO` came back on the relayed session. Must-fail
    // control (`punch-races-dial`): an attempt may go before it is.
    if !cfg!(mousse_control = "punch-races-dial") {
        if relayed.hello_minor().await.is_none() {
            applog::line(format!(
                "skipping direct QUIC to {}: the relayed session closed before its HELLO",
                short_id(&pin)
            ));
            return Tried::Failed;
        }
        if let Some(reason) = relayed.minor_gate_reason(PUNCH_FEATURE, PUNCH_MIN_MINOR) {
            applog::line(format!(
                "skipping direct QUIC to {}: peer_minor_too_old ({reason})",
                short_id(&pin)
            ));
            paths::direct_missed(
                shared,
                &pin,
                from,
                net_gen,
                miss("peer_minor_too_old", &reason),
            );
            return Tried::Failed;
        }
    }
    // The puncher asks this before the stream opens, after the host's ready
    // message and right before the offer goes: a way removed, or the
    // relayed path or network changed, meanwhile sends no candidates.
    let asked = std::sync::atomic::AtomicUsize::new(0);
    let allowed = || {
        // Test hook: the second ask, right after the host's ready message.
        if asked.fetch_add(1, std::sync::atomic::Ordering::Relaxed) == 1 {
            crate::peer::crash_point("punch-ready");
        }
        policy()?;
        if !from_up(shared) || shared.net_gen() != net_gen {
            return Err(Denied::new(
                "path_changed",
                "its relayed path or network changed while the punch was set up",
            ));
        }
        Ok(())
    };
    let (conn, reached) = match puncher.punch(&shared.caller, &relayed, pin, allowed).await {
        Ok(won) => won,
        Err(e @ PunchError::Busy(_)) => {
            paths::direct_missed(shared, &pin, from, net_gen, punch_miss(&e));
            return Tried::Later;
        }
        Err(PunchError::Denied(denied)) if denied.why == "path_changed" => {
            applog::line(format!(
                "skipping direct QUIC to {} for now: {denied}",
                short_id(&pin)
            ));
            return Tried::Later;
        }
        Err(PunchError::Denied(denied)) => {
            applog::line(format!(
                "skipping direct QUIC to {}: {denied}; it changed while the punch was set up, so no candidates were sent",
                short_id(&pin)
            ));
            paths::direct_missed(
                shared,
                &pin,
                from,
                net_gen,
                miss(denied.why, &denied.detail),
            );
            return Tried::Failed;
        }
        Err(e) => {
            applog::line(format!("no direct QUIC to {} yet: {e}", short_id(&pin)));
            paths::direct_missed(shared, &pin, from, net_gen, punch_miss(&e));
            return Tried::Failed;
        }
    };
    // Proven before the relay stops being current.
    if !super::select::proven(&conn).await {
        paths::direct_missed(
            shared,
            &pin,
            from,
            net_gen,
            paths::DirectMiss {
                route: Some(json!({"kind": "quic", "class": "quic"})),
                ..miss(
                    "no_answer",
                    "direct QUIC came up but its HELLO did not complete",
                )
            },
        );
        conn.close(ErrorCode::NoError);
        return Tried::Failed;
    }
    if !from_up(shared) || shared.net_gen() != net_gen {
        conn.close(ErrorCode::Cancelled);
        return Tried::Later;
    }
    let policy = shared.caller.addr_policy();
    let class = RouteClass::of_tcp(policy.class_of(reached.addr));
    let route = json!({"kind": "quic", "class": class.name()});
    let shown = format!("quic://{}", reached.addr);
    let held = crate::peer::crash_point("quic-publish");
    let _done = crate::peer::HoldDone::new("quic-publish", held);
    let fence = (gen, routes, net_gen);
    let Some(no) = paths::announce(shared, pin, from, fence, conn, route, &shown, record) else {
        return Tried::Later;
    };
    // Must-fail control (`punch-bulk-stays-on-relay`): bulk on the QUIC
    // path still goes through the relay's companion.
    if cfg!(mousse_control = "punch-bulk-stays-on-relay") {
        if let Some(route) = relayed_route(shared, from) {
            shared.set_via(no, route, false);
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
    Tried::Moved(no)
}

/// A relay leg opened only to set up a punch: closed when the attempt ends,
/// however it ends.
struct SetupLeg(Arc<Connection>);

impl Drop for SetupLeg {
    fn drop(&mut self) {
        self.0.close(ErrorCode::NoError);
    }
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
    }
}
