//! Direct QUIC punch driver (Phase 7 §4, §5.2; wire.md 9.5 and 14).
//!
//! One [`Puncher`] per endpoint owns the shared [`quic::Socket`]'s punch
//! channel and QUIC endpoint, and drives both sides:
//! - the caller ([`Puncher::punch`]): opens `mousse-punch` on a live
//!   relayed connection, sends the offer, pings the host's candidates,
//!   connects QUIC to up to [`MAX_PARALLEL_CONNECTS`] working tuples, and
//!   runs inner step 1 over [`QuicPipe`]. The winner is a candidate path,
//!   current only after [`Caller::reopened`].
//! - the host ([`Puncher::serve_punch`]): answers an offer only on a
//!   connection bound to a live grant, arms the attempt, pings, lets QUIC
//!   in only from proven tuples with the attempt's own outer config, and
//!   rechecks the grant under the removal lock before registering
//!   ([`Host::accept_quic`]).
//!
//! Removing a grant disarms its attempts; its QUIC connections are host
//! connections like any other and close with the grant.

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::time::{Duration, Instant};

use mousse_net_core::grants::GrantId;
use mousse_net_core::identity::IdentityPublicKey;
use mousse_net_core::mux::StreamError;
use mousse_net_core::punch::attempt::{
    ARMED_EXPIRY_MS, ATTEMPT_DEADLINE_MS, MAX_PARALLEL_CONNECTS,
};
use mousse_net_core::punch::{
    check_target, classify, peek_attempt, AddrClass, Answer, AnswerStatus, ArmRequest, ArmedInfo,
    AttemptStatus, CallerAttempt, Candidate, HostPunch, InitialProof, LanScope, LocalView, Offer,
    OuterPin as CorePin, PacketOutcome, PingStats, PunchAttemptId, PunchFailure, Transmit,
    MAX_PUNCH_MESSAGE, PUNCH_LABEL, PUNCH_MIN_MINOR,
};
use mousse_net_core::time::Millis;
use mousse_net_core::ErrorCode;
use tokio::sync::{mpsc, watch, Notify};
use tokio::task::JoinSet;

use crate::caller::Caller;
use crate::clock::Clock;
use crate::conn::{Connection, MuxStream, StreamReader, StreamWriter};
use crate::error::NetError;
use crate::host::Host;
use crate::quic::outer::{client_config_with_rtt, server_config, QUIC_SERVER_NAME};

use crate::quic::{
    Admission, Datagram, OuterKey, OuterPin, OuterPins, QuicPipe, Socket, SourceHold,
};
use crate::relay::{ObserveToken, Observer};
use crate::rng::os_rng;
use mousse_net_core::mux::PriorityClass;
use mousse_net_core::ConnectionId;

/// How long the host waits for the offer, and the caller for the answer.
pub const PUNCH_MESSAGE_WAIT: Duration = Duration::from_millis(ATTEMPT_DEADLINE_MS);

/// The bound port of each socket family; `None` where that family could
/// not be bound (an IPv6 bind failure is not fatal, wire.md 14.1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ports {
    /// The IPv4 socket's port.
    pub v4: Option<u16>,
    /// The IPv6 (`IPV6_V6ONLY`) socket's port.
    pub v6: Option<u16>,
}

/// This device's own punch view: its candidates (for the bound ports) and
/// its LAN scope.
pub type ViewFn = Arc<dyn Fn(Ports) -> (Vec<Candidate>, LanScope) + Send + Sync>;

/// Where a won attempt's QUIC path goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reached {
    /// The host tuple the QUIC path runs to.
    pub addr: SocketAddr,
    /// Timings for the winning path and work spent finding it.
    pub timing: PunchTiming,
}

/// Timings on the caller of a successful punch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PunchTiming {
    /// Local candidate collection, including relay observation.
    pub candidates: Duration,
    /// Offer write through receipt of the answer.
    pub exchange: Duration,
    /// From the answer to the start of the winning QUIC dial.
    pub reachability: Duration,
    /// The winning outer QUIC handshake and opening stream zero.
    pub outer_tls: Duration,
    /// The inner pinned TLS handshake on stream zero.
    pub inner_tls: Duration,
    /// From inner TLS to live authorization, including any tuple wait.
    pub hello: Duration,
    /// Punch pings sent before starting the winning dial.
    pub pings: usize,
    /// QUIC dials started across candidates in this attempt.
    pub dials: usize,
    /// QUIC packets declared lost before inner TLS finished.
    pub lost_packets: u64,
}

/// Why a punch did not give a direct path.
#[derive(Debug)]
pub enum PunchError {
    /// Punch is off on this side.
    Disabled,
    /// The relayed connection's minor is below 4.
    Unsupported,
    /// The host refused the stream or answered disabled.
    HostDisabled,
    /// The host is busy; try again after this many seconds.
    Busy(u64),
    /// The attempt ended without a path.
    Failed(PunchFailure),
    /// The deadline passed after pings were sent and none was answered:
    /// the one deadline that says something about UDP (a firewall or NAT
    /// dropping it). See [`ended`].
    Unanswered,
    /// The deadline passed without that proof: no ping was sent (an answer
    /// at the deadline, no eligible candidate), or the host answered and
    /// the QUIC connection was not up and authorized in time.
    TimedOut,
    /// The engine stream or the inner connection failed.
    Net(NetError),
    /// Direct QUIC with the host is not allowed on this side (a removed
    /// `quic://direct`, the caller's own policy): no candidate was sent.
    Denied(Denied),
}

impl fmt::Display for PunchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Disabled => f.write_str("direct QUIC is off here"),
            Self::Unsupported => f.write_str("the host does not speak direct QUIC"),
            Self::HostDisabled => f.write_str("the host has direct QUIC off"),
            Self::Busy(s) => write!(f, "the host is busy; retry in {s} s"),
            Self::Failed(why) => write!(f, "no direct path: {why:?}"),
            Self::Unanswered => f.write_str("no reply to the direct QUIC pings"),
            Self::TimedOut => f.write_str("the direct QUIC connection timed out"),
            Self::Net(e) => write!(f, "{e}"),
            Self::Denied(denied) => write!(f, "not allowed here: {denied}"),
        }
    }
}

impl std::error::Error for PunchError {}

impl From<NetError> for PunchError {
    fn from(e: NetError) -> Self {
        Self::Net(e)
    }
}

/// Why this device had no public address from its relay for an attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObserveMiss {
    /// The relayed connection came with no observe token (relay version 1,
    /// observation off at the relay, or a join circuit).
    NoToken,
    /// The token's relay UDP address is IPv6: observation is IPv4 only
    /// (wire.md 14.1), so nothing was probed.
    Ipv6Relay,
    /// This puncher observes nothing (no observation channel).
    Off,
    /// Asked, and no valid response came within the 1 s.
    NoReply,
    /// The socket was busy with other observations for the whole 1 s:
    /// nothing was asked.
    Queued,
    /// This token's observation was already running and had no result
    /// yet when the 1 s ran out: the answer may still come, too late for
    /// this attempt.
    Late,
    /// The socket was rebound (a network change) while it ran.
    SocketChanged,
    /// The relayed connection's token was replaced while it ran.
    Replaced,
}

impl ObserveMiss {
    /// Stable snake_case name, for logs.
    pub fn name(self) -> &'static str {
        match self {
            Self::NoToken => "no_token",
            Self::Ipv6Relay => "relay_over_ipv6",
            Self::Off => "off",
            Self::NoReply => "no_reply",
            Self::Queued => "queued",
            Self::Late => "late",
            Self::SocketChanged => "socket_changed",
            Self::Replaced => "replaced",
        }
    }
}

/// This device's own candidates for one attempt, by kind.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OwnCandidates {
    /// LAN addresses (loopback where it stands in for the LAN).
    pub lan: usize,
    /// Public IPv4 addresses (the relay's observation).
    pub public: usize,
    /// Global IPv6 addresses.
    pub v6: usize,
}

impl OwnCandidates {
    fn of(candidates: &[Candidate]) -> Self {
        let mut out = Self::default();
        for c in candidates {
            let c = c.normalized();
            if c.ip.is_ipv6() {
                out.v6 += 1;
            } else if c.ip.is_loopback() || classify(c.ip) == AddrClass::Lan {
                out.lan += 1;
            } else {
                out.public += 1;
            }
        }
        out
    }
}

/// What one punch attempt saw, on one side. Its text (`Display`) is
/// counts and reasons only, never an address, an attempt id or a key, so
/// it may be logged; the struct also carries the peer's identity
/// ([`PunchReport::peer`]) for the embedder to file it under, which a sink
/// must not log or send on. Given to
/// the sink set with [`Puncher::set_report_sink`] when the attempt ends
/// (the caller's when [`Puncher::punch`] returns, the host's when the
/// armed attempt is over).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PunchReport {
    /// Which side this device was.
    pub leg: Leg,
    /// The peer's identity. Not part of the report's text: a log line
    /// names the peer by [`PunchReport::peer_label`].
    pub peer: IdentityPublicKey,
    /// The peer's number on this puncher (1, 2, ... in the order peers
    /// first punched or were punched to since it started): tells peers
    /// apart in a log without naming them, and means nothing elsewhere.
    pub peer_label: u32,
    /// Which attempt with this peer this was on the current socket (1 =
    /// the first since start or since the last network change or wake).
    pub try_no: u32,
    /// How it ended: `won`, `deadline`, `no_path`, `refused`, `host_off`,
    /// `busy`, `no_udp`, `expired`, `cancelled`, `grant_removed`,
    /// `connection_closed`, `wrong_attempt` or `error`.
    pub outcome: &'static str,
    /// Whether the relay observed this device's public address, or why not.
    pub observed: Result<(), ObserveMiss>,
    /// How long this attempt waited for that (a cached address: about 0),
    /// within its 1 s.
    pub observe_ms: u32,
    /// This device's own candidates, by kind.
    pub own: OwnCandidates,
    /// This device's `lan` way was on.
    pub lan_way: bool,
    /// This device's LAN interfaces (the on-link scope for peer LAN
    /// candidates).
    pub lan_interfaces: usize,
    /// The caller: whether the host's answer arrived. Always true for the
    /// host.
    pub answered: bool,
    /// The caller: the host's go came at or after the attempt's deadline,
    /// so nothing was pinged.
    pub late_answer: bool,
    /// How many candidates the peer offered.
    pub peer_offered: usize,
    /// What this side's pinging saw.
    pub stats: PingStats,
    /// How this device's routes to the peer's kept LAN addresses leave.
    pub lan_routes: LanRoutes,
    /// Punch sends the OS refused, by error kind, e.g. `host_unreachable`
    /// (where a local network permission blocks this program),
    /// `network_unreachable` or `permission_denied`.
    pub send_errors: Vec<(&'static str, usize)>,
}

impl fmt::Display for PunchReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "try {}; ", self.try_no)?;
        match self.observed {
            Ok(()) => write!(f, "observed yes in {} ms", self.observe_ms)?,
            Err(why) => write!(
                f,
                "observed no ({}) after {} ms",
                why.name(),
                self.observe_ms
            )?,
        }
        write!(
            f,
            "; own {} lan, {} public, {} ipv6; lan way {}, {} lan interface(s)",
            self.own.lan,
            self.own.public,
            self.own.v6,
            if self.lan_way { "on" } else { "off" },
            self.lan_interfaces,
        )?;
        if !self.answered {
            return f.write_str("; no answer");
        }
        if self.late_answer {
            f.write_str("; the answer came at the deadline")?;
        }
        write!(
            f,
            "; peer offered {}, {} kept",
            self.peer_offered, self.stats.targets
        )?;
        for (why, n) in &self.stats.dropped {
            write!(f, ", {n} {}", why.name())?;
        }
        let failed: usize = self.send_errors.iter().map(|(_, n)| n).sum();
        let st = &self.stats;
        write!(f, "; pings {} sent", st.pings_sent)?;
        by_class(f, &st.sent_by)?;
        write!(f, ", {failed} refused")?;
        for (kind, n) in &self.send_errors {
            write!(f, " ({n} {kind})")?;
        }
        write!(f, "; received {} pings", st.pings_in)?;
        by_class(f, &st.pings_in_by)?;
        if st.pings_refused > 0 {
            write!(f, ", {} refused by source", st.pings_refused)?;
        }
        write!(f, ", {} acks", st.acks_in)?;
        by_class(f, &st.acks_in_by)?;
        if st.acks_unmatched > 0 {
            write!(f, ", {} unmatched", st.acks_unmatched)?;
        }
        write!(f, "; {} acks sent; {} working", st.acks_out, st.working)?;
        let r = &self.lan_routes;
        if r.matching + r.other + r.unknown > 0 {
            write!(
                f,
                "; lan routes {} via its subnet, {} via another interface",
                r.matching, r.other
            )?;
            if r.unknown > 0 {
                write!(f, ", {} unknown", r.unknown)?;
            }
        }
        Ok(())
    }
}

/// The caller's candidates the candidate rules drop, by reason, for a
/// report of an offer that did not arm (an armed attempt counts them
/// itself).
fn drop_counts(
    candidates: &[Candidate],
    lan: &LanScope,
) -> Vec<(mousse_net_core::punch::CandidateDrop, usize)> {
    let mut out: Vec<(mousse_net_core::punch::CandidateDrop, usize)> = Vec::new();
    for (_, why) in mousse_net_core::punch::filter_candidates(candidates, lan).dropped {
        match out.iter_mut().find(|(w, _)| *w == why) {
            Some((_, n)) => *n += 1,
            None => out.push((why, 1)),
        }
    }
    out
}

/// ` (7 lan, 7 public)`: the non-zero classes of a count, if any.
fn by_class(f: &mut fmt::Formatter<'_>, c: &mousse_net_core::punch::ByClass) -> fmt::Result {
    let parts: Vec<String> = [(c.lan, "lan"), (c.public, "public"), (c.v6, "ipv6")]
        .into_iter()
        .filter(|(n, _)| *n > 0)
        .map(|(n, name)| format!("{n} {name}"))
        .collect();
    if parts.is_empty() {
        Ok(())
    } else {
        write!(f, " ({})", parts.join(", "))
    }
}

/// Which way this device's routes to the peer's kept LAN addresses leave:
/// from this device's interface on that address's subnet, or from another
/// one (a VPN or another network the OS sends through first). Counts
/// only; nothing is sent to find out.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LanRoutes {
    /// Routes leaving from this device's interface on the target's subnet.
    pub matching: usize,
    /// Routes leaving from any other address: such a ping never comes
    /// from where the peer expects it, and on most networks never arrives.
    pub other: usize,
    /// Routes the OS would not say.
    pub unknown: usize,
}

/// [`LanRoutes`] for `targets` (normalized) and this device's `lan` scope:
/// for each private IPv4 target, the source address the OS picks for it
/// (a UDP `connect`, which sends nothing) from `bound`, the punch socket's
/// IPv4 address (unspecified: any), compared with the interfaces that have
/// the target on their subnet. Loopback and other classes are left out.
pub fn lan_routes(targets: &[SocketAddr], lan: &LanScope, bound: IpAddr) -> LanRoutes {
    let bound = match bound.to_canonical() {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(_) => std::net::Ipv4Addr::UNSPECIFIED,
    };
    let mut out = LanRoutes::default();
    for t in targets {
        let ip = Candidate::new(*t).normalized().ip;
        if !ip.is_ipv4() || ip.is_loopback() || classify(ip) != AddrClass::Lan {
            continue;
        }
        let source = std::net::UdpSocket::bind((bound, 0)).and_then(|s| {
            s.connect(SocketAddr::new(ip, t.port().max(1)))?;
            s.local_addr()
        });
        match source {
            Ok(src)
                if lan
                    .interfaces
                    .iter()
                    .any(|i| i.addr.to_canonical() == src.ip() && i.on_link(ip)) =>
            {
                out.matching += 1
            }
            Ok(_) => out.other += 1,
            Err(_) => out.unknown += 1,
        }
    }
    out
}

/// Where punch reports go.
pub type ReportFn = Arc<dyn Fn(PunchReport) + Send + Sync>;

/// Why direct QUIC may not be used with a peer now: a short code and one
/// sentence for the log. Names no address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Denied {
    /// `off`, `route_removed`, `not_relayed`, `way_off`,
    /// `peer_minor_too_old`, `no_offer`, `bad_offer`, or a caller-side
    /// code of the app's.
    pub why: &'static str,
    /// One sentence for the log.
    pub detail: String,
}

impl Denied {
    /// A denial with code `why`.
    pub fn new(why: &'static str, detail: impl Into<String>) -> Self {
        Self {
            why,
            detail: detail.into(),
        }
    }
}

impl fmt::Display for Denied {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.why, self.detail)
    }
}

/// Direct QUIC's name in a minor gate's log line
/// ([`Connection::minor_gate_reason`]).
pub const PUNCH_FEATURE: &str = "direct_quic";

/// The host's grant for the peer leaves out `quic` (or is gone).
fn way_off() -> Denied {
    Denied::new(
        "way_off",
        "the peer has no live grant here whose ways include quic",
    )
}

/// Whether `buf` (the start of a stream) holds one whole length-prefixed
/// message, or a length over [`MAX_PUNCH_MESSAGE`] (which reading refuses).
fn whole_message(buf: &[u8]) -> bool {
    let Some(len) = buf.get(..4) else {
        return false;
    };
    let len = u32::from_be_bytes([len[0], len[1], len[2], len[3]]) as usize;
    len > MAX_PUNCH_MESSAGE || buf.len() >= 4 + len
}

/// Why this device does no direct QUIC with one peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerBlock {
    /// Its `quic://direct` route was removed here.
    RouteRemoved,
    /// Its `quic` way is off here.
    WayOff,
}

/// Why this host refused one `mousse-punch` stream. Names no address.
#[derive(Clone, Debug)]
pub struct PunchRefusal {
    /// The peer that opened the stream.
    pub peer: IdentityPublicKey,
    /// A short code: `off`, `not_relayed`, `way_off`, `route_removed`,
    /// `peer_minor_too_old`, `no_offer` or `bad_offer`.
    pub why: &'static str,
    /// One sentence for the log.
    pub detail: String,
}

/// Where host refusals go.
pub type RefusalFn = Arc<dyn Fn(&PunchRefusal) + Send + Sync>;

/// A refused send's kind, for [`PunchReport::send_errors`].
fn send_error_kind(e: &crate::quic::SocketError) -> &'static str {
    use std::io::ErrorKind as K;
    match e {
        crate::quic::SocketError::Io(e) => match e.kind() {
            K::HostUnreachable => "host_unreachable",
            K::NetworkUnreachable => "network_unreachable",
            K::PermissionDenied => "permission_denied",
            K::AddrNotAvailable => "address_not_available",
            K::ConnectionRefused => "connection_refused",
            _ => "other",
        },
        crate::quic::SocketError::Suspended => "suspended",
        _ => "other",
    }
}

/// Most attempts whose refused sends are counted at once.
const MAX_SEND_ERROR_ATTEMPTS: usize = 64;

/// The caller's view of its attempt so far, for its report.
#[derive(Default)]
struct CallerDiag {
    started: bool,
    observe_ms: u32,
    label: u32,
    try_no: u32,
    attempt: Option<PunchAttemptId>,
    observed: Option<Result<(), ObserveMiss>>,
    own: OwnCandidates,
    lan: LanScope,
    answered: bool,
    late_answer: bool,
    offered: usize,
    stats: PingStats,
    lan_routes: LanRoutes,
}

/// Sends the caller's report when its attempt ends or is dropped.
struct CallerReport<'a> {
    puncher: &'a Puncher,
    pin: IdentityPublicKey,
    outcome: Option<&'static str>,
    diag: CallerDiag,
}

impl Drop for CallerReport<'_> {
    fn drop(&mut self) {
        let d = std::mem::take(&mut self.diag);
        if !d.started {
            return;
        }
        self.puncher.report(PunchReport {
            leg: Leg::Caller,
            peer: self.pin,
            peer_label: d.label,
            try_no: d.try_no,
            outcome: self.outcome.unwrap_or("cancelled"),
            observed: d.observed.unwrap_or(Err(ObserveMiss::NoToken)),
            observe_ms: d.observe_ms,
            own: d.own,
            lan_way: d.lan.lan_way,
            lan_interfaces: d.lan.interfaces.len(),
            answered: d.answered,
            late_answer: d.late_answer,
            peer_offered: d.offered,
            stats: d.stats,
            lan_routes: d.lan_routes,
            send_errors: self.puncher.take_send_errors(d.attempt),
        });
    }
}

/// A report's outcome for a caller's result.
fn caller_outcome(r: &Result<(Connection, Reached), PunchError>) -> &'static str {
    match r {
        Ok(_) => "won",
        Err(PunchError::Failed(PunchFailure::Deadline)) => "deadline",
        Err(PunchError::Failed(PunchFailure::NoPath)) => "no_path",
        Err(PunchError::Failed(PunchFailure::Refused(_))) => "refused",
        Err(PunchError::Failed(PunchFailure::WrongAttempt)) => "wrong_attempt",
        Err(PunchError::HostDisabled) => "host_off",
        Err(PunchError::Busy(_)) => "busy",
        Err(PunchError::Disabled) => "off",
        Err(PunchError::Denied(denied)) => denied.why,
        Err(PunchError::Unsupported) => "unsupported",
        Err(PunchError::Unanswered) => "unanswered",
        Err(PunchError::TimedOut) => "timed_out",
        Err(PunchError::Net(_)) => "error",
    }
}

/// The host's tag on an armed source: who must come through it.
#[derive(Clone, Debug)]
struct Expect {
    info: ArmedInfo,
    peer: IdentityPublicKey,
    /// Cleared when the attempt ends (expiry, win, disarm, cancel); the
    /// host checks it under its own lock when it registers the path.
    live: Arc<std::sync::atomic::AtomicBool>,
    /// The attempt's absolute deadline: the outer handshake, stream 0 and
    /// the inner accept all finish by then or not at all.
    deadline: Instant,
    /// The same deadline on the puncher's clock: the check at
    /// registration, under the host lock, uses it.
    deadline_mono: Millis,
}

/// Test hooks (debug builds only set them).
#[derive(Default)]
struct Hooks {
    #[cfg(debug_assertions)]
    drop_acks: bool,
    /// Runs inside the critical section that checks the grant and arms.
    in_arm: Option<Box<dyn FnMut() + Send>>,
    /// Runs after the caller's authorization returned, before it is used.
    after_authorize: Option<Box<dyn FnMut() + Send>>,
    /// Runs under the host lock right before the attempt is checked at
    /// registration.
    before_register: Option<Box<dyn FnMut() + Send>>,
    /// Runs after a won path registered, before its attempt retires.
    before_retire: Option<Box<dyn FnMut() + Send>>,
    /// Runs in the resume task before it tries to leave "suspended".
    before_resume: Option<Box<dyn FnMut() + Send>>,
    /// Caller: the QUIC connects to make to a tuple, each held back by
    /// its delay (normally one, at once).
    before_connect: Option<Box<dyn FnMut(SocketAddr) -> Vec<Duration> + Send>>,
    /// Caller: how long the next tuple's authorization answer is held back
    /// (after its `HELLO` went out and the host answered). Debug builds
    /// only.
    #[cfg(any(test, debug_assertions))]
    stall_authorization: Option<Box<dyn FnMut() -> Option<Duration> + Send>>,
    /// Caller: how long the next tuple's `HELLO` is held back after its
    /// handshakes passed. Debug builds only.
    #[cfg(any(test, debug_assertions))]
    hold_hello: Option<Box<dyn FnMut() -> Option<Duration> + Send>>,
    /// Host: runs under the host lock right after a tuple claimed its
    /// attempt, before its gate goes in.
    after_claim: Option<Box<dyn FnMut() + Send>>,

    /// Host: whether to refuse the next QUIC path at registration without
    /// taking its attempt.
    refuse_register: Option<Box<dyn FnMut() -> bool + Send>>,
    /// Host: runs right after the ready message went out, before the
    /// offer is waited for.
    after_ready: Option<Box<dyn FnMut() + Send>>,
    /// Host: runs each time an offer's bytes were read off the stream.
    offer_read: Option<Box<dyn FnMut() + Send>>,
    /// Host: runs between the last permission check and taking the offer
    /// off the stream, under the locks both are done under.
    before_take: Option<Box<dyn FnMut() + Send>>,
}

struct HostState {
    punch: HostPunch,
    /// Per armed attempt: its outer server config and expected peer, until
    /// it expires (the machine's own expiry).
    attempts: HashMap<PunchAttemptId, (quinn::ServerConfig, Expect)>,
    expires: HashMap<PunchAttemptId, Millis>,
    /// Bumped each time every armed attempt is cancelled (a network
    /// change, the switch off). An attempt armed before it reports from
    /// `ended`, never from a later attempt that reuses its id.
    epoch: u64,
    /// Attempts armed in this epoch whose report has not been made.
    pending: Vec<PunchAttemptId>,
    /// What each pending attempt had seen (and its refused sends) when its
    /// epoch ended, by (id, epoch): kept for its report.
    ended: HashMap<(PunchAttemptId, u64), EndedReport>,
    /// Peers whose `quic://direct` route was removed on this host.
    blocked_peers: HashMap<IdentityPublicKey, PeerBlock>,
}

/// Canonical CBOR map `{1: 1}` sent host → caller on `mousse-punch` once
/// the host confirms it allows direct QUIC for this connection, before the
/// caller gathers or sends any candidates.
pub const PUNCH_READY: &[u8] = &[0xa1, 0x01, 0x01];

/// An attempt's report material, kept across a cancel.
type EndedReport = (
    Option<(
        PingStats,
        Option<mousse_net_core::punch::attempt::AttemptEnd>,
    )>,
    Vec<(&'static str, usize)>,
);

/// Hands a won host-side connection to the host's normal serving.
pub type OnConnection = Arc<dyn Fn(Connection) + Send + Sync>;

/// The punch driver of one endpoint. See the module docs.
pub struct Puncher {
    socket: Arc<Socket>,
    clock: Arc<dyn Clock>,
    view: ViewFn,
    lan: Arc<RwLock<LanScope>>,
    enabled: Arc<std::sync::atomic::AtomicBool>,
    /// The switch as last set. Every transition (on, off, the end of a
    /// resume) happens under this lock; a repeated "on" is a no-op.
    switch: Arc<Mutex<bool>>,
    /// Wakes the one task that resumes the socket after an "on".
    resume_tx: watch::Sender<u64>,
    hooks: Arc<Mutex<Hooks>>,
    /// Serves the host side (an accept loop runs).
    serving: std::sync::atomic::AtomicBool,
    /// The host this puncher serves, once [`Puncher::serve_host`] ran.
    served: Mutex<Option<Host>>,
    host: Mutex<HostState>,
    host_wake: Arc<Notify>,
    admission: Admission<Expect>,
    callers: Mutex<HashMap<PunchAttemptId, mpsc::Sender<Datagram>>>,
    observer: std::sync::OnceLock<Observer<ObserveChannel>>,
    /// Each relayed connection's observe token, and its last observation.
    tokens: Mutex<HashMap<(Leg, ConnectionId), TokenEntry>>,
    serials: std::sync::atomic::AtomicU64,
    accept_turns: std::sync::atomic::AtomicUsize,
    /// Where attempt reports go, if anywhere.
    report: RwLock<Option<ReportFn>>,
    /// Where host refusals go, if anywhere.
    refusals: RwLock<Option<RefusalFn>>,
    /// Punch sends the OS refused, per attempt, by kind.
    send_errors: Mutex<HashMap<PunchAttemptId, Vec<(&'static str, usize)>>>,
    /// Each peer's label and its attempts on the current socket
    /// generation, for reports.
    peers: Mutex<HashMap<IdentityPublicKey, PeerTries>>,
    /// Bumped when a token is replaced or forgotten: an observation of a
    /// token that is gone ends then, instead of holding the socket's
    /// observation turn for nothing.
    token_changes: watch::Sender<u64>,
}

/// A peer's label and its attempts on one socket generation.
struct PeerTries {
    label: u32,
    generation: u64,
    tries: u32,
}

/// Most peers whose labels and attempts are kept for reports.
const MAX_REPORT_PEERS: usize = 256;

/// Which side's relayed connection a token belongs to: caller and host
/// number their connections apart, so the key carries both.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Leg {
    /// A connection this device dialled (it is the caller).
    Caller,
    /// A connection this device accepted (it is the host).
    Host,
}

/// A relayed connection's observe token, a serial telling replacements
/// apart, and its last observation with the socket generation it was made
/// on.
struct TokenEntry {
    token: ObserveToken,
    serial: u64,
    last: Option<(SocketAddr, Instant, u64)>,
    /// The observation of this token running now and the socket generation
    /// it runs on: a caller that needs the address while it runs waits for
    /// its result instead of queueing another behind every other
    /// observation on the shared socket.
    running: Option<(watch::Receiver<Option<RunEnd>>, u64)>,
}

/// How a token's observation run ended, for whoever waits for it.
#[derive(Clone, Copy, Debug)]
enum RunEnd {
    /// With this result.
    Done(Result<SocketAddr, ObserveMiss>),
    /// Dropped part way (its caller was cancelled): no result.
    Abandoned,
}

/// Ends a token's running observation: tells whoever waits for it the
/// result (none if it was dropped part way), and clears it from the entry
/// if it is still this one.
struct Running<'a> {
    puncher: &'a Puncher,
    key: (Leg, ConnectionId),
    serial: u64,
    tx: watch::Sender<Option<RunEnd>>,
    result: Option<Result<SocketAddr, ObserveMiss>>,
}

impl Drop for Running<'_> {
    fn drop(&mut self) {
        // Cleared first, so a waiter told the run was abandoned starts its
        // own run instead of joining this one again.
        {
            let mut tokens = lock(&self.puncher.tokens);
            if let Some(entry) = tokens
                .get_mut(&self.key)
                .filter(|e| e.serial == self.serial)
            {
                if entry
                    .running
                    .as_ref()
                    .is_some_and(|(rx, _)| rx.same_channel(&self.tx.subscribe()))
                {
                    entry.running = None;
                }
            }
        }
        let end = match self.result {
            Some(result) => RunEnd::Done(result),
            None => RunEnd::Abandoned,
        };
        self.tx.send_replace(Some(end));
    }
}

/// Most observe tokens kept (relayed connections with one).
pub const MAX_TOKENS: usize = 64;

/// An observation is used for this long (§4.2: refreshed after 20 s).
pub const OBSERVATION_FRESH: Duration = Duration::from_secs(20);

/// The shared socket's observation channel (`0x01` datagrams) as a
/// [`crate::relay::Datagram`]: probes go out through the socket's raw
/// send, responses come from its demultiplexer.
pub struct ObserveChannel {
    socket: Arc<Socket>,
    rx: tokio::sync::Mutex<mpsc::Receiver<Datagram>>,
}

impl ObserveChannel {
    /// The channel over `socket`, whose `inbound.observe` is `rx`.
    pub fn new(socket: Arc<Socket>, rx: mpsc::Receiver<Datagram>) -> Self {
        Self {
            socket,
            rx: tokio::sync::Mutex::new(rx),
        }
    }
}

impl crate::relay::Datagram for ObserveChannel {
    async fn send_to(&self, buf: &[u8], to: SocketAddr) -> std::io::Result<usize> {
        self.socket
            .send_raw(buf, to)
            .await
            .map(|()| buf.len())
            .map_err(|e| std::io::Error::other(e.to_string()))
    }

    async fn recv_from(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        let d = self
            .rx
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| std::io::Error::other("the observation channel closed"))?;
        let n = d.bytes.len().min(buf.len());
        buf[..n].copy_from_slice(&d.bytes[..n]);
        Ok((n, d.from))
    }
}

impl fmt::Debug for Puncher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Puncher").finish_non_exhaustive()
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn to_core(pin: OuterPin) -> CorePin {
    CorePin(pin.0)
}

fn from_core(pin: CorePin) -> OuterPin {
    OuterPin(pin.0)
}

/// What [`read_message`] fails with when no message comes in time.
const NO_MESSAGE_IN_TIME: &str = "punch message";

async fn read_message(reader: &mut StreamReader, wait: Duration) -> Result<Vec<u8>, NetError> {
    let mut buf = Vec::new();
    let read = async {
        loop {
            if buf.len() >= 4 {
                let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
                if len > MAX_PUNCH_MESSAGE {
                    return Err(NetError::Refused("punch message too large".into()));
                }
                if buf.len() >= 4 + len {
                    return Ok(buf[4..4 + len].to_vec());
                }
            }
            match reader.read().await? {
                Some(chunk) if buf.len() + chunk.len() <= 4 + MAX_PUNCH_MESSAGE => {
                    buf.extend_from_slice(&chunk)
                }
                Some(_) => return Err(NetError::Refused("punch message too large".into())),
                None => return Err(NetError::Refused("punch stream ended".into())),
            }
        }
    };
    tokio::time::timeout(wait, read)
        .await
        .map_err(|_| NetError::Timeout(NO_MESSAGE_IN_TIME))?
}

/// The registration check of one tuple of an attempt, run under the host
/// lock as the last condition: the attempt is live and within its deadline,
/// and this call takes it. Only the first tuple to get here registers; a
/// second proven tuple of the same attempt is refused.
fn claim(live: &std::sync::atomic::AtomicBool, now: Millis, until: Millis) -> bool {
    now < until && live.swap(false, std::sync::atomic::Ordering::SeqCst)
}

/// A failed offer write is the host's refusal only when the write failed
/// because the stream is gone ("no such stream") and the peer reset it
/// with REFUSED_STREAM. Any other error passes through as it is.
fn write_refusal(e: NetError, reset: Option<ErrorCode>) -> PunchError {
    let gone = matches!(&e, NetError::StreamReset(ErrorCode::RefusedStream))
        || matches!(&e, NetError::Refused(m) if *m == StreamError::UnknownStream.to_string());
    if gone && reset == Some(ErrorCode::RefusedStream) {
        PunchError::HostDisabled
    } else {
        e.into()
    }
}

/// The code the peer reset the stream with, if a reset has already
/// arrived (checked without waiting).
async fn peer_reset(reader: &StreamReader) -> Option<ErrorCode> {
    tokio::time::timeout(Duration::ZERO, reader.reset_by_peer())
        .await
        .ok()
}

async fn write_message(writer: &StreamWriter, message: &[u8]) -> Result<(), NetError> {
    let mut framed = Vec::with_capacity(4 + message.len());
    framed.extend_from_slice(&(message.len() as u32).to_be_bytes());
    framed.extend_from_slice(message);
    writer.write(&framed).await
}

impl Puncher {
    /// A driver over `socket` (whose `inbound.punch` is `punch`), with this
    /// device's view. Installs the candidate rules as the socket's send
    /// filter. Call [`Puncher::serve_host`] to answer offers too. Needs a
    /// tokio runtime.
    pub fn start(
        socket: Arc<Socket>,
        punch: mpsc::Receiver<Datagram>,
        clock: Arc<dyn Clock>,
        view: ViewFn,
    ) -> Arc<Self> {
        let lan = Arc::new(RwLock::new(LanScope::default()));
        // Every QUIC send passes the §3 candidate rules for this device's
        // LAN scope (wire.md 14.1).
        socket.set_send_filter(Some(Arc::new({
            let lan = lan.clone();
            move |to| {
                let lan = lan.read().unwrap_or_else(|e| e.into_inner());
                check_target(Candidate::new(to), &lan).is_ok()
            }
        })));
        let switch = Arc::new(Mutex::new(true));
        let (resume_tx, resume_rx) = watch::channel(0u64);
        let enabled = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let hooks = Arc::new(Mutex::new(Hooks::default()));
        tokio::spawn(Self::run_resume(
            socket.clone(),
            enabled.clone(),
            hooks.clone(),
            resume_rx,
        ));
        let me = Arc::new(Self {
            socket,
            clock,
            view,
            lan,
            enabled,
            switch: switch.clone(),
            resume_tx,
            hooks,
            serving: std::sync::atomic::AtomicBool::new(false),
            served: Mutex::new(None),
            host: Mutex::new(HostState {
                punch: HostPunch::new(),
                attempts: HashMap::new(),
                expires: HashMap::new(),
                epoch: 0,
                pending: Vec::new(),
                ended: HashMap::new(),
                blocked_peers: HashMap::new(),
            }),
            host_wake: Arc::new(Notify::new()),
            admission: Admission::new(),
            callers: Mutex::new(HashMap::new()),
            observer: std::sync::OnceLock::new(),
            tokens: Mutex::new(HashMap::new()),
            serials: std::sync::atomic::AtomicU64::new(0),
            accept_turns: std::sync::atomic::AtomicUsize::new(0),
            report: RwLock::new(None),
            refusals: RwLock::new(None),
            send_errors: Mutex::new(HashMap::new()),
            peers: Mutex::new(HashMap::new()),
            token_changes: watch::channel(0).0,
        });
        let weak = Arc::downgrade(&me);
        me.socket.set_initial_verifier(Arc::new(move |from, proof| {
            weak.upgrade()
                .is_some_and(|this| this.initial_datagram(from, proof))
        }));
        tokio::spawn(Self::run_datagrams(Arc::downgrade(&me), punch));
        tokio::spawn(Self::run_host_timer(Arc::downgrade(&me)));
        me
    }

    /// Serve the host side for `host`: accept QUIC from armed sources,
    /// disarm on removal, and hand each won connection to `on_connection`.
    pub fn serve_host(self: &Arc<Self>, host: Host, on_connection: OnConnection) {
        *lock(&self.served) = Some(host.clone());
        self.serving
            .store(true, std::sync::atomic::Ordering::SeqCst);
        // Removals and role edits disarm under the host's lock, before
        // they return (§4.3 "No path after removal").
        let me = Arc::downgrade(self);
        host.set_grant_hook(Arc::new(move |table| {
            if cfg!(mousse_control = "punch-survives-removal") {
                return;
            }
            if let Some(this) = me.upgrade() {
                this.disarm_where_grant(|g| table.get(g).is_some_and(crate::host::punch_allowed));
            }
        }));
        tokio::spawn(Self::run_removals(Arc::downgrade(self), host.clone()));
        tokio::spawn(Self::run_accept(
            Arc::downgrade(self),
            host.clone(),
            on_connection.clone(),
            false,
        ));
        // Must-fail control (`punch-no-ipv6-accept`): nothing accepts on
        // the IPv6 socket.
        if !cfg!(mousse_control = "punch-no-ipv6-accept") {
            tokio::spawn(Self::run_accept(
                Arc::downgrade(self),
                host,
                on_connection,
                true,
            ));
        }
    }

    /// Observe this device's public address through relays (§2.5), with
    /// the socket's observation channel `observe` (`inbound.observe`).
    pub fn attach_observe(&self, observe: mpsc::Receiver<Datagram>) {
        let _ = self.observer.set(Observer::new(ObserveChannel::new(
            self.socket.clone(),
            observe,
        )));
    }

    /// Send a [`PunchReport`] to `sink` for every attempt from now on, on
    /// both sides. `None` stops them.
    pub fn set_report_sink(&self, sink: Option<ReportFn>) {
        *self.report.write().unwrap_or_else(|e| e.into_inner()) = sink;
    }

    /// Send a [`PunchRefusal`] to `sink` each time this host refuses a
    /// `mousse-punch` stream. `None` stops them.
    pub fn set_refusal_sink(&self, sink: Option<RefusalFn>) {
        *self.refusals.write().unwrap_or_else(|e| e.into_inner()) = sink;
    }

    /// Refuse a `mousse-punch` stream from `peer` and say why.
    fn refuse(
        &self,
        writer: &StreamWriter,
        code: ErrorCode,
        peer: &IdentityPublicKey,
        denied: Denied,
    ) {
        writer.reset(code);
        let sink = self
            .refusals
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(sink) = sink {
            sink(&PunchRefusal {
                peer: *peer,
                why: denied.why,
                detail: denied.detail,
            });
        }
    }

    /// Whether `peer` may use direct QUIC with this device now, and if not
    /// why: the switch, and this device's own block of it ([`PeerBlock`]). The one decision every step takes it from, on both sides:
    /// the caller's choice of ways and its offer, the host's offer read and
    /// arm, and publishing a QUIC path either way.
    pub fn peer_policy(&self, peer: &IdentityPublicKey) -> Result<(), Denied> {
        self.peer_policy_in(&lock(&self.host), peer)
    }

    /// [`Puncher::peer_policy`] with the host state already locked (the
    /// lock [`Puncher::set_peer_blocked`] and the arm take).
    fn peer_policy_in(&self, st: &HostState, peer: &IdentityPublicKey) -> Result<(), Denied> {
        // Must-fail control (`punch-ignores-kill-switch`): an off switch
        // still answers.
        if !self.enabled() && !cfg!(mousse_control = "punch-ignores-kill-switch") {
            return Err(Denied::new("off", "direct QUIC is off here"));
        }
        match st.blocked_peers.get(peer) {
            Some(PeerBlock::RouteRemoved) => Err(Denied::new(
                "route_removed",
                "quic://direct was removed for this peer here",
            )),
            Some(PeerBlock::WayOff) => Err(Denied::new(
                "way_off",
                "direct QUIC is turned off for this peer here",
            )),
            None => Ok(()),
        }
    }

    /// Why an offer on `conn` may not be taken now, if it may not:
    /// [`Puncher::peer_policy`], the relay leg and the grant's `quic` way.
    fn host_refusal(&self, host: &Host, conn: &Connection) -> Option<Denied> {
        if let Err(denied) = self.peer_policy(conn.peer()) {
            return Some(denied);
        }
        // Offers come only over a relay leg (§4.3): a direct TCP or other
        // connection never arms.
        if host.listener_kind(conn.id()) != Some(crate::ListenerKind::Relay) {
            return Some(Denied::new(
                "not_relayed",
                "the offer did not come over a relay",
            ));
        }
        if Self::grant_for(host, conn.id()).is_none() {
            return Some(way_off());
        }
        None
    }

    fn report(&self, report: PunchReport) {
        let sink = self
            .report
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(sink) = sink {
            sink(report);
        }
    }

    /// `peer`'s label and the number of this attempt with it on the
    /// socket as it is now (counting this one).
    fn next_try(&self, peer: IdentityPublicKey) -> (u32, u32) {
        let generation = self.socket.generation();
        let mut peers = lock(&self.peers);
        if peers.len() >= MAX_REPORT_PEERS && !peers.contains_key(&peer) {
            // Diagnostics only: start over rather than grow.
            peers.clear();
        }
        let next = u32::try_from(peers.len())
            .unwrap_or(u32::MAX)
            .saturating_add(1);
        let entry = peers.entry(peer).or_insert(PeerTries {
            label: next,
            generation,
            tries: 0,
        });
        if entry.generation != generation {
            entry.generation = generation;
            entry.tries = 0;
        }
        entry.tries = entry.tries.saturating_add(1);
        (entry.label, entry.tries)
    }

    /// The refused sends counted for `attempt`, now forgotten.
    fn take_send_errors(&self, attempt: Option<PunchAttemptId>) -> Vec<(&'static str, usize)> {
        attempt
            .and_then(|id| lock(&self.send_errors).remove(&id))
            .unwrap_or_default()
    }

    /// The relayed connection `conn` came with an observe token (its relay
    /// leg's, `WsPipe::take_observe_token`). A host observes at once, so
    /// it rarely waits on the offer's path.
    pub fn set_token(self: &Arc<Self>, leg: Leg, conn: ConnectionId, token: ObserveToken) {
        let key = (leg, conn);
        {
            let mut tokens = lock(&self.tokens);
            // Bounded: one per live relayed connection; the oldest goes
            // first if need be.
            if tokens.len() >= MAX_TOKENS && !tokens.contains_key(&key) {
                if let Some(old) = tokens.iter().min_by_key(|(_, e)| e.serial).map(|(k, _)| *k) {
                    tokens.remove(&old);
                }
            }
            let serial = self
                .serials
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            tokens.insert(
                key,
                TokenEntry {
                    token,
                    serial,
                    last: None,
                    running: None,
                },
            );
        }
        // A replaced token's observation still running ends now.
        self.token_changes.send_modify(|n| *n = n.wrapping_add(1));
        let me = Arc::downgrade(self);
        tokio::spawn(async move {
            if let Some(me) = me.upgrade() {
                let _ = me.observed(leg, conn).await;
            }
        });
    }

    /// `conn` closed: forget its token.
    pub fn forget_token(&self, leg: Leg, conn: ConnectionId) {
        lock(&self.tokens).remove(&(leg, conn));
        self.token_changes.send_modify(|n| *n = n.wrapping_add(1));
    }

    /// This device's public address as the relay of `conn` saw it: a
    /// fresh one cached on this socket generation, or a new observation.
    /// The whole wait, queueing for the socket's turn included, is at most
    /// the 1 s observation timeout. A result is kept only if the token and
    /// the socket are still the ones it was made with.
    async fn observed(&self, leg: Leg, conn: ConnectionId) -> Result<SocketAddr, ObserveMiss> {
        let wait = Duration::from_millis(crate::relay::observe::OBSERVE_TIMEOUT_MS);
        let deadline = tokio::time::Instant::now() + wait;
        let key = (leg, conn);
        loop {
            let generation = self.socket.generation();
            let (token, serial, tx) = {
                let mut tokens = lock(&self.tokens);
                let entry = tokens.get_mut(&key).ok_or(ObserveMiss::NoToken)?;
                if let Some((addr, at, gen)) = entry.last {
                    if gen == generation && at.elapsed() < OBSERVATION_FRESH {
                        return Ok(addr);
                    }
                }
                // The same token is being observed on this socket now (the
                // one started when the token came): wait for that result,
                // within the same 1 s, rather than queue a second probe run.
                let joined = entry
                    .running
                    .as_ref()
                    .filter(|(_, gen)| *gen == generation)
                    .map(|(rx, _)| rx.clone());
                match joined {
                    Some(rx) => (None, entry.serial, Err((rx, entry.serial))),
                    None => {
                        let (tx, rx) = watch::channel(None);
                        entry.running = Some((rx, generation));
                        (Some(entry.token.clone()), entry.serial, Ok(tx))
                    }
                }
            };
            let tx = match tx {
                Ok(tx) => tx,
                Err((mut rx, joined_serial)) => {
                    let ended =
                        match tokio::time::timeout_at(deadline, rx.wait_for(Option::is_some)).await
                        {
                            // Still running at the end of this caller's 1 s: the
                            // answer may yet come, too late for this attempt.
                            Err(_) => return Err(ObserveMiss::Late),
                            Ok(Ok(ended)) => *ended,
                            Ok(Err(_)) => None,
                        };
                    match ended {
                        // Delivered only if the token and the socket are
                        // still the ones the run observed for: a result for
                        // a replaced token is not this device's address now.
                        Some(RunEnd::Done(Ok(addr)))
                            if self.socket.generation() == generation
                                && lock(&self.tokens)
                                    .get(&key)
                                    .is_some_and(|e| e.serial == joined_serial) =>
                        {
                            return Ok(addr)
                        }
                        // No result from that run (it ran out of its own
                        // caller's time, or its token or socket went), a
                        // result for a token or socket that is gone, or the
                        // run dropped part way: observe here, in what is
                        // left of this caller's 1 s.
                        _ => continue,
                    }
                }
            };
            let mut running = Running {
                puncher: self,
                key,
                serial,
                tx,
                result: None,
            };
            let result = match token {
                Some(token) => {
                    self.observe_now(&token, key, serial, generation, deadline)
                        .await
                }
                None => Err(ObserveMiss::NoToken),
            };
            running.result = Some(result);
            return result;
        }
    }

    /// One observation run of `token` (the entry `key` with `serial`) on
    /// socket `generation`, ending by `deadline`; its result is cached when
    /// the token and the socket are still the ones it was made with.
    async fn observe_now(
        &self,
        token: &ObserveToken,
        key: (Leg, ConnectionId),
        serial: u64,
        generation: u64,
        deadline: tokio::time::Instant,
    ) -> Result<SocketAddr, ObserveMiss> {
        // Observation is IPv4 only (wire.md 14.1): no probe to an IPv6
        // relay address, and no IPv6 result (a NAT64 path would report an
        // address the peer cannot use).
        if !token.relay_udp().is_ipv4() && !cfg!(mousse_control = "observe-over-ipv6") {
            return Err(ObserveMiss::Ipv6Relay);
        }
        let observer = self.observer.get().ok_or(ObserveMiss::Off)?;
        // The token replaced or forgotten (its relayed connection closed),
        // or the socket rebound, while this runs: it ends at once and
        // gives the socket's observation turn back, so the observations
        // that matter now are not kept waiting behind it.
        let mut sockets = self.socket.subscribe();
        let mut changes = self.token_changes.subscribe();
        // A change just before the subscriptions would not wake them: check
        // once now, before the probe takes the turn.
        if self.socket.generation() != generation {
            return Err(ObserveMiss::SocketChanged);
        }
        if lock(&self.tokens)
            .get(&key)
            .is_none_or(|e| e.serial != serial)
        {
            return Err(ObserveMiss::Replaced);
        }
        let gone = async {
            loop {
                tokio::select! {
                    changed = sockets.changed() => {
                        if changed.is_err() || self.socket.generation() != generation {
                            return ObserveMiss::SocketChanged;
                        }
                    }
                    changed = changes.changed() => {
                        let alive = lock(&self.tokens)
                            .get(&key)
                            .is_some_and(|e| e.serial == serial);
                        if changed.is_err() || !alive {
                            return ObserveMiss::Replaced;
                        }
                    }
                }
            }
        };
        let observed = tokio::select! {
            observed = observer.observe_by(token, deadline) => observed,
            why = gone => return Err(why),
        };
        let addr = match observed {
            crate::relay::Observed::Got(addr) => addr,
            crate::relay::Observed::Queued => return Err(ObserveMiss::Queued),
            crate::relay::Observed::NoReply => return Err(ObserveMiss::NoReply),
        };
        if !(addr.is_ipv4() || cfg!(mousse_control = "observe-over-ipv6")) {
            return Err(ObserveMiss::NoReply);
        }
        if self.socket.generation() != generation {
            return Err(ObserveMiss::SocketChanged);
        }
        // A token replaced while this probe ran: its result is not ours.
        let mut tokens = lock(&self.tokens);
        let entry = tokens
            .get_mut(&key)
            .filter(|e| e.serial == serial)
            .ok_or(ObserveMiss::Replaced)?;
        entry.last = Some((addr, Instant::now(), generation));
        Ok(addr)
    }

    /// The shared socket.
    pub fn socket(&self) -> &Arc<Socket> {
        &self.socket
    }

    /// Turn punching on or off (the kill switch). Off: offers are
    /// answered disabled and no attempt starts.
    pub fn set_enabled(&self, on: bool) {
        let mut switch = lock(&self.switch);
        if *switch == on {
            // No change: a pending resume stays pending.
            return;
        }
        *switch = on;
        self.enabled.store(on, std::sync::atomic::Ordering::SeqCst);
        if on {
            self.resume_tx.send_modify(|n| *n += 1);
        } else {
            // Off: attempts stop (each caller loop checks the switch),
            // armed state goes, and the socket closes until it is on again.
            self.cancel_all();
            self.socket.suspend();
        }
    }

    /// The one task that reopens the socket after an "on". It finishes
    /// each resume only if the switch is still on, read under the socket's
    /// bound, it closes what it bound before anyone sees it.
    async fn run_resume(
        socket: Arc<Socket>,
        enabled: Arc<std::sync::atomic::AtomicBool>,
        hooks: Arc<Mutex<Hooks>>,
        mut rx: watch::Receiver<u64>,
    ) {
        while rx.changed().await.is_ok() {
            if let Some(hook) = lock(&hooks).before_resume.as_mut() {
                hook();
            }
            // The switch is read inside the socket's own critical section
            // that leaves "suspended", and an "off" stores the switch before
            // it suspends under that same lock: whichever comes second wins,
            // and an "off" is never undone by an older resume.
            let _ = socket
                .resume_if(|| enabled.load(std::sync::atomic::Ordering::SeqCst))
                .await;
        }
    }

    /// Tests: lose the punch ACKs sent by this endpoint.
    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn test_drop_acks(&self) {
        lock(&self.hooks).drop_acks = true;
    }

    /// Tests: run `hook` on the host right after the ready message went
    /// out, before the offer is waited for. Debug builds only.
    #[cfg(any(test, debug_assertions))]
    #[doc(hidden)]
    pub fn set_after_ready_hook(&self, hook: impl FnMut() + Send + 'static) {
        lock(&self.hooks).after_ready = Some(Box::new(hook));
    }

    /// Tests: run `hook` on the host between its last permission check and
    /// taking the offer off the stream. Debug builds only.
    #[cfg(any(test, debug_assertions))]
    #[doc(hidden)]
    pub fn set_before_take_hook(&self, hook: impl FnMut() + Send + 'static) {
        lock(&self.hooks).before_take = Some(Box::new(hook));
    }

    /// Tests: run `hook` each time the host read an offer's bytes off the
    /// stream. Debug builds only.
    #[cfg(any(test, debug_assertions))]
    #[doc(hidden)]
    pub fn set_offer_read_hook(&self, hook: impl FnMut() + Send + 'static) {
        lock(&self.hooks).offer_read = Some(Box::new(hook));
    }

    /// Tests: run `hook` inside the critical section that checks an
    /// offer's grant and arms it. Debug builds only.
    #[cfg(any(test, debug_assertions))]
    #[doc(hidden)]
    pub fn set_in_arm_hook(&self, hook: impl FnMut() + Send + 'static) {
        lock(&self.hooks).in_arm = Some(Box::new(hook));
    }

    /// Tests: run `hook` after a caller's authorization returned and
    /// before its result is used. Debug builds only.
    #[cfg(any(test, debug_assertions))]
    #[doc(hidden)]
    pub fn set_after_authorize_hook(&self, hook: impl FnMut() + Send + 'static) {
        lock(&self.hooks).after_authorize = Some(Box::new(hook));
    }

    /// Tests: caller hooks to hold back the connect to a tuple, stall a
    /// tuple's authorization, and (host) refuse a registration without
    /// taking its attempt. Debug builds only.
    #[cfg(any(test, debug_assertions))]
    #[doc(hidden)]
    pub fn set_race_hooks(
        &self,
        before_connect: impl FnMut(SocketAddr) -> Vec<Duration> + Send + 'static,
        stall_authorization: impl FnMut() -> Option<Duration> + Send + 'static,
        refuse_register: impl FnMut() -> bool + Send + 'static,
    ) {
        let mut hooks = lock(&self.hooks);
        hooks.before_connect = Some(Box::new(before_connect));
        hooks.stall_authorization = Some(Box::new(stall_authorization));
        hooks.refuse_register = Some(Box::new(refuse_register));
    }

    /// Tests (caller): hold back the next tuple's `HELLO`, after its
    /// handshakes passed, by what `hook` says. Debug builds only.
    #[cfg(any(test, debug_assertions))]
    #[doc(hidden)]
    pub fn set_hello_hold_hook(&self, hook: impl FnMut() -> Option<Duration> + Send + 'static) {
        lock(&self.hooks).hold_hello = Some(Box::new(hook));
    }

    /// Tests: run `hook` under the host lock right after a tuple claimed
    /// its attempt, before its gate goes in. Debug builds only.
    #[cfg(any(test, debug_assertions))]
    #[doc(hidden)]
    pub fn set_after_claim_hook(&self, hook: impl FnMut() + Send + 'static) {
        lock(&self.hooks).after_claim = Some(Box::new(hook));
    }

    /// Tests: run `hook` in the resume task before it reopens the socket.
    /// Debug builds only.
    #[cfg(any(test, debug_assertions))]
    #[doc(hidden)]
    pub fn set_before_resume_hook(&self, hook: impl FnMut() + Send + 'static) {
        lock(&self.hooks).before_resume = Some(Box::new(hook));
    }

    /// Tests: run `hook` under the host lock right before a QUIC path's
    /// attempt is checked at registration. Debug builds only.
    #[cfg(any(test, debug_assertions))]
    #[doc(hidden)]
    pub fn set_before_register_hook(&self, hook: impl FnMut() + Send + 'static) {
        lock(&self.hooks).before_register = Some(Box::new(hook));
    }

    /// Tests: run `hook` after a won QUIC path registered, before its
    /// attempt retires. Debug builds only.
    #[cfg(any(test, debug_assertions))]
    #[doc(hidden)]
    pub fn set_before_retire_hook(&self, hook: impl FnMut() + Send + 'static) {
        lock(&self.hooks).before_retire = Some(Box::new(hook));
    }

    /// Tests: take every armed tuple's place, as another handshake from it
    /// would; held until the returned holds drop. Debug builds only.
    #[cfg(any(test, debug_assertions))]
    #[doc(hidden)]
    pub fn occupy_armed_tuples_for_tests(&self) -> Vec<SourceHold> {
        self.admission.hold_armed_for_tests()
    }

    /// Tests: tuples holding a QUIC admission place now. Debug builds only.
    #[cfg(any(test, debug_assertions))]
    #[doc(hidden)]
    pub fn admission_busy_for_tests(&self) -> usize {
        self.admission.busy()
    }

    /// Tests: whether each armed attempt's live flag is still set. Debug
    /// builds only.
    #[cfg(any(test, debug_assertions))]
    #[doc(hidden)]
    pub fn live_flags_for_tests(&self) -> Vec<Arc<std::sync::atomic::AtomicBool>> {
        lock(&self.host)
            .attempts
            .values()
            .map(|(_, e)| e.live.clone())
            .collect()
    }

    /// Whether punching is on.
    pub fn enabled(&self) -> bool {
        self.enabled.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn now(&self) -> Millis {
        self.clock.mono()
    }

    /// Cancel every armed attempt and allowed source (network change,
    /// suspend, kill switch).
    pub fn cancel_all(&self) {
        // Under the host's lock (host, then punch, the arm's order): a
        // registration that claimed its attempt has its gate in before this
        // runs, and one that has not yet claimed sees the flag cleared.
        let served = lock(&self.served).clone();
        match served {
            Some(h) => h.with_lock(|| self.cancel_attempts()),
            None => self.cancel_attempts(),
        }
        self.admission.disarm_all();
        self.socket.revoke_all();
        lock(&self.callers).clear();
    }

    fn cancel_attempts(&self) {
        let mut host = lock(&self.host);
        host.punch.cancel_all();
        // A handshake already admitted must not register after this.
        for (_, e) in host.attempts.values() {
            e.live.store(false, std::sync::atomic::Ordering::SeqCst);
        }
        host.attempts.clear();
        host.expires.clear();
        // Each pending attempt keeps what it had seen (a won one stays won)
        // and its own refused sends, before an id can be reused.
        let now = self.now();
        let epoch = host.epoch;
        for id in std::mem::take(&mut host.pending) {
            let report = host.punch.report(id, now);
            let errors = lock(&self.send_errors).remove(&id).unwrap_or_default();
            if host.ended.len() >= MAX_TOKENS {
                // Diagnostics only: start over rather than grow.
                host.ended.clear();
            }
            host.ended.insert((id, epoch), (report, errors));
        }
        host.epoch = host.epoch.wrapping_add(1);
    }

    /// The network changed (§5.4): new socket, attempts cancelled.
    pub fn network_changed(&self) {
        self.cancel_all();
        self.socket.network_changed();
        // The rebound endpoint keeps no server config; without one it
        // refuses every handshake. Handshakes run with their attempt's
        // config; this one pins nothing.
        self.install_listener();
    }

    fn install_listener(&self) {
        // A caller-only puncher has no accept loop and takes no handshakes.
        if !self.serving.load(std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        if let Ok(config) = server_config(&OuterKey::generate(), OuterPins::new(), 16) {
            self.socket.set_server(Some(config));
        }
    }

    /// Going to the background (§5.4).
    pub fn suspend(&self) {
        self.cancel_all();
        self.socket.suspend();
    }

    /// Back in the foreground.
    pub async fn resume(&self) -> Result<(), crate::quic::SocketError> {
        // Gated like the switch's own resume: off stays closed.
        let enabled = self.enabled.clone();
        self.socket
            .resume_if(|| enabled.load(std::sync::atomic::Ordering::SeqCst))
            .await
    }

    /// This device's candidates and view for an attempt on the relayed
    /// connection `conn`: its own addresses, plus the public address its
    /// relay observed (first), when it has a token.
    async fn local_view(
        &self,
        leg: Leg,
        conn: ConnectionId,
    ) -> (Vec<Candidate>, LocalView, Result<(), ObserveMiss>, u32) {
        // The port and the observation come from one socket generation: a
        // rebind in between drops the observation (its port is gone).
        let generation = self.socket.generation();
        // Each family on its own: an IPv6 bind failure leaves IPv4 as is.
        let ports = Ports {
            v4: self.socket.local_addr(false).ok().map(|a| a.port()),
            v6: self.socket.local_addr(true).ok().map(|a| a.port()),
        };
        let (mut candidates, lan) = (self.view)(ports);
        *self.lan.write().unwrap_or_else(|e| e.into_inner()) = lan.clone();
        let asked = Instant::now();
        let public = self.observed(leg, conn).await.and_then(|addr| {
            if self.socket.generation() == generation {
                Ok(addr)
            } else {
                Err(ObserveMiss::SocketChanged)
            }
        });
        if let Ok(addr) = public {
            candidates.insert(0, Candidate::new(addr));
        }
        (
            candidates,
            LocalView {
                observed: public.is_ok(),
                lan,
            },
            public.map(|_| ()),
            u32::try_from(asked.elapsed().as_millis()).unwrap_or(u32::MAX),
        )
    }

    /// Send one punch packet; true when the socket took it. A send the
    /// OS refuses is also counted for the packet's attempt (its id is in
    /// the clear), for that attempt's report: a refusal looks like a lost
    /// packet to the peer, so only this side can say it happened.
    async fn send(&self, t: Transmit) -> bool {
        let Err(e) = self.socket.send_raw(&t.packet, t.to).await else {
            return true;
        };
        let Some(id) = peek_attempt(&t.packet) else {
            return false;
        };
        let kind = send_error_kind(&e);
        let mut errors = lock(&self.send_errors);
        if errors.len() >= MAX_SEND_ERROR_ATTEMPTS && !errors.contains_key(&id) {
            // Diagnostics only: start over rather than grow.
            errors.clear();
        }
        let counts = errors.entry(id).or_default();
        match counts.iter_mut().find(|(k, _)| *k == kind) {
            Some((_, n)) => *n += 1,
            None => counts.push((kind, 1)),
        }
        false
    }

    async fn send_outcome(&self, out: PacketOutcome) {
        let reply = out.reply;
        #[cfg(debug_assertions)]
        let reply = reply.filter(|_| !lock(&self.hooks).drop_acks);
        for t in [reply, out.ping_back].into_iter().flatten() {
            self.send(t).await;
        }
    }

    // ---- host side ----

    /// Serve one `mousse-punch` stream the caller of `conn` opened.
    pub async fn serve_punch(&self, host: &Host, conn: &Connection, stream: MuxStream) {
        let (mut reader, writer) = stream.split();
        let peer = conn.peer();
        // Below the ready step's minor nobody punches; a caller that does
        // anyway sends its offer at once, which is refused unread (§14.1).
        if let Some(reason) = conn.minor_gate_reason(PUNCH_FEATURE, PUNCH_MIN_MINOR) {
            let denied = Denied::new("peer_minor_too_old", reason);
            self.refuse(&writer, ErrorCode::RefusedStream, peer, denied);
            return;
        }
        if let Some(denied) = self.host_refusal(host, conn) {
            self.refuse(&writer, ErrorCode::RefusedStream, peer, denied);
            return;
        }
        // Tell the caller this host allows direct QUIC before it gathers or
        // sends any candidates.
        if write_message(&writer, PUNCH_READY).await.is_err() {
            return;
        }
        if let Some(hook) = lock(&self.hooks).after_ready.as_mut() {
            hook();
        }
        // The whole offer is queued, untouched, within one deadline. Then
        // the permission check and taking the offer off the stream are one
        // step under the locks a grant edit and a route removal take: a
        // permission taken away while it arrives, even part way, or at any
        // moment up to the take, refuses it with not a byte of it read.
        let len = std::sync::atomic::AtomicUsize::new(0);
        let queued = tokio::time::timeout(
            PUNCH_MESSAGE_WAIT,
            reader.wait_queued(4 + MAX_PUNCH_MESSAGE, |buf| {
                let whole = whole_message(buf);
                if whole {
                    let n = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
                    len.store(n, std::sync::atomic::Ordering::Relaxed);
                }
                whole
            }),
        )
        .await;
        let len = len.into_inner();
        let taken = match queued {
            Ok(true) if len > MAX_PUNCH_MESSAGE => Err((
                ErrorCode::ProtocolError,
                Denied::new("bad_offer", "the offer is too large"),
            )),
            Ok(true) => self.take_offer(host, conn, &mut reader, 4 + len),
            Ok(false) => Err((
                ErrorCode::ProtocolError,
                Denied::new("no_offer", "the stream ended before a whole offer came"),
            )),
            Err(_) => Err((
                ErrorCode::ProtocolError,
                Denied::new("no_offer", "no whole offer came in time"),
            )),
        };
        let (grant, framed) = match taken {
            Ok(taken) => taken,
            Err((code, denied)) => {
                self.refuse(&writer, code, peer, denied);
                return;
            }
        };
        if let Some(hook) = lock(&self.hooks).offer_read.as_mut() {
            hook();
        }
        let offer = match Offer::decode(&framed[4..]) {
            Ok(offer) => offer,
            Err(e) => {
                let denied = Denied::new("bad_offer", format!("the offer is malformed: {e}"));
                self.refuse(&writer, ErrorCode::ProtocolError, peer, denied);
                return;
            }
        };
        // The socket the LAN snapshot belongs to: a route check on a socket
        // rebound since then would compare it with the old interfaces.
        let lan_generation = self.socket.generation();
        let (candidates, view, observed, observe_ms) = self.local_view(Leg::Host, conn.id()).await;
        let (own, lan) = (OwnCandidates::of(&candidates), view.lan.clone());
        let (label, try_no) = self.next_try(*conn.peer());
        let key = OuterKey::generate();
        let now = self.now();
        // The grant check and the arm are one critical section under the
        // host's lock, the one removals and role edits take: a removal
        // either comes first (no arm) or after, and then its grant hook
        // (run under that same lock) disarms what this armed.
        let armed = host
            .with_owner_grant(conn.id(), grant, || {
                if let Some(hook) = lock(&self.hooks).in_arm.as_mut() {
                    hook();
                }
                let mut st = lock(&self.host);
                // The peer's policy, read under the locks `cancel_all` and
                // `set_peer_blocked` take.
                self.peer_policy_in(&st, conn.peer())?;
                let epoch = st.epoch;
                let answer = st.punch.arm(
                    ArmRequest {
                        offer: &offer,
                        conn: conn.id(),
                        grant,
                        host_pin: to_core(key.pin()),
                        candidates: &candidates,
                        view,
                    },
                    now,
                );
                if matches!(answer.status, AnswerStatus::Go { .. }) {
                    if st.pending.len() < MAX_TOKENS {
                        st.pending.push(offer.attempt);
                    }
                    let pins = OuterPins::new();
                    pins.insert(from_core(offer.caller_pin));
                    if let Ok(config) = server_config(&key, pins, 16) {
                        let info = ArmedInfo {
                            attempt: offer.attempt,
                            caller_pin: offer.caller_pin,
                            conn: conn.id(),
                            grant,
                        };
                        st.expires.insert(offer.attempt, now.plus(ARMED_EXPIRY_MS));
                        st.attempts.insert(
                            offer.attempt,
                            (
                                config,
                                Expect {
                                    info,
                                    peer: *conn.peer(),
                                    live: Arc::new(std::sync::atomic::AtomicBool::new(true)),
                                    deadline: Instant::now()
                                        + Duration::from_millis(ARMED_EXPIRY_MS),
                                    deadline_mono: now.plus(ARMED_EXPIRY_MS),
                                },
                            ),
                        );
                    }
                }
                Ok((answer, epoch))
            })
            .unwrap_or_else(|| Err(way_off()));
        let (answer, armed_epoch) = match armed {
            Ok(armed) => armed,
            Err(denied) => {
                self.refuse(&writer, ErrorCode::RefusedStream, peer, denied);
                return;
            }
        };
        self.host_wake.notify_one();
        let go = matches!(answer.status, AnswerStatus::Go { .. });
        let mut answered = false;
        if let Ok(bytes) = answer.encode() {
            if write_message(&writer, &bytes).await.is_ok() {
                writer.finish();
                answered = true;
            }
        }
        // Where this host's routes to the caller's on-link LAN candidates
        // leave from (counts only, nothing sent): only for an armed attempt
        // whose answer went out, on a socket still bound, so a refused, busy
        // or stopped one costs no route lookups.
        let bound = self
            .socket
            .local_addr(false)
            .ok()
            .filter(|_| self.socket.generation() == lan_generation)
            .map(|a| a.ip());
        let host_routes = if let (true, true, Some(bound)) = (go, answered, bound) {
            let kept: Vec<SocketAddr> =
                mousse_net_core::punch::filter_candidates(&offer.candidates, &lan)
                    .accepted
                    .into_iter()
                    .map(|(c, _)| c.socket_addr())
                    .collect();
            lan_routes(&kept, &lan, bound)
        } else {
            LanRoutes::default()
        };
        // The relay leg closing ends the attempt (§4.3): watch it for the
        // attempt's armed lifetime.
        if go {
            let wait = Duration::from_millis(ARMED_EXPIRY_MS);
            if tokio::time::timeout(wait, conn.closed()).await.is_ok() {
                self.disarm_conn(conn.id());
            }
        }
        // What the attempt saw, now that it is over (or, refused, at once).
        // Only the offer that armed the attempt reads its stats and its
        // refused sends: a refused offer repeating an armed attempt's id
        // takes nothing from it, and an attempt cancelled by a network
        // change reports that, not what a later attempt with its id did.
        let refused = PingStats {
            dropped: drop_counts(&offer.candidates, &lan),
            ..PingStats::default()
        };
        let (outcome, stats, send_errors) = match answer.status {
            AnswerStatus::Go { .. } => {
                let mut st = lock(&self.host);
                let (report, errors) = if st.epoch == armed_epoch {
                    st.pending.retain(|id| *id != offer.attempt);
                    let report = st.punch.report(offer.attempt, self.now());
                    (report, self.take_send_errors(Some(offer.attempt)))
                } else {
                    st.ended
                        .remove(&(offer.attempt, armed_epoch))
                        .unwrap_or_default()
                };
                drop(st);
                match report {
                    Some((stats, Some(end))) => (end.name(), stats, errors),
                    Some((stats, None)) => ("armed", stats, errors),
                    None => ("cancelled", PingStats::default(), errors),
                }
            }
            AnswerStatus::Busy { .. } => ("busy", refused, Vec::new()),
            AnswerStatus::NoUdp => ("no_udp", refused, Vec::new()),
            AnswerStatus::Disabled => ("host_off", refused, Vec::new()),
        };
        self.report(PunchReport {
            leg: Leg::Host,
            peer: *conn.peer(),
            peer_label: label,
            try_no,
            outcome,
            observed,
            observe_ms,
            own,
            lan_way: lan.lan_way,
            lan_interfaces: lan.interfaces.len(),
            answered: true,
            late_answer: false,
            peer_offered: offer.candidates.len(),
            stats,
            lan_routes: host_routes,
            send_errors,
        });
    }

    /// Check that the peer of `conn` may still punch and take its queued
    /// offer (`n` bytes, framed) off `reader`, as one step under the host's
    /// lock (grant edits) and this puncher's host lock (route removals, the
    /// switch): no revocation lands between the check and the take.
    fn take_offer(
        &self,
        host: &Host,
        conn: &Connection,
        reader: &mut StreamReader,
        n: usize,
    ) -> Result<(GrantId, Vec<u8>), (ErrorCode, Denied)> {
        let refused = |denied| (ErrorCode::RefusedStream, denied);
        // Offers come only over a relay leg (§4.3); a connection's listener
        // never changes.
        if host.listener_kind(conn.id()) != Some(crate::ListenerKind::Relay) {
            return Err(refused(Denied::new(
                "not_relayed",
                "the offer did not come over a relay",
            )));
        }
        let grant = Self::grant_for(host, conn.id()).ok_or_else(|| refused(way_off()))?;
        host.with_owner_grant(conn.id(), grant, || {
            let st = lock(&self.host);
            self.peer_policy_in(&st, conn.peer()).map_err(refused)?;
            // Run outside the hooks lock: a hook may call into this puncher.
            let hook = lock(&self.hooks).before_take.take();
            if let Some(mut hook) = hook {
                hook();
                lock(&self.hooks).before_take = Some(hook);
            }
            let framed = reader.take_queued(n).ok_or_else(|| {
                (
                    ErrorCode::ProtocolError,
                    Denied::new("no_offer", "the queued offer went away"),
                )
            })?;
            Ok((grant, framed))
        })
        .unwrap_or_else(|| Err(refused(way_off())))
    }

    /// The live grant an offer on `conn` may arm under: only a connection
    /// bound to a live grant, never a join-only or unpaired one, whose
    /// `ways` include `quic` ([`crate::host::punch_allowed`]). Must-fail
    /// control (`punch-on-join-only`): any connection gets one.
    pub fn grant_for(host: &Host, conn: ConnectionId) -> Option<GrantId> {
        if cfg!(mousse_control = "punch-on-join-only") {
            return Some(host.grant_of(conn).map_or(GrantId(0), |g| g.id));
        }
        host.grant_of(conn)
            .filter(crate::host::punch_allowed)
            .map(|g| g.id)
    }

    /// Attempts armed on the host side now.
    pub fn armed(&self) -> usize {
        lock(&self.host).attempts.len()
    }

    async fn host_poll(&self) -> Option<Millis> {
        let sends = {
            let mut st = lock(&self.host);
            let now = self.now();
            let sends = st.punch.poll(&mut os_rng(), now);
            // Forget the configs of expired attempts, as the machine does.
            let expired: Vec<_> = st
                .expires
                .iter()
                .filter(|(_, until)| now >= **until)
                .map(|(id, _)| *id)
                .collect();
            self.retire(&mut st, &expired);
            drop(st);
            sends
        };
        for t in sends {
            self.send(t).await;
        }
        lock(&self.host).punch.next_wake()
    }

    async fn run_host_timer(me: std::sync::Weak<Self>) {
        loop {
            let Some(this) = me.upgrade() else { return };
            let wake = this.host_poll().await;
            let notify = this.host_wake.clone();
            let notified = notify.notified();
            let now = this.now();
            let sleep = wake.map_or(Duration::from_secs(3600), |w| {
                Duration::from_millis(w.ms().saturating_sub(now.ms()).max(1))
            });
            drop(this);
            tokio::select! {
                _ = notified => {}
                _ = tokio::time::sleep(sleep) => {}
            }
        }
    }

    fn host_datagram(&self, d: &Datagram) -> PacketOutcome {
        let now = self.now();
        let mut st = lock(&self.host);
        let out = st.punch.on_datagram(&mut os_rng(), d.from, &d.bytes, now);
        if let Some(learned) = out.learned {
            if let Some(info) = st.punch.punched(learned, now) {
                self.arm_source(&st, learned, info);
            }
        }
        out
    }

    fn arm_source(&self, st: &HostState, source: SocketAddr, info: ArmedInfo) -> bool {
        let Some((config, expect)) = st.attempts.get(&info.attempt) else {
            return false;
        };
        self.admission.arm(source, config.clone(), expect.clone());
        self.socket.allow_source(source, expect.deadline);
        true
    }

    fn initial_datagram(&self, from: SocketAddr, proof: InitialProof) -> bool {
        if !self.enabled() && !cfg!(mousse_control = "punch-ignores-kill-switch") {
            return false;
        }
        let mut st = lock(&self.host);
        let Some(info) = st.punch.prove_initial(from, proof, self.now()) else {
            return false;
        };
        self.arm_source(&st, from, info)
    }

    async fn run_datagrams(me: std::sync::Weak<Self>, mut rx: mpsc::Receiver<Datagram>) {
        while let Some(d) = rx.recv().await {
            let Some(this) = me.upgrade() else { return };
            let to_caller =
                peek_attempt(&d.bytes).and_then(|id| lock(&this.callers).get(&id).cloned());
            match to_caller {
                Some(tx) => {
                    let _ = tx.try_send(d);
                }
                None => {
                    let out = this.host_datagram(&d);
                    this.send_outcome(out).await;
                    this.host_wake.notify_one();
                }
            }
        }
    }

    /// End the admission and the socket's long-header allowance of the
    /// sources of `attempts` (expired, won or disarmed). A tuple a newer
    /// attempt took over carries that attempt's tag, so it stays.
    ///
    /// Called with the host state locked: [`Puncher::host_datagram`] arms
    /// tuples under the same lock, so a tuple a newer attempt re-arms
    /// cannot be revoked here by mistake.
    fn retire(&self, st: &mut HostState, attempts: &[PunchAttemptId]) {
        for id in attempts {
            st.expires.remove(id);
            if let Some((_, e)) = st.attempts.remove(id) {
                e.live.store(false, std::sync::atomic::Ordering::SeqCst);
            }
        }
        if attempts.is_empty() {
            return;
        }
        for addr in self
            .admission
            .disarm_where(|e: &Expect| attempts.contains(&e.info.attempt))
        {
            self.socket.revoke(addr);
        }
    }

    /// Sources armed for QUIC admission now.
    pub fn armed_sources(&self) -> usize {
        self.admission.armed()
    }

    /// Disarm attempts whose grant is gone.
    async fn run_removals(me: std::sync::Weak<Self>, host: Host) {
        let mut changes = host.grants_changed();
        while changes.changed().await.is_ok() {
            let Some(this) = me.upgrade() else { return };
            this.disarm_removed(&host);
        }
    }

    /// Disarm every attempt whose grant is no longer live. Must-fail
    /// control (`punch-survives-removal`): attempts stay armed.
    pub fn disarm_removed(&self, host: &Host) {
        if cfg!(mousse_control = "punch-survives-removal") {
            return;
        }
        // Grants read under the host lock and punch state taken inside it
        // (the arm's lock order): no grant added in between looks removed.
        host.with_grant_ids(|live| self.disarm_not_in(live));
    }

    fn disarm_not_in(&self, live: &[GrantId]) {
        let mut st = lock(&self.host);
        let gone: Vec<GrantId> = st
            .attempts
            .values()
            .map(|(_, e)| e.info.grant)
            .filter(|g| !live.contains(g))
            .collect();
        for g in &gone {
            st.punch.grant_removed(*g);
        }
        let ended: Vec<PunchAttemptId> = st
            .attempts
            .iter()
            .filter(|(_, (_, e))| gone.contains(&e.info.grant))
            .map(|(id, _)| *id)
            .collect();
        self.retire(&mut st, &ended);
    }

    /// Whether `peer` is blocked from punching into this host because its
    /// `quic://direct` route was removed locally.
    pub fn is_peer_blocked(&self, peer: &IdentityPublicKey) -> bool {
        lock(&self.host).blocked_peers.contains_key(peer)
    }

    /// Block or unblock `peer` from punching into this host. Blocking also
    /// disarms any currently armed attempt from `peer`.
    pub fn set_peer_blocked(&self, peer: IdentityPublicKey, blocked: bool) {
        let mut st = lock(&self.host);
        if blocked {
            st.blocked_peers.insert(peer, PeerBlock::RouteRemoved);
            let ended: Vec<PunchAttemptId> = st
                .attempts
                .iter()
                .filter(|(_, (_, e))| e.peer == peer)
                .map(|(id, _)| *id)
                .collect();
            for id in &ended {
                st.punch.cancel(*id);
            }
            self.retire(&mut st, &ended);
        } else {
            st.blocked_peers.remove(&peer);
        }
    }

    /// Make `peers` exactly the peers this device does no direct QUIC with.
    /// Newly blocked ones lose their armed attempts. Returns them.
    pub fn set_blocked_peers(
        &self,
        peers: HashMap<IdentityPublicKey, PeerBlock>,
    ) -> Vec<IdentityPublicKey> {
        let mut st = lock(&self.host);
        let added: Vec<IdentityPublicKey> = peers
            .keys()
            .filter(|p| !st.blocked_peers.contains_key(p))
            .copied()
            .collect();
        st.blocked_peers = peers;
        let ended: Vec<PunchAttemptId> = st
            .attempts
            .iter()
            .filter(|(_, (_, e))| added.contains(&e.peer))
            .map(|(id, _)| *id)
            .collect();
        for id in &ended {
            st.punch.cancel(*id);
        }
        self.retire(&mut st, &ended);
        added
    }

    /// Disarm every attempt whose grant fails `keep`.
    fn disarm_where_grant(&self, keep: impl Fn(GrantId) -> bool) {
        let mut st = lock(&self.host);
        let gone: Vec<GrantId> = st
            .attempts
            .values()
            .map(|(_, e)| e.info.grant)
            .filter(|g| !keep(*g))
            .collect();
        for g in &gone {
            st.punch.grant_removed(*g);
        }
        let ended: Vec<PunchAttemptId> = st
            .attempts
            .iter()
            .filter(|(_, (_, e))| gone.contains(&e.info.grant))
            .map(|(id, _)| *id)
            .collect();
        self.retire(&mut st, &ended);
    }

    /// The relayed connection `conn` closed: its armed attempts end.
    fn disarm_conn(&self, conn: ConnectionId) {
        let mut st = lock(&self.host);
        let ended: Vec<PunchAttemptId> = st
            .attempts
            .iter()
            .filter(|(_, (_, e))| e.info.conn == conn)
            .map(|(id, _)| *id)
            .collect();
        st.punch.connection_closed(conn);
        self.retire(&mut st, &ended);
    }

    /// Tests: how many times an accept loop has tried its endpoint. Debug
    /// builds only.
    #[cfg(any(test, debug_assertions))]
    #[doc(hidden)]
    pub fn accept_turns_for_tests(&self) -> usize {
        self.accept_turns.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Accept QUIC on one family's endpoint. The IPv6 loop does not retry
    /// a failed bind on a timer: it waits until the socket changes (a
    /// network change, a resume) or an attempt bound the family.
    async fn run_accept(
        me: std::sync::Weak<Self>,
        host: Host,
        on_connection: OnConnection,
        ipv6: bool,
    ) {
        // Subscribed before the first try, so a change between a failed
        // try and the wait is not missed.
        let Some(mut changed) = me.upgrade().map(|this| this.socket.subscribe()) else {
            return;
        };
        loop {
            changed.borrow_and_update();
            let endpoint = {
                let Some(this) = me.upgrade() else { return };
                this.accept_turns
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                match this.socket.endpoint(ipv6) {
                    Ok(e) => {
                        // The endpoint's own config pins nothing: each
                        // handshake runs with its attempt's config.
                        this.install_listener();
                        e
                    }
                    Err(_) => {
                        drop(this);
                        // No timer: the next bind, network change or
                        // resume wakes this loop.
                        if cfg!(mousse_control = "punch-accept-polls") {
                            tokio::time::sleep(Duration::from_secs(1)).await;
                        } else if changed.changed().await.is_err() {
                            return;
                        }
                        continue;
                    }
                }
            };
            while let Some(incoming) = endpoint.accept().await {
                let Some(this) = me.upgrade() else { return };
                let Some(admitted) = this.admission.admit(&host, incoming) else {
                    continue;
                };
                let (host, on_connection, me) = (host.clone(), on_connection.clone(), me.clone());
                tokio::spawn(async move {
                    // The outer handshake, stream 0 and the inner accept
                    // (TLS and registration) all run under the attempt's
                    // absolute deadline.
                    let deadline = admitted.tag().deadline;
                    let registered = tokio::time::timeout_at(deadline.into(), async {
                        let (quic, expect, slot, hold) = admitted.accept().await.ok()?;
                        let source = quic.remote_address();
                        // Watched from here: a close before the inner
                        // handshake still leaves a summary (`conn_id=-`).
                        let watched = me.upgrade()?.socket.watch_close(&quic, "direct-in");
                        let rx = watched.clone();
                        let probe =
                            crate::conn::quic_probe(&quic).with_last_rx(move || rx.last_rx_age());
                        let pipe = QuicPipe::accept(quic).await.ok()?;
                        // Still armed: not expired, won, disarmed or cancelled.
                        let live = me.upgrade().is_some_and(|this| {
                            lock(&this.host).attempts.contains_key(&expect.info.attempt)
                        });
                        if !live {
                            return None;
                        }
                        // Checked by the host under its lock: the attempt is
                        // still armed and its deadline has not passed on the
                        // clock (a timer that fires late does not decide).
                        // The tuple's place again, taken when the connection
                        // registers and kept until its attempt retired.
                        let rehold: Arc<Mutex<Option<SourceHold>>> = Arc::default();
                        let check = {
                            let (me, live, until) =
                                (me.clone(), expect.live.clone(), expect.deadline_mono);
                            let rehold = rehold.clone();
                            move || {
                                let Some(this) = me.upgrade() else {
                                    return false;
                                };
                                if let Some(hook) = lock(&this.hooks).before_register.as_mut() {
                                    hook();
                                }
                                if lock(&this.hooks)
                                    .refuse_register
                                    .as_mut()
                                    .is_some_and(|hook| hook())
                                {
                                    return false;
                                }
                                // The tuple's place first: while another
                                // handshake from it holds it, this
                                // connection registers nothing and claims
                                // nothing (fail closed).
                                let Some(held) = this.admission.hold(source) else {
                                    return false;
                                };
                                let claimed = claim(&live, this.now(), until);
                                if claimed {
                                    *lock(&rehold) = Some(held);
                                    if let Some(hook) = lock(&this.hooks).after_claim.as_mut() {
                                        hook();
                                    }
                                }
                                claimed
                            }
                        };
                        let conn = host
                            .accept_quic(
                                pipe,
                                slot,
                                expect.peer,
                                expect.info.grant,
                                check,
                                Some(probe),
                                // The place is held through the handshakes
                                // only: a `HELLO` that never comes keeps the
                                // tuple from no other connection.
                                move || drop(hold),
                            )
                            .await
                            .ok()?;
                        let hold = lock(&rehold).take();
                        Some((conn, expect, hold, watched))
                    })
                    .await;
                    if let Ok(Some((conn, expect, hold, watched))) = registered {
                        watched.set_conn_id(conn.conn_id());
                        if let Some(this) = me.upgrade() {
                            if let Some(hook) = lock(&this.hooks).before_retire.as_mut() {
                                hook();
                            }
                            let mut st = lock(&this.host);
                            st.punch.won(expect.info.attempt);
                            this.retire(&mut st, &[expect.info.attempt]);
                        }
                        // The tuple's place is held until its attempt retired,
                        // so no second handshake from it gets in between.
                        drop(hold);
                        on_connection(conn);
                    }
                });
            }
            // The endpoint closed (suspend): bind again on next use.
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    // ---- caller side ----

    /// Run one attempt over the live relayed connection `relayed` to the
    /// host pinned as `pin`. The returned connection passed the pinned
    /// outer handshake and inner step 1; it is a candidate path, current
    /// only after [`Caller::reopened`].
    ///
    /// Direct QUIC with `pin` must be allowed throughout: by this puncher's
    /// [`Puncher::peer_policy`] and by the caller's own `policy` (its routes
    /// for the host, say). Both are asked before the stream opens, after the
    /// host's ready message and right before the offer goes, so a denial at
    /// any of those points sends no candidate ([`PunchError::Denied`]).
    pub async fn punch(
        &self,
        caller: &Arc<Caller>,
        relayed: &Connection,
        pin: IdentityPublicKey,
        policy: impl Fn() -> Result<(), Denied>,
    ) -> Result<(Connection, Reached), PunchError> {
        // Reported when this ends, also when the attempt is dropped part
        // way (the app cancelled it): then the outcome is `cancelled`.
        let mut guard = CallerReport {
            puncher: self,
            pin,
            outcome: None,
            diag: CallerDiag::default(),
        };
        let allowed = || {
            self.peer_policy(&pin)
                .and_then(|()| policy())
                .map_err(|denied| match denied.why {
                    "off" => PunchError::Disabled,
                    _ => PunchError::Denied(denied),
                })
        };
        let result = self
            .punch_inner(caller, relayed, pin, &mut guard.diag, allowed)
            .await;
        guard.outcome = Some(caller_outcome(&result));
        result
    }

    async fn punch_inner(
        &self,
        caller: &Arc<Caller>,
        relayed: &Connection,
        pin: IdentityPublicKey,
        diag: &mut CallerDiag,
        allowed: impl Fn() -> Result<(), PunchError>,
    ) -> Result<(Connection, Reached), PunchError> {
        allowed()?;
        if !relayed.supports_minor(PUNCH_MIN_MINOR) {
            return Err(PunchError::Unsupported);
        }
        let stream = relayed
            .open_stream(PriorityClass::Interactive, PUNCH_LABEL)
            .await?;
        let (mut reader, writer) = stream.split();
        // Wait for the host's ready confirmation before gathering or sending
        // any candidates, so a host without `quic` allowed never sees them.
        match read_message(&mut reader, PUNCH_MESSAGE_WAIT).await {
            Ok(bytes) if bytes == PUNCH_READY => {}
            Ok(_) => return Err(PunchError::Failed(PunchFailure::Refused(1))),
            Err(NetError::StreamReset(ErrorCode::RefusedStream)) => {
                return Err(PunchError::HostDisabled)
            }
            Err(NetError::Timeout(NO_MESSAGE_IN_TIME)) => return Err(PunchError::TimedOut),
            Err(e) => return Err(e.into()),
        }
        allowed()?;
        let lan_generation = self.socket.generation();
        let gather_started = Instant::now();
        let (candidates, view, observed, observe_ms) =
            self.local_view(Leg::Caller, relayed.id()).await;
        let candidate_time = gather_started.elapsed();
        diag.observe_ms = observe_ms;
        diag.started = true;
        (diag.label, diag.try_no) = self.next_try(pin);
        diag.observed = Some(observed);
        diag.own = OwnCandidates::of(&candidates);
        diag.lan = view.lan.clone();
        let key = OuterKey::generate();
        let since = self.now();
        let (mut attempt, offer) = CallerAttempt::start(
            &mut os_rng(),
            since,
            self.now(),
            to_core(key.pin()),
            &candidates,
            view,
        );
        let Some(offer) = offer else {
            return Err(PunchError::Failed(PunchFailure::NoPath));
        };
        let id = attempt.id();
        diag.attempt = Some(id);
        let (tx, mut rx) = mpsc::channel(64);
        lock(&self.callers).insert(id, tx);
        let _forget = Forget(self, id);

        let encoded = offer
            .encode()
            .map_err(|e| NetError::Refused(e.to_string()))?;
        allowed()?;
        // Start the offer/answer and UDP admission clock only after readiness
        // and candidate gathering finish, so a slow preflight cannot exhaust
        // the post-offer admission window.
        let offer_started = Instant::now();
        if let Err(e) = write_message(&writer, &encoded).await {
            // A host with punch off resets the stream at once; when that
            // reset lands before our offer is sent the write fails with
            // "no such stream". The reset code is the answer.
            return Err(write_refusal(e, peer_reset(&reader).await));
        }
        writer.finish();
        // UDP can get here before the relayed answer. Service pings while
        // waiting for the pin, without restarting a partially read answer.
        let answer = {
            let read = read_message(&mut reader, PUNCH_MESSAGE_WAIT);
            tokio::pin!(read);
            loop {
                tokio::select! {
                    result = &mut read => break result,
                    Some(d) = rx.recv() => {
                        let out = attempt.on_datagram(&mut os_rng(), d.from, &d.bytes, self.now());
                        diag.stats = attempt.stats();
                        self.send_outcome(out).await;
                    }
                }
            }
        };
        let answer = match answer {
            Ok(bytes) => Answer::decode(&bytes).map_err(|e| NetError::Refused(e.to_string()))?,
            Err(NetError::StreamReset(ErrorCode::RefusedStream)) => {
                return Err(PunchError::HostDisabled)
            }
            // Without the host's relayed pin there is no authenticated
            // target to dial, even if a punch ping came through.
            Err(NetError::Timeout(NO_MESSAGE_IN_TIME)) => return Err(PunchError::TimedOut),
            Err(e) => return Err(e.into()),
        };
        let answered_at = Instant::now();
        let exchange = answered_at - offer_started;
        diag.answered = true;
        match answer.status {
            AnswerStatus::Disabled => return Err(PunchError::HostDisabled),
            AnswerStatus::Busy { retry_after } => return Err(PunchError::Busy(retry_after)),
            _ => {}
        }
        attempt.on_answer(&answer, self.now());
        if let AnswerStatus::Go { candidates, .. } = &answer.status {
            diag.offered = candidates.len();
            // A go the attempt did not take came at or after its deadline.
            diag.late_answer = !attempt.answered();
        }
        diag.stats = attempt.stats();
        // Only while the punch socket is bound (a suspended one binds
        // nothing) and still the one the LAN snapshot was taken with.
        if let Ok(bound) = self.socket.local_addr(false).map_err(|_| ()).and_then(|a| {
            (self.socket.generation() == lan_generation)
                .then_some(a)
                .ok_or(())
        }) {
            diag.lan_routes = lan_routes(attempt.targets(), &diag.lan, bound.ip());
        }
        let host_pin = match (attempt.status(), attempt.host_pin()) {
            // Nothing was pinged yet: a deadline here is the neutral one.
            (AttemptStatus::Failed(why), _) => return Err(ended(why, false, false)),
            (_, Some(p)) => from_core(*p),
            (_, None) => return Err(PunchError::Failed(PunchFailure::Refused(1))),
        };

        // The tuples race through the outer handshake and inner step 1
        // only; the winner alone is registered with the caller.
        let mut connects = JoinSet::new();
        let mut dials = 0;
        // Tuples past step 1, authorized one at a time (the session keeps
        // one candidate path), each within its own short wait so a stalled
        // loser cannot hold up the next.
        let mut passed_queue = std::collections::VecDeque::new();
        let mut authorizing: Option<(Authorizing, Reached, tokio::time::Instant, Instant)> = None;
        let mut tried: Vec<SocketAddr> = Vec::new();
        let punch_deadline = offer_started + PUNCH_MESSAGE_WAIT;
        let mut early: Option<(SocketAddr, InitialProof)> = None;
        let outer_authenticated = Arc::new(std::sync::atomic::AtomicBool::new(false));
        // Whether any ping left the socket: only then can "no reply" be said.
        let mut pinged = false;
        loop {
            // An ordinary ACK can lift the Initial-only limit while the
            // early dial is still in flight.
            if let Some((to, proof)) = early {
                if attempt.working().contains(&to) {
                    self.socket.allow_source(to, punch_deadline);
                    self.socket.confirm_initial(to, proof);
                }
            }
            let working = attempt.working().iter().map(|&to| (to, None));
            let initial = if early.is_none() && self.socket.generation() == lan_generation {
                attempt.initial_probe()
            } else {
                None
            };
            // Prefer working tuples and race at most one early dial.
            for (to, proof) in working.chain(initial.map(|(to, proof)| (to, Some(proof)))) {
                if connects.len() >= MAX_PARALLEL_CONNECTS {
                    break;
                }
                if tried.contains(&to) {
                    continue;
                }
                let Ok(endpoint) = self.socket.endpoint_for(to) else {
                    continue;
                };
                let rtt = Duration::from_millis(attempt.punch_rtt_ms(to).unwrap_or(100));
                let Ok(mut config) = client_config_with_rtt(&key, host_pin, rtt) else {
                    continue;
                };
                let delays = lock(&self.hooks)
                    .before_connect
                    .as_mut()
                    .map_or_else(|| vec![Duration::ZERO], |hook| hook(to));
                let mut initial_probe = None;
                if let Some(proof) = proof {
                    // Never use a challenge CID for more than one dial.
                    if delays.len() != 1 {
                        continue;
                    }
                    let Some(probe) = self.socket.probe_initial(to, proof) else {
                        continue;
                    };
                    initial_probe = Some(probe);
                    early = Some((to, proof));
                    config.initial_dst_cid_provider(Arc::new(move || {
                        quinn::ConnectionId::new(&proof)
                    }));
                }
                tried.push(to);
                // Until the early Initial is answered, its source CID
                // admits replies without opening the tuple to new dials.
                if proof.is_none() {
                    self.socket.allow_source(to, punch_deadline);
                }
                for delay in delays {
                    let initial_probe = initial_probe.take();
                    let outer_authenticated = outer_authenticated.clone();
                    dials += 1;
                    let pings = diag.stats.pings_sent;
                    let (caller, endpoint, config, socket) = (
                        caller.clone(),
                        endpoint.clone(),
                        config.clone(),
                        self.socket.clone(),
                    );
                    connects.spawn(async move {
                        if !delay.is_zero() {
                            tokio::time::sleep(delay).await;
                        }
                        let outer_started = Instant::now();
                        let quic = endpoint
                            .connect_with(config, to, QUIC_SERVER_NAME)
                            .ok()?
                            .await
                            .ok()?;
                        // The pinned server has proved its reachability.
                        outer_authenticated.store(true, std::sync::atomic::Ordering::Relaxed);
                        if initial_probe.is_some() {
                            socket.allow_source(to, punch_deadline);
                        }
                        drop(initial_probe);
                        let watched = socket.watch_close(&quic, "direct-out");
                        let rx = watched.clone();
                        let probe =
                            crate::conn::quic_probe(&quic).with_last_rx(move || rx.last_rx_age());
                        let wire = quic.clone();
                        let pipe = QuicPipe::open(quic).await.ok()?;
                        let inner_started = Instant::now();
                        let passed = caller.step1(pipe, pin).await.ok()?.with_probe(probe);
                        let inner_finished = Instant::now();
                        watched.set_conn_id(passed.conn_id());
                        let timing = PunchTiming {
                            candidates: candidate_time,
                            exchange,
                            reachability: outer_started - answered_at,
                            outer_tls: inner_started - outer_started,
                            inner_tls: inner_finished - inner_started,
                            hello: Duration::ZERO,
                            pings,
                            dials: 0,
                            lost_packets: wire.stats().path.lost_packets,
                        };
                        Some((passed, Reached { addr: to, timing }, inner_finished))
                    });
                }
            }
            let sends = attempt.poll(&mut os_rng(), self.now());
            // Counters first: a cancel while a send waits reports them.
            diag.stats = attempt.stats();
            for t in sends {
                pinged |= self.send(t).await;
            }
            if let AttemptStatus::Failed(why) = attempt.status() {
                let answered = !attempt.working().is_empty()
                    || outer_authenticated.load(std::sync::atomic::Ordering::Relaxed);
                return Err(ended(why, pinged, answered));
            }
            // Switched off or no longer allowed meanwhile: stop (the
            // connects end with the set).
            allowed()?;
            if authorizing.is_none() {
                if let Some((passed, reached, finished)) = passed_queue.pop_front() {
                    // Authorization counts against the attempt's hard
                    // deadline too, and each tuple gets its own share.
                    let spent = self.now().ms().saturating_sub(since.ms());
                    let left = ATTEMPT_DEADLINE_MS.saturating_sub(spent);
                    if left == 0 {
                        return Err(PunchError::TimedOut);
                    }
                    // The whole deadline: the host may have claimed this
                    // tuple, and it has no other. It is cut short only
                    // when another tuple is waiting (see the select).
                    let wait = Duration::from_millis(left);
                    // Test hooks (debug builds only): hold back the
                    // tuple's `HELLO`, or the host's answer after it came.
                    #[cfg(any(test, debug_assertions))]
                    let (hold_hello, stall) = {
                        let mut hooks = lock(&self.hooks);
                        let hold = hooks.hold_hello.as_mut().and_then(|hook| hook());
                        let stall = hooks.stall_authorization.as_mut().and_then(|hook| hook());
                        (hold, stall)
                    };
                    let caller = caller.clone();
                    let f: Authorizing = Box::pin(async move {
                        tokio::time::timeout(wait, async move {
                            #[cfg(any(test, debug_assertions))]
                            {
                                if let Some(hold) = hold_hello {
                                    tokio::time::sleep(hold).await;
                                }
                            }
                            let answer = caller.dial_passed(passed).await;
                            #[cfg(any(test, debug_assertions))]
                            {
                                if let Some(stall) = stall {
                                    tokio::time::sleep(stall).await;
                                }
                            }
                            answer
                        })
                        .await
                        .unwrap_or_else(|_| Err(NetError::Refused(AUTHORIZE_STALLED.into())))
                    });
                    authorizing = Some((f, reached, tokio::time::Instant::now(), finished));
                }
            }
            let cut_at = authorizing
                .as_ref()
                .filter(|_| !passed_queue.is_empty())
                .map(|(_, _, started, _)| {
                    *started + Duration::from_millis(AUTHORIZE_TUPLE_WAIT_MS)
                });
            let now = self.now();
            let sleep = attempt.next_wake().map_or(Duration::from_millis(50), |w| {
                Duration::from_millis(w.ms().saturating_sub(now.ms()).max(1))
            });
            tokio::select! {
                Some(d) = rx.recv() => {
                    let out = attempt.on_datagram(&mut os_rng(), d.from, &d.bytes, self.now());
                    diag.stats = attempt.stats();
                    self.send_outcome(out).await;
                }
                Some(done) = connects.join_next(), if !connects.is_empty() => {
                    if let Ok(Some(won)) = done {
                        passed_queue.push_back(won);
                    }
                }
                // Another tuple waits: one authorizing past its share has
                // stalled; let the next go.
                _ = tokio::time::sleep_until(cut_at.unwrap_or_else(tokio::time::Instant::now)),
                    if cut_at.is_some() => {
                    authorizing = None;
                }
                result = async {
                    match authorizing.as_mut() {
                        Some((f, _, _, _)) => f.as_mut().await,
                        None => std::future::pending().await,
                    }
                } => {
                    let Some((_, mut reached, _, finished)) = authorizing.take() else { continue };
                    let conn = match result {
                        Ok(conn) => conn,
                        // The host took another tuple, or this one stalled:
                        // a lost race; the next tuple goes.
                        Err(e) if lost_race(&e) => continue,
                        Err(e) => return Err(e.into()),
                    };
                    attempt.won(self.now());
                    if attempt.status() == AttemptStatus::Won {
                        connects.abort_all();
                        if let Some(hook) = lock(&self.hooks).after_authorize.as_mut() {
                            hook();
                        }
                        // Ready just past the deadline still counts as
                        // late: the clock decides, not the timer.
                        if self.now().ms().saturating_sub(since.ms()) >= ATTEMPT_DEADLINE_MS {
                            drop(conn);
                            return Err(PunchError::TimedOut);
                        }
                        reached.timing.hello = finished.elapsed();
                        reached.timing.dials = dials;
                        return Ok((conn, reached));
                    }
                }
                _ = tokio::time::sleep(sleep) => {}
            }
        }
    }
}

/// How an attempt that ended on `why` is reported. A deadline is
/// [`PunchError::Unanswered`] only on positive proof: a ping left the
/// socket (`pinged`) and no tuple answered (`answered` false). Every
/// other deadline is the neutral [`PunchError::TimedOut`]; other failures
/// keep their own reason.
fn ended(why: PunchFailure, pinged: bool, answered: bool) -> PunchError {
    match why {
        PunchFailure::Deadline if pinged && !answered => PunchError::Unanswered,
        PunchFailure::Deadline => PunchError::TimedOut,
        other => PunchError::Failed(other),
    }
}

/// One tuple's authorization in flight.
type Authorizing =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<Connection, NetError>> + Send>>;

/// How long one tuple's authorization may take before the next goes, when
/// another tuple waits; alone it has the attempt's deadline.
const AUTHORIZE_TUPLE_WAIT_MS: u64 = 1000;

/// A tuple whose authorization ran out of its wait.
const AUTHORIZE_STALLED: &str = "the tuple's authorization stalled";

/// Whether a tuple's authorization failed as a lost race: the host
/// refused it (it took another tuple of the attempt) or it stalled.
/// Anything else (a certificate, a version) ends the attempt.
fn lost_race(e: &NetError) -> bool {
    match e {
        // The path closed under it, for whatever reason: that tuple is
        // gone, others may still win.
        NetError::Closed(_) => true,
        NetError::Refused(m) => m == AUTHORIZE_STALLED,
        _ => false,
    }
}

/// Removes a caller attempt's datagram route when the attempt ends.
struct Forget<'a>(&'a Puncher, PunchAttemptId);

impl Drop for Forget<'_> {
    fn drop(&mut self) {
        lock(&self.0.callers).remove(&self.1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_closed_or_stalled_tuple_is_a_lost_race() {
        assert!(lost_race(&NetError::Closed(crate::CloseReason::Peer(
            ErrorCode::NotAuthorized
        ))));
        assert!(lost_race(&NetError::Refused(AUTHORIZE_STALLED.into())));
        // Anything else ends the attempt with its own error.
        assert!(!lost_race(&NetError::Store("disk full".into())));
        assert!(!lost_race(&NetError::Refused("certificate expired".into())));
    }

    #[test]
    fn only_the_first_tuple_claims_an_attempt() {
        let live = std::sync::atomic::AtomicBool::new(true);
        let (now, until) = (Millis(1), Millis(10));
        assert!(claim(&live, now, until));
        assert!(!claim(&live, now, until), "a second tuple registered");
        let fresh = std::sync::atomic::AtomicBool::new(true);
        assert!(!claim(&fresh, until, until), "claimed past the deadline");
    }

    #[test]
    fn only_the_stream_gone_error_becomes_the_hosts_refusal() {
        let gone = NetError::Refused(StreamError::UnknownStream.to_string());
        assert!(matches!(
            write_refusal(gone, Some(ErrorCode::RefusedStream)),
            PunchError::HostDisabled
        ));
        // Another write error passes through, even with a recorded reset.
        let other = NetError::Closed(crate::CloseReason::PipeClosed);
        assert!(!matches!(
            write_refusal(other, Some(ErrorCode::RefusedStream)),
            PunchError::HostDisabled
        ));
        // Gone, but not refused: not the host's refusal.
        let gone = NetError::Refused(StreamError::UnknownStream.to_string());
        assert!(!matches!(
            write_refusal(gone, None),
            PunchError::HostDisabled
        ));
    }
}

#[cfg(test)]
mod ended_tests {
    use super::*;

    #[test]
    fn only_a_sent_and_unanswered_ping_is_unanswered() {
        let d = PunchFailure::Deadline;
        assert!(matches!(ended(d, true, false), PunchError::Unanswered));
        // No ping sent: an answer at the deadline, or nothing eligible.
        assert!(matches!(ended(d, false, false), PunchError::TimedOut));
        // A tuple answered; QUIC ran late.
        assert!(matches!(ended(d, true, true), PunchError::TimedOut));
        assert!(matches!(ended(d, false, true), PunchError::TimedOut));
        assert!(matches!(
            ended(PunchFailure::NoPath, true, false),
            PunchError::Failed(PunchFailure::NoPath)
        ));
    }
}
