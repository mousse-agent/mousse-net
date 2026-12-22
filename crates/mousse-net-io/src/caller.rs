//! The caller side: dial a paired host with its stored pin, or join a new
//! host with a ticket.
//!
//! - Every connection pins the host in step 1: the stored pin for a paired
//!   host, the ticket's host identity on first contact.
//! - Core's [`CallerGate`] decides what the host may send: nothing on
//!   streams before the host said `AUTHORIZED {live}` (or `PAIRED`).
//! - A "send link" ticket pairs with the 6-digit code the host shows, over
//!   CPace; the owner types it through a [`CodeEntry`].
//! - A [`PeerSession`] per pinned host tracks the current path. Every
//!   switch from one live path to another follows one rule: the new path
//!   stays a candidate until the app reopened its channels on it and called
//!   [`Caller::reopened`]; then it becomes current and the old one closes
//!   with `PATH_REPLACED`. Only a host's first path (none current, also
//!   after the last one closed) is current at once. A dial or join while a
//!   path is current is such a switch.
//! - Renewal: [`Caller::start_renewals`] runs each session's timer. When a
//!   path nears its deadline the caller searches for the host again, with a
//!   fresh certificate if ours runs out, retrying on the session's
//!   schedule. The candidates come from the [`CandidateSource`] the app
//!   gave ([`Caller::use_candidates`]), built from its store each time, so
//!   an edited or unapproved route is never dialled. Without one, the
//!   routes the last search used are kept per pin with a generation, and
//!   [`Caller::forget_routes`] drops them. The new path stays a candidate
//!   until the app reopened its channels on it and called
//!   [`Caller::reopened`]; only then does it become current and the old one
//!   close with `PATH_REPLACED`.
//! - A join keeps one [`JoinerPairing`] across connections. If the
//!   connection drops after this side confirmed the code and before
//!   `PAIRED` arrived, the join reconnects with the same joiner to learn the
//!   outcome before it reports anything.
//! - The joiner believes an "in person" ticket only from the app's own
//!   scanner: the app says how the ticket arrived ([`Arrival`]).
//! - The joiner's flow record (code attempts left, outcome pending) is kept
//!   in [`FlowRecords`] by ticket hash: loaded when a join starts and
//!   written whenever the pairing state machine asks, as a compare-and-swap
//!   that lands before anything that depends on it goes out (wire.md
//!   10.7): the debit before the attempt's first message, the pending mark
//!   before this side's confirmation. Reopening a link or restarting the
//!   app therefore resets nothing, and a crash after the confirmation still
//!   learns the outcome. The mark is cleared once the app has stored the
//!   pin and called [`Caller::pin_stored`].
//! - One join per ticket at a time: a join holds its ticket
//!   ([`FlowRecords::hold`]) from loading the record until the outcome is
//!   settled and the pin stored, so another join of the same link, in this
//!   process or another, cannot clear a pending mark the first still needs.
//!   It is refused at once instead.
//! - A caller that sent a `JOIN_PROOF` and has no answer 10 s later closes
//!   the connection with `NOT_AUTHORIZED` (wire.md 8.2), and the join ends
//!   without reconnecting.
//! - **Search** ([`Caller::search`], Phase 1b §1.4): at most
//!   `DIAL_MAX_CANDIDATES` candidates, by class: LAN, then tailnet, then
//!   public `tcp` and `ws`/`wss` (a tunnel), then `ssh`. Within a class
//!   they keep the order given, so the last working route only breaks
//!   ties. A `tcp` route to a name takes the class of the best address it
//!   resolves to, resolved once for the whole search. `DIAL_LAN_RESERVED`
//!   of the places are kept for LAN candidates, so browse results (which
//!   join as they arrive) still fit. LAN starts at once, `DIAL_PARALLEL`
//!   tries at a time per class, each `DIAL_TIMEOUT_MS`. Tailnet starts
//!   `LAN_HEAD_START_MS` later when a LAN candidate was known at the start,
//!   a name was still being resolved (it may be LAN), or a name resolved
//!   to a LAN address before it started (at once otherwise: a browse still
//!   running never holds it back). A name still being resolved after that
//!   head start no longer holds numeric tailnet candidates back; a name
//!   resolved to the tailnet (it may also hold public addresses), public,
//!   tunnel and ssh wait while names are being resolved.
//!   Public and tunnel candidates start `TIER_HEAD_START_MS` after
//!   tailnet (at once with no LAN or tailnet candidate), each `ws` try
//!   `WS_DIAL_TIMEOUT_MS`. `ssh` runs one try at a time, each
//!   `SSH_DIAL_TIMEOUT_MS`, starting `DIAL_FAST_TIERS_MS` into the search.
//!   A class starts early once every class before it is done. The whole
//!   search ends after `DIAL_SEARCH_MS`. Each try dials exactly the
//!   addresses its route resolved to ([`pipe::resolve`]); `ws`/`wss` and
//!   `ssh` pipes come from the [`RouteDialer`]s the app gave
//!   ([`Caller::use_ws_dialer`], [`Caller::use_ssh_dialer`]).

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::Duration;

use mousse_net_core::authz::CallerGateState;
use mousse_net_core::authz::{CallerGate, CallerTraffic, Traffic, Verdict};
use mousse_net_core::control::{AuthorizedState, ControlMessage};
use mousse_net_core::identity::IdentityPublicKey;
use mousse_net_core::mux::MuxRole;
use mousse_net_core::pairing::{
    Arrival, CodeExchangeFactory, CpaceExchangeFactory, InvitationKind, JoinerAction, JoinerName,
    JoinerPairing, JoinerRecord, JoinerState, PairedHost, PairingCode, Ticket,
};
use mousse_net_core::route_select::{Way, WaySet};
use mousse_net_core::session::{CandidatePhase, PeerSession, SessionEvent};
use mousse_net_core::session_cert::{CertError, SessionCertificate};
use mousse_net_core::{ConnectionId, ErrorCode, Millis};
use tokio::sync::mpsc;
use tokio::time::Instant;

use crate::admission::StreamAdmission;
use crate::certs::CertManager;
use crate::clock::Clock;
use crate::conn::{
    self, CloseReason, Cmd, CmdSender, ConnStatus, Connection, Outbox, Role as ConnRole,
};
use crate::error::NetError;
use crate::limits::{ms, IoLimits, Limits};
use crate::pipe::{
    self, connect_addr, AddrClass, AddrPolicy, BoxPipe, LocalRoute, Pipe, Resolver, Route,
    RouteDialer, RouteKind, SystemResolver,
};
use crate::rng::os_rng;
use crate::store::{FlowHold, FlowRecords, MemoryFlowRecords};
use crate::tls::{self, Handshake, TlsPolicy};
use crate::SharedSigner;

mod direct;
#[cfg(mousse_test_hooks)]
pub use direct::DirectDialPause;
pub use direct::{
    DirectCancel, DirectCancelFailed, DirectDialFailure, DirectJoin, DirectJoinEvent, DirectJoined,
    DirectPins, DirectResumed, DirectSetup,
};

/// How pairing ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JoinOutcome {
    /// The host enrolled this device. Store the pin.
    Paired(PairedHost),
    /// The host grants this device access now. That says nothing about
    /// which invitation the grant came from: it may be this one (its
    /// `PAIRED` was lost), another one, or an earlier pairing.
    AlreadyPaired,
}

/// Where the owner types the code a "send link" host shows.
pub trait CodeEntry: Send {
    /// Ask for the code. `retry` is `Some(attempts left)` after a wrong
    /// code. `None` gives up.
    fn code(&mut self, retry: Option<u8>) -> impl Future<Output = Option<String>> + Send;

    /// [`CodeEntry::code`] with the attempts left also on the first ask:
    /// `retry` says a code was wrong. By default it asks [`CodeEntry::code`].
    fn ask(
        &mut self,
        attempts_left: u8,
        retry: bool,
    ) -> impl Future<Output = Option<String>> + Send {
        self.code(retry.then_some(attempts_left))
    }
}

/// For in-person tickets: there is never a code to type.
pub struct NoCode;

impl CodeEntry for NoCode {
    async fn code(&mut self, _retry: Option<u8>) -> Option<String> {
        None
    }
}

/// Candidates that arrive while a search runs (a browse).
pub type LaterCandidates = Pin<Box<dyn Future<Output = Vec<LocalRoute>> + Send>>;

/// Told how a route of a search failed ([`Search::failed`]).
pub type RouteFailed = std::sync::Arc<dyn Fn(&LocalRoute, &NetError) + Send + Sync>;

fn note_failed(failed: &Option<RouteFailed>, route: &LocalRoute, e: &NetError) {
    if let Some(failed) = failed {
        failed(route, e);
    }
}

/// Whether a candidate may be used at this moment.
pub type StillAllowed = Arc<dyn Fn(&LocalRoute) -> bool + Send + Sync>;

/// What one search dials (Phase 1b §1.4).
#[derive(Default)]
pub struct Search {
    /// In order: the last working route, the owner's addresses, then
    /// approved hints, already filtered by the approvals. The search dials
    /// them by class; this order decides within a class.
    pub candidates: Vec<LocalRoute>,
    /// More `tcp` candidates found while the search runs (an mDNS browse);
    /// they join their class as they arrive, after the others.
    pub later: Option<LaterCandidates>,
    /// The ways the device may be reached on (its one list, for both
    /// directions); `None`: every way. A name counts once it is resolved.
    pub ways: Option<WaySet>,
    /// Told each route that failed, and how, as it does: the search itself
    /// returns only the most telling failure.
    pub failed: Option<RouteFailed>,
    /// Asked right before a candidate is tried: whether it may still be
    /// used. `None`: every candidate may, as when the search was built.
    pub still: Option<StillAllowed>,
}

impl Search {
    /// A search of `candidates` only.
    pub fn of(candidates: Vec<LocalRoute>) -> Self {
        Self {
            candidates,
            ..Self::default()
        }
    }
}

/// Builds a search for a pinned host from the app's current store, for
/// renewals: a renewal never dials a list remembered from before an edit.
pub trait CandidateSource: Send + Sync {
    /// The search for `pin` now.
    fn search(&self, pin: &IdentityPublicKey) -> Search;
}

/// What kind of path a connection came up on, as `conn.up` shows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RouteClass {
    /// `tcp` to a LAN address.
    Lan,
    /// `tcp` to a tailnet address.
    Tailnet,
    /// `tcp` to an internet address (a port forward).
    Public,
    /// `ws` or `wss` through the owner's tunnel.
    Tunnel,
    /// `ssh` stdio.
    Ssh,
}

impl RouteClass {
    /// The name `conn.up` uses.
    pub fn name(self) -> &'static str {
        match self {
            Self::Lan => "lan",
            Self::Tailnet => "tailnet",
            Self::Public => "public",
            Self::Tunnel => "tunnel",
            Self::Ssh => "ssh",
        }
    }

    /// Its way in the ranked list.
    pub fn way(self) -> Way {
        match self {
            Self::Lan => Way::Lan,
            Self::Tailnet => Way::Tailscale,
            Self::Public => Way::Public,
            Self::Tunnel => Way::Tunnel,
            Self::Ssh => Way::Ssh,
        }
    }

    /// The class of a `tcp` path to an address of `class`.
    pub fn of_tcp(class: AddrClass) -> Self {
        match class {
            AddrClass::Tailnet => Self::Tailnet,
            AddrClass::Public => Self::Public,
            // A forbidden address is never dialled.
            AddrClass::Lan | AddrClass::Forbidden => Self::Lan,
        }
    }
}

/// How a path was reached.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reached {
    /// The route that answered.
    pub route: LocalRoute,
    /// The class of the address dialled (`tunnel` and `ssh` by kind).
    pub class: RouteClass,
}

/// A path change the app must act on (see [`Caller::start_renewals`]).
#[derive(Debug)]
pub enum PathEvent {
    /// A renewal brought up `conn` to the host pinned as `pin`: live and
    /// authorized, but not current yet. Reopen the app's channels on it
    /// from their cursors, then call [`Caller::reopened`]. Until then the
    /// old path `from` stays current.
    Reopen {
        /// The host.
        pin: IdentityPublicKey,
        /// The path being replaced.
        from: ConnectionId,
        /// The new path.
        conn: Connection,
        /// How it was reached, for its `conn.up` route.
        reached: Box<Reached>,
    },
    /// A renewal try failed. The session asks again later (after 30 s,
    /// doubling up to 5 min) until the old path's deadline.
    RenewFailed {
        /// The host.
        pin: IdentityPublicKey,
        /// Why.
        error: NetError,
    },
}

#[derive(Default)]
struct Paths {
    sessions: HashMap<IdentityPublicKey, PeerSession>,
    conns: HashMap<ConnectionId, CmdSender>,
    /// Where each pinned host was last reached, best first, with the
    /// generation of its routes when they were kept.
    routes: HashMap<IdentityPublicKey, (u64, Vec<LocalRoute>)>,
    /// Per pinned host, how often its routes were forgotten
    /// ([`Caller::forget_routes`]).
    route_gens: HashMap<IdentityPublicKey, u64>,
    /// Bumped with every host's generation.
    all_gen: u64,
    /// Per pinned host, held by whatever is bringing up a path to replace
    /// the current one in the background: a renewal, the app's LAN probe
    /// ([`Caller::try_path_turn`]).
    turns: HashMap<IdentityPublicKey, Arc<tokio::sync::Mutex<()>>>,
}

impl Paths {
    fn route_gen(&self, pin: &IdentityPublicKey) -> u64 {
        self.all_gen + self.route_gens.get(pin).copied().unwrap_or(0)
    }
}

impl Paths {
    fn run(&mut self, events: Vec<SessionEvent>) {
        for event in events {
            if let SessionEvent::Close { conn, code } = event {
                if let Some(tx) = self.conns.get(&conn) {
                    let _ = tx.send(Cmd::Close(code));
                }
            }
        }
    }
}

/// The caller side of the session.
pub struct Caller<F: CodeExchangeFactory + Clone = CpaceExchangeFactory> {
    certs: Arc<CertManager>,
    clock: Arc<dyn Clock>,
    policy: TlsPolicy,
    limits: Limits,
    factory: F,
    paths: Arc<Mutex<Paths>>,
    next_conn: AtomicU64,
    records: Arc<dyn FlowRecords>,
    streams: Arc<StreamAdmission>,
    /// Joins that ended paired with their outcome still marked pending,
    /// by ticket hash, until the app says the pin is stored. Each still
    /// holds its ticket.
    settling: Mutex<HashMap<[u8; 32], SharedJoiner<F>>>,
    opener: Opener,
    candidates: Option<Arc<dyn CandidateSource>>,
    /// Test hook: where Pair with IP drivers pause ([`direct::DirectDialPause`]).
    #[cfg(mousse_test_hooks)]
    direct_dial_pause: Option<Arc<direct::DirectDialPause>>,
}

/// Opens pipes for routes: `tcp` itself, other kinds through their
/// dialers. Every address it dials went through [`pipe::resolve`].
#[derive(Clone)]
struct Opener {
    addrs: AddrPolicy,
    resolver: Arc<dyn Resolver>,
    ws: Option<Arc<dyn RouteDialer>>,
    ssh: Option<Arc<dyn RouteDialer>>,
    io: IoLimits,
}

impl Opener {
    /// How long one try of a route of `kind` may take, step 1 included.
    fn within(&self, kind: RouteKind) -> Duration {
        ms(match kind {
            RouteKind::Tcp => self.io.dial_timeout_ms(),
            RouteKind::Ws => self.io.ws_dial_timeout_ms(),
            RouteKind::Ssh => self.io.ssh_dial_timeout_ms(),
            // Never a route kind; a QUIC path is reached through a punch.
            RouteKind::Quic => self.io.dial_timeout_ms(),
        })
    }

    /// Where to open pipes for `route`: each allowed address once, with
    /// its class; `None` for `ssh`.
    async fn targets(
        &self,
        route: &LocalRoute,
    ) -> Result<Vec<(Option<SocketAddr>, RouteClass)>, NetError> {
        let kind = route.kind();
        if kind == RouteKind::Ssh {
            return Ok(vec![(None, RouteClass::Ssh)]);
        }
        Ok(pipe::resolve(route, &self.addrs, &self.resolver)
            .await?
            .into_iter()
            .map(|(addr, class)| {
                let class = match kind {
                    RouteKind::Tcp => RouteClass::of_tcp(class),
                    _ => RouteClass::Tunnel,
                };
                (Some(addr), class)
            })
            .collect())
    }

    /// Open one pipe for `route` at `addr`.
    async fn open(
        &self,
        route: &LocalRoute,
        addr: Option<SocketAddr>,
    ) -> Result<BoxPipe, NetError> {
        let within = self.within(route.kind());
        if let Some(addr) = addr {
            // A check's egress fence (debug builds only).
            pipe::test_egress::check_ip(addr.ip(), addr.port())?;
        }
        let dialer = match route.kind() {
            RouteKind::Tcp => {
                let mut addr = addr.ok_or_else(|| NetError::Refused("no address".into()))?;
                if cfg!(mousse_control = "resolve-again") {
                    // The control build resolves the name again and dials
                    // that answer, not the address that was classified.
                    if let LocalRoute::Tcp {
                        host: mousse_net_core::pairing::RouteHost::Dns(name),
                        port,
                    } = route
                    {
                        if let Some(again) = self.resolver.resolve(name, *port).await?.first() {
                            addr = *again;
                        }
                    }
                }
                let connect = ms(self.io.connect_timeout_ms()).min(within);
                let stream = connect_addr(addr, connect).await?;
                return Ok(Box::new(stream));
            }
            RouteKind::Ws => match &self.ws {
                Some(dialer) => Some(dialer),
                None => {
                    // The built-in ws client (§4.2), at the classified
                    // address.
                    let target = route
                        .ws_target()
                        .ok_or_else(|| NetError::Refused(format!("{route} is not a ws route")))?;
                    let addr = addr.ok_or_else(|| NetError::Refused("no address".into()))?;
                    let pipe = pipe::ws::dial(&target, addr, &self.io).await?;
                    return Ok(Box::new(pipe));
                }
            },
            RouteKind::Ssh => self.ssh.as_ref(),
            RouteKind::Quic => None,
        };
        let dialer = dialer.ok_or_else(|| {
            NetError::Refused(format!(
                "{} routes cannot be dialled by this build",
                route.kind().name()
            ))
        })?;
        dialer.dial(route, addr, within).await
    }

    /// A pipe for `route`: its addresses in turn, the first that opens.
    async fn open_any(&self, route: &LocalRoute) -> Result<(BoxPipe, RouteClass), NetError> {
        // The most telling of the addresses' failures ([`NetError::telling`]).
        let mut found = None;
        for (addr, class) in self.targets(route).await? {
            match self.open(route, addr).await {
                Ok(pipe) => return Ok((pipe, class)),
                Err(e) => found = Some(NetError::more_telling(found, e)),
            }
        }
        Err(found.unwrap_or_else(|| NetError::Refused(format!("{route}: no address"))))
    }
}

/// What one try of a search needs.
#[derive(Clone)]
struct Dialing {
    own: SessionCertificate,
    pin: IdentityPublicKey,
    clock: Arc<dyn Clock>,
    tls: TlsPolicy,
    opener: Opener,
}

/// A try that passed step 1: the stream, the handshake and the class.
type Passed = (tokio_rustls::TlsStream<BoxPipe>, Handshake, RouteClass);

/// A pipe that passed step 1 pinned to its host and was not admitted into
/// the host's session: nothing was sent after the handshake. Dropping it
/// closes the pipe, and the host announces nothing for it (it waits for
/// `HELLO`). [`Caller::step1`] makes one; [`Caller::dial_passed`] admits it.
pub struct Step1<P> {
    stream: tokio_rustls::TlsStream<P>,
    handshake: Handshake,
    pin: IdentityPublicKey,
    probe: Option<crate::conn::PathProbe>,
}

impl<P> Step1<P> {
    /// Watch this path with `probe` once admitted: a direct QUIC path's
    /// transport counters, for its dead-path watchdog (Phase 7 §5.3).
    #[must_use]
    pub fn with_probe(mut self, probe: crate::conn::PathProbe) -> Self {
        self.probe = Some(probe);
        self
    }

    /// The inner session's log id, as
    /// [`Connection::conn_id`](crate::Connection::conn_id) once admitted.
    pub fn conn_id(&self) -> mousse_net_core::conn_id::ConnId {
        self.handshake.conn_id
    }
}

/// A search that found its host ([`Caller::search_step1`]): the candidate
/// that passed step 1, not admitted, how it was reached, every candidate
/// the search took, and the route generation it started at.
pub struct Found {
    passed: Step1<BoxPipe>,
    reached: Reached,
    taken: Vec<LocalRoute>,
    gen: u64,
}

/// A finished try: its route and how it went.
type Tried = (LocalRoute, Result<Passed, NetError>);

impl Dialing {
    /// One try: each address of `route` in turn, until one passes step 1,
    /// all within `within`. `targets` are its addresses when the search
    /// resolved them already. Past `within` the try ends with `timeout`,
    /// ranked with what its addresses gave before it.
    async fn attempt(
        &self,
        route: &LocalRoute,
        targets: Option<Targets>,
        within: Duration,
        timeout: &'static str,
    ) -> Result<Passed, NetError> {
        let deadline = tokio::time::Instant::now() + within;
        let targets = match targets {
            Some(targets) => targets,
            None => tokio::time::timeout_at(deadline, self.opener.targets(route))
                .await
                .unwrap_or(Err(NetError::Timeout(timeout)))?,
        };
        // The most telling of the addresses' failures ([`NetError::telling`]):
        // a name's later address that did not answer, or did not answer in
        // time, hides no earlier one's wrong key or version refusal.
        let mut found = None;
        for (addr, class) in targets {
            let tried = async {
                let pipe = self.opener.open(route, addr).await?;
                tls::connect(pipe, &self.own, self.pin, self.clock.clone(), self.tls).await
            };
            match tokio::time::timeout_at(deadline, tried).await {
                Ok(Ok((stream, handshake))) => return Ok((stream, handshake, class)),
                Ok(Err(e)) => found = Some(NetError::more_telling(found, e)),
                Err(_) => return Err(NetError::more_telling(found, NetError::Timeout(timeout))),
            }
        }
        Err(found.unwrap_or_else(|| NetError::Refused(format!("{route}: no address"))))
    }
}

/// Where one try dials: each address with its class (`None` for `ssh`).
type Targets = Vec<(Option<SocketAddr>, RouteClass)>;

/// The order a search dials classes in, by cost
/// ([`mousse_net_core::route_select::Way::cost`]): LAN, tailnet, then
/// public and tunnel together, then ssh (as dear as a tunnel, but it starts
/// a process, so it goes once the faster tiers had their time). A path
/// found on a dearer way than one that later turns healthy is replaced by
/// the route selector's loop.
const CLASSES: usize = 4;

/// The place of a path class in that order.
fn rank(class: RouteClass) -> usize {
    way_rank(class.way())
}

fn way_rank(way: Way) -> usize {
    match way {
        Way::Lan => 0,
        Way::Tailscale => 1,
        Way::Public | Way::Quic | Way::Tunnel => 2,
        Way::Ssh | Way::Relay => 3,
    }
}

/// The way `route` takes, as far as is known without a lookup: `None` for
/// a `tcp` route to a name.
pub fn route_way(policy: &AddrPolicy, route: &LocalRoute) -> Option<Way> {
    match route.kind() {
        RouteKind::Ssh => Some(Way::Ssh),
        RouteKind::Ws => Some(Way::Tunnel),
        RouteKind::Tcp => match (route.ip(), route.port()) {
            (Some(ip), Some(port)) => {
                Some(RouteClass::of_tcp(policy.class_of(SocketAddr::new(ip, port))).way())
            }
            _ => None,
        },
        RouteKind::Quic => Some(Way::Quic),
    }
}

/// The place of `route` in the search's order, when it is known without a
/// lookup: `None` for a `tcp` route to a name.
pub fn route_rank(policy: &AddrPolicy, route: &LocalRoute) -> Option<usize> {
    route_way(policy, route).map(way_rank)
}

/// Whether `e` is another major version's ALPN at one address: before
/// step 1 completed, so it says nothing of the pinned host and the search
/// goes on with its other addresses and routes; it is the answer only when
/// none connects.
pub fn refused_at_alpn(e: &NetError) -> bool {
    matches!(
        e,
        NetError::Version {
            peer_minor: None,
            ..
        }
    )
}

/// Whether `e` is a host refusing the route it was reached on, and only
/// that route (`ROUTE_NOT_ALLOWED`: its grant for this device does not
/// allow that way). A dialer skips the route and tries its next one; the
/// host itself is not refusing the device.
pub fn route_refused(e: &NetError) -> bool {
    matches!(
        e,
        NetError::Closed(CloseReason::Peer(ErrorCode::RouteNotAllowed))
    )
}

/// A search's race up to step 1 ([`Caller::race_step1`]): the candidate
/// that passed, how it was reached, every candidate the search took (those
/// a browse found included), and the browse when it was still running.
type Raced = (
    Step1<BoxPipe>,
    Reached,
    Vec<LocalRoute>,
    Option<LaterCandidates>,
);

/// Whether a search limited to `ways` may dial `way`. Must-fail control
/// (`dial-ignores-ways`): a dial takes a way that is off.
fn way_on(ways: Option<WaySet>, way: Way) -> bool {
    cfg!(mousse_control = "dial-ignores-ways") || ways.is_none_or(|w| w.contains(way))
}

/// After a host refused the route `reached` with `ROUTE_NOT_ALLOWED`: the
/// search left to run, the candidates given (`given`) and those the
/// search took (`taken`, a browse's among them) without that route and
/// every route of a way refused so far (`refused`, which takes this one's
/// way), and the browse when it was still running (`later`), whose routes
/// of those ways are left out too. `None` when nothing is left. Must-fail
/// control (`route-refusal-ends-search`): the refusal ends the search.
fn after_refusal(
    policy: &AddrPolicy,
    (given, ways, failed, still): (
        Vec<LocalRoute>,
        Option<WaySet>,
        Option<RouteFailed>,
        Option<StillAllowed>,
    ),
    taken: &[LocalRoute],
    reached: &Reached,
    later: Option<LaterCandidates>,
    refused: &mut Vec<Way>,
) -> Option<Search> {
    if cfg!(mousse_control = "route-refusal-ends-search") {
        return None;
    }
    let way = reached.class.way();
    if !refused.contains(&way) {
        refused.push(way);
    }
    let allowed = |policy: &AddrPolicy, refused: &[Way], r: &LocalRoute| {
        route_way(policy, r).is_none_or(|w| !refused.contains(&w))
    };
    let mut all = given;
    for route in taken {
        if !all.contains(route) {
            all.push(route.clone());
        }
    }
    let candidates: Vec<LocalRoute> = all
        .into_iter()
        .filter(|r| *r != reached.route && allowed(policy, refused, r))
        .collect();
    let later = later.map(|found| -> LaterCandidates {
        let (policy, refused) = (policy.clone(), refused.clone());
        Box::pin(async move {
            found
                .await
                .into_iter()
                .filter(|r| allowed(&policy, &refused, r))
                .collect()
        })
    });
    if candidates.is_empty() && later.is_none() {
        return None;
    }
    Some(Search {
        candidates,
        later,
        ways,
        failed,
        still,
    })
}

/// Whether `route` is a LAN candidate as far as is known without a lookup.
pub fn is_lan_route(policy: &AddrPolicy, route: &LocalRoute) -> bool {
    route_way(policy, route) == Some(Way::Lan)
}

/// What woke a search.
enum Woke {
    Try(Option<Result<(tokio::task::Id, Box<Tried>), tokio::task::JoinError>>),
    Ranked(Option<Result<Ranked, tokio::task::JoinError>>),
    Later(Vec<LocalRoute>),
    Tick,
    Deadline,
}

/// A name a search resolved: its route and where it leads, or why not.
type Ranked = (LocalRoute, Result<Targets, NetError>);

fn lock(paths: &Mutex<Paths>) -> MutexGuard<'_, Paths> {
    paths.lock().unwrap_or_else(|e| e.into_inner())
}

/// One join's pairing state and where its flow record is kept.
struct Flow<F: CodeExchangeFactory> {
    pairing: JoinerPairing<F>,
    records: Arc<dyn FlowRecords>,
    /// The last write that failed, reported if the join fails.
    save_failed: Option<String>,
    /// This flow's hold on its ticket. Released as soon as the join is
    /// settled: when it returns with nothing pending, or once the app has
    /// stored the pin ([`Caller::pin_stored`]). The live connection keeps
    /// the flow, but not the hold.
    hold: Option<FlowHold>,
    /// The join was dropped (cancelled) before it ended. Its connection
    /// may still run for a moment, but the flow does nothing more: no
    /// record write, no message, no enrollment. Set under the same lock as
    /// the hold's release, so a newer join of the ticket never overlaps it.
    cancelled: bool,
}

impl<F: CodeExchangeFactory> Flow<F> {
    /// Carry out the record writes among `actions`, in order, each a
    /// compare-and-swap (wire.md 10.7). The one place a record is written.
    /// Returns the other actions; what a write held back comes out only
    /// after it landed, and is dropped if it failed (the flow then ends).
    fn run(&mut self, actions: Vec<JoinerAction>) -> Vec<JoinerAction> {
        let mut queue: VecDeque<JoinerAction> = actions.into();
        let mut out = Vec::new();
        while let Some(action) = queue.pop_front() {
            let JoinerAction::Persist { expected, record } = action else {
                out.push(action);
                continue;
            };
            let more = match self.records.swap(expected.as_ref(), &record) {
                Ok(()) => self.pairing.on_persisted(),
                Err(e) => {
                    self.save_failed = Some(e.to_string());
                    self.pairing.on_persist_failed()
                }
            };
            for m in more.into_iter().rev() {
                queue.push_front(m);
            }
        }
        out
    }
}

/// One join's flow, shared by every connection the join uses.
type SharedJoiner<F> = Arc<Mutex<Flow<F>>>;

/// Drops a join's hold on its ticket when the join itself is dropped
/// before it ends (see `join`).
struct ReleaseHold<F: CodeExchangeFactory>(Option<SharedJoiner<F>>);

impl<F: CodeExchangeFactory> ReleaseHold<F> {
    /// The join ended: what happens to the hold is its decision.
    fn disarm(mut self) {
        self.0 = None;
    }
}

impl<F: CodeExchangeFactory> Drop for ReleaseHold<F> {
    fn drop(&mut self) {
        if let Some(joiner) = self.0.take() {
            let mut flow = lock_joiner(&joiner);
            // `cancelled` first: once the hold is gone a new join may start.
            flow.cancelled = !cfg!(mousse_control = "cancelled-join-acts");
            flow.hold = None;
        }
    }
}

fn lock_joiner<F: CodeExchangeFactory>(joiner: &Mutex<Flow<F>>) -> MutexGuard<'_, Flow<F>> {
    joiner.lock().unwrap_or_else(|e| e.into_inner())
}

impl Caller<CpaceExchangeFactory> {
    /// A caller that pairs in person or with a send link (CPace).
    /// `limits` is always within the allowed ranges
    /// ([`Limits::with_overrides`] is the only way to change it).
    pub fn new(signer: SharedSigner, clock: Arc<dyn Clock>, limits: Limits) -> Self {
        Self::with_factory(signer, clock, limits, CpaceExchangeFactory)
    }
}

impl<F> Caller<F>
where
    F: CodeExchangeFactory + Clone + Send + 'static,
    F::Exchange: Send,
{
    /// A caller with another code exchange for "send link" tickets.
    pub fn with_factory(
        signer: SharedSigner,
        clock: Arc<dyn Clock>,
        limits: Limits,
        factory: F,
    ) -> Self {
        let opener = Opener {
            addrs: AddrPolicy::for_build().unwrap_or_else(|_| AddrPolicy::release()),
            resolver: Arc::new(SystemResolver),
            ws: None,
            ssh: None,
            io: *limits.io(),
        };
        Self {
            opener,
            candidates: None,
            certs: Arc::new(CertManager::with_limits(signer, clock.clone(), &limits)),
            clock,
            policy: TlsPolicy::from_limits(&limits),
            limits,
            factory,
            paths: Arc::new(Mutex::new(Paths::default())),
            next_conn: AtomicU64::new(1),
            records: Arc::new(MemoryFlowRecords::default()),
            streams: StreamAdmission::new(&limits),
            settling: Mutex::new(HashMap::new()),
            #[cfg(mousse_test_hooks)]
            direct_dial_pause: None,
        }
    }

    /// A short-lived caller for a measurement, with the same dialing policy
    /// and no access to the production caller's sessions or route history.
    pub fn isolated(&self) -> Self {
        Self {
            opener: self.opener.clone(),
            candidates: None,
            certs: self.certs.clone(),
            clock: self.clock.clone(),
            policy: self.policy,
            limits: self.limits,
            factory: self.factory.clone(),
            paths: Arc::new(Mutex::new(Paths::default())),
            next_conn: AtomicU64::new(1),
            records: Arc::new(MemoryFlowRecords::default()),
            streams: StreamAdmission::new(&self.limits),
            settling: Mutex::new(HashMap::new()),
            #[cfg(mousse_test_hooks)]
            direct_dial_pause: None,
        }
    }

    /// Keep joiner flow records in `records` (by default they are kept in
    /// memory, for as long as the process runs). An app keeps them in its
    /// endpoint state ([`crate::Endpoint::flow_records`]).
    pub fn use_flow_records(&mut self, records: Arc<dyn FlowRecords>) {
        self.records = records;
    }

    /// Share the stream places of `streams` (by default the caller has its
    /// own, from its limits). A host and a caller of the same endpoint
    /// share one, so its caps count every connection of the endpoint.
    pub fn use_stream_admission(&mut self, streams: Arc<StreamAdmission>) {
        self.streams = streams;
    }

    /// Classify dialled addresses with `addrs` (by default
    /// [`AddrPolicy::for_build`]).
    pub fn use_addr_policy(&mut self, addrs: AddrPolicy) {
        self.opener.addrs = addrs;
    }

    /// The address policy this caller dials with.
    pub fn addr_policy(&self) -> &AddrPolicy {
        &self.opener.addrs
    }

    /// Resolve names with `resolver` (by default the system's).
    pub fn use_resolver(&mut self, resolver: Arc<dyn Resolver>) {
        self.opener.resolver = resolver;
    }

    /// Test hook (debug builds only): pause every Pair with IP driver at
    /// `pause` ([`direct::DirectDialPause`]).
    #[cfg(mousse_test_hooks)]
    pub fn pause_direct_dials(&mut self, pause: Arc<direct::DirectDialPause>) {
        self.direct_dial_pause = Some(pause);
    }

    /// Open `ws` and `wss` pipes with `dialer` instead of the built-in
    /// client ([`pipe::ws::dial`]).
    pub fn use_ws_dialer(&mut self, dialer: Arc<dyn RouteDialer>) {
        self.opener.ws = Some(dialer);
    }

    /// Open `ssh` pipes with `dialer` (none by default).
    pub fn use_ssh_dialer(&mut self, dialer: Arc<dyn RouteDialer>) {
        self.opener.ssh = Some(dialer);
    }

    /// Build every renewal's search with `source`, from the app's store.
    pub fn use_candidates(&mut self, source: Arc<dyn CandidateSource>) {
        self.candidates = Some(source);
    }

    /// The stream places this caller's connections use.
    pub fn stream_admission(&self) -> Arc<StreamAdmission> {
        self.streams.clone()
    }

    /// The app has durably stored the pin for the host of `ticket`, after a
    /// join with it returned. Clears the join's outcome-pending mark, which
    /// may go only once the result is stored (wire.md 10.7). Until this is
    /// called the mark stays, so opening the ticket again asks the host
    /// again; that is safe, only slower.
    pub fn pin_stored(&self, ticket: &Ticket) -> Result<(), NetError> {
        let flow = self
            .settling
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&ticket.hash());
        let Some(flow) = flow else {
            return Ok(());
        };
        let mut flow = lock_joiner(&flow);
        let actions = flow.pairing.on_pin_stored();
        flow.run(actions);
        // The pin is stored: another join of this ticket can only learn
        // what is already kept, so the ticket is free again, also while
        // this join's connection stays open.
        flow.hold = None;
        match flow.save_failed.take() {
            Some(e) => Err(NetError::Store(format!(
                "the pairing record could not be saved: {e}"
            ))),
            None => Ok(()),
        }
    }

    /// Clear the durable outcome-pending mark kept for `ticket_hash` once
    /// the app has stored what the join learned, whether or not the join
    /// is still in memory (after a restart it is not). Settles the flow in
    /// memory first, as [`Caller::pin_stored`] does, then takes the
    /// ticket's hold and clears the stored mark. A join of the same ticket
    /// running now keeps its hold, and settles its own record.
    pub fn settle_stored(&self, ticket_hash: &[u8; 32]) -> Result<(), NetError> {
        let flow = self
            .settling
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(ticket_hash);
        if let Some(flow) = flow {
            let mut flow = lock_joiner(&flow);
            let actions = flow.pairing.on_pin_stored();
            flow.run(actions);
            flow.hold = None;
            if let Some(e) = flow.save_failed.take() {
                return Err(NetError::Store(format!(
                    "the pairing record could not be saved: {e}"
                )));
            }
        }
        // Must-fail control: only the flow in memory is settled.
        if cfg!(mousse_control = "pin-stored-memory-only") {
            return Ok(());
        }
        let _hold = match self.records.hold(ticket_hash) {
            Ok(hold) => hold,
            // Another join of this ticket holds it: that join settles it.
            Err(NetError::Refused(_)) => return Ok(()),
            Err(e) => return Err(e),
        };
        match self.records.load(ticket_hash)? {
            Some(stored) if stored.outcome_pending => self.records.swap(
                Some(&stored),
                &JoinerRecord {
                    outcome_pending: false,
                    ..stored
                },
            ),
            _ => Ok(()),
        }
    }

    /// The flow record kept for `ticket_hash` (wire.md 10.7), if any.
    pub fn flow_record(&self, ticket_hash: &[u8; 32]) -> Result<Option<JoinerRecord>, NetError> {
        self.records.load(ticket_hash)
    }

    /// The code attempts a flow with nothing stored starts with.
    pub fn attempts_per_flow(&self) -> u8 {
        u8::try_from(self.limits.core().joiner_attempts_per_flow())
            .unwrap_or(u8::MAX)
            .min(mousse_net_core::pairing::JOINER_ATTEMPTS_PER_FLOW)
    }

    /// The time on this caller's clock.
    pub fn now(&self) -> mousse_net_core::UnixTime {
        self.clock.now()
    }

    /// This caller's clock.
    pub fn clock(&self) -> Arc<dyn Clock> {
        self.clock.clone()
    }

    /// The refusals a join of `ticket` would give before dialling, from
    /// the ticket and its stored flow record: an in-person ticket that did
    /// not come from the in-app scanner, this device's own ticket, a name
    /// that cannot be sent, an expired ticket or no attempts left. A join
    /// with `resume` (a consented one, Phase 1a §5.1) may go past the
    /// ticket's expiry to learn a lost outcome, as the join itself does.
    pub fn check_join(
        &self,
        ticket: &Ticket,
        arrival: Arrival,
        name: &str,
        resume: bool,
    ) -> Result<(), NetError> {
        let mut stored = self.records.load(&ticket.hash())?;
        if resume {
            let core = self.limits.core();
            let fresh = ticket
                .check_fresh_for_joiner_with_skew(self.clock.now(), core.clock_skew_secs())
                .is_ok();
            if !fresh && !stored.is_some_and(|r| r.outcome_pending) {
                // What the join would store before it dials.
                stored = Some(JoinerRecord {
                    ticket_hash: ticket.hash(),
                    attempts_left: stored.map_or(self.attempts_per_flow(), |r| r.attempts_left),
                    outcome_pending: true,
                });
            }
        }
        JoinerPairing::with_limits(
            ticket.clone(),
            arrival,
            self.identity(),
            JoinerName {
                computer: name.to_owned(),
                profile: None,
            },
            self.factory.clone(),
            stored.as_ref(),
            self.clock.now(),
            self.limits.core(),
        )
        .map(|_| ())
        .map_err(NetError::Join)
    }

    /// This device's identity.
    pub fn identity(&self) -> IdentityPublicKey {
        self.certs.identity()
    }

    /// Where to reach the host pinned as `pin` when a path must be
    /// renewed and no [`CandidateSource`] is set, best first.
    /// [`Caller::search`] keeps this up to date; call it after a join or a
    /// dial over a pipe of your own.
    pub fn remember_local_routes(&self, pin: IdentityPublicKey, routes: Vec<LocalRoute>) {
        let mut paths = lock(&self.paths);
        let gen = paths.route_gen(&pin);
        paths.routes.insert(pin, (gen, routes));
    }

    /// [`Caller::remember_local_routes`] for wire routes (`mdns` ones are
    /// left out).
    pub fn remember_routes(&self, pin: IdentityPublicKey, routes: Vec<Route>) {
        let routes = routes
            .into_iter()
            .filter_map(LocalRoute::from_route)
            .collect();
        self.remember_local_routes(pin, routes);
    }

    /// The routes of `pin` (of every host with `None`) changed: an address
    /// was set, an approval given or taken back, the host forgotten or
    /// removed. Bumps the generation, so the remembered routes are
    /// dropped and a renewal that started before ends without a path.
    pub fn forget_routes(&self, pin: Option<&IdentityPublicKey>) {
        let mut paths = lock(&self.paths);
        match pin {
            Some(pin) => *paths.route_gens.entry(*pin).or_default() += 1,
            None => paths.all_gen += 1,
        }
        // The control build keeps dialling what it remembered.
        if cfg!(mousse_control = "stale-renewal-routes") {
            return;
        }
        match pin {
            Some(pin) => {
                paths.routes.remove(pin);
            }
            None => paths.routes.clear(),
        }
    }

    /// The current generation of `pin`'s routes.
    pub fn route_generation(&self, pin: &IdentityPublicKey) -> u64 {
        lock(&self.paths).route_gen(pin)
    }

    /// The app reopened its channels on a renewed path: make it current.
    /// The old path closes with `PATH_REPLACED`.
    pub fn reopened(&self, conn: &Connection) -> Result<(), NetError> {
        let mut paths = lock(&self.paths);
        let session = paths
            .sessions
            .get_mut(conn.peer())
            .ok_or_else(|| NetError::Refused("no session with this host".into()))?;
        let events = session
            .on_reopened(conn.id())
            .map_err(|e| NetError::Refused(format!("not a renewed path: {e:?}")))?;
        paths.run(events);
        Ok(())
    }

    /// Whether `conn` is its host's candidate path, live and waiting for
    /// [`Caller::reopened`]: a renewed path, or one dialled while another
    /// was current.
    pub fn is_reopening(&self, conn: &Connection) -> bool {
        lock(&self.paths)
            .sessions
            .get(conn.peer())
            .and_then(|session| session.candidate())
            .is_some_and(|c| c.conn == conn.id() && c.phase == CandidatePhase::Reopening)
    }

    fn path_turn(&self, pin: &IdentityPublicKey) -> Arc<tokio::sync::Mutex<()>> {
        lock(&self.paths).turns.entry(*pin).or_default().clone()
    }

    /// The turn to bring up a path that replaces `pin`'s current one in the
    /// background, if nothing else is: no renewal searching, no candidate
    /// path waiting to be reopened. Hold it until the new path is the
    /// candidate; a renewal that comes due meanwhile waits for it.
    pub fn try_path_turn(
        &self,
        pin: &IdentityPublicKey,
    ) -> Option<tokio::sync::OwnedMutexGuard<()>> {
        let turn = self.path_turn(pin).try_lock_owned().ok()?;
        let busy = lock(&self.paths)
            .sessions
            .get(pin)
            .is_some_and(|session| session.candidate().is_some());
        (!busy).then_some(turn)
    }

    /// Bring up a new path to `pin` for a renewal: live, not yet current.
    /// The search comes from the candidate source, built now; without one,
    /// from the routes kept at this generation. One at a time with the
    /// app's own background path changes ([`Caller::try_path_turn`]).
    async fn renew(&self, pin: IdentityPublicKey) -> Result<(Connection, Reached), NetError> {
        let _turn = self.path_turn(&pin).lock_owned().await;
        let stale = cfg!(mousse_control = "stale-renewal-routes");
        let (gen, remembered) = {
            let paths = lock(&self.paths);
            let gen = paths.route_gen(&pin);
            let remembered = paths
                .routes
                .get(&pin)
                .filter(|(kept, _)| *kept == gen || stale)
                .map(|(_, routes)| routes.clone())
                .unwrap_or_default();
            (gen, remembered)
        };
        let search = match &self.candidates {
            // The control build dials the list it remembered.
            Some(source) if !stale => source.search(&pin),
            _ => Search::of(remembered),
        };
        let (conn, reached, tried) = self.race(search, pin).await?;
        if lock(&self.paths).route_gen(&pin) != gen && !stale {
            // The routes changed while this renewal searched: the next try
            // builds the list again.
            conn.close(ErrorCode::Cancelled);
            return Err(NetError::Refused(
                "the host's routes changed during the renewal".into(),
            ));
        }
        self.keep_order(pin, &reached, tried, gen);
        Ok((conn, reached))
    }

    /// Remember the routes a search took, the winner first, if the
    /// generation is still `gen`.
    fn keep_order(
        &self,
        pin: IdentityPublicKey,
        reached: &Reached,
        tried: Vec<LocalRoute>,
        gen: u64,
    ) {
        let mut order = vec![reached.route.clone()];
        order.extend(tried.into_iter().filter(|r| *r != reached.route));
        let mut paths = lock(&self.paths);
        if paths.route_gen(&pin) == gen {
            paths.routes.insert(pin, (gen, order));
        }
    }

    /// A connection that passed step 1 with `pin` becomes the host's
    /// candidate path. Nothing in the session changes before step 1
    /// passed, so tries that fail or lose a race leave no trace.
    fn admit(
        &self,
        pin: IdentityPublicKey,
        handshake: &Handshake,
    ) -> Result<ConnectionId, NetError> {
        let conn = self.next_conn_id();
        self.admit_in(&mut lock(&self.paths), conn, pin, handshake)?;
        Ok(conn)
    }

    fn next_conn_id(&self) -> ConnectionId {
        ConnectionId(self.next_conn.fetch_add(1, Ordering::Relaxed))
    }

    /// Admit `conn`, already authenticated as `pin`, into that peer's
    /// session as a new path, under the paths lock `paths`.
    fn admit_in(
        &self,
        paths: &mut Paths,
        conn: ConnectionId,
        pin: IdentityPublicKey,
        handshake: &Handshake,
    ) -> Result<(), NetError> {
        let session = paths
            .sessions
            .entry(pin)
            .or_insert_with(|| PeerSession::with_limits(pin, self.limits.core()));
        let mut events = session.begin_path(conn);
        let checked = session.on_authenticated(
            conn,
            &handshake.peer,
            handshake.local_window,
            self.clock.now(),
            self.clock.mono(),
        );
        let refused = match checked {
            Ok(more) => {
                events.extend(more);
                None
            }
            // The control build lets a different identity through.
            Err(_) if cfg!(mousse_control = "skip-pin-check") => None,
            Err(e) => Some(NetError::Refused(format!("new path refused: {e:?}"))),
        };
        paths.run(events);
        match refused {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    async fn handshake<P: Pipe>(
        &self,
        pipe: P,
        pin: IdentityPublicKey,
    ) -> Result<(ConnectionId, tokio_rustls::TlsStream<P>, Handshake), NetError> {
        let Step1 {
            stream,
            handshake,
            pin,
            ..
        } = self.step1(pipe, pin).await?;
        let conn = self.admit(pin, &handshake)?;
        Ok((conn, stream, handshake))
    }

    /// Step 1 pinned to `pin` on `pipe`, and nothing more: the session is
    /// not touched and nothing is sent after the handshake. Dropping the
    /// result closes the pipe; [`Caller::dial_passed`] goes on with it.
    pub async fn step1<P: Pipe>(
        &self,
        pipe: P,
        pin: IdentityPublicKey,
    ) -> Result<Step1<P>, NetError> {
        let own = self.certs.current()?;
        let (stream, handshake) =
            tls::connect(pipe, &own, pin, self.clock.clone(), self.policy).await?;
        Ok(Step1 {
            stream,
            handshake,
            pin,
            probe: None,
        })
    }

    /// Admit a pipe that passed step 1, send `HELLO` and wait for the
    /// host's answer, as [`Caller::dial`] does after step 1; the path is
    /// not made current.
    async fn settle_passed<P: Pipe>(&self, passed: Step1<P>) -> Result<Connection, NetError> {
        let Step1 {
            stream,
            handshake,
            pin,
            probe,
        } = passed;
        let id = self.admit(pin, &handshake)?;
        let conn = self.start_probed(id, stream, handshake, pin, None, probe);
        match conn.settled(false).await {
            status if status.is_live() => Ok(conn),
            ConnStatus::Closed(reason) => Err(conn.closed_error(reason)),
            other => Err(NetError::Refused(format!("unexpected state {other:?}"))),
        }
    }

    fn start<P: Pipe>(
        &self,
        conn: ConnectionId,
        stream: tokio_rustls::TlsStream<P>,
        handshake: Handshake,
        pin: IdentityPublicKey,
        joiner: Option<(SharedJoiner<F>, ControlMessage)>,
    ) -> Connection {
        self.start_probed(conn, stream, handshake, pin, joiner, None)
    }

    fn start_probed<P: Pipe>(
        &self,
        conn: ConnectionId,
        stream: tokio_rustls::TlsStream<P>,
        handshake: Handshake,
        pin: IdentityPublicKey,
        joiner: Option<(SharedJoiner<F>, ControlMessage)>,
        probe: Option<crate::conn::PathProbe>,
    ) -> Connection {
        let (cmd_tx, cmd_rx) = conn::channel();
        lock(&self.paths).conns.insert(conn, cmd_tx.clone());
        let skew = self.limits.core().clock_skew_secs();
        let deadline = handshake
            .local_window
            .deadline_with_skew(skew)
            .min(handshake.peer.window.deadline_with_skew(skew));
        let (joiner, proof) = match joiner {
            Some((j, p)) => (Some(j), Some(p)),
            None => (None, None),
        };
        let role = CallerRole {
            gate: CallerGate::new(),
            joiner,
            proof,
            answer_due: None,
            answer_wait_ms: self.limits.io().proof_answer_wait_ms(),
            clock: self.clock.clone(),
            paths: self.paths.clone(),
            conn,
            pin,
        };
        conn::spawn(
            conn::Start {
                tls: stream,
                side: MuxRole::Caller,
                conn,
                peer: handshake.peer.identity,
                kx_group: handshake.kx_group,
                conn_id: handshake.conn_id,
                deadline,
                clock: self.clock.clone(),
                limits: self.limits,
                streams: self.streams.clone(),
                probe,
            },
            Box::new(role),
            cmd_tx,
            cmd_rx,
        )
    }

    /// Make a host's first path current at once. With a path current
    /// already, `conn` stays the candidate, as a renewed path does: the app
    /// moves its channels and calls [`Caller::reopened`].
    fn promote_first(&self, conn: &Connection) {
        let mut paths = lock(&self.paths);
        if let Some(session) = paths.sessions.get_mut(conn.peer()) {
            if session.current().is_some() {
                return;
            }
            if let Ok(events) = session.on_reopened(conn.id()) {
                paths.run(events);
            }
        }
    }

    /// Step 1 with `pin`, then `HELLO`. Returns at once; the host's step 2
    /// answer arrives later (see [`Connection::settled`]).
    pub async fn connect<P: Pipe>(
        &self,
        pipe: P,
        pin: IdentityPublicKey,
    ) -> Result<Connection, NetError> {
        let (conn, stream, handshake) = self.handshake(pipe, pin).await?;
        Ok(self.start(conn, stream, handshake, pin, None))
    }

    /// Connect to a paired host and wait until it authorizes the connection.
    /// A host without a live grant for us closes it (`NOT_AUTHORIZED`,
    /// after its join-proof wait).
    ///
    /// The first path to the host is current at once. If one is current
    /// already, the new connection is live but only a candidate: the old
    /// path stays current until the app reopened its channels on the new
    /// one and called [`Caller::reopened`]. A later dial before that
    /// replaces the candidate.
    pub async fn dial<P: Pipe>(
        &self,
        pipe: P,
        pin: IdentityPublicKey,
    ) -> Result<Connection, NetError> {
        let passed = self.step1(pipe, pin).await?;
        self.dial_passed(passed).await
    }

    /// [`Caller::dial`] after step 1 ([`Caller::step1`]): only here does
    /// the pipe become a path of the host's session and send `HELLO`.
    pub async fn dial_passed<P: Pipe>(&self, passed: Step1<P>) -> Result<Connection, NetError> {
        let conn = self.settle_passed(passed).await?;
        self.promote_first(&conn);
        Ok(conn)
    }

    /// Dial the host pinned as `pin` at whichever of the wire `routes`
    /// answers as that host first: [`Caller::search`] with these
    /// candidates only (`mdns` ones are left out). Returns the route used.
    pub async fn dial_candidates(
        &self,
        routes: &[Route],
        pin: IdentityPublicKey,
    ) -> Result<(Connection, Route), NetError> {
        let candidates = routes
            .iter()
            .cloned()
            .filter_map(LocalRoute::from_route)
            .collect();
        let (conn, reached) = self.search(Search::of(candidates), pin).await?;
        let used = reached
            .route
            .to_route()
            .ok_or_else(|| NetError::Refused("not a wire route".into()))?;
        Ok((conn, used))
    }

    /// Search for the host pinned as `pin` (Phase 1b §1.4; see the module
    /// docs for the tiers and bounds) and make the path current as
    /// [`Caller::dial`] does.
    ///
    /// Any step 1 failure on a candidate means "not this host here": a
    /// candidate whose identity is not the pin is another endpoint (for
    /// example another profile on the same computer, or a device that took
    /// the address), and it is skipped without a warning and never
    /// re-pinned; the same goes for any other certificate failure. Only when
    /// no candidate passed is a certificate failure reported, the window
    /// one (a clock problem) first. The first candidate to pass step 1 is
    /// the pinned host: the other tries end, and if the host then refuses
    /// (for example `NOT_AUTHORIZED`) the refusal is returned and no
    /// further candidate is tried. A refusal of the route alone
    /// (`ROUTE_NOT_ALLOWED`, [`route_refused`]) is not the host's answer:
    /// the search goes on with the candidates of other ways, and returns
    /// that refusal only when none of them gets through.
    pub async fn search(
        &self,
        search: Search,
        pin: IdentityPublicKey,
    ) -> Result<(Connection, Reached), NetError> {
        let mut search = search;
        let mut refused: Option<NetError> = None;
        // Every way refused so far: a later round never dials one again.
        let mut refused_ways: Vec<Way> = Vec::new();
        loop {
            let gen = self.route_generation(&pin);
            let given = (
                search.candidates.clone(),
                search.ways,
                search.failed.clone(),
                search.still.clone(),
            );
            let (passed, reached, taken, later) = match self.race_step1(search, pin).await {
                Ok(raced) => raced,
                // The most telling of the refused ways and this round's
                // failure ([`NetError::telling`]).
                Err(e) => return Err(NetError::more_telling(refused, e)),
            };
            let found = Found {
                passed,
                reached: reached.clone(),
                taken: taken.clone(),
                gen,
            };
            let passed = self.search_passed(found).await;
            if let Err(e) = &passed {
                note_failed(&given.2, &reached.route, e);
            }
            match passed {
                // The rest of the search, a browse still running included.
                Err(e) if route_refused(&e) => {
                    match after_refusal(
                        &self.opener.addrs,
                        given,
                        &taken,
                        &reached,
                        later,
                        &mut refused_ways,
                    ) {
                        Some(rest) => search = rest,
                        None => return Err(NetError::more_telling(refused, e)),
                    }
                    refused = Some(NetError::more_telling(refused, e));
                }
                other => return other,
            }
        }
    }

    /// [`Caller::search`], and on failure how many candidates the search
    /// took to dial: `Some(0)` when it ran and had none to try, `None` when
    /// it failed before it could take any (this device's certificate, say).
    pub async fn search_tried(
        &self,
        search: Search,
        pin: IdentityPublicKey,
    ) -> Result<(Connection, Reached), (NetError, Option<usize>)> {
        let gen = self.route_generation(&pin);
        let mut search = search;
        let mut refused: Option<(NetError, usize)> = None;
        // Every way refused so far: a later round never dials one again.
        let mut refused_ways: Vec<Way> = Vec::new();
        loop {
            let given = (
                search.candidates.clone(),
                search.ways,
                search.failed.clone(),
                search.still.clone(),
            );
            let mut tried = None;
            let (passed, reached, taken, later) =
                match self.race_step1_tried(search, pin, &mut tried).await {
                    Ok(raced) => raced,
                    Err(e) => {
                        return Err(match refused {
                            Some((first, before)) => (
                                NetError::more_telling(Some(first), e),
                                Some(before + tried.unwrap_or(0)),
                            ),
                            None => (e, tried),
                        })
                    }
                };
            let found = Found {
                passed,
                reached: reached.clone(),
                taken: taken.clone(),
                gen,
            };
            let count = tried.unwrap_or(0).max(1);
            let passed = self.search_passed(found).await;
            if let Err(e) = &passed {
                note_failed(&given.2, &reached.route, e);
            }
            match passed {
                Err(e) if route_refused(&e) => {
                    let before = refused.as_ref().map_or(0, |(_, n)| *n);
                    match after_refusal(
                        &self.opener.addrs,
                        given,
                        &taken,
                        &reached,
                        later,
                        &mut refused_ways,
                    ) {
                        Some(rest) => search = rest,
                        None => {
                            let kept = refused.map(|(first, _)| first);
                            return Err((NetError::more_telling(kept, e), Some(before + count)));
                        }
                    }
                    let kept = refused.map(|(first, _)| first);
                    refused = Some((NetError::more_telling(kept, e), before + count));
                }
                Err(e) => {
                    let before = refused.as_ref().map_or(0, |(_, n)| *n);
                    return Err((e, Some(before + count)));
                }
                Ok(ok) => return Ok(ok),
            }
        }
    }

    /// [`Caller::search`] up to step 1: the first candidate to pass it,
    /// with the session not touched and nothing sent after the handshake.
    /// Dropping the result closes it; [`Caller::search_passed`] goes on
    /// with it. A browse still running ends here.
    pub async fn search_step1(
        &self,
        search: Search,
        pin: IdentityPublicKey,
    ) -> Result<Found, NetError> {
        let gen = self.route_generation(&pin);
        let (passed, reached, taken, _later) = self.race_step1(search, pin).await?;
        Ok(Found {
            passed,
            reached,
            taken,
            gen,
        })
    }

    /// [`Caller::search`] after step 1 ([`Caller::search_step1`]): admit
    /// the candidate, send `HELLO`, wait for the host's answer and make the
    /// path current as [`Caller::dial`] does. A refusal by the host is
    /// returned, and no other candidate is tried.
    pub async fn search_passed(&self, found: Found) -> Result<(Connection, Reached), NetError> {
        let Found {
            passed,
            reached,
            taken,
            gen,
        } = found;
        let pin = passed.pin;
        let conn = self.settle_passed(passed).await?;
        self.promote_first(&conn);
        self.keep_order(pin, &reached, taken, gen);
        Ok((conn, reached))
    }

    /// Open a pipe for one route, without TLS: its addresses in turn, as a
    /// search try would (a join's pipe). Bounded by the route kind's try
    /// time.
    pub async fn open_route(&self, route: &LocalRoute) -> Result<(BoxPipe, RouteClass), NetError> {
        let within = self.opener.within(route.kind());
        tokio::time::timeout(within, self.opener.open_any(route))
            .await
            .unwrap_or(Err(NetError::Timeout("open the route")))
    }

    /// Dial `route` and pass step 1 pinned to `pin`, then close before
    /// step 2: how long that took (`routes.test`, Phase 1b §1.5).
    pub async fn probe_route(
        &self,
        route: &LocalRoute,
        pin: IdentityPublicKey,
    ) -> Result<Duration, NetError> {
        let started = Instant::now();
        let dialing = Dialing {
            own: self.certs.current()?,
            pin,
            clock: self.clock.clone(),
            tls: self.policy,
            opener: self.opener.clone(),
        };
        let within = self.opener.within(route.kind());
        let (stream, _, _) = dialing.attempt(route, None, within, "route test").await?;
        drop(stream);
        Ok(started.elapsed())
    }

    /// Pass step 1 pinned to `pin` on `pipe`, a pipe of a `kind` route
    /// already open ([`Caller::open_route`]), then close before step 2. A
    /// join runs step 1 on the one pipe it opened, so this tells what a
    /// join would find there (`join.probe`).
    pub async fn probe_pipe(
        &self,
        pipe: BoxPipe,
        kind: RouteKind,
        pin: IdentityPublicKey,
    ) -> Result<(), NetError> {
        let own = self.certs.current()?;
        let within = self.opener.within(kind);
        let handshake = tls::connect(pipe, &own, pin, self.clock.clone(), self.policy);
        let (stream, _) = tokio::time::timeout(within, handshake)
            .await
            .unwrap_or(Err(NetError::Timeout("step 1")))?;
        drop(stream);
        Ok(())
    }

    /// [`Caller::search`] without making the path current: the live
    /// connection, how it was reached, and every candidate the search
    /// took, in order.
    async fn race(
        &self,
        search: Search,
        pin: IdentityPublicKey,
    ) -> Result<(Connection, Reached, Vec<LocalRoute>), NetError> {
        let mut search = search;
        let mut refused: Option<NetError> = None;
        // Every way refused so far: a later round never dials one again.
        let mut refused_ways: Vec<Way> = Vec::new();
        loop {
            let given = (
                search.candidates.clone(),
                search.ways,
                search.failed.clone(),
                search.still.clone(),
            );
            let (passed, reached, taken, later) = match self.race_step1(search, pin).await {
                Ok(raced) => raced,
                // The most telling of the refused ways and this round's
                // failure ([`NetError::telling`]).
                Err(e) => return Err(NetError::more_telling(refused, e)),
            };
            match self.settle_passed(passed).await {
                Ok(conn) => return Ok((conn, reached, taken)),
                // Only this route is refused: the others of other ways, a
                // browse still running included.
                Err(e) if route_refused(&e) => {
                    match after_refusal(
                        &self.opener.addrs,
                        given,
                        &taken,
                        &reached,
                        later,
                        &mut refused_ways,
                    ) {
                        Some(rest) => search = rest,
                        None => return Err(NetError::more_telling(refused, e)),
                    }
                    refused = Some(NetError::more_telling(refused, e));
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// The race of [`Caller::race`] up to step 1: the first candidate to
    /// pass it, not admitted, how it was reached, every candidate the
    /// search took, and its browse when that is still running. The other
    /// tries end here.
    async fn race_step1(&self, search: Search, pin: IdentityPublicKey) -> Result<Raced, NetError> {
        let mut tried = None;
        self.race_step1_tried(search, pin, &mut tried).await
    }

    /// [`Caller::race_step1`], counting in `tried` the candidates the
    /// search took to dial: `Some(0)` once the search runs, `None` while it
    /// has not started.
    async fn race_step1_tried(
        &self,
        search: Search,
        pin: IdentityPublicKey,
        tried: &mut Option<usize>,
    ) -> Result<Raced, NetError> {
        let io = *self.limits.io();
        // The control build takes every candidate and searches for as long
        // as the tries take.
        let unbounded = cfg!(mousse_control = "unbounded-candidates");
        let max = if unbounded {
            usize::MAX
        } else {
            usize::try_from(io.dial_max_candidates())
                .unwrap_or(1)
                .max(1)
        };
        // Places only LAN candidates take: at most half, so other classes
        // always have some.
        let Search {
            candidates,
            mut later,
            ways,
            failed,
            still,
        } = search;
        let reserved = usize::try_from(io.dial_lan_reserved())
            .unwrap_or(0)
            .min(max / 2);
        let parallel = usize::try_from(io.dial_parallel()).unwrap_or(1).max(1);
        let policy = self.opener.addrs.clone();
        let mut taken: Vec<LocalRoute> = Vec::new();
        let mut wide_taken = 0usize;
        let mut queues: [VecDeque<(LocalRoute, Option<Targets>)>; CLASSES] = Default::default();
        // Takes `route` into the search if it fits: LAN candidates up to
        // `max`, the others up to `max - reserved`. `class` is `None` for a
        // name not resolved yet, which counts as not LAN.
        let fits = |class: Option<usize>, taken: &[LocalRoute], wide_taken: usize| {
            taken.len() < max && (class == Some(0) || wide_taken < max - reserved)
        };
        let dialing = Dialing {
            own: self.certs.current()?,
            pin,
            clock: self.clock.clone(),
            tls: self.policy,
            opener: self.opener.clone(),
        };
        // The search runs from here: an error now is not "nothing to try".
        *tried = Some(0);
        // Names resolve once, for their class and for the try.
        let mut ranking: tokio::task::JoinSet<Ranked> = tokio::task::JoinSet::new();
        let mut known: Vec<(usize, LocalRoute)> = Vec::new();
        // Taken in class order, the order given within a class, so early
        // candidates of a later class never crowd out an earlier one. A
        // name not resolved yet may be LAN: it comes right after LAN.
        let mut candidates: Vec<(Option<usize>, LocalRoute)> = candidates
            .into_iter()
            .filter(|route| route_way(&policy, route).is_none_or(|w| way_on(ways, w)))
            .map(|route| (route_rank(&policy, &route), route))
            .collect();
        candidates.sort_by_key(|(class, _)| class.map_or(1, |c| 2 * c));
        for (class, route) in candidates {
            if taken.contains(&route) {
                continue;
            }
            if !fits(class, &taken, wide_taken) {
                continue;
            }
            taken.push(route.clone());
            *tried = Some(taken.len());
            match class {
                Some(class) => {
                    if class != 0 {
                        wide_taken += 1;
                    }
                    known.push((class, route));
                }
                None => {
                    wide_taken += 1;
                    let opener = dialing.opener.clone();
                    let within = opener.within(route.kind());
                    ranking.spawn(async move {
                        let targets = tokio::time::timeout(within, opener.targets(&route))
                            .await
                            .unwrap_or(Err(NetError::Timeout("resolve the candidate")))
                            .and_then(|mut found| {
                                found.retain(|(_, class)| way_on(ways, class.way()));
                                if found.is_empty() {
                                    // It leads only to ways that are off.
                                    let off = CloseReason::Local(ErrorCode::RouteNotAllowed);
                                    return Err(NetError::Closed(off));
                                }
                                Ok(found)
                            });
                        (route, targets)
                    });
                }
            }
        }
        // By class; the order given within one.
        known.sort_by_key(|(class, _)| *class);
        for (class, route) in known {
            queues[class].push_back((route, None));
        }
        let start = Instant::now();
        let deadline = (!unbounded).then(|| start + ms(io.dial_search_ms()));
        let head = ms(io.tier_head_start_ms());
        // The control build gives LAN no head start over tailnet.
        let lan_head = if cfg!(mousse_control = "no-lan-head-start") {
            Duration::ZERO
        } else {
            ms(io.lan_head_start_ms())
        };
        let tailnet_at = if queues[0].is_empty() {
            start
        } else {
            start + lan_head
        };
        let nearer = !queues[0].is_empty()
            || !queues[1].is_empty()
            || !ranking.is_empty()
            || later.is_some();
        let mut at = [
            start,
            // A name being resolved may be LAN: it holds numeric tailnet
            // candidates back for the LAN's head start at most, or less once
            // it is resolved and every LAN candidate is done.
            if ranking.is_empty() {
                tailnet_at
            } else {
                start + lan_head
            },
            if nearer { tailnet_at + head } else { start },
            start + ms(io.dial_fast_tiers_ms()),
        ];
        // The control build starts ssh with tcp.
        if cfg!(mousse_control = "ssh-races-lan") {
            at[3] = start;
        }
        let mut tries = tokio::task::JoinSet::new();
        let mut kinds: HashMap<tokio::task::Id, usize> = HashMap::new();
        let mut running = [0usize; CLASSES];
        let mut started = [false; CLASSES];
        // The most telling failure of every candidate ([`NetError::telling`]).
        let mut found: Option<NetError> = None;
        loop {
            let now = Instant::now();
            // A class starts early once every class before it is done. A
            // browse still running holds back only public, tunnel and ssh.
            for (t, at) in at.iter_mut().enumerate().skip(1) {
                let before_done = ranking.is_empty()
                    && (t == 1 || later.is_none())
                    && (0..t).all(|u| queues[u].is_empty() && running[u] == 0);
                if before_done && now < *at {
                    *at = now;
                }
            }
            for t in 0..CLASSES {
                let cap = if t == 3 { 1 } else { parallel };
                // Names being resolved may be LAN: the others wait for them,
                // except numeric tailnet candidates after the start above. A
                // name resolved to the tailnet may also hold public
                // addresses, so it waits too.
                while now >= at[t] && running[t] < cap {
                    let numeric = matches!(queues[t].front(), Some((_, None)));
                    if !(t == 0 || ranking.is_empty() || (t == 1 && numeric)) {
                        break;
                    }
                    let Some((route, targets)) = queues[t].pop_front() else {
                        break;
                    };
                    // It may have waited here for a whole try of another.
                    if still.as_ref().is_some_and(|still| !still(&route)) {
                        continue;
                    }
                    let within = dialing.opener.within(route.kind());
                    let d = dialing.clone();
                    let handle = tries.spawn(async move {
                        let result = d
                            .attempt(&route, targets, within, "candidate address")
                            .await;
                        (route, result)
                    });
                    kinds.insert(handle.id(), t);
                    running[t] += 1;
                    started[t] = true;
                }
            }
            if tries.is_empty()
                && ranking.is_empty()
                && later.is_none()
                && queues.iter().all(VecDeque::is_empty)
            {
                break;
            }
            let tick = (1..CLASSES)
                .filter(|t| !queues[*t].is_empty() && at[*t] > now)
                .map(|t| at[t])
                .min();
            let woke = tokio::select! {
                joined = tries.join_next_with_id(), if !tries.is_empty() => {
                    Woke::Try(joined.map(|r| r.map(|(id, tried)| (id, Box::new(tried)))))
                }
                ranked = ranking.join_next(), if !ranking.is_empty() => Woke::Ranked(ranked),
                found = async {
                    match later.as_mut() {
                        Some(found) => found.await,
                        None => std::future::pending().await,
                    }
                }, if later.is_some() => Woke::Later(found),
                () = async {
                    match tick {
                        Some(at) => tokio::time::sleep_until(at).await,
                        None => std::future::pending().await,
                    }
                } => Woke::Tick,
                () = async {
                    match deadline {
                        Some(at) => tokio::time::sleep_until(at).await,
                        None => std::future::pending().await,
                    }
                } => Woke::Deadline,
            };
            let (route, result) = match woke {
                Woke::Tick | Woke::Try(None) | Woke::Ranked(None) | Woke::Ranked(Some(Err(_))) => {
                    continue
                }
                Woke::Ranked(Some(Ok((route, targets)))) => {
                    match targets {
                        Ok(mut targets) => {
                            // The best address first; the name takes its class.
                            targets.sort_by_key(|(_, class)| rank(*class));
                            let class = targets.first().map_or(2, |(_, c)| rank(*c));
                            // A LAN name known before the tailnet started
                            // gets the LAN's head start.
                            if class == 0 && !started[1] {
                                at[1] = at[1].max(start + lan_head);
                                at[2] = at[2].max(at[1] + head);
                            }
                            queues[class].push_back((route, Some(targets)));
                        }
                        // Resolved to nothing that may be dialled: a try
                        // that failed.
                        Err(e) => {
                            note_failed(&failed, &route, &e);
                            found = Some(NetError::more_telling(found.take(), e));
                        }
                    }
                    continue;
                }
                Woke::Later(found) => {
                    later = None;
                    for route in found {
                        if route_way(&policy, &route).is_some_and(|w| !way_on(ways, w)) {
                            continue;
                        }
                        let class = route_rank(&policy, &route);
                        if taken.contains(&route) || !fits(class, &taken, wide_taken) {
                            continue;
                        }
                        // Browse results are IP literals.
                        let Some(class) = class else { continue };
                        taken.push(route.clone());
                        *tried = Some(taken.len());
                        if class != 0 {
                            wide_taken += 1;
                        }
                        queues[class].push_back((route, None));
                    }
                    continue;
                }
                Woke::Deadline => {
                    tries.abort_all();
                    ranking.abort_all();
                    // What the tries found still counts: a version refusal
                    // or a certificate failure tells more than the
                    // deadline.
                    let timeout = NetError::Timeout("search for the host (DIAL_SEARCH_MS)");
                    return Err(NetError::more_telling(found.take(), timeout));
                }
                Woke::Try(Some(Err(e))) => {
                    // A try that panicked is a candidate that failed.
                    if let Some(t) = kinds.remove(&e.id()) {
                        running[t] -= 1;
                    }
                    continue;
                }
                Woke::Try(Some(Ok((id, done)))) => {
                    if let Some(t) = kinds.remove(&id) {
                        running[t] -= 1;
                    }
                    *done
                }
            };
            match result {
                Ok((stream, handshake, class)) => {
                    // Step 1 passed: this is the pinned host. The other
                    // tries end here.
                    tries.abort_all();
                    ranking.abort_all();
                    let passed = Step1 {
                        stream,
                        handshake,
                        pin,
                        probe: None,
                    };
                    // A browse still running goes back with it: a route
                    // refusal searches on with it ([`after_refusal`]).
                    return Ok((passed, Reached { route, class }, taken, later));
                }
                // The control build stops at the first other identity.
                Err(NetError::PeerCertificate(CertError::PinMismatch))
                    if cfg!(mousse_control = "stop-on-mismatch") =>
                {
                    return Err(NetError::PeerCertificate(CertError::PinMismatch));
                }
                Err(e) => {
                    note_failed(&failed, &route, &e);
                    found = Some(NetError::more_telling(found.take(), e));
                }
            }
        }
        if taken.is_empty() {
            return Err(NetError::NoRoutes);
        }
        Err(found.unwrap_or_else(|| {
            NetError::Refused(format!(
                "no candidate answered as this host ({})",
                taken
                    .iter()
                    .map(LocalRoute::uri)
                    .collect::<Vec<_>>()
                    .join(", ")
            ))
        }))
    }

    /// Pair with the host in an in-person `ticket` over `pipe`. Waits for
    /// the host owner's approval. `arrival` says how the ticket reached
    /// this device: an in-person ticket is accepted only from
    /// [`Arrival::InAppScan`].
    pub async fn join<P: Pipe>(
        &self,
        pipe: P,
        ticket: &Ticket,
        arrival: Arrival,
        name: &str,
    ) -> Result<(Connection, JoinOutcome), NetError> {
        self.join_with_code(pipe, ticket, arrival, name, &mut NoCode)
            .await
    }

    /// Pair with the host in `ticket` over `pipe`. In person, wait for the
    /// host owner's approval. With a send link, ask `codes` for the code the
    /// host shows, and again after each wrong code until the attempts run
    /// out. Treats the host as never pinned and cannot reconnect; see
    /// [`Caller::join_with_redial`].
    pub async fn join_with_code<P: Pipe, C: CodeEntry>(
        &self,
        pipe: P,
        ticket: &Ticket,
        arrival: Arrival,
        name: &str,
        codes: &mut C,
    ) -> Result<(Connection, JoinOutcome), NetError> {
        let no_redial = || {
            std::future::ready(Err::<P, _>(NetError::Refused(
                "no address to reconnect to".into(),
            )))
        };
        self.join_with_redial(pipe, ticket, arrival, name, codes, false, no_redial)
            .await
    }

    /// [`Caller::join_with_code`], plus:
    /// - `host_pinned`: this device already holds a pin for the ticket's
    ///   host (paired before). Only then may a "send link" join end as
    ///   "already paired" without a code exchange.
    /// - `redial`: opens a new pipe to the host. If the connection drops
    ///   after this side confirmed the code and before `PAIRED` arrived,
    ///   the join reconnects through it (a few times, with short waits) and
    ///   keeps the same pairing state, so the host's answer settles the
    ///   outcome: `PAIRED` means this invitation enrolled the device, and
    ///   `AUTHORIZED {live}` means it has access that this invitation did
    ///   not give (its role is not in effect), reported as
    ///   [`JoinOutcome::AlreadyPaired`].
    ///
    /// After storing the pin for a successful join, call
    /// [`Caller::pin_stored`].
    ///
    /// A refusal before dialing (an in-person ticket that did not come from
    /// the in-app scanner, this device's own ticket, an expired ticket, no
    /// attempts left) is [`NetError::Join`]; its `code()` is the error the
    /// app reports.
    #[allow(clippy::too_many_arguments)]
    pub async fn join_with_redial<P, C, D, Fut>(
        &self,
        pipe: P,
        ticket: &Ticket,
        arrival: Arrival,
        name: &str,
        codes: &mut C,
        host_pinned: bool,
        redial: D,
    ) -> Result<(Connection, JoinOutcome), NetError>
    where
        P: Pipe,
        C: CodeEntry,
        D: FnMut() -> Fut,
        Fut: Future<Output = Result<P, NetError>>,
    {
        self.join_flow(
            pipe,
            ticket,
            arrival,
            name,
            codes,
            host_pinned,
            false,
            redial,
        )
        .await
    }

    /// [`Caller::join_with_redial`] for a join the app consented to and
    /// recorded before it started (Phase 1a §5.1): the ticket's host is
    /// trusted as pinned, and a join that may have lost its `PAIRED` can
    /// learn the outcome. If the ticket is past its joiner-side expiry, the
    /// flow is marked "outcome pending" (stored like any pending mark)
    /// before it dials, so it reconnects with the same ticket as wire.md
    /// 10.6 rule 7 says: `PAIRED` means this invitation enrolled the
    /// device, `AUTHORIZED {live}` that it is already paired, and a host
    /// with no grant for it ends the flow.
    pub async fn join_pinned_with_redial<P, C, D, Fut>(
        &self,
        pipe: P,
        ticket: &Ticket,
        arrival: Arrival,
        name: &str,
        codes: &mut C,
        redial: D,
    ) -> Result<(Connection, JoinOutcome), NetError>
    where
        P: Pipe,
        C: CodeEntry,
        D: FnMut() -> Fut,
        Fut: Future<Output = Result<P, NetError>>,
    {
        self.join_flow(pipe, ticket, arrival, name, codes, true, true, redial)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn join_flow<P, C, D, Fut>(
        &self,
        pipe: P,
        ticket: &Ticket,
        arrival: Arrival,
        name: &str,
        codes: &mut C,
        host_pinned: bool,
        resume: bool,
        redial: D,
    ) -> Result<(Connection, JoinOutcome), NetError>
    where
        P: Pipe,
        C: CodeEntry,
        D: FnMut() -> Fut,
        Fut: Future<Output = Result<P, NetError>>,
    {
        // A join of this ticket that ended paired and was never settled
        // gives way: its pending mark stays stored, and this join learns
        // the outcome again.
        let unsettled = self
            .settling
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&ticket.hash());
        if let Some(unsettled) = unsettled {
            lock_joiner(&unsettled).hold = None;
        }
        let hold = self.records.hold(&ticket.hash())?;
        let mut stored = self.records.load(&ticket.hash())?;
        if resume {
            stored = self.mark_outcome_pending_if_expired(ticket, stored)?;
        }
        let mut pairing = JoinerPairing::with_limits(
            ticket.clone(),
            arrival,
            self.identity(),
            // The app composes the name for the ticket's kind (wire.md
            // 10.3), so it is passed through as is.
            JoinerName {
                computer: name.to_owned(),
                profile: None,
            },
            self.factory.clone(),
            stored.as_ref(),
            self.clock.now(),
            self.limits.core(),
        )
        .map_err(NetError::Join)?;
        pairing.set_host_pinned(host_pinned);
        let joiner: SharedJoiner<F> = Arc::new(Mutex::new(Flow {
            pairing,
            records: self.records.clone(),
            save_failed: None,
            hold: Some(hold),
            cancelled: false,
        }));
        // A cancel drops this future while the connection task may still
        // keep `joiner` for a moment: the hold goes with the future, so a
        // new join of the ticket is not refused as still in progress.
        let release = ReleaseHold(Some(joiner.clone()));
        let result = self
            .join_redialling(pipe, ticket, &joiner, codes, redial)
            .await;
        release.disarm();
        let mut flow = lock_joiner(&joiner);
        if result.is_ok() && flow.pairing.outcome_pending() {
            // Held until the app stores the pin.
            self.settling
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(ticket.hash(), joiner.clone());
        } else {
            // Nothing for this join to settle: a failed join left its
            // record as the next one needs it.
            flow.hold = None;
        }
        match (result, flow.save_failed.take()) {
            (Err(_), Some(e)) => Err(NetError::Store(format!(
                "the pairing record could not be saved: {e}"
            ))),
            (result, _) => result,
        }
    }

    /// A consented join of a ticket past its joiner-side expiry can only
    /// be learning whether a lost `PAIRED` enrolled it: store that as a
    /// pending outcome, so the flow may dial (wire.md 10.6 rule 7).
    fn mark_outcome_pending_if_expired(
        &self,
        ticket: &Ticket,
        stored: Option<JoinerRecord>,
    ) -> Result<Option<JoinerRecord>, NetError> {
        let core = self.limits.core();
        let fresh = ticket
            .check_fresh_for_joiner_with_skew(self.clock.now(), core.clock_skew_secs())
            .is_ok();
        if fresh || stored.is_some_and(|r| r.outcome_pending) {
            return Ok(stored);
        }
        let attempts = u8::try_from(core.joiner_attempts_per_flow()).unwrap_or(u8::MAX);
        let record = JoinerRecord {
            ticket_hash: ticket.hash(),
            attempts_left: stored.map_or(attempts, |r| r.attempts_left),
            outcome_pending: true,
        };
        self.records.swap(stored.as_ref(), &record)?;
        Ok(Some(record))
    }

    async fn join_redialling<P, C, D, Fut>(
        &self,
        pipe: P,
        ticket: &Ticket,
        joiner: &SharedJoiner<F>,
        codes: &mut C,
        mut redial: D,
    ) -> Result<(Connection, JoinOutcome), NetError>
    where
        P: Pipe,
        C: CodeEntry,
        D: FnMut() -> Fut,
        Fut: Future<Output = Result<P, NetError>>,
    {
        let mut result = self.join_once(pipe, ticket, joiner, codes).await;
        let mut retries = self.limits.outcome_retry_waits().into_iter();
        // Reconnect only while the outcome is unknown. A refusal the host
        // gave (or the joiner reached) on a reconnect is the answer: the
        // flow has failed, and that refusal is what the join reports.
        while result.is_err() && lock_joiner(joiner).pairing.outcome_pending() {
            if matches!(lock_joiner(joiner).pairing.state(), JoinerState::Failed(_)) {
                break;
            }
            let Some(wait) = retries.next() else {
                // A step 1 failure stays one, so the caller can try another
                // address of the host.
                if let Err(e) = result {
                    if e.is_step1() {
                        return Err(e);
                    }
                }
                return Err(NetError::Refused(
                    "the connection dropped while the host was enrolling this device, \
                     and reconnecting did not tell whether it did"
                        .into(),
                ));
            };
            tokio::time::sleep(wait).await;
            result = match redial().await {
                Ok(pipe) => self.join_once(pipe, ticket, joiner, codes).await,
                Err(e) => Err(e),
            };
        }
        result
    }

    /// One connection of a join.
    async fn join_once<P: Pipe, C: CodeEntry>(
        &self,
        pipe: P,
        ticket: &Ticket,
        joiner: &SharedJoiner<F>,
        codes: &mut C,
    ) -> Result<(Connection, JoinOutcome), NetError> {
        let pin = ticket.host_identity;
        let (conn, stream, handshake) = self.handshake(pipe, pin).await?;
        let proof = {
            let mut flow = lock_joiner(joiner);
            flow.pairing
                .on_connected(handshake.exporters, self.clock.now())
        };
        let proof = match proof {
            Ok(proof) => proof,
            Err(e) => {
                lock(&self.paths)
                    .sessions
                    .entry(pin)
                    .or_insert_with(|| PeerSession::with_limits(pin, self.limits.core()))
                    .on_path_closed(conn);
                return Err(NetError::Join(e));
            }
        };
        let connection = self.start(conn, stream, handshake, pin, Some((joiner.clone(), proof)));
        let mut status = connection.settled(true).await;
        loop {
            match status {
                ConnStatus::CodeNeeded {
                    attempts_left,
                    retry,
                } => {
                    let asked = status.clone();
                    let Some(typed) = codes.ask(attempts_left, retry).await else {
                        connection.close(ErrorCode::Cancelled);
                        return Err(NetError::Refused("pairing cancelled".into()));
                    };
                    match PairingCode::parse(typed.trim()) {
                        Some(code) => {
                            connection.submit_code(code)?;
                            status = connection.next_status(&asked).await;
                        }
                        // Not six digits: ask again without using an attempt.
                        None => status = asked,
                    }
                }
                ConnStatus::Paired(host) => {
                    self.promote_first(&connection);
                    return Ok((connection, JoinOutcome::Paired(host)));
                }
                ConnStatus::AlreadyPaired | ConnStatus::Live => {
                    self.promote_first(&connection);
                    return Ok((connection, JoinOutcome::AlreadyPaired));
                }
                ConnStatus::Closed(reason) => return Err(connection.closed_error(reason)),
                other => {
                    return Err(NetError::Refused(format!("unexpected state {other:?}")));
                }
            }
        }
    }
}

impl<F> Caller<F>
where
    F: CodeExchangeFactory + Clone + Send + Sync + 'static,
    F::Exchange: Send,
{
    /// Run every session's timer, once a second, for as long as the caller
    /// and the returned receiver live: renew paths before their deadline
    /// and close paths past it. Must be called inside a tokio runtime.
    pub fn start_renewals(self: &Arc<Self>) -> mpsc::UnboundedReceiver<PathEvent> {
        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(renewal_ticker(
            Arc::downgrade(self),
            tx,
            |caller, tx, pin, from| {
                tokio::spawn(async move {
                    let event = match caller.renew(pin).await {
                        Ok((conn, reached)) => PathEvent::Reopen {
                            pin,
                            from,
                            conn,
                            reached: Box::new(reached),
                        },
                        Err(error) => PathEvent::RenewFailed { pin, error },
                    };
                    if let Err(mpsc::error::SendError(PathEvent::Reopen { conn, .. })) =
                        tx.send(event)
                    {
                        conn.close(ErrorCode::NoError);
                    }
                });
            },
        ));
        rx
    }

    /// Run the session timers, but let the app choose and dial each renewal.
    pub fn start_renewal_requests(
        self: &Arc<Self>,
    ) -> mpsc::UnboundedReceiver<(IdentityPublicKey, ConnectionId)> {
        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(renewal_ticker(
            Arc::downgrade(self),
            tx,
            |_, tx, pin, from| {
                let _ = tx.send((pin, from));
            },
        ));
        rx
    }
}

async fn renewal_ticker<F, E: Send + 'static>(
    caller: Weak<Caller<F>>,
    tx: mpsc::UnboundedSender<E>,
    on_due: impl Fn(Arc<Caller<F>>, mpsc::UnboundedSender<E>, IdentityPublicKey, ConnectionId)
        + Send
        + 'static,
) where
    F: CodeExchangeFactory + Clone + Send + Sync + 'static,
    F::Exchange: Send,
{
    let Some(recheck) = caller
        .upgrade()
        .map(|caller| ms(caller.limits.io().clock_recheck_ms()))
    else {
        return;
    };
    let mut interval = tokio::time::interval(recheck);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        interval.tick().await;
        let Some(caller) = caller.upgrade() else {
            return;
        };
        if tx.is_closed() {
            return;
        }
        let now = caller.clock.now();
        let mono = caller.clock.mono();
        let due: Vec<(IdentityPublicKey, ConnectionId)> = {
            let mut paths = lock(&caller.paths);
            let mut due = Vec::new();
            let mut other = Vec::new();
            for (pin, session) in paths.sessions.iter_mut() {
                for event in session.tick(now, mono) {
                    match event {
                        SessionEvent::RenewDue { conn } => due.push((*pin, conn)),
                        event => other.push(event),
                    }
                }
            }
            paths.run(other);
            due
        };
        for (pin, from) in due {
            on_due(caller.clone(), tx.clone(), pin, from);
        }
    }
}

struct CallerRole<F: CodeExchangeFactory> {
    gate: CallerGate,
    joiner: Option<SharedJoiner<F>>,
    proof: Option<ControlMessage>,
    /// When the answer to our `JOIN_PROOF` is due, once it is sent.
    answer_due: Option<Millis>,
    /// How long the answer may take
    /// ([`IoLimits::proof_answer_wait_ms`](crate::limits::IoLimits::proof_answer_wait_ms)).
    answer_wait_ms: u64,
    clock: Arc<dyn Clock>,
    paths: Arc<Mutex<Paths>>,
    conn: ConnectionId,
    pin: IdentityPublicKey,
}

impl<F: CodeExchangeFactory> CallerRole<F> {
    /// Our `JOIN_PROOF` went out and the host has not answered it: no
    /// `AUTHORIZED` yet, or only step 2's `live` notice.
    fn awaiting_answer(&self) -> bool {
        matches!(
            self.gate.state(),
            CallerGateState::AwaitingAuthorization | CallerGateState::AwaitingProofAnswer
        )
    }

    fn joiner_actions(&mut self, actions: Vec<JoinerAction>, out: &mut Outbox) {
        for action in actions {
            match action {
                JoinerAction::Send(message) => out.control.push(message),
                // `Flow::run` carries out every write first.
                JoinerAction::Persist { .. } => {}
                JoinerAction::Paired(host) => {
                    self.gate.promote();
                    out.status = Some(ConnStatus::Paired(host));
                }
                JoinerAction::AlreadyPaired => out.status = Some(ConnStatus::AlreadyPaired),
                JoinerAction::CodeRejected { attempts_left } => {
                    out.status = Some(ConnStatus::CodeNeeded {
                        attempts_left,
                        retry: true,
                    });
                }
                JoinerAction::Failed(code) => {
                    self.gate.close(code);
                    out.close = Some(code);
                }
            }
        }
    }
}

impl<F: CodeExchangeFactory> CallerRole<F> {
    /// The join was cancelled: close without a word, and touch nothing.
    fn end_cancelled(&mut self, out: &mut Outbox) {
        self.gate.close(ErrorCode::Cancelled);
        out.close = Some(ErrorCode::Cancelled);
    }
}

impl<F> ConnRole for CallerRole<F>
where
    F: CodeExchangeFactory + Send + 'static,
    F::Exchange: Send,
{
    fn on_start(&mut self, out: &mut Outbox) {
        let joiner = self.joiner.clone();
        let flow = joiner.as_deref().map(lock_joiner);
        if flow.as_ref().is_some_and(|f| f.cancelled) {
            self.end_cancelled(out);
            return;
        }
        if let Some(proof) = self.proof.take() {
            out.control.push(proof);
            self.gate.sent_join_proof();
            self.answer_due = Some(self.clock.mono().plus(self.answer_wait_ms));
        }
    }

    fn wake_at(&self) -> Option<Millis> {
        self.answer_due.filter(|_| self.awaiting_answer())
    }

    fn on_wake(&mut self, mono: Millis, out: &mut Outbox) {
        if self.awaiting_answer() && self.answer_due.is_some_and(|due| mono >= due) {
            // The flow ends here, also while it learns a pending outcome:
            // the join does not reconnect (wire.md 10.6 rule 7).
            if let Some(joiner) = self.joiner.clone() {
                let mut flow = lock_joiner(&joiner);
                if flow.cancelled {
                    drop(flow);
                    self.end_cancelled(out);
                    return;
                }
                let actions = flow.pairing.on_proof_timeout();
                let actions = flow.run(actions);
                drop(flow);
                self.joiner_actions(actions, out);
            }
            self.gate.close(ErrorCode::NotAuthorized);
            out.close = Some(ErrorCode::NotAuthorized);
        }
    }

    fn check(&mut self, traffic: Traffic, message: Option<&ControlMessage>) -> Verdict {
        let traffic = match (traffic, message) {
            (_, Some(message)) => CallerTraffic::of(message),
            (Traffic::Keepalive, None) => CallerTraffic::Keepalive,
            (Traffic::GoAway, None) => CallerTraffic::GoAway,
            (_, None) => CallerTraffic::Stream,
        };
        self.gate.check(traffic)
    }

    fn on_control(&mut self, message: ControlMessage, out: &mut Outbox) {
        // The gate already let this through, and moved on `AUTHORIZED`.
        let Some(joiner) = self.joiner.clone() else {
            match message {
                ControlMessage::Authorized {
                    state: AuthorizedState::Live,
                } => out.status = Some(ConnStatus::Live),
                // We sent no join proof, so there is nothing to pair.
                _ => {
                    self.gate.close(ErrorCode::ProtocolError);
                    out.close = Some(ErrorCode::ProtocolError);
                }
            }
            return;
        };
        let mut flow = lock_joiner(&joiner);
        if flow.cancelled {
            drop(flow);
            self.end_cancelled(out);
            return;
        }
        let joiner = &mut flow.pairing;
        let actions = match message {
            ControlMessage::Authorized { state } => {
                let actions = joiner.on_authorized(state);
                if state == AuthorizedState::JoinOnly {
                    out.status = Some(match joiner.ticket().kind {
                        InvitationKind::InPerson => ConnStatus::JoinOnly,
                        InvitationKind::SendLink => ConnStatus::CodeNeeded {
                            attempts_left: joiner.attempts_left(),
                            retry: false,
                        },
                    });
                }
                actions
            }
            ControlMessage::Paired { host_name, role } => joiner.on_paired(host_name, role),
            ControlMessage::CodeExchange { attempt, payload } => {
                joiner.on_code_exchange(attempt, &payload)
            }
            ControlMessage::CodeAbort { attempt, .. } => joiner.on_code_abort(attempt),
            _ => vec![JoinerAction::Failed(ErrorCode::ProtocolError)],
        };
        // Writes land before what they hold; a failed one ends the flow.
        let actions = flow.run(actions);
        drop(flow);
        self.joiner_actions(actions, out);
    }

    fn on_code(&mut self, code: PairingCode, out: &mut Outbox) {
        let actions = match &self.joiner {
            Some(joiner) => {
                let mut flow = lock_joiner(joiner);
                if flow.cancelled {
                    drop(flow);
                    self.end_cancelled(out);
                    return;
                }
                match flow.pairing.submit_code(&code, &mut os_rng()) {
                    // The debit is saved before the attempt's first message
                    // goes out; without that save the message never does.
                    Ok(actions) => flow.run(actions),
                    Err(e) => vec![JoinerAction::Failed(
                        e.code().unwrap_or(ErrorCode::ProtocolError),
                    )],
                }
            }
            None => vec![JoinerAction::Failed(ErrorCode::ProtocolError)],
        };
        self.joiner_actions(actions, out);
    }

    fn may_open(&self) -> bool {
        self.gate.is_live()
    }

    fn on_closed(&mut self, reason: &CloseReason) {
        if let Some(joiner) = &self.joiner {
            let mut flow = lock_joiner(joiner);
            if !flow.cancelled {
                let actions = flow.pairing.on_closed(reason.code());
                flow.run(actions);
            }
        }
        self.gate.close(reason.code().unwrap_or(ErrorCode::NoError));
        let mut paths = lock(&self.paths);
        paths.conns.remove(&self.conn);
        if let Some(session) = paths.sessions.get_mut(&self.pin) {
            session.on_path_closed(self.conn);
        }
    }
}
