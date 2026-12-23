//! `serve --app`: the channel to the Mousse app on stdin and stdout
//! (Phase 1a §1 and §2).
//!
//! - **Framing** ([`frame`]): JSON, DATA and CREDIT frames. A malformed
//!   frame closes the channel and the helper exits.
//! - **Handles.** Every stream gets a handle that is unique for the life of
//!   this process and never reused, bound to one connection and one wire
//!   stream. Wire stream ids restart on every connection, so two
//!   connections can use the same one at once; handles never collide.
//!   Connection numbers are never reused either, so a reconnect is a new
//!   number (its generation). DATA, CREDIT and `stream.reset` name only
//!   handles; a frame for an unknown or ended handle is dropped and counted.
//! - **Pumps.** Reading stdin never waits on writing stdout or on the
//!   engine: each stream has its own pump each way.
//! - **Writer order** ([`out`]): control (JSON, then CREDIT), then
//!   interactive DATA, then bulk DATA, streams taking turns in a class. FIN
//!   is a flag on a DATA frame in the stream's own queue.
//! - **Credit, app to engine** ([`budget`]): the helper grants the app
//!   credit from one budget, at most `APP_STREAM_CREDIT_BYTES` a stream,
//!   with `APP_CREDIT_INTERACTIVE_RESERVE_BYTES` kept for interactive
//!   streams. It returns once the engine has taken the bytes. Data beyond
//!   credit is malformed.
//! - **Credit, engine to app (read-ahead).** Reading an engine stream
//!   returns wire credit to the peer at once, so the helper reads a stream
//!   only while the app's credit covers what it has buffered plus
//!   `APP_READ_AHEAD_BYTES`. When the app stalls, the remote writer stalls.
//! - **Exit.** On stdin EOF the helper sends `GOAWAY NO_ERROR` on every
//!   connection and exits.
//!
//! Requests are `{"id", "op", ...}`; replies `{"re", ...}` or
//! `{"re", "error", "reason"}`; events `{"ev", ...}`.

mod budget;
mod changes;
pub use changes::listed_interface_ips;
mod devices;
mod ending;
mod engine_ops;
mod failures;
mod frame;
mod netgen;
mod out;
mod pairing;
mod path_choice;
mod paths;
mod quic;
mod recheck;
mod refusals;
mod relay;
mod relay_store;
mod routes;
mod select;

pub use changes::{clock, interface_ips, interface_source};
pub use pairing::availability::{listener_inventory, select as select_offers};
pub use paths::{browse_source, StoreCandidates};
pub(crate) use relay::dial_join_route;

/// Whether a stored role (a peer record's) is `owner`.
pub fn role_is_owner(stored: &str) -> bool {
    engine_ops::is_owner(stored)
}

pub(crate) use paths::{hint_decision, stored_search, ticket_candidates, HintDecision};

use std::collections::BTreeMap;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use zeroize::Zeroize;

use mousse_net_core::grants::GrantId;
use mousse_net_core::identity::IdentityPublicKey;
use mousse_net_core::mux::PriorityClass;
use mousse_net_core::ErrorCode;
use mousse_net_io::peer_state::PeerStateRecord;
use mousse_net_io::pipe::{LocalRoute, RouteKind};
use mousse_net_io::pool::Ended;
use mousse_net_io::store::{hex, short_id};
use mousse_net_io::{
    Caller, CloseReason, Connection, HelloSeen, Host, HostEvent, ListenerKind, MuxStream, NetError,
    RouteClass, StreamAdmission, StreamReader, StreamWriter,
};
use serde_json::{json, Map, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, watch, Notify};

use self::budget::{Budget, Credit};
use self::frame::Frame;
use self::out::{Meta, Out};
use crate::applog;
use crate::engine::{Engine, ENGINE_PREFIX};
use crate::limits::HelperLimits;
use crate::revoke::Removal;

/// The protocol this helper speaks: 1.3 (one record per device,
/// [`devices`]). A `hello` below it is `unsupported_proto`: every 1.3
/// request is baseline, and only what depends on how this helper runs is listed in
/// the reply's `features` (`front`, and account trust's while it is on).
const PROTO: (u64, u64) = (1, 4);

/// `serve --front`: the app binds the front addresses and runs mDNS
/// (`hello` `front`, `front.*`; Phase 1b §1.6). Listed only with `--front`.
const FRONT: &str = "front";

/// The feature an app lists in its hello `features` to take streams of
/// grants whose role is not `owner`.
const GRANT_ROLES: &str = "grant-roles";

/// The stream labels an inbound connection passes on to the app (§3.2).
pub const LABELS: [&str; 9] = [
    "mousse.hello",
    "mousse.rpc",
    "mousse.sub",
    "mousse.blob",
    "mousse.put",
    // One editor tunnel (Phase 1b §9.2).
    "mousse.tunnel",
    // Bot streams, with places of their own apart from the app's caps
    // (`BOT_STREAMS_PER_CONNECTION`): a bot's feed and chat subscriptions,
    // its calls, and its live browser view (a latest-wins picture stream:
    // the sender skips stale pictures when credit runs short, nothing is
    // stored or retried).
    mousse_net_io::BOT_LABELS[0],
    mousse_net_io::BOT_LABELS[1],
    mousse_net_io::BOT_LABELS[2],
];

/// The relay seed of the endpoint in `dir`, kept where its identity is
/// (`storage`). A seed that is lost, or that only another build may read,
/// loses the endpoint: pair secrets and relay keys come from it. That is
/// the error, for the helper's exit status. Anything else that keeps the
/// seed from being read only turns relays off this run (the inner error),
/// and no new seed is made while relay state derived from the old one is
/// here.
pub fn relay_seed(
    dir: &std::path::Path,
    endpoint_id: &str,
    storage: mousse_net_io::keystore::KeyStorage,
) -> Result<Result<zeroize::Zeroizing<[u8; 32]>, String>, mousse_net_io::NetError> {
    use mousse_net_io::keystore::KeystoreFailure;
    let derived = relay_store::Files::in_dir(dir).derived_from_seed();
    match mousse_net_io::keystore::relay_seed_derived(dir, endpoint_id, storage, derived) {
        Ok(seed) => Ok(Ok(seed)),
        Err(
            e @ mousse_net_io::NetError::Keystore {
                failure: KeystoreFailure::IdentityLost | KeystoreFailure::OtherBuild,
                ..
            },
        ) => Err(e),
        Err(e) => Ok(Err(e.to_string())),
    }
}

/// What the app learns in the `hello` reply.
pub struct AppInfo {
    pub identity: IdentityPublicKey,
    /// The device name `PAIRED` and joins send until `config.set` (or
    /// `hello`) names another.
    pub name: String,
    pub profile: String,
    /// The loopback ws listener's port, while it runs (Phase 1b §4.1).
    pub ws_port: Option<u16>,
    /// What the listener serves now (Phase 1b §1.5): the routes tickets
    /// carry, the unbound addresses and the routes config in effect.
    pub listen: crate::serve::SharedListen,
    pub state_dir: PathBuf,
    /// Where to look for paired hosts that moved (Phase 1a §6).
    pub browse: Option<Arc<mousse_net_io::discovery::CachedBrowse>>,
    /// The identity key, to sign this host's manifest.
    pub signer: mousse_net_io::SharedSigner,
    /// The relay seed, read once at start ([`relay_seed`]), or why relays
    /// are off this run.
    pub relay_seed: Result<zeroize::Zeroizing<[u8; 32]>, String>,
    /// Debug builds with `MOUSSE_HELPER_MANUAL_CLOCK=1`: the clock
    /// `test.clock` moves.
    #[cfg_attr(not(debug_assertions), allow(dead_code))]
    pub manual_clock: Option<Arc<mousse_net_io::ManualClock>>,
    /// SSH routes (Phase 1b §3), shared with the caller's `ssh` tier.
    pub ssh: Arc<crate::ssh::Ssh>,
    /// `--front`: the app binds the front addresses and runs mDNS
    /// (Phase 1b §1.6).
    pub front: Option<Arc<crate::front::Front>>,
}

/// Why the channel ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum End {
    /// stdin closed: the app exited or crashed.
    Eof,
    /// The app asked for `shutdown`.
    Shutdown,
    /// A malformed frame, or data beyond credit.
    Malformed(String),
    /// The app stopped reading: its control queue passed its limit.
    Stuck,
}

impl End {
    /// The error `serve` exits with, if any.
    pub fn error(&self) -> Option<String> {
        match self {
            End::Eof | End::Shutdown => None,
            End::Malformed(why) => Some(format!("app channel: {why}")),
            End::Stuck => Some(
                "app channel: the app stopped reading (APP_CONTROL_QUEUE_BYTES reached)".into(),
            ),
        }
    }
}

/// One app channel.
#[derive(Clone)]
pub struct App {
    shared: Arc<Shared>,
}

struct Shared {
    /// Itself, for what outlives the call that made it.
    me: std::sync::Weak<Shared>,
    core: Mutex<Core>,
    wake_writer: Notify,
    ended: watch::Sender<Option<End>>,
    caller: Arc<Caller>,
    host: Host,
    removal: Arc<Removal>,
    admission: Arc<StreamAdmission>,
    pairing: Mutex<pairing::State>,
    keep: paths::Keep,
    /// The device requests under way (see [`devices`]).
    devices: devices::State,
    /// How reaching each device failed ([`failures`]).
    failures: failures::Failures,
    /// The routes being measured again ([`recheck`]).
    recheck: recheck::State,
    /// The pairings that ended here and the devices to tell ([`ending`]).
    ending: ending::State,
    /// Every host's ranked ways and their health ([`select`]).
    select: select::Book,
    path_probes: tokio::sync::Semaphore,
    /// The last refusal for version, per paired device.
    refusals: refusals::Refusals,
    relay: relay::State,
    /// SSH routes: `ssh.*` and the connection window (Phase 1b §3).
    ssh: Arc<crate::ssh::Ssh>,
    /// The identities a Pair with IP first contact refuses before its own
    /// certificate goes out: those this profile denied.
    direct_denied: mousse_net_io::tls::DeniedCheck,
    info: AppInfo,
    limits: HelperLimits,
    engine: Arc<Engine>,
    /// Direct QUIC (Phase 7).
    quic: quic::Quic,
    /// Network changes and wakes seen so far: a direct try that started
    /// before one says nothing about the network now (`path.direct`).
    net_gen: netgen::NetGen,
}

/// One chunk from the app for the engine.
struct Chunk {
    bytes: Vec<u8>,
    fin: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Rx {
    Open,
    /// FIN is queued for the app.
    FinQueued,
    /// FIN was written.
    Done,
}

#[derive(Clone, Copy)]
enum RouteFence {
    Search(u64),
    Dial(u64),
    KeeperDial(u64),
}

#[derive(Default)]
struct PathPublication {
    routes: Option<RouteFence>,
    network: Option<u64>,
    via: Option<mousse_net_core::relay_endpoint::RelayRoute>,
    /// The relay address that won the race, and when it was ready.
    reached: Option<(mousse_net_io::relay::RelayTarget, tokio::time::Instant)>,
    /// The own route it was reached on, and the way that is.
    last_route: Option<(LocalRoute, mousse_net_core::route_select::Way)>,
    /// What the dial knew the device as when it started. A pairing that
    /// landed since does not make the path its own: what the account
    /// opened ends with the account.
    paired: Option<bool>,
}

struct ConnEntry {
    conn: Arc<Connection>,
    identity: IdentityPublicKey,
    inbound: bool,
    /// An outbound path the caller holds as its host's candidate, not yet
    /// reopened: announced by `path.reopen` (a renewal) or by `conn.up`
    /// while another path to the host was up (a dial). The app takes it
    /// over with `peer.active.select`.
    reopen: bool,
    /// Inbound: the caller has opened a stream, so the host may open one.
    caller_opened: bool,
    /// The app completed its reverse session hello on this inbound path.
    callback_ready: bool,
    /// Outbound through a relay: the route, for its bulk companion.
    via: Option<mousse_net_core::relay_endpoint::RelayRoute>,
    /// Outbound through a relay: the address that won the race and when it
    /// was ready, so the relay dialer hears how the path ended.
    reached: Option<(mousse_net_io::relay::RelayTarget, tokio::time::Instant)>,
    /// The class of its route as `conn.up` named it (`lan`, `tailnet`, ...).
    class: Option<String>,
    /// The exact route it was dialled on, as `conn.up` named it (`address`,
    /// or a relay's `destination`).
    address: Option<String>,
    /// Whose relay it goes through (`conn.up`'s `relay_kind`).
    relay_kind: Option<String>,
    /// The round trip last measured on it.
    ms: Option<u64>,
    /// A direct QUIC path (`conn.up`'s route kind `quic`).
    quic: bool,
    /// The QUIC network generation when it was published: a path that ends
    /// after a local network change is not counted as a flap.
    net_gen: u64,
    /// How often `peer.forget` had removed the peer when this was published
    /// ([`Core::peer_gen`]): once it differs, the path is closing.
    gen: u64,
    /// Outbound, dialled under the peer's account link because it was not
    /// paired: the account grant it hangs on. It closes when that grant
    /// ends; one dialled under a pairing (`None`) closes with the pairing.
    account: Option<GrantId>,
}

struct StreamEntry {
    conn: u64,
    class: PriorityClass,
    /// The part of the credit budget it draws on (from its label and class).
    credit: Credit,
    writer: StreamWriter,
    /// The app accepted it (always, for a stream it opened).
    accepted: bool,
    // Engine to app.
    rx: Rx,
    /// Credit the app granted and the helper has not used.
    rx_credit: u64,
    /// Read from the engine, queued for the app.
    rx_buffered: u64,
    wake: Arc<Notify>,
    // App to engine.
    tx: Option<mpsc::UnboundedSender<Chunk>>,
    /// Credit granted to the app that it has not used.
    tx_credit: u64,
    /// Credit granted and not yet taken by the engine (held from the
    /// budget).
    tx_window: u64,
    tx_done: bool,
    /// A stream the peer opened, on its connection to this computer or (a
    /// host-opened stream, minor 3) on this computer's own connection to
    /// it: what it is served under, and ends with ([`unserved`]). `None`: a
    /// stream the app opened, which ends with its connection alone.
    served: Option<Served>,
}

/// What a stream the peer opened was let in under: this computer's grant
/// for the peer. The stream lasts while its connection still serves that
/// grant. The grant's role is not part of it: the app checks what the
/// device may do at every call, and an edit ends no call.
struct Served {
    grant: GrantId,
    /// How often that grant had come back after it was gone: an account
    /// grant can come back under its old id.
    returns: u64,
}

struct Core {
    hello: bool,
    /// The app opted in to `grant-roles` at its first hello.
    roles: bool,
    out: Out,
    budget: Budget,
    conns: HashMap<u64, ConnEntry>,
    streams: BTreeMap<u32, StreamEntry>,
    next_conn: u64,
    next_handle: u32,
    /// The last stream granted credit, per credit kind (streams take
    /// turns).
    turn: [u32; 3],
    dropped: u64,
    buffered: u64,
    peak_buffered: u64,
    /// Shutdown: end once everything queued is written.
    ending: Option<End>,
    /// Per peer, how often `peer.forget` removed it. A dial or a renewal
    /// reads it before it starts and publishes its path only if it has not
    /// changed, so no path to a forgotten peer comes up after the forget.
    peer_gen: HashMap<IdentityPublicKey, u64>,
    /// Owner edits invalidate outbound dials. Inbound grant cleanup still
    /// clears the caller's search cache without cancelling those dials.
    dial_route_gen: HashMap<IdentityPublicKey, u64>,
    // Active automatic caller pins. Never written to the pairing store.
    automatic: HashMap<IdentityPublicKey, GrantId>,
    /// The connection the app told it uses for each device
    /// (`peer.active.select`), while that is up.
    selected: HashMap<IdentityPublicKey, u64>,
    /// Per peer, how often a join to it was made void: by `peer.forget`,
    /// or by a removal of its grant here, which keeps the peer and its
    /// paths. A join reads it before it starts and stores the peer only if
    /// it has not changed, checked under the peers lock.
    join_gen: HashMap<IdentityPublicKey, u64>,
    /// Counts every join made void ([`Core::void_joins`]); a Pair with IP
    /// join notes it when it starts, before its host is known.
    join_seq: u64,
    /// Per peer, the `join_seq` its joins were last made void at: a Pair
    /// with IP join that started before stores nothing for it.
    join_voided: HashMap<IdentityPublicKey, u64>,
}

impl Core {
    /// Make every join to `pin` running now void (see `join_gen`). Call
    /// under the peers lock.
    fn void_joins(&mut self, pin: IdentityPublicKey) {
        *self.join_gen.entry(pin).or_default() += 1;
        self.join_seq += 1;
        self.join_voided.insert(pin, self.join_seq);
    }
}

/// Why a connection that finished opening was closed instead of published.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stale {
    /// Networking paused meanwhile.
    Paused,
    /// Its peer was forgotten meanwhile.
    Forgotten,
    /// Its routes changed meanwhile.
    Rerouted,
}

fn lock(core: &Mutex<Core>) -> MutexGuard<'_, Core> {
    core.lock().unwrap_or_else(|e| e.into_inner())
}

fn class_name(class: PriorityClass) -> &'static str {
    match class {
        PriorityClass::Interactive => "interactive",
        PriorityClass::Bulk => "bulk",
    }
}

fn close_word(reason: &CloseReason) -> String {
    match reason {
        CloseReason::Local(code) | CloseReason::Peer(code) => code.name().into(),
        CloseReason::PipeClosed => "connection_dropped".into(),
        CloseReason::Io(_) => "io_error".into(),
        CloseReason::Unresponsive => "unresponsive".into(),
    }
}

fn error_code(name: &str) -> ErrorCode {
    ErrorCode::ALL
        .iter()
        .copied()
        .find(|c| c.name() == name)
        .unwrap_or(ErrorCode::Cancelled)
}

/// A connection's route (`conn.up`'s) as the log shows it: `over tcp lan`,
/// `over relay relay_bulk`, `over quic`.
fn route_words(route: &Value) -> String {
    let word = |key: &str| route.get(key).and_then(Value::as_str);
    match (word("kind"), word("class")) {
        (Some(kind), Some(class)) => format!("over {kind} {class}"),
        (Some(kind), None) => format!("over {kind}"),
        _ => "over an unnamed route".into(),
    }
}

fn error(id: &Value, error: &str, reason: impl Into<String>) -> Value {
    json!({"re": id, "error": error, "reason": reason.into()})
}

/// Every connection's version decision, as its driver made it
/// (`refusals.rs`): an agreement clears the device's refusal, a refusal is
/// kept, whether or not the connection was then authorized or announced.
async fn watch_hellos(shared: Arc<Shared>, mut hellos: mpsc::UnboundedReceiver<HelloSeen>) {
    while let Some(seen) = hellos.recv().await {
        let paired = || shared.paired(&seen.peer);
        if shared
            .refusals
            .record(&seen, paired, crate::peer::now_secs())
        {
            shared.version_refused(&seen);
        }
    }
}

impl App {
    /// Start the channel on stdin and stdout.
    pub fn start(
        host: Host,
        caller: Arc<Caller>,
        removal: Arc<Removal>,
        info: AppInfo,
        engine: Arc<Engine>,
        mut engine_events: mpsc::UnboundedReceiver<Value>,
    ) -> Self {
        let limits = *crate::limits::helper();
        let loopback = caller.addr_policy().dials_loopback();
        let (ended, _) = watch::channel(None);
        let (keep, kicks) = paths::Keep::new();
        let denied_by = host.clone();
        let direct_denied: mousse_net_io::tls::DeniedCheck =
            Arc::new(move |identity| denied_by.is_denied(identity));
        let shared = Arc::new_cyclic(|me| Shared {
            me: me.clone(),
            core: Mutex::new(Core {
                hello: false,
                roles: false,
                out: Out::default(),
                budget: Budget::new(
                    limits.app_credit_budget_bytes(),
                    limits.app_credit_interactive_reserve_bytes(),
                    limits.app_credit_bot_reserve_bytes(),
                ),
                conns: HashMap::new(),
                streams: BTreeMap::new(),
                next_conn: 1,
                next_handle: 1,
                turn: [0, 0, 0],
                dropped: 0,
                buffered: 0,
                peak_buffered: 0,
                ending: None,
                peer_gen: HashMap::new(),
                dial_route_gen: HashMap::new(),
                automatic: HashMap::new(),
                selected: HashMap::new(),
                join_gen: HashMap::new(),
                join_seq: 0,
                join_voided: HashMap::new(),
            }),
            wake_writer: Notify::new(),
            ended,
            admission: host.stream_admission(),
            caller,
            host,
            removal,
            pairing: Mutex::new(pairing::State::new(info.name.clone())),
            keep,
            devices: devices::State::default(),
            failures: failures::Failures::default(),
            recheck: recheck::State::default(),
            ending: ending::State::default(),
            select: select::Book::default(),
            path_probes: path_choice::probe_slots(),
            refusals: refusals::Refusals::in_dir(&info.state_dir),
            relay: relay::State::new(&info),
            ssh: info.ssh.clone(),
            direct_denied,
            quic: quic::Quic::new(&limits, loopback),
            net_gen: netgen::NetGen::default(),
            info,
            limits,
            engine,
        });
        // Before anything is served: what a stop left half done is
        // finished or undone, and no half link is left.
        devices::recover(&shared);
        quic::serve_host(&shared);
        tokio::spawn(watch_hellos(
            shared.clone(),
            shared.admission.watch_hellos(),
        ));
        // The kept Pair with IP records are recovered, and their flows
        // registered, before the first request is read: a `join.direct`
        // for one of them always finds its flow. Must-fail control (tests
        // only): nothing is recovered at startup.
        // Each end of a pause starts them again (the hook runs under the
        // pause's lock, so it only spawns).
        {
            let weak = Arc::downgrade(&shared);
            let runtime = tokio::runtime::Handle::current();
            shared.removal.on_resume(move || {
                if let Some(shared) = weak.upgrade() {
                    runtime.spawn(async move { pairing::resume_direct_now(&shared) });
                }
            });
        }
        if !cfg!(mousse_control = "direct-no-startup-recovery") {
            pairing::resume_direct_now(&shared);
        }
        // The app's channel, whatever flags the process that started the
        // helper left on it.
        crate::stdio::make_blocking();
        tokio::spawn(read_stdin(shared.clone()));
        tokio::spawn(write_stdout(shared.clone()));
        tokio::spawn(pairing::watch_pause(shared.clone()));
        tokio::spawn(pairing::prune_completions(shared.clone()));
        tokio::spawn(paths::keep_connected(shared.clone(), kicks));
        tokio::spawn(recheck::run(shared.clone()));
        tokio::spawn(ending::run(shared.clone()));
        tokio::spawn(changes::forward_renewals(shared.clone()));
        tokio::spawn(watch_served(shared.clone()));
        tokio::spawn(engine_ops::forward_asks(shared.clone()));
        // Phase 4's mailbox reads pair secrets and the manifest from here.
        shared
            .engine
            .set_pairs(Arc::new(relay::Pairs(Arc::downgrade(&shared))));
        tokio::spawn(relay::run(shared.clone()));
        tokio::spawn(relay::hosted::run(shared.clone()));
        let events_to = shared.clone();
        tokio::spawn(async move {
            while let Some(event) = engine_events.recv().await {
                // An account phone started or stopped waiting for Allow:
                // its relay entry follows at once (§7.2).
                let pending_changed = event["kind"] == "account"
                    && (event["ev"] == "approval" || event["ev"] == "approval.ended");
                events_to.event(event);
                if pending_changed {
                    relay::refresh_allow(&events_to);
                }
            }
        });
        Self { shared }
    }

    /// Wait until the channel ends.
    pub async fn ended(&self) -> End {
        let mut rx = self.shared.ended.subscribe();
        let end = match rx.wait_for(Option::is_some).await {
            Ok(end) => end.clone(),
            Err(_) => None,
        };
        end.unwrap_or(End::Eof)
    }

    /// An inbound connection that came over a `kind` listener from
    /// `from` to the listener's address `local`: announced once it is live,
    /// with its route. Returns its number.
    pub async fn inbound(
        &self,
        conn: Connection,
        kind: RouteKind,
        from: Option<std::net::SocketAddr>,
        local: Option<std::net::SocketAddr>,
    ) -> Option<u64> {
        let class = match (kind, from) {
            (RouteKind::Tcp, Some(from)) => RouteClass::of_tcp(
                self.shared
                    .caller
                    .addr_policy()
                    .class_of_inbound(from, local),
            ),
            (RouteKind::Ssh, _) => RouteClass::Ssh,
            _ => RouteClass::Tunnel,
        };
        let route = json!({"kind": kind.name(), "class": class.name()});
        self.inbound_on(conn, route).await
    }

    /// An inbound connection on `route` (as `conn.up` shows it): announced
    /// once it is live. Returns its number.
    pub async fn inbound_on(&self, conn: Connection, route: Value) -> Option<u64> {
        let peer = short_id(conn.peer());
        // Must-fail control: announce the connection before step 2 settles.
        let wait_for_live = !cfg!(mousse_control = "inbound-before-live");
        if wait_for_live && !self.caller_hello(&conn, &peer).await {
            return None;
        }
        let grant = self.shared.host.grant_of(conn.id());
        let mut fields = json!({"dir": "in", "route": route});
        if let Some(g) = &grant {
            fields["grant"] = json!(g.id.0);
            fields["role"] = json!(g.role.as_str());
        }
        let shown = route_words(&fields["route"]);
        let conn_id = conn.conn_id();
        // On a relayed session too old for direct QUIC, this side says so
        // once, as the caller does when it skips the punch.
        let quic_off = (fields["route"]["class"] == "relay")
            .then(|| quic::minor_gate(&self.shared, &conn))
            .flatten();
        let no = self.shared.add_conn(conn, true, fields).ok()?;
        applog::line(format!("connected {peer} (in) {shown} conn_id={conn_id}"));
        if let Some(reason) = quic_off {
            applog::line(format!(
                "direct QUIC from {peer} is off: peer_minor_too_old ({reason})"
            ));
        }
        Some(no)
    }

    /// Whether inbound `conn` is live and its caller's `HELLO` has arrived.
    /// A saved grant can make the host live before that `HELLO`, and
    /// `conn.up` reports whether the connection can carry calls back, which
    /// the agreed minor decides. A caller may send keepalives before its
    /// `HELLO`, so the wait is bounded; past it the connection is closed.
    async fn caller_hello(&self, conn: &Connection, peer: &str) -> bool {
        // The host decides step 2 only once the caller's `HELLO` agreed a
        // version: that comes first.
        let wait = crate::limits::ms(self.shared.limits.inbound_hello_wait_ms());
        match tokio::time::timeout(wait, conn.hello_minor()).await {
            Ok(Some(_)) => {}
            Ok(None) => {
                applog::line(format!("refused {peer}: closed before HELLO"));
                return false;
            }
            Err(_) => {
                applog::line(format!("refused {peer}: no HELLO"));
                conn.close(ErrorCode::ProtocolError);
                return false;
            }
        }
        if !conn.settled(true).await.is_live() {
            applog::line(format!("refused {peer}: not live"));
            return false;
        }
        true
    }

    /// Close inbound connection `no` when the socket that accepted it
    /// closes (`closing` turns true or its sender goes).
    pub fn close_with_socket(&self, no: u64, mut closing: tokio::sync::watch::Receiver<bool>) {
        let Some(conn) = lock(&self.shared.core)
            .conns
            .get(&no)
            .map(|e| e.conn.clone())
        else {
            return;
        };
        tokio::spawn(async move {
            tokio::select! {
                _ = closing.wait_for(|closed| *closed) => conn.close(ErrorCode::Cancelled),
                _ = conn.closed() => {}
            }
        });
    }

    /// The network changed (an interface, or a wake): check every
    /// connection and redial what is down.
    pub fn net_change(&self, change: mousse_net_io::watch::NetChange) {
        tokio::spawn(changes::on_change(self.shared.clone(), change));
    }

    /// An event from the host: pairing, grants, the grant store.
    pub fn host_event(&self, event: HostEvent) {
        pairing::host_event(&self.shared, event);
    }

    /// Queue an event for the app.
    pub fn event(&self, value: Value) {
        self.shared.event(value);
    }

    /// An inbound connection failed before it was announced: see
    /// [`Shared::inbound_refused`].
    pub fn inbound_refused(&self, e: &NetError, from: Option<std::net::SocketAddr>) {
        self.shared.inbound_refused(e, from);
    }

    /// Close every connection the channel opened (the host closes its own).
    pub fn close_all(&self) {
        let core = lock(&self.shared.core);
        for entry in core.conns.values() {
            entry.conn.close(ErrorCode::NoError);
        }
    }
}

impl Shared {
    /// The network generation now (see `net_gen`).
    fn net_gen(&self) -> u64 {
        self.net_gen.now()
    }

    fn end(&self, end: End) {
        self.ended.send_if_modified(|v| {
            if v.is_none() {
                *v = Some(end);
                true
            } else {
                false
            }
        });
    }

    /// Wake the writer, and end the channel if the app stopped reading.
    fn queued(&self, core: &Core) {
        self.wake_writer.notify_one();
        if core.out.control_bytes() as u64 > self.limits.app_control_queue_bytes() {
            self.end(End::Stuck);
        }
    }

    fn reply(&self, core: &mut Core, mut value: Value) {
        core.out.json(&value);
        // A code shown to the owner leaves no copy here but the frame,
        // which is wiped once written.
        crate::direct::wipe_code(&mut value);
        self.queued(core);
    }

    /// Queue an event for the app.
    fn event(&self, mut value: Value) {
        let mut core = lock(&self.core);
        core.out.json(&value);
        crate::direct::wipe_code(&mut value);
        self.queued(&core);
    }

    /// [`Self::event`], unless the network changed since generation
    /// `net_gen`; true when it was sent. The check and the write share the
    /// core lock with [`Self::network_changed`], so the app never hears a
    /// stale result after `net.changed`.
    fn event_at(&self, net_gen: u64, value: Value) -> bool {
        let mut core = lock(&self.core);
        if !self.net_gen.current(&core, net_gen) {
            return false;
        }
        core.out.json(&value);
        self.queued(&core);
        true
    }

    /// Start a new network generation and tell the app (`net.changed`),
    /// under the core lock (see [`Self::event_at`]).
    fn network_changed(&self) {
        let mut core = lock(&self.core);
        self.net_gen.bump(&mut core);
        core.out.json(&json!({"ev": "net.changed"}));
        self.queued(&core);
    }

    /// A connection with `identity` agreed a version, seen at `seen`: its
    /// refusal for version goes, unless one seen later was kept.
    fn clear_refusal(&self, identity: &IdentityPublicKey, seen: tokio::time::Instant) {
        if self.refusals.clear(identity, seen) {
            applog::line(format!(
                "{} agreed a version: its refusal is cleared",
                short_id(identity)
            ));
        }
    }

    /// The device records.
    fn peers(&self) -> &crate::peers::Peers {
        &self.engine.peers
    }

    /// The record of the device `pin` as it is now.
    fn record(&self, pin: &IdentityPublicKey) -> Option<PeerStateRecord> {
        self.peers().get(pin)
    }

    /// Bring the device records in line with the grants, after a change of
    /// either ([`crate::peers::Peers::settle`]).
    fn settle_peers(&self) {
        if let Err(e) = self.peers().settle() {
            applog::line(format!("settling the device records failed: {e}"));
        }
        devices::close_ways_off(self);
        // It may have ended a pairing.
        self.ending.look();
    }

    /// Whether `identity` holds a grant here or this computer pins it.
    fn paired(&self, identity: &IdentityPublicKey) -> bool {
        self.host.live_grant(identity).is_some()
            || self.record(identity).is_some_and(|p| p.is_listed())
    }

    /// A paired device's refusal for version was kept: an incoming one
    /// also raises `peer.incompatible`, at most once per
    /// `PEER_INCOMPATIBLE_GAP_MS`.
    fn version_refused(&self, seen: &HelloSeen) {
        let identity = seen.peer;
        applog::line(format!(
            "{} speaks minor versions up to {}: no common version",
            short_id(&identity),
            seen.peer_minor
        ));
        let gap = crate::limits::ms(self.limits.peer_incompatible_gap_ms());
        if seen.inbound
            && self
                .refusals
                .take_turn(&identity, crate::peer::now_secs(), gap)
        {
            self.event(json!({
                "ev": "peer.incompatible",
                "identity": hex(identity.as_bytes()),
                "peer_minor": seen.peer_minor,
            }));
        }
    }

    /// A dial to the paired device `pin` ended at another major version's
    /// TLS ALPN, at every way it tried: kept as the device's refusal for
    /// version, with no peer minor (no `HELLO` was read), as a `HELLO`
    /// refusal is kept.
    fn alpn_refused(&self, pin: &IdentityPublicKey) {
        let kept = self.refusals.note(
            pin,
            None,
            mousse_net_io::conn::local_minor(),
            crate::peer::now_secs(),
            tokio::time::Instant::now(),
        );
        if kept {
            applog::line(format!(
                "{} speaks another major version: no common ALPN",
                short_id(pin)
            ));
        }
    }

    /// An inbound connection was refused at the TLS ALPN: a device of
    /// another major version, whose identity is not known yet (its
    /// certificate comes after the ALPN). Raises `peer.incompatible` with
    /// no identity, at most once per `PEER_INCOMPATIBLE_GAP_MS` for all such
    /// devices together.
    pub(crate) fn inbound_refused(&self, e: &NetError, from: Option<std::net::SocketAddr>) {
        if !mousse_net_io::caller::refused_at_alpn(e) {
            return;
        }
        let gap = crate::limits::ms(self.limits.peer_incompatible_gap_ms());
        if self
            .refusals
            .take_unknown_turn(crate::peer::now_secs(), gap)
        {
            self.event(json!({
                "ev": "peer.incompatible",
                "identity": null,
                "peer_minor": null,
                "from": from.map(|a| a.ip().to_string()),
            }));
        }
    }

    /// Publish a connection: `conn.up`. While networking is paused it is
    /// closed instead.
    fn add_conn(
        self: &Arc<Self>,
        conn: Connection,
        inbound: bool,
        fields: Value,
    ) -> Result<u64, Stale> {
        self.publish(conn, inbound, None, PathPublication::default(), fields)
    }

    /// The routes or ways of `pin` changed: the caller's route generation is
    /// bumped under the core lock, which a path that must still match it
    /// is published under ([`Shared::add_outbound_routed`]).
    fn forget_routes(&self, pin: &IdentityPublicKey) {
        self.routes_edited(&mut lock(&self.core), pin);
    }

    fn routes_edited(&self, core: &mut Core, pin: &IdentityPublicKey) {
        self.caller.forget_routes(Some(pin));
        *core.dial_route_gen.entry(*pin).or_default() += 1;
    }

    fn clear_route_cache_after_grant_removal(&self, pin: &IdentityPublicKey) {
        let _core = lock(&self.core);
        self.caller.forget_routes(Some(pin));
    }

    fn dial_route_generation(&self, pin: &IdentityPublicKey) -> u64 {
        lock(&self.core)
            .dial_route_gen
            .get(pin)
            .copied()
            .unwrap_or(0)
    }

    /// The generation of `pin` (see `Core::peer_gen`).
    fn peer_gen(&self, pin: &IdentityPublicKey) -> u64 {
        lock(&self.core).peer_gen.get(pin).copied().unwrap_or(0)
    }

    /// The join generation of `pin` (see `Core::join_gen`).
    fn join_gen(&self, pin: &IdentityPublicKey) -> u64 {
        lock(&self.core).join_gen.get(pin).copied().unwrap_or(0)
    }

    /// Publish an outbound path to a peer whose generation was `gen` when
    /// the work that opened it started. If the peer was forgotten since,
    /// the path is closed instead and `None` is returned.
    fn add_outbound(
        self: &Arc<Self>,
        conn: Connection,
        gen: u64,
        fields: Value,
    ) -> Result<u64, Stale> {
        self.publish(conn, false, Some(gen), PathPublication::default(), fields)
    }

    /// The round trip just measured on connection `no`.
    fn note_rtt(&self, no: u64, ms: u64) {
        if let Some(entry) = lock(&self.core).conns.get_mut(&no) {
            entry.ms = Some(ms);
        }
    }

    /// Note that outbound connection `no` runs through a relay route.
    fn set_via(&self, no: u64, route: mousse_net_core::relay_endpoint::RelayRoute) {
        if let Some(entry) = lock(&self.core).conns.get_mut(&no) {
            entry.via = Some(route);
        }
    }

    fn publish(
        self: &Arc<Self>,
        conn: Connection,
        inbound: bool,
        gen: Option<u64>,
        path: PathPublication,
        mut fields: Value,
    ) -> Result<u64, Stale> {
        let identity = *conn.peer();
        // Test hook: the connection is there, and not announced yet.
        if inbound {
            crate::peer::crash_point("inbound-up");
        }
        // Read now: the two may pair again before the connection's task
        // runs, and what it hears is about the pairing before.
        let record = self.record(&identity);
        // Pairing mutations take the peer store before the core lock.
        // Recheck and remember the reached route before announcing it.
        let held = (path.last_route.is_some() || path.via.is_some())
            .then(|| self.peers().store().lock().ok())
            .flatten();
        // Must-fail control (tests only): the device calling in counts as it
        // taking this computer.
        if cfg!(mousse_control = "inbound-clears-refusal") && inbound {
            if let Ok(held) = self.peers().store().lock() {
                paths::note_relayed(self, &held, &identity, None);
            }
        }
        // Whether a relay may be used can depend on the account. Checked
        // before the core lock, with changes of the record locked out until
        // publication.
        let relay_allowed = path.via.as_ref().is_none_or(|route| {
            held.is_some() && relay::allowed(self, &identity, &route.endpoint.destination())
        });
        // Read before the core lock: a forget after this bumps the peer's
        // generation, which is checked under it.
        let paired = inbound
            || match path.paired {
                Some(paired) if !cfg!(mousse_control = "account-dial-kept") => paired,
                _ => paths::paired(self, &identity),
            };
        let no = {
            let mut core = lock(&self.core);
            // Checked under the lock `watch_pause` closes connections
            // under: a pause either sees this connection or is seen here.
            if self.removal.is_paused() {
                drop(core);
                conn.close(ErrorCode::InternalError);
                applog::line(format!(
                    "closed a new path with {}: networking is paused",
                    short_id(&identity)
                ));
                return Err(Stale::Paused);
            }
            let account = if paired {
                None
            } else {
                core.automatic.get(&identity).copied()
            };
            // Dialled for the account's link, which is gone since.
            let unlinked = path.paired == Some(false) && !paired && account.is_none();
            if let Some(gen) = gen {
                if core.peer_gen.get(&identity).copied().unwrap_or(0) != gen
                    || unlinked
                    || account.is_some_and(|id| self.host.served_grant(id).is_none())
                {
                    drop(core);
                    conn.close(ErrorCode::Cancelled);
                    applog::line(format!(
                        "closed a new path to {}: forgotten meanwhile",
                        short_id(&identity)
                    ));
                    return Err(Stale::Forgotten);
                }
            }
            // Route edits bump the generation under this lock.
            if path.routes.is_some_and(|routes| match routes {
                RouteFence::Search(generation) => {
                    self.caller.route_generation(&identity) != generation
                }
                RouteFence::Dial(generation) | RouteFence::KeeperDial(generation) => {
                    core.dial_route_gen.get(&identity).copied().unwrap_or(0) != generation
                        || (matches!(routes, RouteFence::KeeperDial(_))
                            && paths::callback_ready(self, &core, &identity))
                }
            }) || path
                .network
                .is_some_and(|network| self.net_gen() != network)
            {
                drop(core);
                conn.close(ErrorCode::Cancelled);
                applog::line(format!(
                    "closed a new path to {}: its routes changed meanwhile",
                    short_id(&identity)
                ));
                return Err(Stale::Rerouted);
            }
            // The record is read again: the route or its way may have gone
            // since the dial started.
            if !relay_allowed
                || path.last_route.as_ref().is_some_and(|(route, way)| {
                    !held.as_ref().is_some_and(|held| {
                        paths::record_reached_route(self, held, &identity, route, *way)
                    })
                })
            {
                drop(core);
                conn.close(ErrorCode::Cancelled);
                applog::line(format!(
                    "closed a new path to {}: its route may not be used any more",
                    short_id(&identity)
                ));
                return Err(Stale::Rerouted);
            }
            // Through a relay the device proved its key as well.
            if let (Some(held), true) = (&held, path.via.is_some()) {
                let shown = fields.pointer("/route/destination").and_then(Value::as_str);
                paths::note_relayed(self, held, &identity, shown);
            }
            let quic = fields.pointer("/route/kind").and_then(Value::as_str)
                == Some(RouteKind::Quic.name());
            // Under the core lock `peer.active.select` takes, so the app can
            // reopen this path as soon as it sees `conn.up`.
            let reopen = !inbound && self.caller.is_reopening(&conn);
            let conn = Arc::new(conn);
            // A direct QUIC path, either way, only while the peer's policy
            // allows it ([`quic::Quic::admit`]): a `quic://direct` removal
            // either marks this path closing or is seen here.
            if quic {
                if let Err(denied) = self.quic.admit(&identity, &conn, inbound) {
                    drop(core);
                    conn.close(ErrorCode::RouteNotAllowed);
                    applog::line(format!(
                        "closed a new direct QUIC path with {}: {denied}",
                        short_id(&identity)
                    ));
                    return Err(Stale::Rerouted);
                }
            }
            let no = core.next_conn;
            core.next_conn += 1;
            let gen = core.peer_gen.get(&identity).copied().unwrap_or(0);
            let entry = ConnEntry {
                conn: conn.clone(),
                identity,
                inbound,
                reopen,
                caller_opened: false,
                callback_ready: false,
                via: path.via,
                reached: path.reached,
                class: fields
                    .pointer("/route/class")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                address: fields
                    .pointer("/route/address")
                    .or_else(|| fields.pointer("/route/destination"))
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                relay_kind: fields
                    .pointer("/route/relay_kind")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                ms: None,
                quic,
                net_gen: self.net_gen(),
                gen,
                account,
            };
            if !inbound
                && path_choice::preference(self, &identity)
                    .is_some_and(|choice| choice.matches_entry(&entry))
            {
                fields["selectedPath"] = json!(true);
            }
            core.conns.insert(no, entry);
            // A connection that agreed a version clears the device's
            // refusal for version before the app hears of it.
            let agreed_at = conn.minor().and(conn.hello_at());
            if let Some(seen) = agreed_at {
                self.clear_refusal(&identity, seen);
            }
            fields["ev"] = json!("conn.up");
            fields["conn"] = json!(no);
            fields["identity"] = json!(hex(identity.as_bytes()));
            fields["deadline"] = json!(conn.deadline().secs());
            // Minor 3: calls go both ways on this connection.
            // Every connection carries calls both ways (wire minor 5).
            fields["both"] = json!(true);
            core.out.conn_event(no, &fields);
            core.out.json(&paths::changed_event(&identity));
            self.queued(&core);
            tokio::spawn(conn_task(self.clone(), no, conn.clone(), inbound, record));
            if agreed_at.is_none() {
                // The peer's `HELLO` is still on its way: its agreement
                // clears the refusal when it comes.
                let (shared, conn) = (self.clone(), conn.clone());
                tokio::spawn(async move {
                    if conn.hello_minor().await.is_some() {
                        if let Some(seen) = conn.hello_at() {
                            shared.clear_refusal(&identity, seen);
                        }
                    }
                });
            }
            if !inbound {
                let shared = self.clone();
                tokio::spawn(async move { relay::ensure_keys(&shared, &conn).await });
                self.keep.kick(paths::Kick::PathUp(identity));
            }
            no
        };
        drop(held);
        if inbound {
            // It may have turned a way on again since this computer called.
            recheck::refused(self, identity);
        }
        Ok(no)
    }

    /// The connection ended: its streams end with it (`conn.down` says so).
    fn conn_down(self: &Arc<Self>, no: u64, reason: &CloseReason) {
        let mut core = lock(&self.core);
        let Some(entry) = core.conns.remove(&no) else {
            return;
        };
        // Drop any bulk companion synchronously under `core` so a queued
        // `stream.open` cannot recreate a slot after `conn.down` removes `no`.
        if !entry.inbound && entry.via.is_some() {
            relay::drop_companion(self, no);
        }
        let handles: Vec<u32> = core
            .streams
            .iter()
            .filter(|(_, s)| s.conn == no)
            .map(|(h, _)| *h)
            .collect();
        for h in handles {
            drop_stream(&mut core, h);
        }
        core.regrant(&self.limits);
        let event = json!({
            "ev": "conn.down",
            "conn": no,
            "identity": hex(entry.identity.as_bytes()),
            "reason": close_word(reason),
        });
        core.out.conn_event(no, &event);
        core.out.json(&paths::changed_event(&entry.identity));
        if core.selected.get(&entry.identity) == Some(&no) {
            core.selected.remove(&entry.identity);
        }
        self.queued(&core);
        drop(core);
        relay::conn_gone(self, no);
        if entry.callback_ready {
            self.keep.callback_changed(entry.identity);
            self.select.wake.notify_waiters();
        }
        if !entry.inbound {
            if entry.reopen {
                self.select.wake.notify_waiters();
            }
            // Health: a path that died backs its way off; one replaced,
            // cancelled or ended by a network change does not.
            if let Some(way) =
                select::way_of(entry.quic, entry.via.is_some(), entry.class.as_deref())
            {
                // Must-fail controls: `punch-flap-on-net-change` counts a
                // QUIC path a network change ended; `punch-no-flap-holdoff`
                // punches again at once after one that died.
                let changed = entry.net_gen != self.net_gen()
                    && !(entry.quic && cfg!(mousse_control = "punch-flap-on-net-change"));
                let ended_cleanly = matches!(
                    reason.code(),
                    Some(ErrorCode::PathReplaced | ErrorCode::Cancelled | ErrorCode::NoError)
                );
                let held_off = !(entry.quic && cfg!(mousse_control = "punch-no-flap-holdoff"));
                let fault = !ended_cleanly && !changed && held_off;
                if entry.quic && !entry.reopen && fault {
                    self.select.recover_via_relay(entry.identity);
                }
                let now = select::now_ms();
                self.select.update(&entry.identity, |s| {
                    if fault {
                        s.failed(way, now);
                    } else {
                        s.closed(way);
                    }
                });
            }
            self.keep.kick(paths::Kick::PathLost(entry.identity));
            if let Some((target, established)) = &entry.reached {
                let how = match reason {
                    CloseReason::Io(_) | CloseReason::Unresponsive => Ended::Failed,
                    CloseReason::PipeClosed => Ended::Dropped,
                    CloseReason::Local(_) | CloseReason::Peer(_) => Ended::Closed,
                };
                relay::dialer(self.caller.addr_policy()).ended(target, *established, how);
            }
        }
        applog::line(format!(
            "closed {}: {reason} conn_id={}",
            short_id(&entry.identity),
            entry.conn.conn_id()
        ));
    }

    /// A new stream on connection `no`. Returns its handle, or `None` if
    /// the connection is gone (the stream is reset).
    fn add_stream(
        self: &Arc<Self>,
        core: &mut Core,
        no: u64,
        stream: MuxStream,
        accepted: bool,
    ) -> Option<u32> {
        if !core.conns.contains_key(&no) || core.next_handle == u32::MAX {
            stream.writer.reset(ErrorCode::RefusedStream);
            return None;
        }
        let handle = core.next_handle;
        core.next_handle += 1;
        let class = stream.class();
        let credit = Credit::of(stream.label(), class);
        let (reader, writer) = stream.split();
        let (tx, rx) = mpsc::unbounded_channel();
        let wake = Arc::new(Notify::new());
        core.streams.insert(
            handle,
            StreamEntry {
                conn: no,
                class,
                credit,
                writer: writer.clone(),
                accepted,
                rx: Rx::Open,
                rx_credit: 0,
                rx_buffered: 0,
                wake: wake.clone(),
                tx: Some(tx),
                tx_credit: 0,
                tx_window: 0,
                tx_done: false,
                served: None,
            },
        );
        tokio::spawn(rx_pump(self.clone(), handle, reader, wake));
        tokio::spawn(tx_pump(self.clone(), handle, writer, rx));
        Some(handle)
    }

    fn on_frame(self: &Arc<Self>, frame: Frame) -> Result<(), End> {
        match frame {
            Frame::Json(map) => {
                self.on_request(map);
                Ok(())
            }
            Frame::Data { handle, fin, bytes } => self.app_data(handle, fin, bytes),
            Frame::Credit { handle, bytes } => {
                let mut core = lock(&self.core);
                match core.streams.get_mut(&handle) {
                    Some(s) if s.rx != Rx::Done => {
                        s.rx_credit = s.rx_credit.saturating_add(u64::from(bytes));
                        s.wake.notify_one();
                    }
                    _ => core.dropped += 1,
                }
                Ok(())
            }
        }
    }

    /// Bytes (and maybe FIN) from the app for the engine.
    fn app_data(&self, handle: u32, fin: bool, bytes: Vec<u8>) -> Result<(), End> {
        let mut core = lock(&self.core);
        let core = &mut *core;
        let Some(s) = core.streams.get_mut(&handle) else {
            core.dropped += 1;
            return Ok(());
        };
        let Some(tx) = s.tx.as_ref() else {
            core.dropped += 1;
            return Ok(());
        };
        let n = bytes.len() as u64;
        if n > s.tx_credit {
            return Err(End::Malformed(format!(
                "{n} bytes on handle {handle} with {} bytes of credit",
                s.tx_credit
            )));
        }
        s.tx_credit -= n;
        if !fin {
            if n > 0 {
                let _ = tx.send(Chunk { bytes, fin: false });
            }
            return Ok(());
        }
        #[cfg(mousse_control = "fin-overtakes")]
        {
            s.writer.finish();
            let _ = tx.send(Chunk { bytes, fin: false });
        }
        #[cfg(not(mousse_control = "fin-overtakes"))]
        let _ = tx.send(Chunk { bytes, fin: true });
        // Nothing more comes this way: unused credit goes back.
        s.tx = None;
        let unused = s.tx_credit;
        s.tx_credit = 0;
        s.tx_window -= unused;
        let credit = s.credit;
        core.out.take_credit(handle);
        core.budget.give_back(credit, unused);
        core.regrant(&self.limits);
        self.wake_writer.notify_one();
        Ok(())
    }

    fn on_request(self: &Arc<Self>, map: Map<String, Value>) {
        // A typed code (`join.direct`, `join.code`) is wiped once the
        // request is answered.
        let map = crate::direct::WipeCode(map);
        let id = map.get("id").cloned().unwrap_or(Value::Null);
        let op = map.get("op").and_then(Value::as_str).unwrap_or("");
        let mut core = lock(&self.core);
        if op != "hello" && !core.hello {
            self.reply(&mut core, error(&id, "no_hello", "send hello first"));
            return;
        }
        match op {
            "hello" => {
                let reply = self.hello(&id, &map);
                if reply.get("error").is_none() && !core.hello {
                    core.hello = true;
                    // Fixed for the channel at its first hello.
                    core.roles = opts_into_roles(&map);
                    // Keep paired hosts connected from now on.
                    self.keep.kick(paths::Kick::Start);
                }
                self.reply(&mut core, reply);
            }
            "shutdown" => {
                self.reply(&mut core, json!({"re": id}));
                core.ending = Some(End::Shutdown);
                self.wake_writer.notify_one();
            }
            "stats" => {
                let a = &self.admission;
                let pre = self.host.preauth_stats();
                let per_kind = |n: fn(&mousse_net_io::PreAuthStats, ListenerKind) -> u64| {
                    ListenerKind::ALL
                        .iter()
                        .map(|k| (k.name().to_owned(), Value::from(n(&pre, *k))))
                        .collect::<Map<String, Value>>()
                };
                let reply = json!({
                    "preauth_open": per_kind(mousse_net_io::PreAuthStats::open),
                    "preauth_refused": per_kind(mousse_net_io::PreAuthStats::refused),
                    "re": id,
                    "open_streams": a.open_streams(),
                    "bot_streams": a.bot_streams(),
                    "queued_bytes": a.queued_bytes(),
                    "peak_queued_bytes": a.peak_queued_bytes(),
                    "held_bytes": a.held_bytes(),
                    "peak_held_bytes": a.peak_held_bytes(),
                    "refused_streams": a.refused_streams(),
                    "handles": core.streams.len(),
                    "conns": core.conns.len(),
                    "app_buffered_bytes": core.buffered,
                    "peak_app_buffered_bytes": core.peak_buffered,
                    "app_credit_out_bytes": core.budget.used(),
                    "dropped_frames": core.dropped,
                    "mdns_daemons": mousse_net_io::discovery::daemons_started(),
                });
                self.reply(&mut core, reply);
            }
            "stream.accept" => {
                let handle = map.get("handle").and_then(Value::as_u64);
                let found = handle
                    .and_then(|h| u32::try_from(h).ok())
                    .and_then(|h| core.streams.get_mut(&h));
                match found {
                    Some(s) => {
                        s.accepted = true;
                        s.wake.notify_one();
                        core.regrant(&self.limits);
                        self.reply(&mut core, json!({"re": id}));
                    }
                    None => {
                        core.dropped += 1;
                        self.reply(&mut core, error(&id, "no_stream", "no such stream"));
                    }
                }
            }
            "stream.reset" => {
                let handle = map
                    .get("handle")
                    .and_then(Value::as_u64)
                    .and_then(|h| u32::try_from(h).ok());
                let code = error_code(map.get("code").and_then(Value::as_str).unwrap_or(""));
                match handle.and_then(|h| core.streams.get(&h).map(|s| (h, s.writer.clone()))) {
                    Some((h, writer)) => {
                        writer.reset(code);
                        drop_stream(&mut core, h);
                        core.regrant(&self.limits);
                        self.reply(&mut core, json!({"re": id}));
                    }
                    None => {
                        core.dropped += 1;
                        self.reply(&mut core, error(&id, "no_stream", "no such stream"));
                    }
                }
            }
            "stream.open" => {
                let conn = map.get("conn").and_then(Value::as_u64);
                let label = map.get("label").and_then(Value::as_str).map(str::to_owned);
                let class = match map.get("class").and_then(Value::as_str) {
                    Some("interactive") => Some(PriorityClass::Interactive),
                    Some("bulk") => Some(PriorityClass::Bulk),
                    _ => None,
                };
                let entry = conn.and_then(|c| {
                    core.conns
                        .get(&c)
                        .map(|e| (c, e.conn.clone(), e.identity, e.via.clone(), e.inbound))
                });
                // Engine stream labels belong to the helper.
                let label = label.filter(|l| !l.starts_with(ENGINE_PREFIX));
                match (entry, label, class) {
                    (Some((no, conn, pin, via, _)), Some(label), Some(class)) => {
                        drop(core);
                        let shared = self.clone();
                        tokio::spawn(async move {
                            // Bulk through a Plus-hosted relay has its own
                            // outer connection and peer session (Phase 3 B.6);
                            // own and other relays reuse the muxed connection.
                            let (conn, is_bulk) = match via {
                                Some(route)
                                    if class == PriorityClass::Bulk
                                        && relay::uses_bulk_companion(&shared, &route) =>
                                {
                                    #[cfg(debug_assertions)]
                                    bulk_open_pause_for_tests().await;
                                    match relay::bulk_companion(&shared, no, pin, route).await {
                                        Ok(bulk) => (bulk, true),
                                        Err(e) => {
                                            shared.event(error(&id, "no_conn", e.to_string()));
                                            return;
                                        }
                                    }
                                }
                                _ => (conn, false),
                            };
                            open_stream(shared, id, no, conn, label, class, is_bulk).await;
                        });
                    }
                    (None, _, _) => {
                        self.reply(&mut core, error(&id, "no_conn", "no such connection"))
                    }
                    _ => self.reply(
                        &mut core,
                        error(
                            &id,
                            "bad_request",
                            "stream.open needs conn, label and class",
                        ),
                    ),
                }
            }
            "path.try" => {
                drop(core);
                tokio::spawn(path_choice::try_op(self.clone(), id, map.take()));
            }
            "path.callback" => {
                let reply = paths::set_callback(self, &mut core, &id, &map);
                self.reply(&mut core, reply);
            }
            "conn.rtt" => {
                // `direct-status`: the connection's best round trip of three
                // pings, in ms, or null when it did not answer in time.
                let unknown = map
                    .keys()
                    .find(|k| !matches!(k.as_str(), "op" | "id" | "conn"))
                    .cloned();
                let no = map.get("conn").and_then(Value::as_u64);
                let conn = no.and_then(|no| core.conns.get(&no).map(|e| e.conn.clone()));
                match conn {
                    _ if unknown.is_some() => {
                        let field = unknown.unwrap_or_default();
                        let reply =
                            error(&id, "bad_request", format!("conn.rtt has no field {field}"));
                        self.reply(&mut core, reply);
                    }
                    None => self.reply(&mut core, error(&id, "no_conn", "no such connection")),
                    Some(conn) => {
                        drop(core);
                        let shared = self.clone();
                        tokio::spawn(async move {
                            let within =
                                crate::limits::ms(crate::limits::get().net.io().wake_ping_ms());
                            let best = mousse_net_io::upgrade::round_trip(&conn, within).await;
                            let ms = best.map(path_choice::millis);
                            if let (Some(no), Some(ms)) = (no, ms) {
                                shared.note_rtt(no, ms);
                            }
                            shared.event(json!({"re": id, "ms": ms}));
                        });
                    }
                }
            }
            "routes.config" => {
                drop(core);
                let reply = routes::config(self, &id, &map);
                self.event(reply);
            }
            "routes.managed_tunnel" => {
                drop(core);
                let reply = routes::managed_tunnel(self, &id, &map);
                self.event(reply);
            }
            "routes.test" => {
                drop(core);
                let route = map.get("route").and_then(Value::as_str).map(str::to_owned);
                tokio::spawn(routes::test(self.clone(), id, route));
            }
            "front.bound" if self.info.front.is_some() => {
                drop(core);
                // Answered in order by the front's own task: moving the
                // port waits for the serve loop.
                if let Some(front) = &self.info.front {
                    front.queue_bound(id, map.take());
                }
            }
            "front.found" if self.info.front.is_some() => {
                if let Some(front) = &self.info.front {
                    let max = usize::try_from(self.limits.front_found_max()).unwrap_or(usize::MAX);
                    let reply = crate::front::found_op(front, &id, &map, max);
                    self.reply(&mut core, reply);
                }
            }
            #[cfg(debug_assertions)]
            "test.clock" => {
                let reply = changes::test_clock(self, &id, &map);
                self.reply(&mut core, reply);
            }
            #[cfg(debug_assertions)]
            "test.ssh_dial" => {
                drop(core);
                tokio::spawn(ssh_dial_op(self.clone(), id, map.take()));
            }
            op if crate::ssh::OPS.contains(&op) => {
                drop(core);
                tokio::spawn(ssh_op(self.clone(), id, op.to_owned(), map.take()));
            }
            op if pairing::OPS.contains(&op) => {
                drop(core);
                pairing::on_request(self, id, op, &map);
            }
            op if devices::OPS.contains(&op) => {
                drop(core);
                let op = op.to_owned();
                devices::on_request(self, id, &op, map.take());
            }
            op if relay::OPS.contains(&op) => {
                drop(core);
                relay::on_request(self, id, op, &map);
            }
            op if engine_ops::OPS.contains(&op) => {
                drop(core);
                engine_ops::on_request(self, id, op, &map);
            }
            other => {
                let reason = format!("unknown op {other:?}");
                self.reply(&mut core, error(&id, "unknown_op", reason));
            }
        }
    }

    fn hello(&self, id: &Value, map: &Map<String, Value>) -> Value {
        let proto: Vec<u64> = map
            .get("proto")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_u64).collect())
            .unwrap_or_default();
        let (Some(&major), Some(&minor)) = (proto.first(), proto.get(1)) else {
            return error(id, "bad_request", "hello needs proto [major, minor]");
        };
        if major != PROTO.0 || minor < PROTO.1 {
            return error(
                id,
                "unsupported_proto",
                format!("this helper speaks {}.{}", PROTO.0, PROTO.1),
            );
        }
        if let Some(profile) = map.get("profile").and_then(Value::as_str) {
            if profile != self.info.profile {
                return error(
                    id,
                    "wrong_profile",
                    "this endpoint belongs to another profile",
                );
            }
        }
        if let Some(name) = map.get("name").and_then(Value::as_str) {
            if let Err(e) = pairing::set_name(self, name) {
                return error(id, "bad_name", e);
            }
        }
        let inventory = pairing::availability::inventory(self);
        let listen = inventory.listen();
        let mut features: Vec<&str> = Vec::new();
        if self.info.front.is_some() {
            features.push(FRONT);
        }
        // Account trust (docs/account-trust-design.md §8.2), when on.
        if let Some(account) = self.engine.account() {
            features.push("account-access");
            features.push("account-computers");
            // One Allow for chosen computers (§16): until Plus is known
            // not to serve it (ops then answer `unsupported`).
            if account.shared.supported() != Some(false) {
                features.push("account-shared-allow");
            }
        }
        let mut reply = json!({
            "re": id,
            // A higher minor gets 1.3: the lower one wins.
            "proto": [PROTO.0, PROTO.1],
            "build": crate::BUILD,
            "identity": hex(self.info.identity.as_bytes()),
            "device": short_id(&self.info.identity),
            "port": listen.port,
            "ws_port": self.info.ws_port,
            "managed_tunnel": self.info.ws_port.is_some(),
            "routes": inventory.routes(),
            "routes_config": listen.config,
            "unbound": listen.unbound,
            "paused": self.removal.paused_reason(),
            "features": features,
        });
        if let Some(front) = &self.info.front {
            reply["front"] = front.hello();
        }
        reply
    }

    fn has(&self, handle: u32) -> bool {
        lock(&self.core).streams.contains_key(&handle)
    }

    /// Whether the engine side of `handle` may be read now.
    fn may_read(&self, handle: u32) -> Option<bool> {
        let core = lock(&self.core);
        let s = core.streams.get(&handle)?;
        if s.rx != Rx::Open {
            return None;
        }
        if cfg!(mousse_control = "read-without-credit") {
            return Some(s.accepted);
        }
        Some(s.accepted && s.rx_credit >= s.rx_buffered + self.limits.app_read_ahead_bytes())
    }

    fn rx_data(&self, handle: u32, bytes: &[u8]) {
        let mut core = lock(&self.core);
        let core = &mut *core;
        let Some(s) = core.streams.get_mut(&handle) else {
            return;
        };
        if s.rx != Rx::Open {
            return;
        }
        let n = bytes.len() as u64;
        s.rx_buffered += n;
        let class = s.class;
        core.buffered += n;
        core.peak_buffered = core.peak_buffered.max(core.buffered);
        for chunk in bytes.chunks(frame::MAX_DATA) {
            core.out.data(handle, class, false, chunk);
        }
        self.wake_writer.notify_one();
    }

    fn rx_fin(&self, handle: u32) {
        let mut core = lock(&self.core);
        let core = &mut *core;
        let Some(s) = core.streams.get_mut(&handle) else {
            return;
        };
        s.rx = Rx::FinQueued;
        let class = s.class;
        #[cfg(mousse_control = "fin-overtakes")]
        {
            let _ = class;
            core.out.fin_as_control(handle);
        }
        #[cfg(not(mousse_control = "fin-overtakes"))]
        core.out.data(handle, class, true, &[]);
        self.queued(core);
    }

    /// The peer reset the stream: tell the app, drop what is queued.
    fn rx_reset(&self, handle: u32, code: ErrorCode) {
        let mut core = lock(&self.core);
        if !core.streams.contains_key(&handle) {
            return;
        }
        if drop_stream(&mut core, handle) {
            let event = json!({"ev": "stream.reset", "handle": handle, "code": code.name()});
            core.out.json(&event);
        }
        core.regrant(&self.limits);
        self.queued(&core);
    }

    /// The engine took `n` bytes from the app: the credit goes back.
    fn tx_took(&self, handle: u32, n: u64) {
        let mut core = lock(&self.core);
        let core = &mut *core;
        let Some(s) = core.streams.get_mut(&handle) else {
            return;
        };
        let n = n.min(s.tx_window);
        s.tx_window -= n;
        let credit = s.credit;
        core.budget.give_back(credit, n);
        core.regrant(&self.limits);
        self.wake_writer.notify_one();
    }

    /// The app-to-engine pump ended (after FIN, or because the stream or
    /// connection ended).
    fn tx_ended(&self, handle: u32) {
        let mut core = lock(&self.core);
        let core = &mut *core;
        let Some(s) = core.streams.get_mut(&handle) else {
            return;
        };
        s.tx_done = true;
        s.tx = None;
        s.wake.notify_one();
        let left = s.tx_window;
        s.tx_window = 0;
        s.tx_credit = 0;
        let credit = s.credit;
        core.out.take_credit(handle);
        core.budget.give_back(credit, left);
        core.maybe_remove(handle);
        core.regrant(&self.limits);
        self.wake_writer.notify_one();
    }

    fn after_write(&self, meta: Meta) {
        let Meta::Data { handle, len, fin } = meta else {
            return;
        };
        let mut core = lock(&self.core);
        let core = &mut *core;
        core.buffered = core.buffered.saturating_sub(len);
        let Some(s) = core.streams.get_mut(&handle) else {
            return;
        };
        s.rx_credit = s.rx_credit.saturating_sub(len);
        s.rx_buffered = s.rx_buffered.saturating_sub(len);
        s.wake.notify_one();
        if fin {
            s.rx = Rx::Done;
            s.wake.notify_one();
            core.maybe_remove(handle);
        }
    }
}

/// Whether the app of a channel takes streams of grants whose role is not
/// `owner`: its hello `features` listed `grant-roles`. Anything else (no
/// list, a list without it, a malformed one) is no.
fn opts_into_roles(request: &Map<String, Value>) -> bool {
    request
        .get("features")
        .and_then(Value::as_array)
        .is_some_and(|f| f.iter().any(|v| v.as_str() == Some(GRANT_ROLES)))
}

/// Whether a stream served under `grant` may reach this channel's app: an
/// `owner` grant always does, another role only when the app opted in to
/// `grant-roles`.
fn may_serve(core: &Core, grant: &mousse_net_core::grants::Grant) -> bool {
    // Must-fail control (tests only): an app that never opted in gets the
    // traffic of any role.
    grant.role.as_str() == mousse_net_core::grants::Role::OWNER
        || core.roles
        || cfg!(mousse_control = "restricted-grant-served-to-legacy-app")
}

/// End a stream here: queued frames go, held credit returns, its pumps
/// stop. Returns whether the app heard of the stream: `false` when its
/// `stream.incoming` was still waiting and went with the rest, so no
/// `stream.reset` is owed for it.
fn drop_stream(core: &mut Core, handle: u32) -> bool {
    let Some(s) = core.streams.remove(&handle) else {
        return false;
    };
    core.out.discard(handle);
    let unheard = core.out.unannounce(handle);
    core.buffered = core.buffered.saturating_sub(s.rx_buffered);
    core.budget.give_back(s.credit, s.tx_window);
    s.wake.notify_one();
    !unheard
}

impl Core {
    /// The code this computer closed the connection of `handle` with, if it
    /// did, with the stream's writer.
    fn closed_here(&self, handle: u32) -> Option<(StreamWriter, ErrorCode)> {
        let s = self.streams.get(&handle)?;
        let code = self.conns.get(&s.conn)?.conn.closed_here()?;
        Some((s.writer.clone(), code))
    }

    fn maybe_remove(&mut self, handle: u32) {
        if let Some(s) = self.streams.get(&handle) {
            if s.rx == Rx::Done && s.tx_done {
                self.streams.remove(&handle);
            }
        }
    }

    /// Grant credit to streams that can take more: bot chat and calls,
    /// then interactive, then bulk, streams taking turns within a kind.
    fn regrant(&mut self, limits: &HelperLimits) {
        for (slot, credit) in [Credit::Bot, Credit::Interactive, Credit::Bulk]
            .into_iter()
            .enumerate()
        {
            // A bot stream holds at most a share of the bot pool, so one
            // whose reader stalls can't pin all of it.
            let max = self
                .budget
                .stream_max(credit, limits.app_stream_credit_bytes());
            let wanting: Vec<u32> = self
                .streams
                .iter()
                .filter(|(_, s)| {
                    s.credit == credit && s.accepted && s.tx.is_some() && s.tx_window < max
                })
                .map(|(h, _)| *h)
                .collect();
            let start = wanting
                .iter()
                .position(|h| *h > self.turn[slot])
                .unwrap_or(0);
            for &handle in wanting[start..].iter().chain(&wanting[..start]) {
                let Some(s) = self.streams.get_mut(&handle) else {
                    continue;
                };
                let got = self.budget.take(credit, max - s.tx_window);
                if got == 0 {
                    break;
                }
                s.tx_window += got;
                s.tx_credit += got;
                self.out.credit(handle, got);
                self.turn[slot] = handle;
            }
        }
    }
}

async fn read_stdin(shared: Arc<Shared>) {
    let mut stdin = tokio::io::stdin();
    let size = usize::try_from(crate::limits::get().net.io().read_buffer_bytes()).unwrap_or(32_768);
    let mut buf = zeroize::Zeroizing::new(vec![0u8; size]);
    // The bytes read (a typed code among them) are wiped once decoded,
    // however the reading ends: `RecvBuf` owns that.
    let mut inbuf = frame::RecvBuf::new(size);
    loop {
        let n = match stdin.read(&mut buf).await {
            Ok(0) | Err(_) => {
                shared.end(End::Eof);
                return;
            }
            Ok(n) => n,
        };
        inbuf.push(&buf[..n]);
        buf[..n].zeroize();
        let mut at = 0;
        loop {
            match frame::decode(&inbuf.pending()[at..]) {
                Ok(Some((frame, used))) => {
                    at += used;
                    if let Err(end) = shared.on_frame(frame) {
                        shared.end(end);
                        return;
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    shared.end(End::Malformed(e.to_string()));
                    return;
                }
            }
        }
        inbuf.consume(at);
    }
}

async fn write_stdout(shared: Arc<Shared>) {
    let mut stdout = tokio::io::stdout();
    loop {
        let next = {
            let mut core = lock(&shared.core);
            match core.out.next() {
                // Data that was queued before this computer closed the
                // stream's connection: the app gets none of it, whatever
                // closed it, and hears that the stream ended.
                Some((_, Meta::Data { handle, .. })) if core.closed_here(handle).is_some() => {
                    if let Some((writer, code)) = core.closed_here(handle) {
                        end_stream(&mut core, handle, &writer, code);
                        core.regrant(&shared.limits);
                    }
                    continue;
                }
                Some(next) => Some(next),
                None => {
                    if let Some(end) = core.ending.take() {
                        drop(core);
                        shared.end(end);
                        return;
                    }
                    None
                }
            }
        };
        let Some((bytes, meta)) = next else {
            shared.wake_writer.notified().await;
            continue;
        };
        // One frame at a time, flushed: an interactive frame waits behind
        // at most the frame being written and the pipe's buffer.
        let mut bytes = bytes;
        let written = stdout.write_all(&bytes).await.is_ok() && stdout.flush().await.is_ok();
        // A control frame may carry a code: wiped once written.
        if matches!(meta, out::Meta::Json) {
            bytes.zeroize();
        }
        if !written {
            shared.end(End::Eof);
            return;
        }
        shared.after_write(meta);
    }
}

/// A stream the host opened on this computer's connection to it: passed
/// to the app as `stream.incoming` with the grant it is served under, if
/// the connection's minor allows it, its label is an app label, networking
/// is not paused and the host holds a live grant here. Otherwise it is
/// refused. The grant is read under the core lock [`watch_served`] resets
/// under, so a removal either sees the stream or is seen here.
fn serve_host_stream(shared: &Arc<Shared>, no: u64, conn: &Connection, stream: MuxStream) {
    let both = LABELS.contains(&stream.label());
    let core = lock(&shared.core);
    // What the host may do here is this computer's own grant for it, however
    // this computer came to dial it: the pairing's, else the account's.
    let grant = if both && !shared.removal.is_paused() {
        shared.host.live_grant(conn.peer())
    } else {
        None
    };
    deliver(shared, core, no, grant, stream);
}

/// A stream the caller opened on its connection to this computer: passed
/// to the app as `stream.incoming` with the grant the connection is live
/// under, read under the core lock streams are cut under. A connection no
/// longer live under a served grant (closed by a removal, or its grant
/// waiting for a role edit to settle) refuses it.
fn serve_peer_stream(shared: &Arc<Shared>, no: u64, conn: &Connection, stream: MuxStream) {
    let core = lock(&shared.core);
    let grant = shared.host.grant_of(conn.id());
    deliver(shared, core, no, grant, stream);
}

/// Hand `stream` to the app under `grant`, with the grant's id, role and
/// revision, or refuse it: without a grant, and for a grant whose role is
/// not `owner` when the app did not opt in to `grant-roles`.
fn deliver(
    shared: &Arc<Shared>,
    mut core: MutexGuard<'_, Core>,
    no: u64,
    grant: Option<mousse_net_core::grants::Grant>,
    stream: MuxStream,
) {
    // A connection closing (its way was turned off, the peer went away) gets
    // no new stream, not even one its peer opened before. Must-fail
    // control (tests only): it does.
    let closing = core.conns.get(&no).is_some_and(|e| e.conn.is_closing())
        && !cfg!(mousse_control = "closing-path-delivers");
    let grant = if closing { None } else { grant };
    let Some(grant) = grant.filter(|g| may_serve(&core, g)) else {
        drop(core);
        stream.writer.reset(ErrorCode::RefusedStream);
        return;
    };
    let label = stream.label().to_owned();
    let class = stream.class();
    let Some(handle) = shared.add_stream(&mut core, no, stream, false) else {
        return;
    };
    if let Some(entry) = core.streams.get_mut(&handle) {
        entry.served = Some(Served {
            grant: grant.id,
            returns: shared.host.grant_returns(grant.id),
        });
    }
    let event = json!({
        "ev": "stream.incoming",
        "conn": no,
        "handle": handle,
        "label": label,
        "class": class_name(class),
        "grant": grant.id.0,
        "role": grant.role.as_str(),
        "revision": grant.revision,
    });
    // Tagged with its stream, so a reset before it is written takes it
    // back. Must-fail control (tests only): it is not, and stays queued.
    if cfg!(mousse_control = "cut-keeps-queued-announcement") {
        core.out.json(&event);
    } else {
        core.out.announce(handle, &event);
    }
    shared.queued(&core);
}

/// Cut what this channel serves `identity` under a grant whose role edit
/// may not have been saved, under the core lock streams are delivered
/// under: the grant is served under neither role until that is known.
/// Every stream served under it is reset and dropped with what was queued
/// for it ([`reset_ended`]), and every outbound connection to `identity`
/// (each may carry streams the peer opens under the grant) closes with
/// `CANCELLED`, unless those streams are served under the peer's other
/// grant (its pairing's, when the account's was edited). The host closed
/// the inbound connections bound to the grant already. Returns the outbound
/// connections it closed, for their fences.
fn cut_unsettled(
    shared: &Shared,
    identity: &IdentityPublicKey,
    edited: GrantId,
) -> Vec<Arc<Connection>> {
    let serves = !shared.host.grants().iter().any(|g| {
        g.identity == *identity
            && g.id != edited
            && g.source == mousse_net_core::grants::GrantSource::Local
    });
    let mut core = lock(&shared.core);
    reset_ended(shared, &mut core);
    if !serves {
        return Vec::new();
    }
    let mut closed = Vec::new();
    for entry in core.conns.values() {
        if !entry.inbound && entry.identity == *identity {
            // Closing from here on: no stream is delivered on it any more
            // ([`deliver`]), one the peer opened before included.
            entry.conn.close(ErrorCode::Cancelled);
            closed.push(entry.conn.clone());
        }
    }
    closed
}

/// Reset every stream that is [`unserved`] now, on every change to
/// the grant table and when networking pauses. An edit or a removal the app
/// asked for has reset them already, before its reply ([`reset_unserved`]).
async fn watch_served(shared: Arc<Shared>) {
    let mut grants = shared.host.grants_changed();
    // What changed before this listened.
    shared.settle_peers();
    paths::sync_automatic(&shared);
    let mut pause = shared.removal.watch();
    loop {
        tokio::select! {
            changed = grants.changed() => if changed.is_err() { return },
            changed = pause.changed() => if changed.is_err() { return },
        }
        // Test hook: hold here while there is a stream to reset.
        if cfg!(debug_assertions) && !unserved(&shared, &lock(&shared.core)).is_empty() {
            crate::peer::crash_point("served-reset");
        }
        // Test hook: the grants changed, the device records did not yet.
        crate::peer::crash_point("records-follow");
        shared.settle_peers();
        paths::sync_automatic(&shared);
        reset_unserved(&shared);
    }
}

/// The streams that end now, with the code each is reset with.
///
/// Whoever opened it, a stream ends once this computer closed its
/// connection ([`closed_code`]). One the peer opened also ends
/// ([`served_code`]) once its connection no longer serves the grant it was
/// let in under ([`Served`]), or once that grant's role is one the app never
/// opted in to. A caller's connection here serves the grant it is bound to,
/// and stops for good when that grant goes or the connection's way is taken
/// away. A role edit ends nothing by itself. This
/// computer's own connection to a host serves the host's live grant; no way
/// is checked on it, as the ways are those the peer may come in on. While
/// networking is paused, all the peer opened end.
fn unserved(shared: &Shared, core: &Core) -> Vec<(u32, StreamWriter, ErrorCode)> {
    let paused = shared.removal.is_paused();
    core.streams
        .iter()
        .filter_map(|(h, s)| {
            let entry = core.conns.get(&s.conn)?;
            let ended = |code| Some((*h, s.writer.clone(), code));
            let Some(served) = &s.served else {
                return closed_code(shared, entry).and_then(ended);
            };
            // Read before the grant: one removed in between reads as gone.
            let bound = !entry.inbound
                || shared
                    .host
                    .grant_of(entry.conn.id())
                    .is_some_and(|g| g.id == served.grant);
            let now = if paused {
                None
            } else {
                // The grant it was let in under, not another one the peer
                // holds: each ends only its own streams.
                let held = if cfg!(mousse_control = "stream-outlives-grant") {
                    shared.host.live_grant(&entry.identity)
                } else {
                    shared.host.served_grant(served.grant)
                };
                held.filter(|g| g.identity == entry.identity)
                    .filter(|g| shared.host.grant_returns(g.id) == served.returns)
            };
            let suspended = !paused && shared.host.is_suspended(served.grant);
            served_code(now.map(|g| may_serve(core, &g)), bound, suspended)
                .or_else(|| closed_code(shared, entry))
                .and_then(ended)
        })
        .collect()
}

/// The code a stream ends with because its connection is over here: this
/// computer closed it, or it is a caller's connection that ended on its own
/// and that the host let go of, so a removal no longer finds it to close.
fn closed_code(shared: &Shared, entry: &ConnEntry) -> Option<ErrorCode> {
    entry.conn.closed_here().or_else(|| {
        let let_go = entry.inbound
            && entry.conn.is_closing()
            && shared.host.connection_way(entry.conn.id()).is_none();
        let_go.then_some(ErrorCode::Cancelled)
    })
}

/// Reset the [`unserved`] streams under the core lock streams are
/// delivered under. `grant.remove`, `grant.revoke_local`,
/// `grant.set_role` and `peer.set_ways` call it before they reply, so no
/// data from a stream they ended reaches the app after the reply.
fn reset_unserved(shared: &Shared) {
    reset_ended(shared, &mut lock(&shared.core));
}

/// Reset the [`unserved`] streams ([`end_stream`]).
fn reset_ended(shared: &Shared, core: &mut Core) {
    for (handle, writer, code) in unserved(shared, core) {
        end_stream(core, handle, &writer, code);
    }
    core.regrant(&shared.limits);
    shared.queued(core);
}

/// End a stream from here: the peer gets the code, the app a
/// `stream.reset`, and data queued for the app on it is dropped, as is any
/// that arrives later.
fn end_stream(core: &mut Core, handle: u32, writer: &StreamWriter, code: ErrorCode) {
    writer.reset(code);
    if drop_stream(core, handle) {
        let event = json!({"ev": "stream.reset", "handle": handle, "code": code.name()});
        core.out.json(&event);
    }
}

/// How a stream the peer opened ends, or `None` if it stays. `now`: its
/// grant is served (`None`: it is not), and may reach the app with the role
/// it has now ([`may_serve`]). `bound`: the stream's connection serves it.
/// The grant is gone (or not served): revoked. Its role is one the app does
/// not take, or its connection ended (its way was taken away): cancelled,
/// also while a role edit waits to settle (`suspended`: the grant is still
/// there, served neither as it was nor as edited), which is not a removal.
/// Must-fail control (tests only): a grant waiting so reads as revoked.
fn served_code(now: Option<bool>, bound: bool, suspended: bool) -> Option<ErrorCode> {
    match now {
        None if suspended && !cfg!(mousse_control = "suspended-reads-as-revoked") => {
            Some(ErrorCode::Cancelled)
        }
        None => Some(ErrorCode::GrantRevoked),
        Some(reaches) => (!bound || !reaches).then_some(ErrorCode::Cancelled),
    }
}

/// Watch one connection: hand its peer's streams to the app (or refuse
/// them), and report its end. `record`: the device's when it came up.
async fn conn_task(
    shared: Arc<Shared>,
    no: u64,
    conn: Arc<Connection>,
    inbound: bool,
    record: Option<PeerStateRecord>,
) {
    // Inbound: the host opens engine streams only once the caller has
    // opened one.
    let (opened, opened_rx) = watch::channel(false);
    let seen = record.as_ref().map(|r| (r.peer_gen, r.grant));
    if record.is_some_and(|r| r.ended.is_some()) {
        shared.ending.now(conn.peer());
    }
    if inbound {
        shared.engine.on_inbound(conn.clone(), opened_rx);
    } else {
        shared.engine.on_outbound(conn.clone());
    }
    let accept = async {
        while let Some(stream) = conn.accept_stream().await {
            opened.send_replace(true);
            if inbound {
                // The engine lets a host open streams only once its caller
                // has opened one.
                let first = {
                    let mut core = lock(&shared.core);
                    core.conns
                        .get_mut(&no)
                        .is_some_and(|e| !std::mem::replace(&mut e.caller_opened, true))
                };
                if first {
                    relay::send_manifest(&shared, no, conn.clone());
                }
            }
            if stream.label().starts_with(ENGINE_PREFIX) {
                // The relay's engine streams, then Phase 4's.
                match stream.label() {
                    relay::MANIFEST_LABEL if !inbound => {
                        tokio::spawn(relay::read_manifest(shared.clone(), *conn.peer(), stream));
                    }
                    relay::KEYS_LABEL if inbound => {
                        tokio::spawn(relay::serve_keys(shared.clone(), conn.clone(), stream));
                    }
                    ending::ENDED_LABEL => {
                        tokio::spawn(ending::serve(shared.clone(), *conn.peer(), seen, stream));
                    }
                    // Direct QUIC (Phase 7): the puncher answers or refuses
                    // it, and a refusal is logged with its reason.
                    mousse_net_core::punch::PUNCH_LABEL if inbound => {
                        quic::serve_punch(&shared, conn.clone(), stream);
                    }
                    _ => shared.engine.on_stream(conn.clone(), inbound, stream),
                }
            } else if !inbound {
                // From minor 3 the host may call this computer over this
                // computer's own connection, under this computer's grant
                // for it (wire.md 8, step 5). Before, it opens none.
                #[cfg(debug_assertions)]
                test_hold("MOUSSE_HELPER_TEST_STREAM_HOLD_MS").await;
                serve_host_stream(&shared, no, &conn, stream);
            } else if LABELS.contains(&stream.label()) {
                serve_peer_stream(&shared, no, &conn, stream);
            } else if stream.label() == crate::serve::INFO_LABEL {
                tokio::spawn(crate::serve::send_info(stream));
            } else {
                stream.writer.reset(ErrorCode::RefusedStream);
            }
        }
        std::future::pending::<()>().await;
    };
    let closed = async {
        let reason = conn.closed().await;
        // The entry stays (closing) a while longer, streams still being
        // accepted meanwhile.
        #[cfg(debug_assertions)]
        test_hold("MOUSSE_HELPER_TEST_DOWN_HOLD_MS").await;
        reason
    };
    let reason = tokio::select! {
        () = accept => CloseReason::PipeClosed,
        reason = closed => reason,
    };
    // Test hook: hold a caller's connection between its close and its end
    // here, as a slow close would.
    if inbound {
        crate::peer::crash_point("inbound-down");
    }
    shared.conn_down(no, &reason);
}

/// Debug builds only: wait the milliseconds the variable `name` gives, if
/// set. Tests hold a connection between two steps with it to reach a
/// state a race would otherwise reach only sometimes:
/// `MOUSSE_HELPER_TEST_STREAM_HOLD_MS` holds each stream the host opens on
/// an outbound connection before it is served, and
/// `MOUSSE_HELPER_TEST_DOWN_HOLD_MS` keeps a closed connection's entry
/// before `conn.down`.
#[cfg(debug_assertions)]
async fn test_hold(name: &str) {
    let ms = std::env::var(name)
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    if ms > 0 {
        tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
    }
}

/// Debug builds only: a bulk `stream.open` that passed the request's
/// connection check waits here, before it looks up the bulk companion,
/// while the file named by `MOUSSE_HELPER_TEST_BULK_OPEN_PAUSE` exists (at
/// most 20 s), and says so by creating `<that file>.reached`. A test tears
/// the connection down in between.
#[cfg(debug_assertions)]
async fn bulk_open_pause_for_tests() {
    let Some(marker) = std::env::var_os("MOUSSE_HELPER_TEST_BULK_OPEN_PAUSE") else {
        return;
    };
    let marker = PathBuf::from(marker);
    if !marker.exists() {
        return;
    }
    let mut reached = marker.clone().into_os_string();
    reached.push(".reached");
    let _ = std::fs::write(&reached, b"");
    let until = tokio::time::Instant::now() + std::time::Duration::from_secs(20);
    while marker.exists() && tokio::time::Instant::now() < until {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
}

async fn open_stream(
    shared: Arc<Shared>,
    id: Value,
    no: u64,
    conn: Arc<Connection>,
    label: String,
    class: PriorityClass,
    is_bulk: bool,
) {
    let opened = conn.open_stream(class, &label).await;
    let mut core = lock(&shared.core);
    let reply = match opened {
        Ok(stream) => match shared.add_stream(&mut core, no, stream, true) {
            Some(handle) => json!({"re": id, "handle": handle}),
            None => {
                if is_bulk {
                    relay::drop_companion(&shared, no);
                }
                error(&id, "no_conn", "the connection closed")
            }
        },
        Err(NetError::StreamLimit) => error(
            &id,
            "stream_limit",
            "too many open streams; open it once one ends",
        ),
        Err(e @ NetError::Closed(_)) => error(&id, "no_conn", e.to_string()),
        Err(e) => error(&id, "refused", e.to_string()),
    };
    // The reply goes before the stream's first credit.
    core.out.json(&reply);
    core.regrant(&shared.limits);
    shared.queued(&core);
}

/// Engine to app: read only while the app's credit covers what is
/// buffered plus the read-ahead.
async fn rx_pump(shared: Arc<Shared>, handle: u32, mut reader: StreamReader, wake: Arc<Notify>) {
    loop {
        loop {
            match shared.may_read(handle) {
                None => return,
                Some(true) => break,
                Some(false) => {}
            }
            tokio::select! {
                () = wake.notified() => {}
                code = reader.reset_by_peer() => {
                    shared.rx_reset(handle, code);
                    return;
                }
            }
        }
        let read = tokio::select! {
            () = wake.notified() => {
                if shared.may_read(handle).is_none() {
                    return;
                }
                continue;
            }
            read = reader.read() => read,
        };
        match read {
            Ok(Some(bytes)) => shared.rx_data(handle, &bytes),
            Ok(None) => {
                shared.rx_fin(handle);
                break;
            }
            Err(NetError::StreamReset(code)) => {
                shared.rx_reset(handle, code);
                return;
            }
            // The connection closed: `conn.down` covers its streams.
            Err(_) => return,
        }
    }
    // Past FIN the peer may still reset the stream (its other half may be
    // open). Hold the reader only while the stream lives here: its place
    // in the stream caps is kept until the reader goes.
    while shared.has(handle) {
        tokio::select! {
            () = wake.notified() => {}
            code = reader.reset_by_peer() => {
                shared.rx_reset(handle, code);
                return;
            }
        }
    }
}

/// App to engine, in order; FIN after the last byte.
async fn tx_pump(
    shared: Arc<Shared>,
    handle: u32,
    writer: StreamWriter,
    mut rx: mpsc::UnboundedReceiver<Chunk>,
) {
    while let Some(chunk) = rx.recv().await {
        if !chunk.bytes.is_empty() {
            let n = chunk.bytes.len() as u64;
            if writer.write(&chunk.bytes).await.is_err() {
                break;
            }
            shared.tx_took(handle, n);
        }
        if chunk.fin {
            writer.finish();
            break;
        }
    }
    shared.tx_ended(handle);
}

/// `ssh.*` (Phase 1b §3, §7): run off the reader, the reply queued when
/// done. A wait in the connection window is announced as `ssh.waiting`.
async fn ssh_op(shared: Arc<Shared>, id: Value, op: String, map: Map<String, Value>) {
    let ssh = shared.ssh.clone();
    let events = shared.clone();
    let mut done = ssh.handle(&op, &map, move |ev| events.event(ev)).await;
    if op == "ssh.forget" && done.is_ok() {
        // No device keeps a route through it.
        let id = map.get("route_id").and_then(Value::as_str).unwrap_or("");
        if let Err(e) = devices::forget_ssh_route(&shared, &format!("ssh://mousse-{id}")) {
            done = Err(crate::ssh::Fail {
                error: "store_failed",
                reason: e.to_string(),
            });
        }
    }
    if op == "ssh.trust" && done.is_ok() {
        // Every device that waited for this host's key is tried again.
        devices::ssh_trusted(
            &shared,
            map.get("route_id").and_then(Value::as_str).unwrap_or(""),
        );
    }
    let reply = match done {
        Ok(mut reply) => {
            if let Some(obj) = reply.as_object_mut() {
                obj.insert("re".into(), id);
            }
            reply
        }
        Err(f) => error(&id, f.error, f.reason),
    };
    shared.event(reply);
}

/// Debug builds only: `test.ssh_dial {route_id, selector, identity,
/// within_ms?}` opens an outbound path to the paired host `identity` over
/// the SSH route alone, as the caller's `ssh` tier will, and announces it
/// with `conn.up`. Checks use it to drive `ssh-stdio` end to end.
#[cfg(debug_assertions)]
async fn ssh_dial_op(shared: Arc<Shared>, id: Value, map: Map<String, Value>) {
    let field = |k: &str| map.get(k).and_then(Value::as_str).unwrap_or("").to_owned();
    let pin = match mousse_net_io::store::identity_from_hex(&field("identity")) {
        Ok(pin) => pin,
        Err(_) => {
            shared.event(error(
                &id,
                "bad_request",
                "test.ssh_dial needs identity (hex)",
            ));
            return;
        }
    };
    let within = std::time::Duration::from_millis(
        map.get("within_ms")
            .and_then(Value::as_u64)
            .unwrap_or(20_000),
    );
    let deadline = tokio::time::Instant::now() + within;
    let route_id = field("route_id");
    let events = shared.clone();
    let host = route_id.clone();
    let opened = shared
        .ssh
        .dial(&route_id, &field("selector"), within, move |wait| {
            events.event(json!({
                "ev": "ssh.waiting",
                "route_id": host,
                "ms": u64::try_from(wait.as_millis()).unwrap_or(u64::MAX),
            }))
        })
        .await;
    let gen = shared.peer_gen(&pin);
    let dialled = match opened {
        Ok(pipe) => match tokio::time::timeout_at(deadline, shared.caller.dial(pipe, pin)).await {
            Ok(got) => got,
            Err(_) => Err(NetError::Timeout("ssh dial")),
        },
        Err(e) => Err(e),
    };
    let reply = match dialled {
        Ok(conn) => {
            let fields = json!({"dir": "out", "route": {"kind": "ssh", "class": "ssh"}});
            match shared.add_outbound(conn, gen, fields) {
                Ok(no) => json!({"re": id, "conn": no}),
                Err(_) => error(&id, "paused", "networking is paused"),
            }
        }
        Err(NetError::Ssh { reason, detail }) => error(&id, reason.name(), detail),
        Err(e) => error(&id, "unreachable", e.to_string()),
    };
    shared.event(reply);
}

#[cfg(test)]
mod served_tests {
    use super::*;

    /// A stream stays while its connection serves its grant, whatever its
    /// role, as long as the app takes that role; a role it does not take, a
    /// connection that ended and an edit waiting to settle cancel it; only a
    /// grant that is gone revokes it.
    #[test]
    fn only_a_grant_that_is_gone_revokes_a_stream() {
        let cancelled = Some(ErrorCode::Cancelled);
        assert_eq!(served_code(Some(true), true, false), None);
        assert_eq!(served_code(Some(false), true, false), cancelled);
        assert_eq!(served_code(Some(true), false, false), cancelled);
        assert_eq!(served_code(None, false, true), cancelled);
        assert_eq!(
            served_code(None, false, false),
            Some(ErrorCode::GrantRevoked)
        );
    }
}
