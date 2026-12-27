//! Relays on the app channel (Phase 3 §B.4 to §B.12): this computer as a
//! relay target, and as a caller that reaches its hosts through theirs.
//!
//! **Own relays (target).** `relay.enroll {link}` dials the relay pinned to
//! the link's relay id and sends `ENROLL` with a new registration key;
//! pasting the link is also the owner's approval of that destination. Each
//! own relay keeps a registration (`REGISTER` after the first), started in
//! the background after ready and made again with backoff
//! (`VIA_RELAY_RETRY_*`). Every `INCOMING` gets an accept leg on a new
//! connection, and the spliced pipe runs the host side of a peer session
//! like any inbound connection.
//!
//! **Allow-set.** One set for every own relay: the caller key fingerprints
//! of live grants whose ways include `relay` (a device not allowed in on
//! the relay is never listed there; its row says `way_off`), oldest grant
//! first, at most 256 (a pairing past the
//! 256th has none and its row says so), the tag hashes of open invitations
//! that carry a relay hint, and recovery entries (§B.7). It is computed
//! from the host's grants in memory and pushed after every change: a
//! journaled removal, a pairing, a caller key, an invitation opening or
//! ending. A replayed removal is applied before any registration starts.
//!
//! **Per-pairing material** (§B.12, wire minor 1): the caller opens
//! `mousse-keys` with its caller key for this host and keeps the pair
//! secret the host answers. The host opens `mousse-manifest` with its
//! signed manifest on each inbound connection once the caller has opened a
//! stream, and again on every change.
//!
//! **Calling through a relay.** After direct routes and browse, the dial
//! tries relay routes: the manifest's (fresh first, stale last) and those
//! of the ticket this device joined with. A route is dialled only when its
//! destination (`relay://host:port`) is approved for that host: by the
//! ticket at Connect, by the owner, or by the owner allowing a manifest
//! route (`peer.relay.allow`). Its addresses must classify as public or
//! tailnet (debug builds also take loopback). Bulk streams on a relay
//! connection go over a second relay call of class bulk with its own peer
//! session.
//!
//! **Keys.** Registration keys, caller keys and pair secrets are derived
//! from the endpoint's relay seed (kept where its identity is kept) with
//! salts in the state files ([`super::relay_store`]). Caller keys are per
//! host. What a caller is given (a host's pair secret, a ticket's
//! invitation tag) is sealed under a key from the same seed. A key
//! rotation is journaled and finished across restarts: the old key stays
//! current until the relay has registered the new one.
//!
//! **Ending paths.** Disallowing a relay destination closes the paths to
//! that host through it (and every dial checks the approval as it is
//! then); removing an own relay closes the sessions through it.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use mousse_net_core::grants::{GrantId, GrantSource};
use mousse_net_core::identity::{IdentityPublicKey, IdentityRecord, PublicKey};
use mousse_net_core::manifest::{Envelope, Manifest, ManifestRoute, MANIFEST_ROUTES_MAX};
use mousse_net_core::mux::PriorityClass;
use mousse_net_core::pairing::{InvitationId, Ticket};
use mousse_net_core::pairmail::{self, PairSecret};
use mousse_net_core::relay::msg::{
    InvitationEntry, ALLOW_CALLERS_MAX, ALLOW_INVITATIONS_MAX, RELAY_MESSAGE_MAX,
};
use mousse_net_core::relay::proof::{invitation_tag, tag_hash};
use mousse_net_core::relay::{Class, EnrollmentLink, RelayClientKey, RelayId, RelayLimits};
use mousse_net_core::relay_endpoint::{
    decode_keys_answer, decode_keys_request, derive_key, derive_secret, encode_keys_answer,
    encode_keys_request, RelayEndpoint, RelayRoute, CALLER_KEY_INFO, PAIR_SECRET_INFO,
    REGISTRATION_KEY_INFO,
};
use mousse_net_core::route_select::{Way, WaySet};
use mousse_net_core::{ConnectionId, ErrorCode};
use mousse_net_io::caller::route_refused;
use mousse_net_io::pipe::AddrPolicy;
use mousse_net_io::pool::{Ended, Failure as Attempt, RaceError};
use mousse_net_io::relay::{
    dial_call, dial_join, relay_failure, AllowSet, ObserveToken, Proof, RelayDialer, RelayError,
    RelayScope, RelayTarget, TargetCommand, TargetEvent, TargetLink, WsPipe,
};
use mousse_net_io::rng::random_bytes;
use mousse_net_io::Step1;

use crate::engine::stream as engine_stream;
use mousse_net_io::store::{
    hex, identity_from_hex, short_id, unhex, Approval, ApprovalStore, CompletionRecord,
    CompletionRelay, CompletionStore, PeerStore, PeersLock,
};
use mousse_net_io::{CloseReason, ConnStatus, Connection, MuxStream, NetError};
use serde_json::{json, Map, Value};
use tokio::sync::{mpsc, watch};
use tokio::task::AbortHandle;
use zeroize::Zeroizing;

use super::relay_store::{
    fixed, Files, GrantKey, OldKey, OwnRelay, PeerRelay, PeersFile, PendingKey, Recovery,
};

/// Hosted relays from Plus (Phase 4).
#[path = "hosted.rs"]
pub mod hosted;
use super::{error, AppInfo, Shared};
use crate::applog;

/// How long a caller that lost the relay way may stay on the allow-set for
/// its closed connections to say so ([`Leaving`]).
const LEAVING_MAX: Duration = Duration::from_secs(2);

/// The engine stream a caller opens to enroll its caller key.
pub const KEYS_LABEL: &str = "mousse-keys";
/// The engine stream a host opens to send its manifest.
pub const MANIFEST_LABEL: &str = "mousse-manifest";

/// The clock skew every check allows (wire.md 5.3): an old key leaves the
/// manifest this much before the relay could drop it.
const CLOCK_SKEW_SECS: u64 = 600;

/// The requests this module answers.
pub const OPS: [&str; 6] = [
    "relay.enroll",
    "relay.list",
    "relay.remove",
    "relay.rotate",
    "peer.relay.allow",
    "peer.relay.disallow",
];

/// A join circuit: the relay, the registration's salt and the circuit id.
type JoinCircuit = (String, String, [u8; 16]);

/// Where one of this computer's relays stands.
#[derive(Clone, Debug, Default)]
struct Status {
    state: &'static str,
    reason: Option<String>,
    retry_ms: Option<u64>,
}

/// A running registration: one per own relay and key.
struct Run {
    salt: String,
    commands: mpsc::UnboundedSender<TargetCommand>,
    task: AbortHandle,
}

/// An open invitation that carries a relay hint.
#[derive(Clone)]
struct OpenInvite {
    invitation: InvitationId,
    tag_hash: [u8; 32],
    expires_at: u64,
}

/// Who runs a relay, as the app is told (`relay_kind`): the pair of relay
/// id and endpoint decides, never the id alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RelayKind {
    /// Listed by this binding's Plus fleet, or one of this computer's
    /// hosted registrations. No address of it leaves the helper.
    Mousse,
    /// One of this computer's configured relays.
    Own,
    /// Anything else.
    Other,
}

impl RelayKind {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Mousse => "mousse",
            Self::Own => "own",
            Self::Other => "other",
        }
    }
}

/// The start of the opaque destination the app sees for a Mousse relay.
pub const MOUSSE_RELAY_PREFIX: &str = "mousse-relay:";

/// The opaque destination of a Mousse relay: `mousse-relay:<relay id hex>`.
pub(crate) fn mousse_destination(relay: &RelayId) -> String {
    format!("{MOUSSE_RELAY_PREFIX}{}", hex(&relay.0))
}

/// What `(relay, endpoint)` is.
pub(crate) fn relay_kind(shared: &Shared, relay: &RelayId, endpoint: &RelayEndpoint) -> RelayKind {
    if hosted::fleet_lists(shared, relay, endpoint) || hosted::hosts_at(shared, relay, endpoint) {
        return RelayKind::Mousse;
    }
    let id = hex(&relay.0);
    let own = shared.relay.files.relays().is_ok_and(|f| {
        f.relays
            .iter()
            .any(|r| r.relay == id && RelayEndpoint::parse(&r.endpoint).as_ref() == Some(endpoint))
    });
    if own {
        RelayKind::Own
    } else {
        RelayKind::Other
    }
}

/// A relay route's destination as the app sees it: a Mousse relay's
/// opaque key, else `relay://host:port`.
pub(crate) fn shown_destination(
    kind: RelayKind,
    relay: &RelayId,
    endpoint: &RelayEndpoint,
) -> String {
    match kind {
        RelayKind::Mousse => mousse_destination(relay),
        RelayKind::Own | RelayKind::Other => endpoint.destination(),
    }
}

/// The approved destinations a destination the app gave stands for: a
/// Mousse relay's key is every endpoint its fleet entry and this
/// computer's hosted registrations list; `relay://host:port` is itself.
/// `None` for neither.
pub(crate) fn destinations(shared: &Shared, text: &str) -> Option<Vec<String>> {
    if let Some(id) = text.strip_prefix(MOUSSE_RELAY_PREFIX) {
        let relay = RelayId(fixed::<32>(id)?);
        let all: Vec<String> = hosted::endpoints_of(shared, &relay)
            .iter()
            .map(RelayEndpoint::destination)
            .collect();
        return (!all.is_empty()).then_some(all);
    }
    RelayEndpoint::from_destination(text).map(|e| vec![e.destination()])
}

/// An approval's destination as the app sees it: the opaque key when the
/// fleet lists that endpoint for a relay.
pub(crate) fn shown_approval(shared: &Shared, destination: &str) -> String {
    RelayEndpoint::from_destination(destination)
        .and_then(|e| hosted::fleet_relay_at(shared, &e))
        .map(|relay| mousse_destination(&relay))
        .unwrap_or_else(|| destination.to_owned())
}

enum BulkState {
    Open(Option<Arc<Connection>>),
    Closed,
}

/// Per-connection bulk companion state. `slot` serializes dials for one
/// connection without blocking other connections; `state` is never held across
/// an `.await`, so teardown marks `Closed` immediately and a finishing dial
/// can never cache or watch a companion after the main connection closes.
struct BulkEntry {
    slot: tokio::sync::Mutex<()>,
    state: Mutex<BulkState>,
}

impl Default for BulkEntry {
    fn default() -> Self {
        Self {
            slot: tokio::sync::Mutex::new(()),
            state: Mutex::new(BulkState::Open(None)),
        }
    }
}

type BulkSlot = Arc<BulkEntry>;

pub struct State {
    seed: Result<Zeroizing<[u8; 32]>, String>,
    files: Files,
    /// File read-change-write steps run one at a time.
    io: Mutex<()>,
    allow: watch::Sender<AllowSet>,
    /// How many [`Leaving`] each grant has.
    leaving: Mutex<HashMap<u64, u32>>,
    runs: Mutex<HashMap<String, Vec<Run>>>,
    status: Mutex<HashMap<String, Status>>,
    invites: Mutex<Vec<OpenInvite>>,
    /// Inbound connections that came on a join circuit: the relay, the
    /// registration's salt and the circuit (for `PROMOTE`).
    join_circuits: Mutex<HashMap<ConnectionId, JoinCircuit>>,
    /// This host's current signed manifest.
    manifest: Mutex<Option<(Manifest, Envelope)>>,
    /// Inbound connections (by number) that got the current manifest.
    manifest_sent: Mutex<HashSet<u64>>,
    /// Bulk companions of relay connections, by the main one's number.
    /// Each connection has its own async lock so dialing one peer's bulk
    /// companion never blocks another's.
    bulk: Mutex<HashMap<u64, BulkSlot>>,
    /// Inbound sessions through each own relay (by relay id), by
    /// connection number, so removing the relay ends them.
    sessions: Mutex<HashMap<String, HashSet<u64>>>,
    /// The hosted relays' registrations (Phase 4).
    hosted: Mutex<hosted::Runtime>,
    /// The paired computers to call with the account's key first
    /// ([`caller_keys`]).
    account_first: Mutex<HashSet<IdentityPublicKey>>,
}

fn guard<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// The app's manual clock in debug builds that run on one (`test.clock`
/// moves it), so manifest expiry and overlaps can be tested.
static MANUAL: std::sync::OnceLock<Arc<mousse_net_io::ManualClock>> = std::sync::OnceLock::new();

fn now() -> u64 {
    use mousse_net_io::Clock;
    match MANUAL.get() {
        Some(clock) => clock.now().secs(),
        None => crate::peer::now_secs(),
    }
}

impl State {
    pub fn new(info: &AppInfo) -> Self {
        mousse_net_io::conn::set_stream_refusal_log(applog::line);
        let seed = info.relay_seed.clone();
        if let Err(e) = &seed {
            applog::line(format!("relays are off: the relay seed failed ({e})"));
        }
        if let Some(clock) = &info.manual_clock {
            let _ = MANUAL.set(clock.clone());
        }
        let (allow, _) = watch::channel(AllowSet::default());
        Self {
            seed,
            files: Files::in_dir(&info.state_dir),
            io: Mutex::new(()),
            allow,
            leaving: Mutex::new(HashMap::new()),
            runs: Mutex::new(HashMap::new()),
            status: Mutex::new(HashMap::new()),
            invites: Mutex::new(Vec::new()),
            join_circuits: Mutex::new(HashMap::new()),
            manifest: Mutex::new(None),
            manifest_sent: Mutex::new(HashSet::new()),
            bulk: Mutex::new(HashMap::new()),
            sessions: Mutex::new(HashMap::new()),
            hosted: Mutex::new(hosted::Runtime::default()),
            account_first: Mutex::new(HashSet::new()),
        }
    }

    fn seed(&self) -> Result<&[u8; 32], String> {
        self.seed.as_ref().map(|s| &**s).map_err(Clone::clone)
    }

    fn key(&self, info: &str, salt: &str) -> Result<Arc<RelayClientKey>, String> {
        let salt = unhex(salt).map_err(|e| e.to_string())?;
        derive_key(self.seed()?, info, &salt)
            .map(|k| Arc::new(RelayClientKey::new(k)))
            .map_err(|e| e.to_string())
    }
}

fn limits() -> &'static crate::limits::HelperLimits {
    crate::limits::helper()
}

/// The process's relay dialer: one pool of relay address health for every
/// caller dial, join and registration. The first caller's address policy
/// is the process's.
pub(crate) fn dialer(policy: &AddrPolicy) -> &'static RelayDialer {
    static DIALER: std::sync::OnceLock<RelayDialer> = std::sync::OnceLock::new();
    DIALER.get_or_init(|| RelayDialer::new(policy.clone()))
}

/// A whole relay race: the relay connection, then step 1 through it.
fn race_within() -> Duration {
    dial_within() * 2
}

fn dial_within() -> Duration {
    crate::limits::ms(limits().via_relay_dial_ms())
}

// ---------------------------------------------------------------------------
// Approvals

/// Where an approval came from, beside Phase 1b's `ticket` and `owner`: a
/// relay route in a host's manifest the owner approved (Phase 3 §B.11).
pub const APPROVAL_SOURCE_MANIFEST: &str = "manifest";

/// Every approval in `approvals.json` (Phase 1b §1.3), the relay ones
/// included.
fn approvals(shared: &Shared) -> Vec<Approval> {
    ApprovalStore::in_dir(&shared.info.state_dir)
        .load()
        .unwrap_or_default()
}

/// Whether `destination` is approved for `pin` by a peer-specific approval,
/// the owner's relay enrollment, or the automatic account relay policy.
pub(super) fn approved(shared: &Shared, pin: &IdentityPublicKey, destination: &str) -> bool {
    let Ok(list) = ApprovalStore::in_dir(&shared.info.state_dir).load() else {
        return false;
    };
    let account = super::paths::automatic(shared, pin);
    let pin = hex(pin.as_bytes());
    let me = hex(shared.info.identity.as_bytes());
    // A relay the owner removed for this host stays removed, whatever a
    // new manifest or ticket lists.
    let removed = |a: &mousse_net_io::store::Approval| {
        a.source == mousse_net_io::store::APPROVAL_SOURCE_REMOVED
    };
    if list
        .iter()
        .any(|a| a.destination == destination && a.identity == pin && removed(a))
    {
        return false;
    }
    // Automatic trust covers only endpoints independently listed by
    // this binding's Plus fleet, and never a removed destination.
    if account
        && RelayEndpoint::from_destination(destination)
            .is_some_and(|e| hosted::fleet_relay_at(shared, &e).is_some())
    {
        return true;
    }
    let exact = list.iter().any(|a| {
        a.destination == destination
            && !removed(a)
            && (a.identity == pin || (a.identity == me && a.source == "owner"))
    });
    if exact {
        return true;
    }
    // The control build approves every relay destination of a host once
    // one is approved.
    cfg!(mousse_control = "blanket-approval")
        && list
            .iter()
            .any(|a| a.identity == pin && a.destination.starts_with("relay://"))
}

/// Approve `destination` for `identity` (hex), unless it is already. Like
/// every approval change, under the peers lock.
fn add_approval(
    shared: &Shared,
    identity: &str,
    destination: &str,
    source: &str,
) -> Result<(), String> {
    let peers = PeerStore::in_dir(&shared.info.state_dir);
    let held = peers.lock().map_err(|e| e.to_string())?;
    ApprovalStore::in_dir(&shared.info.state_dir)
        .add(
            &held,
            &[Approval {
                identity: identity.into(),
                destination: destination.into(),
                source: source.into(),
                at: now(),
            }],
        )
        .map_err(|e| e.to_string())
}

/// `peer.relay.allow`: the owner adds this relay route, which lifts a
/// removal tombstone for it (as setting an address again does).
fn allow_again(shared: &Shared, identity: &str, destination: &str) -> Result<(), String> {
    let peers = PeerStore::in_dir(&shared.info.state_dir);
    let held = peers.lock().map_err(|e| e.to_string())?;
    ApprovalStore::in_dir(&shared.info.state_dir)
        .update(&held, |list| {
            list.retain(|a| {
                !(a.identity == identity
                    && a.destination == destination
                    && a.source == mousse_net_io::store::APPROVAL_SOURCE_REMOVED)
            });
            if !list
                .iter()
                .any(|a| a.identity == identity && a.destination == destination)
            {
                list.push(Approval {
                    identity: identity.into(),
                    destination: destination.into(),
                    source: APPROVAL_SOURCE_MANIFEST.into(),
                    at: now(),
                });
            }
        })
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// `peer.relay.disallow`: drop the approval of `destination` for
/// `identity`, and take it out of that host's link completion records, so
/// no replay of one approves it again until the owner does. Under the
/// peers lock. Whether there was an approval.
fn disallow(shared: &Shared, pin: &IdentityPublicKey, destination: &str) -> Result<bool, String> {
    let account = super::paths::automatic(shared, pin);
    let identity = hex(pin.as_bytes());
    let peers = PeerStore::in_dir(&shared.info.state_dir);
    let held = peers.lock().map_err(|e| e.to_string())?;
    CompletionStore::in_dir(&shared.info.state_dir)
        .drop_destination(&held, &identity, destination)
        .map_err(|e| e.to_string())?;
    ApprovalStore::in_dir(&shared.info.state_dir)
        .update(&held, |list| {
            // Fleet approval is implicit, so deleting a stored approval
            // alone would let the next dial put the route back.
            let same = |a: &Approval| a.identity == identity && a.destination == destination;
            if list
                .iter()
                .any(|a| same(a) && a.source == mousse_net_io::store::APPROVAL_SOURCE_REMOVED)
            {
                return;
            }
            list.retain(|a| !same(a));
            if account {
                list.push(Approval {
                    identity,
                    destination: destination.into(),
                    source: mousse_net_io::store::APPROVAL_SOURCE_REMOVED.into(),
                    at: now(),
                });
            }
        })
        .map_err(|e| e.to_string())
}

/// Drop the approval of `destination` for `identity`; whether there was one.
fn remove_approval(shared: &Shared, identity: &str, destination: &str) -> Result<bool, String> {
    let peers = PeerStore::in_dir(&shared.info.state_dir);
    let held = peers.lock().map_err(|e| e.to_string())?;
    ApprovalStore::in_dir(&shared.info.state_dir)
        .update(&held, |list| {
            list.retain(|a| !(a.identity == identity && a.destination == destination))
        })
        .map_err(|e| e.to_string())
}

/// `peer.forget` and a removal delete that peer's entries (Phase 1b §1.3);
/// a forget also drops what this device keeps about the host's relays.
pub fn forget_peer(shared: &Shared, pin: &IdentityPublicKey) {
    let key = hex(pin.as_bytes());
    if let Ok(held) = PeerStore::in_dir(&shared.info.state_dir).lock() {
        let _ = ApprovalStore::in_dir(&shared.info.state_dir).remove_identity(&held, &key);
    }
    let _io = guard(&shared.relay.io);
    if let Ok(mut file) = shared.relay.files.peers() {
        file.peers.retain(|p| p.identity != key);
        let _ = shared.relay.files.save_peers(file);
    }
}

// ---------------------------------------------------------------------------
// Own relays: registration

fn status_json(shared: &Shared, relay: &OwnRelay) -> Value {
    let st = guard(&shared.relay.status)
        .get(&relay.relay)
        .cloned()
        .unwrap_or(Status {
            state: "connecting",
            ..Status::default()
        });
    let destination = RelayEndpoint::parse(&relay.endpoint).map(|e| e.destination());
    // Granted callers and the account phones waiting for Allow, counted
    // apart; both count toward `callers_max`.
    let listed = shared.relay.allow.borrow().callers.len();
    let granted = listed_callers(shared).0.len().min(listed);
    json!({
        "id": relay.relay,
        "relay_key": relay.relay_key,
        "relay_kind": RelayKind::Own.as_str(),
        "endpoint": relay.endpoint,
        "destination": destination,
        "state": st.state,
        "reason": st.reason,
        "retry_ms": st.retry_ms,
        "callers": granted,
        "callers_waiting": listed - granted,
        "callers_max": ALLOW_CALLERS_MAX,
        "added_at": relay.added_at,
        "rotated_at": relay.rotated_at,
        "rotating_until": relay.old.iter().map(|o| o.until).max(),
        "new_key_pending": relay.pending.as_ref().is_some_and(|p| !p.cancelled),
        "cancelling": relay.pending.as_ref().is_some_and(|p| p.cancelled),
        "chain_full": relay.chain_full,
        "chain_full_until": relay.chain_full_until(now()),
    })
}

fn set_status(shared: &Shared, relay: &str, status: Status) {
    guard(&shared.relay.status).insert(relay.to_owned(), status);
    let Ok(file) = shared.relay.files.relays() else {
        return;
    };
    if let Some(r) = file.relays.iter().find(|r| r.relay == relay) {
        shared.event(json!({"ev": "relay.state", "relay": status_json(shared, r)}));
    }
}

/// Start every own relay's registrations, then keep the allow-set and the
/// manifest current. Runs for the life of the channel.
pub async fn run(shared: Arc<Shared>) {
    prune_keys(&shared);
    if shared.relay.seed().is_err() {
        return;
    }
    let relays = shared.relay.files.relays().unwrap_or_default();
    refresh_allow(&shared);
    for relay in relays.relays {
        let t = now();
        start_registration(&shared, &relay, relay.salt.clone(), None);
        for old in relay.old.iter().filter(|o| o.until > t) {
            start_registration(&shared, &relay, old.salt.clone(), None);
        }
        // A rotation the relay had not taken before a restart goes on.
        if relay.pending.is_some() {
            tokio::spawn(finish_rotation(shared.clone(), relay.relay.clone()));
        }
    }
    rebuild_manifest(&shared);
    let mut removals = shared.removal.removed();
    let mut tick = tokio::time::interval(crate::limits::ms(limits().via_relay_check_ms()));
    loop {
        tokio::select! {
            changed = removals.changed() => {
                if changed.is_err() {
                    return;
                }
                on_removal(&shared).await;
            }
            _ = tick.tick() => {
                refresh_allow(&shared);
                end_overlaps(&shared);
                renew_manifest(&shared);
            }
        }
    }
}

/// After a journaled removal: the allow-set without the removed grant goes
/// to every relay, which closes exactly that caller's circuits.
async fn on_removal(shared: &Arc<Shared>) {
    if cfg!(mousse_control = "close-all-on-removal") {
        // The control build drops every caller, then lists the rest again:
        // everyone's circuits close.
        shared.relay.allow.send_replace(AllowSet::default());
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    prune_keys(shared);
    refresh_allow(shared);
    // The removed pairing's slot and deposit token go now (Phase 4 E-L3).
    shared.engine.mail_kick();
}

fn start_registration(
    shared: &Arc<Shared>,
    relay: &OwnRelay,
    salt: String,
    first: Option<Registered>,
) {
    let Ok(key) = shared.relay.key(REGISTRATION_KEY_INFO, &salt) else {
        return;
    };
    let (commands, commands_rx) = mpsc::unbounded_channel();
    let task = tokio::spawn(registration(
        shared.clone(),
        relay.clone(),
        salt.clone(),
        key,
        first,
        commands_rx,
    ));
    guard(&shared.relay.runs)
        .entry(relay.relay.clone())
        .or_default()
        .push(Run {
            salt,
            commands,
            task: task.abort_handle(),
        });
}

fn stop_registrations(shared: &Shared, relay: &str, salt: Option<&str>) {
    let mut runs = guard(&shared.relay.runs);
    if let Some(list) = runs.get_mut(relay) {
        list.retain(|r| {
            let stop = salt.is_none_or(|s| s == r.salt);
            if stop {
                r.task.abort();
            }
            !stop
        });
        if list.is_empty() {
            runs.remove(relay);
        }
    }
}

/// One registration (one key on one own relay), kept up until aborted.
async fn registration(
    shared: Arc<Shared>,
    relay: OwnRelay,
    salt: String,
    key: Arc<RelayClientKey>,
    mut first: Option<Registered>,
    mut commands: mpsc::UnboundedReceiver<TargetCommand>,
) {
    let Some(endpoint) = RelayEndpoint::parse(&relay.endpoint) else {
        return;
    };
    let Some(id) = fixed::<32>(&relay.relay).map(RelayId) else {
        return;
    };
    // Only the current key's registration reports the relay's state.
    let current = || {
        shared
            .relay
            .files
            .relays()
            .ok()
            .and_then(|f| f.relays.into_iter().find(|r| r.relay == relay.relay))
            .is_some_and(|r| r.salt == salt)
    };
    let h = limits();
    let first_wait = crate::limits::ms(h.via_relay_retry_first_ms());
    let longest = crate::limits::ms(h.via_relay_retry_max_ms());
    let mut wait = first_wait;
    loop {
        let link = match first.take() {
            Some(link) => Ok(link),
            None => {
                if current() {
                    set_status(
                        &shared,
                        &relay.relay,
                        Status {
                            state: "connecting",
                            ..Status::default()
                        },
                    );
                }
                register(&shared, &endpoint, id, key.clone()).await
            }
        };
        let error = match link {
            Ok(Registered {
                link,
                target,
                established,
            }) => {
                wait = first_wait;
                if current() {
                    set_status(
                        &shared,
                        &relay.relay,
                        Status {
                            state: "registered",
                            ..Status::default()
                        },
                    );
                }
                note_relay_key(&shared, &relay.relay, link.relay_key());
                let end = hold(&shared, &relay.relay, &salt, link, &mut commands).await;
                dialer(shared.caller.addr_policy()).ended(&target, established, ended_by(&end));
                end
            }
            Err(e) => e,
        };
        let refused = matches!(error, RelayError::Refused(_))
            || matches!(error, RelayError::Closed(Some(4000)));
        applog::line(format!(
            "relay {} registration ended: {error}",
            relay.endpoint
        ));
        if current() {
            set_status(
                &shared,
                &relay.relay,
                Status {
                    state: if refused { "refused" } else { "retrying" },
                    reason: Some(error.word().into()),
                    retry_ms: Some(wait.as_millis() as u64),
                },
            );
        }
        tokio::time::sleep(wait).await;
        wait = (wait * 2).min(longest);
    }
}

/// A registration a race won: the link, the address and when it was up.
pub(crate) struct Registered {
    pub link: TargetLink,
    pub target: RelayTarget,
    pub established: tokio::time::Instant,
}

/// Register `key` with `proof` on relay `id` at `endpoints`, racing their
/// addresses through the process's dialer. Every path that registers goes
/// through here, so each leg asks for an observe token when direct QUIC is
/// on (the host's public address comes from it, §4.2).
pub(crate) async fn register_on(
    shared: &Shared,
    id: RelayId,
    endpoints: &[RelayEndpoint],
    scope: RelayScope,
    key: Arc<RelayClientKey>,
    proof: Proof,
) -> Result<Registered, RelayError> {
    let won = dialer(shared.caller.addr_policy())
        .register(id, endpoints, scope, key, proof, dial_within())
        .await
        .map_err(race_error)?;
    Ok(Registered {
        link: won.conn.with_observe(shared.quic.puncher().is_some()),
        target: won.target,
        established: won.established,
    })
}

/// The error a relay race that found no winner reports.
pub(crate) fn race_error<I>(e: RaceError<I, RelayError>) -> RelayError {
    match e {
        RaceError::NoTargets => RelayError::Unreachable,
        RaceError::Stopped { error, .. } => error,
        // The most telling address's failure, not the last to end.
        RaceError::Failed { errors, timed_out } => {
            RelayError::most_telling(errors.into_iter().map(|(_, e)| e)).unwrap_or(if timed_out {
                RelayError::Timeout
            } else {
                RelayError::Unreachable
            })
        }
    }
}

/// How a relay link that ended with `e` counts for its address's health.
pub(crate) fn ended_by(e: &RelayError) -> Ended {
    match e {
        RelayError::Closed(_) => Ended::Dropped,
        RelayError::Unreachable | RelayError::Refused(_) => Ended::Closed,
        _ => Ended::Failed,
    }
}

/// An own relay: the owner pasted this endpoint, so any class it resolves
/// to is theirs.
async fn register(
    shared: &Shared,
    endpoint: &RelayEndpoint,
    id: RelayId,
    key: Arc<RelayClientKey>,
) -> Result<Registered, RelayError> {
    register_on(
        shared,
        id,
        std::slice::from_ref(endpoint),
        RelayScope::Own,
        key,
        Proof::Register,
    )
    .await
}

/// Keep one live registration until it ends.
async fn hold(
    shared: &Arc<Shared>,
    relay: &str,
    salt: &str,
    link: TargetLink,
    commands: &mut mpsc::UnboundedReceiver<TargetCommand>,
) -> RelayError {
    let h = limits();
    let (events_tx, mut events) = mpsc::unbounded_channel();
    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
    let run = link.run(
        shared.relay.allow.subscribe(),
        cmd_rx,
        events_tx,
        crate::limits::ms(h.via_relay_keepalive_ms()),
        crate::limits::ms(h.via_relay_idle_ms()),
        h.via_relay_accept_legs() as usize,
    );
    tokio::pin!(run);
    loop {
        tokio::select! {
            end = &mut run => return end,
            Some(cmd) = commands.recv() => {
                let _ = cmd_tx.send(cmd);
            }
            Some(event) = events.recv() => match event {
                TargetEvent::Incoming { circuit, class, caller, pipe } => {
                    tokio::spawn(accept_incoming_with_source(
                        shared.clone(),
                        (relay.to_owned(), RelayKind::Own),
                        salt.to_owned(),
                        circuit,
                        caller.is_none(),
                        class,
                        pipe,
                    ));
                }
                TargetEvent::AcceptFailed { error, .. } => {
                    applog::line(format!("relay accept leg failed: {error}"));
                }
                TargetEvent::AllowSetOk { .. } => {}
                TargetEvent::ChainFull => chain_full(shared, relay),
                // Own relays are self-hosted: no leases.
                TargetEvent::LeaseStatus(_) | TargetEvent::Released(_) => {}
            },
        }
    }
}

/// The relay refused a `SUCCESSOR` as `chain_full`. That is final for
/// the rotation: the new key is dropped (the relay took no `SUCCESSOR`,
/// so it never knew it), the current key stays, and the owner sees why.
/// The registration itself goes on.
fn chain_full(shared: &Arc<Shared>, relay: &str) {
    if cfg!(mousse_control = "chain-full-ignored") {
        return;
    }
    let updated = {
        let _io = guard(&shared.relay.io);
        let Ok(mut file) = shared.relay.files.relays() else {
            return;
        };
        let Some(r) = file.relays.iter_mut().find(|r| r.relay == relay) else {
            return;
        };
        r.pending = None;
        r.chain_now_full(now());
        let r = r.clone();
        if shared.relay.files.save_relays(file).is_err() {
            return;
        }
        r
    };
    applog::line(format!(
        "relay {} holds as many keys as it allows; the new key was dropped",
        updated.endpoint
    ));
    shared.event(json!({"ev": "relay.state", "relay": status_json(shared, &updated)}));
}

fn note_relay_key(shared: &Arc<Shared>, relay: &str, key: Option<PublicKey>) {
    let Some(key) = key else {
        return;
    };
    let changed = {
        let _io = guard(&shared.relay.io);
        let Ok(mut file) = shared.relay.files.relays() else {
            return;
        };
        let Some(r) = file.relays.iter_mut().find(|r| r.relay == relay) else {
            return;
        };
        let text = hex(key.as_bytes());
        if r.relay_key.as_deref() == Some(text.as_str()) {
            false
        } else {
            r.relay_key = Some(text);
            let _ = shared.relay.files.save_relays(file);
            true
        }
    };
    if changed {
        rebuild_manifest(shared);
    }
}

/// A spliced circuit from a managed registration.
async fn accept_incoming(
    shared: Arc<Shared>,
    relay: String,
    salt: String,
    circuit: [u8; 16],
    join: bool,
    class: Class,
    pipe: Box<WsPipe>,
) {
    accept_incoming_with_source(
        shared,
        (relay, RelayKind::Mousse),
        salt,
        circuit,
        join,
        class,
        pipe,
    )
    .await;
}

/// A spliced circuit from a registration pinned to this relay identity.
async fn accept_incoming_with_source(
    shared: Arc<Shared>,
    (relay, kind): (String, RelayKind),
    salt: String,
    circuit: [u8; 16],
    join: bool,
    class: Class,
    mut pipe: Box<WsPipe>,
) {
    let token = pipe.take_observe_token();
    let conn = match shared.host.accept_relay(pipe).await {
        Ok(conn) => conn,
        Err(e) => {
            applog::line(format!("refused a relay circuit: {e}"));
            shared.inbound_refused(&e, None);
            return;
        }
    };
    if join {
        guard(&shared.relay.join_circuits).insert(conn.id(), (relay.clone(), salt, circuit));
        let mut status = conn.settled(true).await;
        // Decided once, at admission: a grant that came back to finish a
        // consumed invitation stays admitted even if its recovery entry
        // goes meanwhile (its caller key landing, from this or an older
        // connection), and its proof may still start a re-pair.
        let recovering = recovery_allows(&shared, &conn);
        if matches!(status, ConnStatus::Live) && !recovering && repair_possible(&shared) {
            // A device the host still grants, but that dropped its own
            // side of the pairing, comes back with a new invitation: its
            // proof on this live connection starts a pairing that
            // replaces the old grant (wire.md §8 step 3, §10.6 rule 8).
            // Give it the join-proof wait to start one; the old grant
            // gets no session here meanwhile.
            let wait = crate::limits::ms(crate::limits::get().net.core().join_proof_wait_ms());
            if let Ok(next) = tokio::time::timeout(wait, conn.next_status(&ConnStatus::Live)).await
            {
                status = match next {
                    ConnStatus::JoinOnly => conn.settled(true).await,
                    other => other,
                };
            }
        }
        if matches!(status, ConnStatus::Live) && !recovering && !recovery_allows(&shared, &conn) {
            // A join circuit admits a pairing (a re-pair included, above),
            // or the grant a consumed invitation made coming back to
            // finish (§B.7); nobody else.
            applog::line(format!(
                "closed a join circuit from {}: not the grant of a recovery entry, and no re-pair",
                short_id(conn.peer())
            ));
            conn.close(ErrorCode::InvitationInvalid);
            guard(&shared.relay.join_circuits).remove(&conn.id());
            return;
        }
    }
    if let (Some(puncher), Some(token)) = (shared.quic.puncher(), token) {
        if !join {
            puncher.set_token(mousse_net_io::punch::Leg::Host, conn.id(), token);
            applog::line(format!(
                "relay leg from {} came with an observe token",
                short_id(conn.peer())
            ));
        }
    }
    let destination = match kind {
        RelayKind::Mousse => fixed::<32>(&relay).map(|id| mousse_destination(&RelayId(id))),
        RelayKind::Own | RelayKind::Other => destination_of(&shared, &relay),
    };
    let id = conn.id();
    let app = super::App {
        shared: shared.clone(),
    };
    let class = if class == Class::Bulk {
        "relay_bulk"
    } else {
        "relay"
    };
    let no = app
        .inbound_on(
            conn,
            json!({
                "kind": "relay",
                "class": class,
                "destination": destination,
                "relay": relay,
                "relay_kind": kind.as_str(),
            }),
        )
        .await;
    guard(&shared.relay.join_circuits).remove(&id);
    if let Some(no) = no {
        guard(&shared.relay.sessions)
            .entry(relay.clone())
            .or_default()
            .insert(no);
        // Removed meanwhile: the session goes with the relay.
        if destination_of(&shared, &relay).is_none() {
            close_sessions(&shared, &relay);
        }
    }
}

/// End every inbound session through the own relay `relay`.
fn close_sessions(shared: &Shared, relay: &str) {
    let numbers = guard(&shared.relay.sessions)
        .remove(relay)
        .unwrap_or_default();
    let conns: Vec<Arc<Connection>> = {
        let core = super::lock(&shared.core);
        numbers
            .iter()
            .filter_map(|no| core.conns.get(no).map(|e| e.conn.clone()))
            .collect()
    };
    for conn in conns {
        conn.close(ErrorCode::Cancelled);
    }
}

/// Close the outbound paths to `pin` through `destination`; their bulk
/// companions go with them.
pub(super) fn close_relay_paths(shared: &Shared, pin: &IdentityPublicKey, destination: &str) {
    let conns: Vec<Arc<Connection>> = super::lock(&shared.core)
        .conns
        .values()
        .filter(|e| {
            !e.inbound
                && e.identity == *pin
                && e.via
                    .as_ref()
                    .is_some_and(|r| r.endpoint.destination() == destination)
        })
        .map(|e| e.conn.clone())
        .collect();
    for conn in conns {
        conn.close(ErrorCode::Cancelled);
    }
}

fn destination_of(shared: &Shared, relay: &str) -> Option<String> {
    let own = shared
        .relay
        .files
        .relays()
        .ok()
        .and_then(|f| f.relays.into_iter().find(|r| r.relay == relay))
        .and_then(|r| RelayEndpoint::parse(&r.endpoint))
        .map(|e| e.destination());
    own.or_else(|| hosted::destination_of(shared, relay))
}

/// Whether a join circuit may still carry a re-pair: an open relay
/// invitation is listed. With none, a live connection there can only be a
/// grant riding a recovery circuit, and [`recovery_allows`] decides at once.
fn repair_possible(shared: &Shared) -> bool {
    if cfg!(mousse_control = "no-repair-on-join-circuit") {
        return false;
    }
    let t = now();
    guard(&shared.relay.invites)
        .iter()
        .any(|i| i.expires_at > t)
}

/// Whether a live connection on a join circuit belongs there: its grant's
/// enrollment receipt is a relay invitation, either the one this circuit
/// just enrolled or a consumed one still listed for recovery.
fn recovery_allows(shared: &Shared, conn: &Connection) -> bool {
    if cfg!(mousse_control = "recovery-makes-grant") {
        // The control build lets any identity ride a recovery circuit.
        return true;
    }
    let Some(grant) = shared.host.grant_of(conn.id()) else {
        return false;
    };
    let Some(receipt) = grant.enrolled_by else {
        return false;
    };
    if guard(&shared.relay.invites)
        .iter()
        .any(|i| i.invitation == receipt)
    {
        return true;
    }
    let t = now();
    let receipt = hex(&receipt.0);
    shared.relay.files.grants().is_ok_and(|f| {
        f.recovery
            .iter()
            .any(|r| r.grant == grant.id.0 && r.invitation == receipt && r.expires_at > t)
    })
}

// ---------------------------------------------------------------------------
// Allow-set

/// Caller keys of live grants, oldest grant first, capped at 256; then the
/// fingerprints past the cap (for the "limit 256" note).
fn listed_callers(shared: &Shared) -> (Vec<(u64, [u8; 32])>, Vec<u64>) {
    let keys = shared.relay.files.grants().unwrap_or_default().keys;
    listed_callers_in(shared, &keys)
}

/// [`listed_callers`] with the caller keys given.
fn listed_callers_in(shared: &Shared, keys: &[GrantKey]) -> (Vec<(u64, [u8; 32])>, Vec<u64>) {
    let mut grants = shared.host.grants();
    grants.sort_by_key(|g| g.id.0);
    let leaving = guard(&shared.relay.leaving).clone();
    let mut listed = Vec::new();
    let mut over = Vec::new();
    for g in grants {
        // Must-fail control (tests only): a grant without the relay way is
        // listed too.
        if !g.ways.contains(Way::Relay)
            && !leaving.contains_key(&g.id.0)
            && !cfg!(mousse_control = "relay-allow-ignores-ways")
        {
            continue;
        }
        let fp = if g.source == GrantSource::Local {
            let identity = hex(g.identity.as_bytes());
            let Some(k) = keys
                .iter()
                .find(|k| k.grant == g.id.0 && k.identity == identity)
            else {
                continue;
            };
            fixed::<32>(&k.caller)
        } else {
            // A client app on the Plus account: both sides derive its
            // caller key (docs/account-trust-design.md §7.1).
            shared
                .engine
                .account()
                .and_then(|a| a.caller_fingerprint(&g.identity))
        };
        let Some(fp) = fp else {
            continue;
        };
        if listed.len() < ALLOW_CALLERS_MAX {
            listed.push((g.id.0, fp));
        } else {
            over.push(g.id.0);
        }
    }
    (listed, over)
}

/// The grant's relay entry, as `grants.list` shows it: `listed`, `limit`
/// (past the 256th), `way_off` (its ways leave out `relay`) or `no_key`
/// (no caller key enrolled yet).
pub fn grant_status(shared: &Shared, grant: u64) -> &'static str {
    let (listed, over) = listed_callers(shared);
    let relay_off = || {
        shared
            .host
            .grants()
            .iter()
            .find(|g| g.id.0 == grant)
            .is_some_and(|g| !g.ways.contains(Way::Relay))
    };
    // First: a caller that is leaving is still listed for a moment.
    if relay_off() {
        "way_off"
    } else if listed.iter().any(|(g, _)| *g == grant) {
        "listed"
    } else if over.contains(&grant) {
        "limit"
    } else {
        "no_key"
    }
}

/// The caller key fingerprints of the account phones waiting for Allow
/// here (docs/account-trust-design.md §7.2, §15), so a waiting phone
/// reaches this computer's gate through the relay and hears
/// `AWAITING_APPROVAL` there. An allowed phone is listed by its grant, and
/// a blocked one or one that left the list is no longer waiting.
fn pending_callers(shared: &Shared) -> Vec<[u8; 32]> {
    if cfg!(mousse_control = "account-pending-unlisted") {
        // Must-fail control (tests only): waiting phones get no relay
        // entry, so away from home they never hear AWAITING_APPROVAL.
        return Vec::new();
    }
    let Some(account) = shared.engine.account() else {
        return Vec::new();
    };
    shared
        .host
        .account_pending()
        .iter()
        .filter_map(|p| account.caller_fingerprint(&p.identity))
        .collect()
}

/// The callers the allow-set lists: every granted caller first, then the
/// waiting account phones in what room the cap leaves, so a granted caller
/// never loses its place to a waiting one.
fn allow_callers(granted: Vec<[u8; 32]>, pending: Vec<[u8; 32]>) -> Vec<[u8; 32]> {
    let mut callers = granted;
    callers.truncate(ALLOW_CALLERS_MAX);
    for fp in pending {
        if callers.len() >= ALLOW_CALLERS_MAX {
            break;
        }
        if !callers.contains(&fp) {
            callers.push(fp);
        }
    }
    callers
}

fn compute_allow(shared: &Shared) -> AllowSet {
    let (listed, _) = listed_callers(shared);
    let t = now();
    let mut invitations: Vec<InvitationEntry> = guard(&shared.relay.invites)
        .iter()
        .filter(|i| i.expires_at > t)
        .map(|i| InvitationEntry {
            tag_hash: i.tag_hash,
            expires_at: i.expires_at,
        })
        .collect();
    let recovery = shared.relay.files.grants().unwrap_or_default().recovery;
    invitations.extend(recovery_entries(shared, &recovery, &listed, t));
    invitations.truncate(ALLOW_INVITATIONS_MAX);
    AllowSet {
        callers: allow_callers(
            listed.into_iter().map(|(_, fp)| fp).collect(),
            pending_callers(shared),
        ),
        invitations,
    }
}

/// The recovery entries the allow-set lists at `t`: unexpired, of a live
/// grant that has no caller key listed yet (§B.7).
fn recovery_entries(
    shared: &Shared,
    recovery: &[Recovery],
    listed: &[(u64, [u8; 32])],
    t: u64,
) -> Vec<InvitationEntry> {
    if cfg!(mousse_control = "no-pairing-recovery") {
        return Vec::new();
    }
    let grants: HashSet<u64> = shared.host.grants().iter().map(|g| g.id.0).collect();
    let keyed: HashSet<u64> = listed.iter().map(|(g, _)| *g).collect();
    recovery
        .iter()
        .filter(|r| r.expires_at > t && grants.contains(&r.grant) && !keyed.contains(&r.grant))
        .filter_map(|r| {
            Some(InvitationEntry {
                tag_hash: fixed::<32>(&r.tag_hash)?,
                expires_at: r.expires_at,
            })
        })
        .collect()
}

/// Push the allow-set to every own relay if it changed.
pub fn refresh_allow(shared: &Shared) {
    let set = compute_allow(shared);
    shared.relay.allow.send_if_modified(|current| {
        if *current == set {
            false
        } else {
            *current = set;
            true
        }
    });
}

/// While it lives, a grant that loses the relay way keeps its caller
/// listed, so its closed connections can still say `ROUTE_NOT_ALLOWED`
/// through the relay. The host refuses everything else of it meanwhile. A
/// removed grant is not listed either way.
pub struct Leaving {
    shared: Arc<Shared>,
    grant: u64,
    over: Pin<Box<dyn Future<Output = ()> + Send>>,
}

impl Leaving {
    /// Made before the edit, so no check between the two drops the caller.
    /// `None` for a grant that does not allow the relay now.
    pub fn new(shared: &Arc<Shared>, grant: u64) -> Option<Self> {
        let grants = shared.host.grants();
        let now = grants.iter().find(|g| g.id.0 == grant)?;
        if !now.ways.contains(Way::Relay) {
            return None;
        }
        *guard(&shared.relay.leaving).entry(grant).or_default() += 1;
        Some(Self {
            shared: shared.clone(),
            grant,
            over: Box::pin(shared.host.connections_over(GrantId(grant), Way::Relay)),
        })
    }

    /// The grant allows `ways` now. Without the relay, its caller leaves the
    /// list once its connections there are over: at once with none, and
    /// after [`LEAVING_MAX`] at the latest, whether the device answers or not.
    pub fn finish(mut self, ways: WaySet) {
        if ways.contains(Way::Relay) {
            return;
        }
        tokio::spawn(async move {
            let _ = tokio::time::timeout(LEAVING_MAX, &mut self.over).await;
        });
    }
}

impl Drop for Leaving {
    fn drop(&mut self) {
        {
            let mut leaving = guard(&self.shared.relay.leaving);
            if let Some(holds) = leaving.get_mut(&self.grant) {
                *holds -= 1;
                if *holds == 0 {
                    leaving.remove(&self.grant);
                }
            }
        }
        refresh_allow(&self.shared);
    }
}

/// Drop caller keys and recovery entries of grants that are gone: after
/// each removal, and at start, for a removal that a crash stopped before
/// this ran. The grants are read under the lock a new key is saved under,
/// so a key that arrives meanwhile stays.
fn prune_keys(shared: &Shared) {
    let _io = guard(&shared.relay.io);
    let live: HashSet<(u64, String)> = shared
        .host
        .grants()
        .iter()
        .map(|g| (g.id.0, hex(g.identity.as_bytes())))
        .collect();
    let ids: HashSet<u64> = live.iter().map(|(g, _)| *g).collect();
    let Ok(mut file) = shared.relay.files.grants() else {
        return;
    };
    let before = (file.keys.len(), file.recovery.len());
    file.keys
        .retain(|k| live.contains(&(k.grant, k.identity.clone())));
    let t = now();
    file.recovery
        .retain(|r| ids.contains(&r.grant) && r.expires_at > t);
    if before != (file.keys.len(), file.recovery.len()) {
        if let Err(e) = shared.relay.files.save_grants(file) {
            applog::line(format!("dropping relay keys of removed grants failed: {e}"));
        }
    }
}

// ---------------------------------------------------------------------------
// Invitations

/// This computer's own relays as a way to offer (`docs/pairing-flow-design.md`
/// §2 and §3).
pub struct OwnRelayHints {
    /// Relays set (`relay.enroll`), registered or not.
    pub configured: usize,
    /// The hints of the registered ones, in `relays.json` order.
    pub hints: Vec<String>,
}

/// The `relay://` hints of this computer's registered relays, for
/// tickets, with how many relays are set, or why `relays.json` could not
/// be read.
pub fn own_relay_hints(shared: &Shared) -> Result<OwnRelayHints, String> {
    let file = shared.relay.files.relays()?;
    let st = guard(&shared.relay.status);
    let hints = file
        .relays
        .iter()
        .filter(|r| st.get(&r.relay).is_some_and(|s| s.state == "registered"))
        .filter_map(|r| {
            let endpoint = RelayEndpoint::parse(&r.endpoint)?;
            let relay = RelayId(fixed::<32>(&r.relay)?);
            let key = shared.relay.key(REGISTRATION_KEY_INFO, &r.salt).ok()?;
            Some(
                RelayRoute {
                    endpoint,
                    relay,
                    handle: key.handle(&relay),
                }
                .to_hint(),
            )
        })
        .collect();
    Ok(OwnRelayHints {
        configured: file.relays.len(),
        hints,
    })
}

/// Why a relay invitation was not made ([`invite_with_slot`]).
pub enum SlotRefused {
    /// Every allow-set invitation slot is held by an open invitation or a
    /// recovery entry.
    Full,
    /// The relay state could not be read.
    Store(String),
    /// Making the invitation failed.
    Create(NetError),
}

/// Allow-set invitation slots in use: open invitations that carry a relay
/// hint, and recovery entries (§B.7), as [`compute_allow`] lists them
/// before its cap.
fn slots_in_use(shared: &Shared, open: &[OpenInvite]) -> Result<usize, String> {
    let file = shared.relay.files.grants()?;
    let (listed, _) = listed_callers_in(shared, &file.keys);
    let t = now();
    let invitations = open.iter().filter(|i| i.expires_at > t).count();
    Ok(invitations + recovery_entries(shared, &file.recovery, &listed, t).len())
}

/// Whether an allow-set slot is free for a new relay invitation now.
pub fn slot_free(shared: &Shared) -> Result<bool, String> {
    let open = guard(&shared.relay.invites);
    Ok(slots_in_use(shared, &open)? < ALLOW_INVITATIONS_MAX)
}

/// Make a relay invitation with `create` in a free allow-set slot. The
/// check, the invitation and its listing happen under one lock, so two
/// requests for the last slot cannot both get it, and a new invitation
/// never displaces an open one or a recovery entry. Nothing is listed when
/// `create` fails.
pub fn invite_with_slot(
    shared: &Shared,
    create: impl FnOnce() -> Result<mousse_net_core::pairing::CreatedInvitation, NetError>,
) -> Result<mousse_net_core::pairing::CreatedInvitation, SlotRefused> {
    let mut open = guard(&shared.relay.invites);
    let used = slots_in_use(shared, &open).map_err(SlotRefused::Store)?;
    // Must-fail control: the new invitation takes a slot in use.
    if used >= ALLOW_INVITATIONS_MAX && !cfg!(mousse_control = "relay-reservation-overbooks") {
        return Err(SlotRefused::Full);
    }
    let created = create().map_err(SlotRefused::Create)?;
    if let Some(entry) = open_invite(&created.ticket) {
        open.push(entry);
    }
    drop(open);
    refresh_allow(shared);
    Ok(created)
}

/// The allow-set entry of a new invitation, if its ticket carries a relay
/// hint.
fn open_invite(ticket: &Ticket) -> Option<OpenInvite> {
    if !ticket
        .routes
        .iter()
        .any(|r| RelayRoute::parse_hint(r).is_some())
    {
        return None;
    }
    let tag = invitation_tag(&ticket.invitation, &ticket.secret);
    Some(OpenInvite {
        invitation: ticket.invitation,
        tag_hash: tag_hash(&tag),
        expires_at: ticket.expires_at.secs(),
    })
}

/// Pairing ended an invitation: an enrolled one keeps its tag listed as a
/// recovery entry until the new grant's caller key arrives (§B.7).
pub fn on_enrolled(shared: &Shared, invitation: &InvitationId, grant: u64) {
    let open = guard(&shared.relay.invites)
        .iter()
        .find(|i| i.invitation == *invitation)
        .cloned();
    if let Some(open) = &open {
        if !cfg!(mousse_control = "no-pairing-recovery") {
            let _io = guard(&shared.relay.io);
            if let Ok(mut file) = shared.relay.files.grants() {
                file.recovery.retain(|r| r.grant != grant);
                file.recovery.push(Recovery {
                    invitation: hex(&invitation.0),
                    tag_hash: hex(&open.tag_hash),
                    grant,
                    expires_at: now() + limits().via_relay_rejoin_secs(),
                });
                let _ = shared.relay.files.save_grants(file);
            }
        }
    }
    // Only now: a circuit checked meanwhile finds the invitation in one
    // list or the other.
    guard(&shared.relay.invites).retain(|i| i.invitation != *invitation);
    refresh_allow(shared);
}

/// An invitation ended without pairing: its tag goes.
pub fn on_invitation_ended(shared: &Shared, invitation: &InvitationId) {
    guard(&shared.relay.invites).retain(|i| i.invitation != *invitation);
    refresh_allow(shared);
}

// ---------------------------------------------------------------------------
// Sealed secrets in `relay-peers.json`

/// HKDF info of the keys that seal what a caller keeps of a host's.
const SEAL_INFO: &str = "mousse-relay-seal-v1";
/// What is sealed: the host's pair secret.
const SEALED_PAIR_SECRET: &str = "pair-secret";
/// What is sealed: the ticket's invitation tag.
const SEALED_JOIN_TAG: &str = "join-tag";

/// The key sealing `what` of the host `pin`: from the relay seed, which is
/// kept where the identity key is, so no relay secret is in a plain file.
fn seal_key(
    shared: &Shared,
    pin: &IdentityPublicKey,
    what: &str,
) -> Result<Zeroizing<[u8; 32]>, String> {
    let mut salt = pin.as_bytes().to_vec();
    salt.extend_from_slice(what.as_bytes());
    Ok(derive_secret(shared.relay.seed()?, SEAL_INFO, &salt))
}

/// `secret` sealed (XChaCha20-Poly1305, a fresh nonce), as hex.
fn seal_secret(
    shared: &Shared,
    pin: &IdentityPublicKey,
    what: &str,
    secret: &[u8; 32],
) -> Result<String, String> {
    let key = seal_key(shared, pin, what)?;
    let nonce = random_bytes::<{ pairmail::NONCE_LEN }>();
    Ok(hex(&pairmail::seal(&key, nonce, secret)))
}

/// A secret sealed by [`seal_secret`], if it opens.
fn open_secret(
    shared: &Shared,
    pin: &IdentityPublicKey,
    what: &str,
    sealed: Option<&str>,
) -> Option<Zeroizing<[u8; 32]>> {
    let key = seal_key(shared, pin, what).ok()?;
    let bytes = unhex(sealed?).ok()?;
    let plain = pairmail::open(&key, &bytes).ok()?;
    let secret: [u8; 32] = plain.as_slice().try_into().ok()?;
    Some(Zeroizing::new(secret))
}

// ---------------------------------------------------------------------------
// Pairings for the Plus mailbox (Phase 4)

/// What the relay client knows that Phase 4's mailbox needs: each grant's
/// pair secret, the secret each host sent, and this host's manifest.
pub struct Pairs(pub std::sync::Weak<Shared>);

impl crate::engine::mailbox::PairSource for Pairs {
    fn host_pairings(&self) -> Vec<(GrantId, IdentityPublicKey, PairSecret)> {
        let Some(shared) = self.0.upgrade() else {
            return Vec::new();
        };
        let Ok(seed) = shared.relay.seed() else {
            return Vec::new();
        };
        let keys = shared.relay.files.grants().unwrap_or_default().keys;
        shared
            .host
            .grants()
            .into_iter()
            .filter_map(|g| {
                let identity = hex(g.identity.as_bytes());
                let k = keys
                    .iter()
                    .find(|k| k.grant == g.id.0 && k.identity == identity)?;
                let salt = unhex(&k.salt).ok()?;
                let secret = derive_secret(seed, PAIR_SECRET_INFO, &salt);
                Some((g.id, g.identity, PairSecret::from_bytes(*secret)))
            })
            .collect()
    }

    fn caller_secret(&self, pin: &IdentityPublicKey) -> Option<PairSecret> {
        caller_pair_secret(&*self.0.upgrade()?, pin)
    }

    fn keep_manifest(&self, pin: &IdentityPublicKey, envelope: &[u8]) {
        if let Some(shared) = self.0.upgrade() {
            take_manifest(&shared, pin, envelope);
        }
    }

    fn manifest(&self) -> Option<Vec<u8>> {
        let shared = self.0.upgrade()?;
        let manifest = guard(&shared.relay.manifest);
        manifest.as_ref().map(|(_, envelope)| envelope.encode())
    }
}

/// Caller: the pair secret the host `pin` sent on `mousse-keys`.
fn caller_pair_secret(shared: &Shared, pin: &IdentityPublicKey) -> Option<PairSecret> {
    if super::paths::automatic(shared, pin) {
        return shared.engine.account()?.outgoing(pin);
    }
    let key = hex(pin.as_bytes());
    let file = shared.relay.files.peers().ok()?;
    let entry = file.peers.iter().find(|p| p.identity == key)?;
    let secret = open_secret(
        shared,
        pin,
        SEALED_PAIR_SECRET,
        entry.pair_secret.as_deref(),
    )?;
    Some(PairSecret::from_bytes(*secret))
}

// ---------------------------------------------------------------------------
// `mousse-keys` and `mousse-manifest`

/// The one message (wire.md 9.5: length-prefixed CBOR) the peer sends on
/// an engine stream, if it comes in time and is at most `max` bytes.
async fn read_one(stream: mousse_net_io::StreamReader, max: usize) -> Option<Vec<u8>> {
    let mut reader = engine_stream::MessageReader::new(stream);
    match reader.next_within(dial_within()).await {
        Ok(Some(message)) if message.len() <= max => Some(message),
        _ => None,
    }
}

/// Whether `mousse-keys` may enroll a caller key for `grant`: pairing
/// grants only. An account grant's caller key and slot come from the
/// account pair secret (docs/account-trust-design.md §7.1).
fn keys_allowed(grant: &mousse_net_core::grants::Grant) -> bool {
    grant.source == GrantSource::Local || cfg!(mousse_control = "account-keys-enroll")
}

/// The grant the peer of `conn` is served under here: the one an inbound
/// connection is live under, or on this computer's own connection to it
/// the live grant this computer holds for it (wire.md 8, step 5). None
/// while networking is paused.
fn grant_for(
    shared: &Shared,
    conn: &Connection,
    inbound: bool,
) -> Option<mousse_net_core::grants::Grant> {
    if inbound {
        shared.host.grant_of(conn.id())
    } else if shared.removal.is_paused() {
        None
    } else {
        shared.host.live_grant(conn.peer())
    }
}

/// Host: a caller enrolls its caller key for this pairing, on its own
/// connection (`inbound`) or on this computer's connection to it.
pub async fn serve_keys(
    shared: Arc<Shared>,
    conn: Arc<Connection>,
    inbound: bool,
    stream: MuxStream,
) {
    let (reader, writer) = stream.split();
    let peer = short_id(conn.peer());
    let refuse = |code: ErrorCode, why: &str| {
        applog::line(format!("refused a caller key from {peer}: {why}"));
        writer.reset(code);
    };
    let Some(request) = read_one(reader, 256).await else {
        refuse(ErrorCode::ProtocolError, "no complete request");
        return;
    };
    let Ok(caller_key) = decode_keys_request(&request) else {
        refuse(ErrorCode::ProtocolError, "malformed request");
        return;
    };
    let Some(grant) = grant_for(&shared, &conn, inbound) else {
        // Must-fail control (tests only): a peer without a grant gets an
        // answer.
        if cfg!(mousse_control = "keys-without-grant") {
            let answer = encode_keys_answer(&random_bytes::<32>());
            let _ = engine_stream::write(&writer, &answer).await;
            writer.finish();
            return;
        }
        refuse(ErrorCode::RefusedStream, "no live grant for it");
        return;
    };
    if !keys_allowed(&grant) {
        refuse(
            ErrorCode::RefusedStream,
            "an account grant derives its keys; it has none to enroll",
        );
        return;
    }
    crate::peer::crash_point("keys-grant-read");
    let Ok(seed) = shared.relay.seed() else {
        refuse(ErrorCode::RefusedStream, "no relay seed");
        return;
    };
    let identity = hex(grant.identity.as_bytes());
    let fp = caller_key.fingerprint();
    let salt = {
        let _io = guard(&shared.relay.io);
        // The grant may have ended (or been replaced) since it was read; a
        // key for it would erase the replacement's.
        if grant_for(&shared, &conn, inbound).map(|g| g.id) != Some(grant.id) {
            refuse(ErrorCode::RefusedStream, "the grant ended meanwhile");
            return;
        }
        let mut file = match shared.relay.files.grants() {
            Ok(file) => file,
            Err(e) => {
                refuse(ErrorCode::InternalError, &e);
                return;
            }
        };
        // A new pairing of the same device replaces both (§B.12); the same
        // grant keeps its pair secret.
        let salt = file
            .keys
            .iter()
            .find(|k| k.grant == grant.id.0 && k.identity == identity)
            .map(|k| k.salt.clone())
            .unwrap_or_else(|| hex(&random_bytes::<16>()));
        file.keys
            .retain(|k| k.identity != identity && k.grant != grant.id.0);
        file.keys.push(GrantKey {
            grant: grant.id.0,
            identity,
            caller: hex(&fp),
            salt: salt.clone(),
            at: now(),
        });
        file.recovery.retain(|r| r.grant != grant.id.0);
        if let Err(e) = shared.relay.files.save_grants(file) {
            refuse(ErrorCode::InternalError, &e);
            return;
        }
        salt
    };
    let Ok(salt_bytes) = unhex(&salt) else {
        refuse(ErrorCode::InternalError, "a stored salt is not hex");
        return;
    };
    let secret = derive_secret(seed, PAIR_SECRET_INFO, &salt_bytes);
    if engine_stream::write(&writer, &encode_keys_answer(&secret))
        .await
        .is_ok()
    {
        writer.finish();
    }
    refresh_allow(&shared);
    // The new pairing gets its directory slot and deposit token now.
    shared.engine.mail_kick();
    // A join circuit becomes this caller's circuit, after the allow-set
    // that lists it (§B.7).
    let circuit = guard(&shared.relay.join_circuits).get(&conn.id()).cloned();
    if let Some((relay, salt, circuit)) = circuit {
        if let Some(run) = guard(&shared.relay.runs)
            .get(&relay)
            .and_then(|runs| runs.iter().find(|r| r.salt == salt))
        {
            let _ = run.commands.send(TargetCommand::Promote {
                circuit,
                caller: fp,
            });
        }
    }
    applog::line(format!("caller key enrolled for grant {}", grant.id.0));
}

fn peer_entry(shared: &Shared, pin: &IdentityPublicKey) -> Result<PeerRelay, String> {
    let key = hex(pin.as_bytes());
    let _io = guard(&shared.relay.io);
    let mut file = shared.relay.files.peers()?;
    if let Some(p) = file.peers.iter().find(|p| p.identity == key) {
        return Ok(p.clone());
    }
    let entry = PeerRelay {
        identity: key,
        salt: hex(&random_bytes::<16>()),
        ..PeerRelay::default()
    };
    file.peers.push(entry.clone());
    shared.relay.files.save_peers(file)?;
    Ok(entry)
}

fn update_peer(
    shared: &Shared,
    pin: &IdentityPublicKey,
    change: impl FnOnce(&mut PeerRelay),
) -> Result<(), String> {
    peer_entry(shared, pin)?;
    let key = hex(pin.as_bytes());
    let _io = guard(&shared.relay.io);
    let mut file = shared.relay.files.peers()?;
    if let Some(p) = file.peers.iter_mut().find(|p| p.identity == key) {
        change(p);
    }
    shared.relay.files.save_peers(file)
}

/// This device's caller key for the host `pin` (one per pairing).
fn caller_key(shared: &Shared, pin: &IdentityPublicKey) -> Result<Arc<RelayClientKey>, String> {
    if super::paths::automatic(shared, pin) {
        let pair = shared
            .engine
            .account()
            .and_then(|a| a.outgoing(pin))
            .ok_or("computer link ended")?;
        return Ok(Arc::new(RelayClientKey::new(
            mousse_net_core::account::caller_key(&pair),
        )));
    }
    if cfg!(mousse_control = "shared-caller-key") {
        // The control build uses one caller key for every host.
        return shared.relay.key(CALLER_KEY_INFO, "");
    }
    let entry = peer_entry(shared, pin)?;
    shared.relay.key(CALLER_KEY_INFO, &entry.salt)
}

/// A key to call a host with, and whether the account gave it to a
/// computer this device is also paired with.
type CallKey = (Arc<RelayClientKey>, bool);

/// The caller keys to call `pin` with, in order. The host lists the key of
/// the grant it holds for this device, and this device cannot see which
/// that is: the pairing may have ended there alone, and the account lets
/// this device in instead. So a paired computer of the same account is also
/// called with the key the account gives. The key that got through last
/// goes first; after a dial that failed, the other one does, so a relay
/// that is slow to refuse the first never keeps the second from its turn.
fn caller_keys(shared: &Shared, pin: &IdentityPublicKey) -> Result<Vec<CallKey>, String> {
    let mut keys = vec![(caller_key(shared, pin)?, false)];
    if let Some(pair) = other_account_secret(shared, pin) {
        let key = RelayClientKey::new(mousse_net_core::account::caller_key(&pair));
        keys.push((Arc::new(key), true));
        if guard(&shared.relay.account_first).contains(pin) {
            keys.reverse();
        }
    }
    Ok(keys)
}

/// Call `pin` with the account's key first from now on, or with the
/// pairing's.
fn call_first(shared: &Shared, pin: &IdentityPublicKey, account: bool) {
    let mut first = guard(&shared.relay.account_first);
    if account {
        first.insert(*pin);
    } else {
        first.remove(pin);
    }
}

/// The account's pair secret for the computer `pin`, when this device
/// calls it as a paired one ([`caller_key`]).
pub(super) fn other_account_secret(shared: &Shared, pin: &IdentityPublicKey) -> Option<PairSecret> {
    if super::paths::automatic(shared, pin) {
        return None;
    }
    shared.engine.account()?.listed_outgoing(pin)
}

/// The fingerprint of this device's caller key for `pin` (tests and
/// `peers.list`).
pub fn caller_fingerprint(shared: &Shared, pin: &IdentityPublicKey) -> Option<String> {
    caller_key(shared, pin)
        .ok()
        .map(|k| hex(&k.public_key().fingerprint()))
}

/// Whether this device has a stored record of the host `pin`: without one,
/// nothing the host offers on its own connection is kept.
fn paired(shared: &Shared, pin: &IdentityPublicKey) -> bool {
    let key = hex(pin.as_bytes());
    PeerStore::in_dir(&shared.info.state_dir)
        .load()
        .is_ok_and(|list| list.iter().any(|p| p.identity == key))
}

/// Caller: on every new outbound connection, enroll the caller key, beside
/// the app's streams (an engine stream takes an engine place, not one of
/// the app's). The host keeps the same pair secret for the same grant, so
/// this only confirms a key it has; it fills in an answer that is missing,
/// heals a host that lost its copy, and is a caller stream, after which
/// the host may open `mousse-manifest` (the engine lets a host open
/// streams only once its caller has opened one).
///
/// Also on a host's own connection to this device (`inbound`), once the
/// host offered its manifest there ([`use_offer`]): a device that never
/// got a connection of its own to the host can then call it through a
/// relay. The host answers under its live grant for this device.
pub async fn ensure_keys(shared: &Arc<Shared>, conn: &Connection, inbound: bool) {
    if shared.relay.seed().is_err() {
        return;
    }
    // Debug builds: a test holds the caller key back, as if the circuit
    // dropped before `mousse-keys` (relay-only pairing recovery, B.7).
    #[cfg(debug_assertions)]
    if std::env::var_os("MOUSSE_HELPER_TEST_NO_KEYS").is_some() {
        return;
    }
    let pin = *conn.peer();
    if super::paths::automatic(shared, &pin) {
        return;
    }
    let failed = |why: String| {
        applog::line(format!(
            "sending the caller key to {} failed: {why}",
            short_id(&pin)
        ));
    };
    // The newest pairing as the exchange starts: the secret is that one's.
    let (had, pairing) = match peer_entry(shared, &pin) {
        Ok(p) => (
            open_secret(shared, &pin, SEALED_PAIR_SECRET, p.pair_secret.as_deref()),
            p.pairing,
        ),
        Err(e) => return failed(e),
    };
    let key = match caller_key(shared, &pin) {
        Ok(k) => k,
        Err(e) => return failed(e),
    };
    // Bounded, like a dial.
    let exchange = async {
        // Streams go once the host's `HELLO` agreed a version.
        if conn.hello_minor().await.is_none() {
            return Err("the connection closed before the host's HELLO".to_owned());
        }
        let stream = conn
            .open_stream(PriorityClass::Interactive, KEYS_LABEL)
            .await
            .map_err(|e| e.to_string())?;
        let (reader, writer) = stream.split();
        engine_stream::write(&writer, &encode_keys_request(&key.public_key()))
            .await
            .map_err(|e| e.to_string())?;
        writer.finish();
        read_one(reader, 256)
            .await
            .ok_or_else(|| "no answer".to_owned())
    };
    let answer = match tokio::time::timeout(dial_within(), exchange).await {
        Ok(Ok(answer)) => answer,
        Ok(Err(e)) => return failed(e),
        Err(_) => return failed("no answer in time".into()),
    };
    let held = crate::peer::crash_point("keys-answered");
    let _done = crate::peer::HoldDone::new("keys-answered", held);
    let Ok(secret) = decode_keys_answer(&answer) else {
        return failed("malformed answer".into());
    };
    let secret = Zeroizing::new(secret);
    let new = had.is_none_or(|h| *h != *secret);
    let sealed = if new {
        match seal_secret(shared, &pin, SEALED_PAIR_SECRET, &secret) {
            Ok(sealed) => Some(sealed),
            Err(e) => return failed(e),
        }
    } else {
        None
    };
    // The secret is for `pairing`: a tag from it or before it is done
    // with, one from a newer pairing stays until that one's keys come.
    // A slow exchange of an older pairing never overwrites the secret a
    // newer pairing already stored.
    let stored = (|| -> Result<bool, String> {
        peer_entry(shared, &pin)?;
        let key = hex(pin.as_bytes());
        let _io = guard(&shared.relay.io);
        // The host's own connection stays up when this device forgets the
        // host, which drops this file's entry under the same lock.
        if inbound && !paired(shared, &pin) {
            let mut file = shared.relay.files.peers()?;
            file.peers.retain(|p| p.identity != key);
            shared.relay.files.save_peers(file)?;
            return Ok(false);
        }
        let mut file = shared.relay.files.peers()?;
        let p = entry_mut(&mut file, &key);
        let before = p.clone();
        let current = pairing >= p.keys_pairing;
        let wrote = match sealed {
            Some(sealed) if current => {
                p.pair_secret = Some(sealed);
                true
            }
            _ => false,
        };
        p.keys_pairing = p.keys_pairing.max(pairing);
        if p.tag_pairing <= p.keys_pairing {
            p.join_tag = None;
        }
        if *p != before {
            shared.relay.files.save_peers(file)?;
        }
        Ok(wrote)
    })();
    match stored {
        Err(e) => failed(e),
        Ok(true) => {
            applog::line(format!("caller key enrolled with {}", short_id(&pin)));
            shared.event(json!({"ev": "peer.keys", "identity": hex(pin.as_bytes())}));
            if inbound {
                // The host can be called through its relays from now on.
                shared.keep.kick(super::paths::Kick::Reset(Some(pin)));
            }
        }
        Ok(false) => {}
    }
}

/// Host: send the current manifest on an inbound connection (once the
/// caller has opened a stream on it), or on this computer's own connection
/// to a device it holds a live grant for.
pub fn send_manifest(shared: &Arc<Shared>, no: u64, conn: Arc<Connection>, inbound: bool) {
    if guard(&shared.relay.manifest).is_none() {
        return;
    }
    let shared = shared.clone();
    tokio::spawn(async move {
        // Streams go once the caller's `HELLO` agreed a version.
        if conn.hello_minor().await.is_none() {
            return;
        }
        let Some((_, envelope)) = guard(&shared.relay.manifest).clone() else {
            return;
        };
        if !inbound && grant_for(&shared, &conn, inbound).is_none() {
            return;
        }
        if !guard(&shared.relay.manifest_sent).insert(no) {
            return;
        }
        if let Ok(stream) = conn
            .open_stream(PriorityClass::Interactive, MANIFEST_LABEL)
            .await
        {
            let (_reader, writer) = stream.split();
            if engine_stream::write(&writer, &envelope.encode())
                .await
                .is_ok()
            {
                writer.finish();
            }
        }
    });
}

/// Host: `identity` was granted access: the manifest goes out on this
/// computer's own connections to it, so it can enroll its caller key there.
pub fn granted(shared: &Arc<Shared>, identity: &IdentityPublicKey) {
    for (no, conn) in conns_where(shared, |e| !e.inbound && e.identity == *identity) {
        guard(&shared.relay.manifest_sent).remove(&no);
        send_manifest(shared, no, conn, false);
    }
}

fn conns_where(
    shared: &Shared,
    wanted: impl Fn(&super::ConnEntry) -> bool,
) -> Vec<(u64, Arc<Connection>)> {
    super::lock(&shared.core)
        .conns
        .iter()
        .filter(|(_, e)| wanted(e) && !e.conn.is_closing())
        .map(|(no, e)| (*no, e.conn.clone()))
        .collect()
}

/// A connection went down: forget what was sent on it.
pub fn conn_gone(shared: &Shared, no: u64) {
    guard(&shared.relay.manifest_sent).remove(&no);
    for list in guard(&shared.relay.sessions).values_mut() {
        list.remove(&no);
    }
}

fn broadcast_manifest(shared: &Arc<Shared>) {
    guard(&shared.relay.manifest_sent).clear();
    for (no, conn) in conns_where(shared, |e| e.inbound && e.caller_opened) {
        send_manifest(shared, no, conn, true);
    }
    for (no, conn) in conns_where(shared, |e| !e.inbound) {
        send_manifest(shared, no, conn, false);
    }
}

/// The routes this host's manifest lists: each own relay with a known key,
/// the current registration and the old ones still in their overlap.
fn manifest_routes(shared: &Shared) -> Vec<ManifestRoute> {
    let Ok(file) = shared.relay.files.relays() else {
        return Vec::new();
    };
    let t = now();
    let mut routes = Vec::new();
    for r in &file.relays {
        let (Some(endpoint), Some(key)) = (
            RelayEndpoint::parse(&r.endpoint),
            r.relay_key
                .as_deref()
                .and_then(|k| identity_from_hex(k).ok()),
        ) else {
            continue;
        };
        let id = RelayId::of(&key);
        let mut salts = vec![r.salt.clone()];
        if !cfg!(mousse_control = "no-overlap") {
            salts.extend(r.old.iter().filter(|o| o.until > t).map(|o| o.salt.clone()));
        }
        for salt in salts {
            let Ok(reg) = shared.relay.key(REGISTRATION_KEY_INFO, &salt) else {
                continue;
            };
            routes.push(ManifestRoute {
                relay_key: key,
                endpoints: vec![endpoint.clone()],
                handle: reg.handle(&id),
                region: String::new(),
            });
        }
    }
    routes.extend(hosted::manifest_routes(shared));
    routes.truncate(MANIFEST_ROUTES_MAX);
    routes
}

/// Make and sign a new manifest if the routes changed, and send it.
pub fn rebuild_manifest(shared: &Arc<Shared>) {
    let routes = manifest_routes(shared);
    let same = guard(&shared.relay.manifest)
        .as_ref()
        .is_some_and(|(m, _)| m.routes == routes);
    if same || (routes.is_empty() && guard(&shared.relay.manifest).is_none()) {
        return;
    }
    issue_manifest(shared, routes);
}

/// Issue the manifest again before it goes stale.
fn renew_manifest(shared: &Arc<Shared>) {
    let due = guard(&shared.relay.manifest)
        .as_ref()
        .is_some_and(|(m, _)| now() + limits().manifest_lifetime_secs() / 2 > m.expires_at);
    if due {
        issue_manifest(shared, manifest_routes(shared));
    }
}

fn issue_manifest(shared: &Arc<Shared>, routes: Vec<ManifestRoute>) {
    let sequence = {
        let _io = guard(&shared.relay.io);
        let Ok(mut file) = shared.relay.files.relays() else {
            return;
        };
        file.manifest_sequence += 1;
        let sequence = file.manifest_sequence;
        if shared.relay.files.save_relays(file).is_err() {
            return;
        }
        sequence
    };
    let t = now();
    let manifest = Manifest {
        host: shared.info.identity,
        sequence,
        issued_at: t,
        expires_at: t + limits().manifest_lifetime_secs(),
        routes,
    };
    let Ok(record) = IdentityRecord::manifest(&manifest) else {
        return;
    };
    let signature = match shared.info.signer.sign(&record) {
        Ok(s) => s,
        Err(e) => {
            applog::line(format!("signing the manifest failed: {e}"));
            return;
        }
    };
    let envelope = Manifest::seal(&record, signature);
    *guard(&shared.relay.manifest) = Some((manifest, envelope));
    broadcast_manifest(shared);
    // Every pairing's directory slot carries the new manifest (§B.12).
    shared.engine.mail_kick();
    if let Some(account) = shared.engine.account() {
        account.manifest_changed();
    }
}

/// Caller: the host sent its manifest. Kept if it is signed by the pin and
/// newer than the one kept.
pub async fn read_manifest(shared: Arc<Shared>, pin: IdentityPublicKey, stream: MuxStream) {
    let (reader, writer) = stream.split();
    let Some(bytes) = read_one(reader, RELAY_MESSAGE_MAX).await else {
        writer.reset(ErrorCode::ProtocolError);
        return;
    };
    writer.finish();
    take_manifest(&shared, &pin, &bytes);
}

/// Caller: a host sent its manifest on its own connection to this device.
/// It is held with the connection, so a record of the host that comes
/// later (`peer.add`) finds it, and used if there is one already.
pub async fn read_offer(shared: Arc<Shared>, no: u64, stream: MuxStream) {
    let (reader, writer) = stream.split();
    let Some(bytes) = read_one(reader, RELAY_MESSAGE_MAX).await else {
        writer.reset(ErrorCode::ProtocolError);
        return;
    };
    writer.finish();
    let conn = {
        let mut core = super::lock(&shared.core);
        let Some(entry) = core.conns.get_mut(&no) else {
            return;
        };
        entry.offer = Some(bytes.clone());
        entry.conn.clone()
    };
    use_offer(&shared, &conn, &bytes).await;
}

/// Caller: a record of the host `pin` was added: use what it offered on its
/// own connections to this device.
pub fn use_offers(shared: &Arc<Shared>, pin: &IdentityPublicKey) {
    let offers: Vec<_> = super::lock(&shared.core)
        .conns
        .values()
        .filter(|e| e.inbound && e.identity == *pin && !e.conn.is_closing())
        .filter_map(|e| Some((e.conn.clone(), e.offer.clone()?)))
        .collect();
    for (conn, bytes) in offers {
        let shared = shared.clone();
        tokio::spawn(async move { use_offer(&shared, &conn, &bytes).await });
    }
}

/// Keep the manifest a paired host offered on its own connection, and
/// enroll the caller key for it there.
async fn use_offer(shared: &Arc<Shared>, conn: &Connection, bytes: &[u8]) {
    if paired(shared, conn.peer()) {
        take_manifest(shared, conn.peer(), bytes);
        ensure_keys(shared, conn, true).await;
    }
}

/// Caller: keep `bytes`, a manifest from the session or from the host's
/// directory slot, if the pinned host signed it and it is newer than the
/// one kept. Returns whether it was kept.
fn take_manifest(shared: &Shared, pin: &IdentityPublicKey, bytes: &[u8]) -> bool {
    let pin = *pin;
    let manifest = match Envelope::decode(bytes)
        .map_err(|e| e.to_string())
        .and_then(|env| Manifest::open(&env, &pin).map_err(|e| e.to_string()))
    {
        Ok(m) => m,
        Err(e) => {
            applog::line(format!("refused a manifest from {}: {e}", short_id(&pin)));
            return false;
        }
    };
    let mut newer = false;
    let mut before = None;
    let _ = update_peer(shared, &pin, |p| {
        if manifest.sequence > p.sequence {
            before = stored_manifest(p, &pin);
            p.sequence = manifest.sequence;
            p.manifest = Some(hex(bytes));
            newer = true;
        }
    });
    if !newer {
        return false;
    }
    if cfg!(mousse_control = "prompt-on-key-change") {
        // The control build treats a new relay key or handle at an
        // approved destination as a new destination.
        let known: Vec<_> = before
            .iter()
            .flat_map(|m| m.routes.iter().map(|r| r.handle))
            .collect();
        for r in &manifest.routes {
            if !known.contains(&r.handle) {
                for e in &r.endpoints {
                    let _ = remove_approval(shared, &hex(pin.as_bytes()), &e.destination());
                }
            }
        }
    }
    let mut offered: Vec<(String, RelayKind)> = Vec::new();
    for r in &manifest.routes {
        for e in &r.endpoints {
            let kind = relay_kind(shared, &r.relay(), e);
            let shown = shown_destination(kind, &r.relay(), e);
            if !approved(shared, &pin, &e.destination())
                && !offered.iter().any(|(d, _)| *d == shown)
            {
                offered.push((shown, kind));
            }
        }
    }
    shared.event(json!({
        "ev": "peer.manifest",
        "identity": hex(pin.as_bytes()),
        "manifest": manifest_json(&manifest),
    }));
    for (destination, kind) in offered {
        shared.event(json!({
            "ev": "peer.relay.offered",
            "identity": hex(pin.as_bytes()),
            "destination": destination,
            "relay_kind": kind.as_str(),
        }));
    }
    true
}

fn manifest_json(m: &Manifest) -> Value {
    json!({
        "sequence": m.sequence,
        "issued_at": m.issued_at,
        "expires_at": m.expires_at,
        "stale": m.is_stale(now()),
    })
}

fn stored_manifest(entry: &PeerRelay, pin: &IdentityPublicKey) -> Option<Manifest> {
    let bytes = unhex(entry.manifest.as_deref()?).ok()?;
    let env = Envelope::decode(&bytes).ok()?;
    Manifest::open(&env, pin).ok()
}

// ---------------------------------------------------------------------------
// Calling through relays

/// A relay route this device may dial for a host.
#[derive(Clone, Debug)]
pub struct Candidate {
    from_ticket: bool,
    pub route: RelayRoute,
    kind: RelayKind,
    /// Once it won a race: the address and when it was ready, so the
    /// dialer's pool hears how the connection ends.
    pub(super) reached: Option<(RelayTarget, tokio::time::Instant)>,
}

impl Candidate {
    fn new(shared: &Shared, route: RelayRoute) -> Self {
        let kind = relay_kind(shared, &route.relay, &route.endpoint);
        Self {
            route,
            kind,
            from_ticket: false,
            reached: None,
        }
    }

    pub(super) fn route_json(&self) -> Value {
        route_json(&self.route, self.kind, false)
    }

    /// Its destination as the app sees it.
    pub(super) fn shown_destination(&self) -> String {
        shown_destination(self.kind, &self.route.relay, &self.route.endpoint)
    }
}

/// The relay routes to try for `pin`, approved and in order: the fresh
/// manifest's, the ticket's, then the stale manifest's.
pub fn candidates(shared: &Shared, pin: &IdentityPublicKey) -> Vec<Candidate> {
    let Ok(entry) = peer_entry(shared, pin) else {
        return Vec::new();
    };
    let t = now();
    let mut fresh = Vec::new();
    let mut stale = Vec::new();
    if let Some(m) = stored_manifest(&entry, pin) {
        let is_stale = m.is_stale(t);
        for r in &m.routes {
            for route in r.routes() {
                let ok = cfg!(mousse_control = "manifest-unapproved")
                    || approved(shared, pin, &route.endpoint.destination());
                if !ok {
                    continue;
                }
                let candidate = Candidate::new(shared, route);
                if is_stale {
                    if !cfg!(mousse_control = "stale-manifest-dropped") {
                        stale.push(candidate);
                    }
                } else {
                    fresh.push(candidate);
                }
            }
        }
    }
    for hint in &entry.ticket_routes {
        if let Some(route) = RelayRoute::parse_hint(hint) {
            if approved(shared, pin, &route.endpoint.destination())
                && !fresh.iter().any(|c| c.route == route)
            {
                let mut ticket = Candidate::new(shared, route);
                ticket.from_ticket = true;
                fresh.push(ticket);
            }
        }
    }
    fresh.extend(stale);
    fresh
}

/// One raced attempt on one relay address: `CALL` with each caller key in
/// turn ([`caller_keys`]), or, when the relay admits none and the ticket's
/// tag is still current, `JOIN` with the tag; then step 1 pinned to the
/// host. `CALL` comes first because the host may list the key before this
/// device stored the pair secret, and then holds the tag no more. Nothing
/// is admitted into the host's session here. The host's own refusal ends
/// the race; a relay that failed cools off in the dialer's pool. Gives too
/// whether the account's key got through ([`CallKey`]).
async fn attempt(
    shared: &Shared,
    pin: &IdentityPublicKey,
    (keys, join_tag, class): (&[CallKey], Option<&[u8; 32]>, Class),
    target: &RelayTarget,
    deadline: tokio::time::Instant,
) -> Result<(Step1<WsPipe>, Option<ObserveToken>, bool), Attempt<NetError>> {
    let left = || deadline.saturating_duration_since(tokio::time::Instant::now());
    let route = &target.route;
    // A refusal the relay delays past the dial's time ends in a timeout, so
    // that goes on to the next key and to the tag too.
    let not_admitted = |called: &Result<WsPipe, RelayError>| {
        matches!(called, Err(RelayError::Unreachable | RelayError::Timeout))
    };
    let mut called = Err(RelayError::Unreachable);
    let mut account = false;
    for (key, by_account) in keys {
        account = *by_account;
        called = dial_call(&target.addr, route.relay, route.handle, key, class, left()).await;
        if !not_admitted(&called) {
            break;
        }
    }
    let pipe = match (called, join_tag) {
        (called, Some(tag)) if not_admitted(&called) && class == Class::Interactive => {
            account = false;
            dial_join(&target.addr, route.relay, route.handle, *tag, left()).await
        }
        (called, _) => called,
    };
    let mut pipe = pipe.map_err(|e| {
        applog::line(format!("relay dial failed: {}", e.word()));
        match relay_failure(e) {
            Attempt::Target(e) => Attempt::Target(NetError::Relay(e)),
            Attempt::Answer(e) | Attempt::Final(e) => Attempt::Answer(NetError::Relay(e)),
        }
    })?;
    let token = pipe.take_observe_token();
    match tokio::time::timeout(dial_within(), shared.caller.step1(pipe, *pin)).await {
        Ok(Ok(passed)) => Ok((passed, token, account)),
        Ok(Err(e)) => Err(step1_failure(e)),
        Err(_) => Err(Attempt::Answer(NetError::Timeout(
            "peer TLS through the relay",
        ))),
    }
}

/// How a relayed pipe that failed at step 1 counts in the race: the
/// host's own refusal, or its refusal of the relay way (`ROUTE_NOT_ALLOWED`),
/// ends it (no other relay address changes either); anything else is
/// that address's answer.
fn step1_failure(e: NetError) -> Attempt<NetError> {
    if host_refused(&e) || route_refused(&e) {
        Attempt::Final(e)
    } else {
        Attempt::Answer(e)
    }
}

/// A relayed pipe that passed step 1 pinned to the host, not admitted
/// into its session: dropping it closes the circuit, and the host
/// announces nothing for it. [`admit`] goes on with it.
pub struct RelayPassed {
    passed: mousse_net_io::Step1<WsPipe>,
    /// The leg's observe token, for the punch.
    token: Option<ObserveToken>,
    started: tokio::time::Instant,
    candidate: Candidate,
}

impl RelayPassed {
    /// The relay route that passed the handshake.
    pub fn candidate(&self) -> &Candidate {
        &self.candidate
    }
}

/// Admit a relayed pipe that passed step 1, send `HELLO` and wait for the
/// host's answer, within what is left of its dial limit.
pub async fn admit(shared: &Shared, relayed: RelayPassed) -> Result<Connection, NetError> {
    admit_on(&shared.caller, relayed, shared.quic.puncher()).await
}

async fn admit_on(
    caller: &mousse_net_io::Caller,
    relayed: RelayPassed,
    puncher: Option<&Arc<mousse_net_io::punch::Puncher>>,
) -> Result<Connection, NetError> {
    let left = dial_within().saturating_sub(relayed.started.elapsed());
    match tokio::time::timeout(left, caller.dial_passed(relayed.passed)).await {
        Ok(Ok(conn)) => {
            if let (Some(puncher), Some(token)) = (puncher, relayed.token) {
                puncher.set_token(mousse_net_io::punch::Leg::Caller, conn.id(), token);
            }
            Ok(conn)
        }
        Ok(Err(e)) => Err(e),
        Err(_) => Err(NetError::Timeout("peer TLS through the relay")),
    }
}

/// A relay leg to `pin` on `caller`, a caller apart from the helper's:
/// no path of its own and no candidate of the helper's caller, for setting
/// up a punch while a cheaper path carries the host.
pub async fn setup_leg(
    shared: &Shared,
    caller: &mousse_net_io::Caller,
    pin: &IdentityPublicKey,
) -> Result<Connection, NetError> {
    let mut tries = RelayTries::new(shared, pin);
    loop {
        let relayed = tries.next(shared, pin).await?;
        let puncher = shared.quic.puncher();
        match admit_on(caller, relayed, puncher).await {
            Ok(conn) => return Ok(conn),
            Err(e) => tries.failed(e)?,
        }
    }
}

/// Whether `e`, from a relayed pipe that passed step 1, is the pinned
/// host's own refusal of this device: a `GOAWAY` inside the peer TLS that
/// says `NOT_AUTHORIZED`, `GRANT_REVOKED` or `UNSUPPORTED_VERSION`, or a
/// version refusal at `HELLO`. No other address or route changes it.
/// Another major version's ALPN is not one: it came before step 1, from
/// whatever answered at that address
/// ([`mousse_net_io::caller::refused_at_alpn`]).
/// `ROUTE_NOT_ALLOWED` is not one: the host refuses only the relay way,
/// and the dial goes on with its other routes.
pub fn host_refused(e: &NetError) -> bool {
    matches!(
        e,
        NetError::Version {
            peer_minor: Some(_),
            ..
        } | NetError::Closed(CloseReason::Peer(
            ErrorCode::NotAuthorized | ErrorCode::GrantRevoked | ErrorCode::UnsupportedVersion
        ))
    )
}

/// Dial one relay route to `pin` for `class` (a bulk companion), racing its
/// addresses, and admit the first that passes step 1 and is let in.
pub async fn dial_route(
    shared: &Shared,
    pin: &IdentityPublicKey,
    route: &RelayRoute,
    class: Class,
) -> Result<Connection, NetError> {
    let candidate = Candidate::new(shared, route.clone());
    let mut tries = RelayTries::among(vec![candidate], class);
    loop {
        let relayed = tries.next(shared, pin).await?;
        match admit(shared, relayed).await {
            Ok(conn) => return Ok(conn),
            Err(e) => tries.failed(e)?,
        }
    }
}

/// Dial the approved candidates at one destination, preserving their relay
/// metadata. With `probe`, the pipe is admitted on that caller instead.
pub(super) async fn reach_destination(
    shared: &Shared,
    pin: &IdentityPublicKey,
    destination: &str,
    probe: Option<&mousse_net_io::Caller>,
) -> Result<(Connection, Candidate), NetError> {
    let at: Vec<Candidate> = candidates(shared, pin)
        .into_iter()
        .filter(|c| c.shown_destination() == destination)
        .collect();
    if at.is_empty() {
        return Err(NetError::Refused(
            "no approved relay at that destination".into(),
        ));
    }
    let mut tries = RelayTries::among(at, Class::Interactive);
    loop {
        let relayed = tries.next(shared, pin).await?;
        let candidate = relayed.candidate().clone();
        let done = match probe {
            Some(caller) => admit_on(caller, relayed, None).await,
            None => admit(shared, relayed).await,
        };
        match done {
            Ok(conn) => return Ok((conn, candidate)),
            Err(e) => tries.failed(e)?,
        }
    }
}

/// Every relay route to `pin` ([`candidates`]), every address of each,
/// raced through the process's [`RelayDialer`], each up to step 1: [`reach`]
/// admits the winner, and if that fails for another reason than the host's
/// own refusal, the rest race again. Ends as [`reach`] does: with the
/// host's own refusal at once, else with the last error.
pub struct RelayTries {
    candidates: Vec<Candidate>,
    class: Class,
    /// The addresses not tried to the end yet; looked up on the first race.
    targets: Option<Vec<RelayTarget>>,
    /// How the last admission failed.
    last: Option<NetError>,
}

impl RelayTries {
    pub fn new(shared: &Shared, pin: &IdentityPublicKey) -> Self {
        Self::among(candidates(shared, pin), Class::Interactive)
    }

    fn among(candidates: Vec<Candidate>, class: Class) -> Self {
        Self {
            candidates,
            class,
            targets: None,
            last: None,
        }
    }

    /// The next relayed pipe that passed step 1, or how the relay routes
    /// ended: then no more is tried.
    pub async fn next(
        &mut self,
        shared: &Shared,
        pin: &IdentityPublicKey,
    ) -> Result<RelayPassed, NetError> {
        // Every dial, a bulk companion's too, needs the approval as it is now.
        self.candidates.retain(|c| {
            cfg!(mousse_control = "manifest-unapproved")
                || approved(shared, pin, &c.route.endpoint.destination())
        });
        if self.candidates.is_empty() {
            return Err(self
                .last
                .take()
                .unwrap_or(NetError::Relay(RelayError::Unreachable)));
        }
        let entry = peer_entry(shared, pin).map_err(NetError::Store)?;
        let keys = caller_keys(shared, pin).map_err(NetError::Store)?;
        let join_tag = entry
            .tag_is_current()
            .then(|| open_secret(shared, pin, SEALED_JOIN_TAG, entry.join_tag.as_deref()))
            .flatten();
        let dialer = dialer(shared.caller.addr_policy());
        let budget = race_within();
        let targets = match self.targets.take() {
            Some(t) => t,
            None => {
                let routes: Vec<RelayRoute> =
                    self.candidates.iter().map(|c| c.route.clone()).collect();
                dialer.targets(&routes, RelayScope::Peer, budget).await
            }
        };
        let targets: Vec<RelayTarget> = targets
            .into_iter()
            .filter(|t| self.candidates.iter().any(|c| c.route == t.route))
            .collect();
        if targets.is_empty() {
            return Err(self
                .last
                .take()
                .unwrap_or(NetError::Relay(RelayError::Unreachable)));
        }
        let how = (&*keys, join_tag.as_deref(), self.class);
        let raced = dialer
            .race_targets(targets.clone(), budget, |t, deadline| async move {
                attempt(shared, pin, how, &t, deadline).await
            })
            .await;
        if let [(_, first), _] = keys[..] {
            let account = match &raced {
                Ok(won) => won.conn.2,
                // The host answered: the key got through.
                Err(RaceError::Stopped { .. }) => first,
                Err(_) => !first,
            };
            call_first(shared, pin, account);
        }
        match raced {
            Ok(won) => {
                let (passed, token, _) = won.conn;
                let mut candidate = self
                    .candidates
                    .iter()
                    .find(|c| c.route == won.target.route)
                    .cloned()
                    .unwrap_or_else(|| Candidate::new(shared, won.target.route.clone()));
                candidate.reached = Some((won.target.clone(), won.established));
                self.targets = Some(targets.into_iter().filter(|t| *t != won.target).collect());
                Ok(RelayPassed {
                    passed,
                    token,
                    started: won.established,
                    candidate,
                })
            }
            Err(RaceError::Stopped { error, .. }) => {
                self.candidates.clear();
                Err(error)
            }
            Err(RaceError::NoTargets) => Err(self
                .last
                .take()
                .unwrap_or(NetError::Relay(RelayError::Unreachable))),
            Err(RaceError::Failed { errors, .. }) => {
                self.candidates.clear();
                Err(race_failure(self.last.take(), errors))
            }
        }
    }

    /// The pipe [`RelayTries::next`] gave was not let in, with `e`: the
    /// error the tries end with at once, or `Ok` to go on with the other
    /// addresses. They end at once on the pinned host's own refusal
    /// ([`host_refused`]), and on its refusal of the relay way
    /// (`ROUTE_NOT_ALLOWED`): every relay route is that way, so none is
    /// tried after it, while the caller goes on with its other ways. A pipe
    /// that ended, a local close or a timeout moves on; a relay's
    /// `UNREACHABLE` is that relay's answer only ([`relay_failure`]).
    pub fn failed(&mut self, e: NetError) -> Result<(), NetError> {
        if host_refused(&e) || route_refused(&e) {
            self.candidates.clear();
            return Err(e);
        }
        self.last = Some(NetError::more_telling(self.last.take(), e));
        Ok(())
    }
}

/// What a relay race in which every address failed reports: the most
/// telling of every address's failure and the earlier rounds' (`last`),
/// whichever ended last ([`NetError::telling`]: another major version's
/// ALPN over a timeout).
fn race_failure<I>(last: Option<NetError>, errors: Vec<(I, NetError)>) -> NetError {
    NetError::most_telling(last.into_iter().chain(errors.into_iter().map(|(_, e)| e)))
        .unwrap_or(NetError::Relay(RelayError::Unreachable))
}

/// The relay routes, raced, the winner admitted as soon as it passed step 1.
pub async fn reach(
    shared: &Shared,
    pin: &IdentityPublicKey,
) -> Result<(Connection, Candidate), NetError> {
    let mut tries = RelayTries::new(shared, pin);
    loop {
        let relayed = tries.next(shared, pin).await?;
        let candidate = relayed.candidate().clone();
        match admit(shared, relayed).await {
            Ok(conn) => return Ok((conn, candidate)),
            Err(e) => tries.failed(e)?,
        }
    }
}

/// The connection.up route object of a relay route.
pub(crate) fn route_json(route: &RelayRoute, kind: RelayKind, bulk: bool) -> Value {
    json!({
        "kind": "relay",
        "class": if bulk { "relay_bulk" } else { "relay" },
        "relay_kind": kind.as_str(),
        "destination": shown_destination(kind, &route.relay, &route.endpoint),
        "relay": hex(&route.relay.0),
    })
}

/// Stay strictly below the app channel's 15 s `stream.open` deadline so a
/// slow bulk dial returns an error instead of being orphaned as a late open.
const BULK_DIAL_BUDGET: Duration = Duration::from_secs(12);

/// Whether bulk streams on `route` need a separate `Class::Bulk` relay
/// connection. Only Plus-hosted relays track separate interactive/bulk
/// leases; own and other relays carry bulk streams on the muxed connection.
pub(super) fn uses_bulk_companion(shared: &Shared, route: &RelayRoute) -> bool {
    relay_kind(shared, &route.relay, &route.endpoint) == RelayKind::Mousse
}

/// Look up a cached live bulk companion without waiting for a dial.
fn live_companion(entry: &BulkEntry) -> Result<Option<Arc<Connection>>, NetError> {
    match &*guard(&entry.state) {
        BulkState::Closed => Err(NetError::Closed(CloseReason::Local(ErrorCode::NoError))),
        BulkState::Open(Some(conn)) if !matches!(conn.status(), ConnStatus::Closed(_)) => {
            Ok(Some(conn.clone()))
        }
        BulkState::Open(_) => Ok(None),
    }
}

/// Store `conn` on `entry` if the main connection is still open; otherwise
/// close `conn` immediately and return `Closed`.
fn commit_companion(entry: &BulkEntry, conn: Arc<Connection>) -> Result<Arc<Connection>, NetError> {
    let mut st = guard(&entry.state);
    match &mut *st {
        BulkState::Closed => {
            drop(st);
            conn.close(ErrorCode::NoError);
            Err(NetError::Closed(CloseReason::Local(ErrorCode::NoError)))
        }
        BulkState::Open(slot) => {
            *slot = Some(conn.clone());
            Ok(conn)
        }
    }
}

/// Acquire `entry`'s dial turn using the caller's single `deadline` (so lock
/// wait and dial share `BULK_DIAL_BUDGET` instead of stacking up to 2x).
async fn lock_bulk_turn(
    entry: &BulkEntry,
    deadline: tokio::time::Instant,
) -> Result<tokio::sync::MutexGuard<'_, ()>, NetError> {
    tokio::time::timeout_at(deadline, entry.slot.lock())
        .await
        .map_err(|_| NetError::Timeout("bulk relay dial"))
}

/// Look up or create the bulk companion slot for live connection `no`
/// under `shared.core -> shared.relay.bulk`, refusing once `conn_down`
/// removed `no` so a queued `stream.open` cannot recreate a dead slot.
fn acquire_bulk_entry(shared: &Shared, no: u64) -> Result<BulkSlot, NetError> {
    let core = super::lock(&shared.core);
    if !core.conns.contains_key(&no) {
        return Err(NetError::Closed(CloseReason::Local(ErrorCode::NoError)));
    }
    Ok(guard(&shared.relay.bulk).entry(no).or_default().clone())
}

/// The bulk companion of the relay connection `no`: a second call of class
/// bulk with its own peer session (§B.6). Locked per connection `no` so
/// unrelated peers never block each other. Both waiting for the per-connection
/// lock and dialing share `BULK_DIAL_BUDGET` (12 s, under the 15 s open
/// deadline).
pub async fn bulk_companion(
    shared: &Arc<Shared>,
    no: u64,
    pin: IdentityPublicKey,
    route: RelayRoute,
) -> Result<Arc<Connection>, NetError> {
    let deadline = tokio::time::Instant::now() + BULK_DIAL_BUDGET;
    let entry = acquire_bulk_entry(shared, no)?;
    if let Some(conn) = live_companion(&entry)? {
        return Ok(conn);
    }
    let _turn = lock_bulk_turn(&entry, deadline).await?;
    if let Some(conn) = live_companion(&entry)? {
        return Ok(conn);
    }
    let conn = tokio::time::timeout_at(deadline, dial_route(shared, &pin, &route, Class::Bulk))
        .await
        .map_err(|_| NetError::Timeout("bulk relay dial"))??;
    let conn = commit_companion(&entry, Arc::new(conn))?;
    // The host opens nothing on it the caller wants.
    let watch = conn.clone();
    tokio::spawn(async move {
        while let Some(stream) = watch.accept_stream().await {
            stream.writer.reset(ErrorCode::RefusedStream);
        }
    });
    Ok(conn)
}

#[cfg(test)]
mod bulk_tests {
    use super::*;

    #[test]
    fn bulk_dial_budget_fits_under_app_open_deadline() {
        assert!(BULK_DIAL_BUDGET < Duration::from_secs(15));
    }

    #[tokio::test]
    async fn bulk_slots_are_locked_per_connection() {
        let slots: Mutex<HashMap<u64, BulkSlot>> = Mutex::new(HashMap::new());
        let first = guard(&slots).entry(1).or_default().clone();
        let second = guard(&slots).entry(2).or_default().clone();
        let _held = first.slot.lock().await;
        assert!(
            second.slot.try_lock().is_ok(),
            "holding connection 1's bulk slot must not block connection 2"
        );
    }

    #[tokio::test]
    async fn drop_companion_while_dial_holds_slot_prevents_caching() {
        let bulk: Mutex<HashMap<u64, BulkSlot>> = Mutex::new(HashMap::new());
        let entry = guard(&bulk).entry(1).or_default().clone();
        // Simulate a dial holding the per-connection async turn lock.
        let _turn = entry.slot.lock().await;
        // Call the real teardown function without waiting on the dial.
        drop_companion_in(&bulk, 1);
        assert!(guard(&bulk).is_empty());
        // A late check on the entry rejects immediately while the turn lock is still held.
        assert!(matches!(
            live_companion(&entry),
            Err(NetError::Closed(CloseReason::Local(ErrorCode::NoError)))
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn bulk_lock_wait_shares_single_dial_budget() {
        let entry = Arc::new(BulkEntry::default());
        let holder = entry.slot.lock().await;
        let deadline = tokio::time::Instant::now() + BULK_DIAL_BUDGET;
        let waiter = {
            let entry = entry.clone();
            tokio::spawn(async move { lock_bulk_turn(&entry, deadline).await.map(|_| ()) })
        };
        // Advance to just before the 12 s budget: still waiting for holder.
        tokio::time::advance(Duration::from_secs(11)).await;
        tokio::task::yield_now().await;
        assert!(!waiter.is_finished());
        // Crossing the single 12 s budget times out the waiter (never 24 s).
        tokio::time::advance(Duration::from_secs(2)).await;
        let result = waiter.await.unwrap();
        assert!(matches!(result, Err(NetError::Timeout("bulk relay dial"))));
        drop(holder);
    }
}

fn drop_companion_in(bulk: &Mutex<HashMap<u64, BulkSlot>>, no: u64) {
    let entry = guard(bulk).remove(&no);
    if let Some(entry) = entry {
        let prev = std::mem::replace(&mut *guard(&entry.state), BulkState::Closed);
        if let BulkState::Open(Some(conn)) = prev {
            conn.close(ErrorCode::NoError);
        }
    }
}

/// The main connection `no` went down: mark its companion entry closed and
/// close any cached companion immediately without waiting on an in-flight dial.
/// Called synchronously under `shared.core` by `conn_down` (and on failed
/// stream registration for a bulk companion).
pub(super) fn drop_companion(shared: &Shared, no: u64) {
    drop_companion_in(&shared.relay.bulk, no);
}

// ---------------------------------------------------------------------------
// Joining through a relay

/// The ticket's relay routes the owner approved at Connect.
pub fn join_candidates(ticket: &Ticket, approved: &[String]) -> Vec<(RelayRoute, [u8; 32])> {
    let tag = invitation_tag(&ticket.invitation, &ticket.secret);
    ticket
        .routes
        .iter()
        .filter_map(|h| RelayRoute::parse_hint(h))
        .filter(|r| approved.contains(&r.endpoint.destination()))
        .map(|r| (r, tag))
        .collect()
}

/// Dial a join circuit for `route`, racing its addresses.
pub async fn dial_join_route(
    policy: &AddrPolicy,
    route: &RelayRoute,
    tag: [u8; 32],
) -> Result<WsPipe, NetError> {
    dialer(policy)
        .race(
            std::slice::from_ref(route),
            RelayScope::Peer,
            dial_within(),
            |t, deadline| async move {
                let left = deadline.saturating_duration_since(tokio::time::Instant::now());
                dial_join(&t.addr, t.route.relay, t.route.handle, tag, left)
                    .await
                    .map_err(relay_failure)
            },
        )
        .await
        .map(|won| won.conn)
        .map_err(|e| NetError::Relay(race_error(e)))
}

/// The relay entry for the host `key` (hex) in `file`, made if missing.
fn entry_mut<'f>(file: &'f mut PeersFile, key: &str) -> &'f mut PeerRelay {
    let at = match file.peers.iter().position(|p| p.identity == key) {
        Some(at) => at,
        None => {
            file.peers.push(PeerRelay {
                identity: key.to_owned(),
                salt: hex(&random_bytes::<16>()),
                ..PeerRelay::default()
            });
            file.peers.len() - 1
        }
    };
    &mut file.peers[at]
}

/// The ticket's invitation tag, sealed for this endpoint. A join tries a
/// relay route only once it is sealed, so the way back through the relay
/// can be stored (pairing-flow design §9).
pub fn seal_join_tag(shared: &Shared, ticket: &Ticket) -> Result<String, String> {
    let tag = invitation_tag(&ticket.invitation, &ticket.secret);
    seal_secret(shared, &ticket.host_identity, SEALED_JOIN_TAG, &tag)
}

/// A join that made no completion record finished: an in-person join, or
/// one that found this device paired already. The ticket's relay hints
/// the owner approved, and their approvals, are kept with the host, even
/// when the join went another way. A new pairing (`paired`) takes the
/// next number on the host's relay entry, above its link records not
/// replayed yet, so no older link record's tag replaces its own. When it went through a relay (`via`), the sealed tag
/// is kept until the host answers `mousse-keys` for it, also when the pair
/// secret stored is from an earlier pairing.
pub fn after_join(
    shared: &Shared,
    ticket: &Ticket,
    approved: &[String],
    via: Option<&RelayRoute>,
    sealed: Option<&str>,
    paired: bool,
) {
    let key = hex(ticket.host_identity.as_bytes());
    let candidates = join_candidates(ticket, approved);
    let kept = (|| -> Result<(), String> {
        let peers = PeerStore::in_dir(&shared.info.state_dir);
        let held = peers.lock().map_err(|e| e.to_string())?;
        // A link record not replayed yet may hold a number above the
        // entry's, also one taken in this same second.
        let recorded = if paired {
            recorded_pairing(shared, &held, &key)
                .map_err(|e| e.to_string())?
                .unwrap_or(0)
        } else {
            0
        };
        {
            let _io = guard(&shared.relay.io);
            let mut file = shared.relay.files.peers()?;
            let p = entry_mut(&mut file, &key);
            for (route, _) in &candidates {
                let hint = route.to_hint();
                if !p.ticket_routes.contains(&hint) {
                    p.ticket_routes.push(hint);
                }
            }
            if paired {
                p.pairing = p.pairing.max(recorded);
                p.pairing = p.next_pairing(now());
            }
            if let (Some(_), Some(sealed)) = (via, sealed) {
                if p.pair_secret.is_none() || p.pairing > p.keys_pairing {
                    p.join_tag = Some(sealed.to_owned());
                    p.tag_pairing = p.pairing;
                }
            }
            shared.relay.files.save_peers(file)?;
        }
        let mut approvals: Vec<Approval> = Vec::new();
        for (route, _) in &candidates {
            let destination = route.endpoint.destination();
            if !approvals.iter().any(|a| a.destination == destination) {
                approvals.push(Approval {
                    identity: key.clone(),
                    destination,
                    source: "ticket".into(),
                    at: now(),
                });
            }
        }
        ApprovalStore::in_dir(&shared.info.state_dir)
            .add(&held, &approvals)
            .map_err(|e| e.to_string())
    })();
    if let Err(e) = kept {
        applog::line(format!("keeping a ticket's relay routes failed: {e}"));
    }
}

/// What a "Send link" join keeps in its completion record for the
/// ticket's relay routes the owner approved (pairing-flow design §9): the
/// hints, their destinations and the ticket's tag, `sealed` for this
/// endpoint ([`seal_join_tag`]). The pairing's number and the tag's
/// expiry are filled in once it paired ([`prepare_completion`]). A join
/// with no relay route approved gets one too, with no routes and no tag,
/// so every link pairing takes a number: a newer pairing of any kind ends
/// the tag of an older one whose record is not replayed yet.
pub fn completion_relay(
    ticket: &Ticket,
    approved: &[String],
    sealed: Option<&str>,
) -> Option<CompletionRelay> {
    // Must-fail control: the record holds no relay writes, which are made
    // after it as before, so a crash between the two loses them.
    if cfg!(mousse_control = "completion-omits-relay-admission") {
        return None;
    }
    let candidates = join_candidates(ticket, approved);
    let mut relay = CompletionRelay::default();
    let Some((_, tag)) = candidates.first() else {
        return Some(relay);
    };
    for (route, _) in &candidates {
        let hint = route.to_hint();
        if !relay.routes.contains(&hint) {
            relay.routes.push(hint);
        }
        let destination = route.endpoint.destination();
        if !relay.destinations.contains(&destination) {
            relay.destinations.push(destination);
        }
    }
    // Must-fail control: the tag is written in the clear.
    relay.join_tag = if cfg!(mousse_control = "completion-stores-clear-tag") {
        Some(hex(tag))
    } else {
        sealed.map(str::to_owned)
    };
    Some(relay)
}

/// The newest pairing number in the host `identity`'s (hex) completion
/// records: one a failed write has not replayed yet is above the number
/// on its relay entry. `None` when no record of the host has a relay part.
/// Under the peers lock `_held`.
fn recorded_pairing(
    shared: &Shared,
    _held: &PeersLock<'_>,
    identity: &str,
) -> Result<Option<u64>, NetError> {
    Ok(CompletionStore::in_dir(&shared.info.state_dir)
        .list()?
        .iter()
        .filter(|(_, r)| r.host_identity == identity)
        .filter_map(|(_, r)| r.relay.as_ref().map(|relay| relay.pairing))
        .max())
}

/// A link join paired at `at` (Unix seconds, the PAIRED time), under the
/// peers lock: the record's relay part, if there is one, takes the next
/// pairing number for the host, above its relay entry's and its other
/// records', and the tag's expiry. The replay of the record, under the
/// same lock, keeps the number on the relay entry. Nothing is written
/// here, so a relay entry that cannot be saved keeps the record (it is
/// reported `store`, and replayed later); one that cannot be read numbers
/// from the records and the clock, so its record is at worst not the
/// newest and restores no tag. The tag is restored no later than the host
/// keeps its recovery entry or the record is kept, whichever ends first.
pub fn prepare_completion(
    shared: &Shared,
    held: &PeersLock<'_>,
    ticket: &Ticket,
    at: u64,
    relay: Option<&mut CompletionRelay>,
) -> Result<(), NetError> {
    let Some(relay) = relay else {
        return Ok(());
    };
    let key = hex(ticket.host_identity.as_bytes());
    let entry = {
        let _io = guard(&shared.relay.io);
        shared
            .relay
            .files
            .peers()
            .ok()
            .and_then(|file| file.peers.into_iter().find(|p| p.identity == key))
            .unwrap_or_default()
    };
    let newest = entry
        .pairing
        .max(recorded_pairing(shared, held, &key)?.unwrap_or(0));
    let limits = limits();
    relay.pairing = PeerRelay {
        pairing: newest,
        ..PeerRelay::default()
    }
    .next_pairing(at);
    relay.tag_expires_at = at.saturating_add(limits.via_relay_rejoin_secs()).min(
        ticket
            .expires_at
            .secs()
            .saturating_add(limits.join_done_keep_secs()),
    );
    Ok(())
}

/// The host `identity` (hex) lost its grant here, which drops its
/// completion records (Phase 1b §1.3): the pairings numbered so far end,
/// also one only a record holds, so a record of one restores no relay
/// writes, also one a failed delete left behind. The end is at least 1, so
/// a record from before pairing numbers (number 0) ends too. Under the
/// peers lock `held`.
pub fn end_pairings(shared: &Shared, held: &PeersLock<'_>, identity: &str) -> Result<(), NetError> {
    let recorded = recorded_pairing(shared, held, identity)?;
    let _io = guard(&shared.relay.io);
    let mut file = shared.relay.files.peers().map_err(NetError::Store)?;
    if recorded.is_none() && !file.peers.iter().any(|p| p.identity == identity) {
        return Ok(());
    }
    let p = entry_mut(&mut file, identity);
    let ended = p.pairing.max(recorded.unwrap_or(0)).max(1);
    if p.ended == ended {
        return Ok(());
    }
    p.ended = ended;
    p.pairing = ended;
    shared.relay.files.save_peers(file).map_err(NetError::Store)
}

/// Make the relay writes of the completion record `record` again, under
/// the peers lock `held` (a removal of the host deletes the record under
/// it, so nothing is restored after one): the hints go into the host's
/// entry in `relay-peers.json`, then their destinations become `ticket`
/// approvals. Nothing is restored from a pairing that ended
/// ([`end_pairings`]). The sealed tag goes back only before it expires,
/// from the host's newest pairing, and while the host has not answered
/// `mousse-keys` for that pairing. Each write is idempotent; an error is
/// returned, so the pairing is not reported complete.
pub fn replay_completion(
    shared: &Shared,
    held: &PeersLock<'_>,
    record: &CompletionRecord,
) -> Result<(), NetError> {
    let Some(relay) = &record.relay else {
        return Ok(());
    };
    let pin = identity_from_hex(&record.host_identity)?;
    let dir = &shared.info.state_dir;
    // Must-fail control: a tag past its time, or from an older pairing, or
    // after the host's keys arrived for it, comes back.
    let retired_too = cfg!(mousse_control = "completion-replays-retired-tag");
    let tag = match relay.join_tag.as_deref() {
        // The control build wrote it in the clear.
        Some(clear) if cfg!(mousse_control = "completion-stores-clear-tag") => {
            fixed::<32>(clear).and_then(|tag| seal_secret(shared, &pin, SEALED_JOIN_TAG, &tag).ok())
        }
        tag => tag.map(str::to_owned),
    };
    let routes: Vec<&String> = relay
        .routes
        .iter()
        .filter(|h| RelayRoute::parse_hint(h).is_some())
        .collect();
    {
        let _io = guard(&shared.relay.io);
        let mut file = shared.relay.files.peers().map_err(NetError::Store)?;
        let p = entry_mut(&mut file, &record.host_identity);
        if p.ended > 0 && relay.pairing <= p.ended {
            return Ok(());
        }
        for hint in &routes {
            if !p.ticket_routes.contains(hint) {
                p.ticket_routes.push((*hint).clone());
            }
        }
        let newest = relay.pairing >= p.pairing;
        p.pairing = p.pairing.max(relay.pairing);
        let live = retired_too
            || (now() <= relay.tag_expires_at && newest && relay.pairing > p.keys_pairing);
        if let Some(tag) = tag.filter(|_| live) {
            p.join_tag = Some(tag);
            p.tag_pairing = relay.pairing;
        }
        shared
            .relay
            .files
            .save_peers(file)
            .map_err(NetError::Store)?;
    }
    crate::peer::crash_point("link-relay-routes-saved");
    let approvals: Vec<Approval> = relay
        .destinations
        .iter()
        .filter(|d| RelayEndpoint::from_destination(d).is_some())
        .map(|destination| Approval {
            identity: record.host_identity.clone(),
            destination: destination.clone(),
            source: "ticket".into(),
            at: record.at,
        })
        .collect();
    ApprovalStore::in_dir(dir).add(held, &approvals)
}

// ---------------------------------------------------------------------------
// `peers.list` and `grants.list` additions

/// What `peers.list` shows about a host's relays.
pub fn peer_json(shared: &Shared, pin: &IdentityPublicKey) -> Value {
    let Ok(entry) = peer_entry(shared, pin) else {
        return Value::Null;
    };
    let manifest = stored_manifest(&entry, pin);
    let mut routes: Vec<Value> = Vec::new();
    let approvals = approvals(shared);
    let pin_hex = hex(pin.as_bytes());
    let tickets: Vec<_> = entry
        .ticket_routes
        .iter()
        .filter_map(|r| RelayRoute::parse_hint(r))
        .collect();
    // A Mousse relay shows once, under its opaque key, approved when any of
    // its endpoints is.
    let mut push = |endpoint: &RelayEndpoint, relay: &RelayId, from: &str| {
        let kind = relay_kind(shared, relay, endpoint);
        let shown = shown_destination(kind, relay, endpoint);
        let destination = endpoint.destination();
        let source = approvals
            .iter()
            .find(|a| a.identity == pin_hex && a.destination == destination)
            .map(|a| a.source.clone());
        let ok = approved(shared, pin, &destination);
        if let Some(route) = routes
            .iter_mut()
            .find(|r| r["destination"] == shown.as_str() && r["relay"] == hex(&relay.0))
        {
            if ok {
                route["approved"] = json!(true);
            }
            if route["source"].is_null() {
                route["source"] = json!(source);
            }
            return;
        }
        routes.push(json!({
            "destination": shown,
            "relay": hex(&relay.0),
            "relay_kind": kind.as_str(),
            "from": from,
            "approved": ok,
            "source": source,
        }));
    };
    if let Some(m) = &manifest {
        for r in &m.routes {
            for e in &r.endpoints {
                push(e, &r.relay(), "manifest");
            }
        }
    }
    for route in &tickets {
        push(&route.endpoint, &route.relay, "ticket");
    }
    json!({
        "routes": routes,
        "manifest": manifest.as_ref().map(manifest_json),
        "keys": entry.pair_secret.is_some(),
        "caller": caller_fingerprint(shared, pin),
    })
}

// ---------------------------------------------------------------------------
// Requests

fn str_field<'a>(map: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    map.get(key).and_then(Value::as_str)
}

fn list_json(shared: &Shared, id: &Value) -> Value {
    let relays = shared.relay.files.relays().unwrap_or_default().relays;
    let list: Vec<Value> = relays.iter().map(|r| status_json(shared, r)).collect();
    // Mousse relays: no address leaves the helper.
    let roles = hosted::roles(shared);
    let mut managed: Vec<Value> = hosted::fleet(shared)
        .iter()
        .map(|relay| {
            json!({
                "id": relay.relay,
                "relay_key": relay.relay_key,
                "relay_kind": RelayKind::Mousse.as_str(),
                "destination": format!("{MOUSSE_RELAY_PREFIX}{}", relay.relay),
                "region": relay.region,
                "load_pct": relay.load_pct,
                "hosted": roles.iter().find(|(r, _)| *r == relay.relay).map(|(_, role)| *role),
            })
        })
        .collect();
    managed.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
    json!({"re": id, "relays": list, "managed_relays": managed, "available": shared.relay.seed().is_ok()})
}

/// Answer one request in [`OPS`].
pub fn on_request(shared: &Arc<Shared>, id: Value, op: &str, map: &Map<String, Value>) {
    let reply = match op {
        "relay.enroll" => match str_field(map, "link").map(EnrollmentLink::parse) {
            Some(Ok(link)) => {
                tokio::spawn(enroll(shared.clone(), id, link));
                return;
            }
            _ => error(&id, "bad_link", "That isn't a relay link"),
        },
        "relay.list" => {
            let shared = shared.clone();
            tokio::spawn(async move {
                hosted::read_fleet_if_missing(&shared).await;
                shared.event(list_json(&shared, &id));
            });
            return;
        }
        "relay.remove" => match str_field(map, "relay") {
            Some(relay) => remove_relay(shared, &id, relay),
            None => error(&id, "bad_request", "relay.remove needs relay (its id)"),
        },
        "relay.rotate" => match str_field(map, "relay") {
            Some(relay) if map.get("cancel").and_then(Value::as_bool) == Some(true) => {
                cancel_rotation(shared, &id, relay)
            }
            Some(relay) => rotate(shared, &id, relay),
            None => error(&id, "bad_request", "relay.rotate needs relay (its id)"),
        },
        "peer.relay.allow" | "peer.relay.disallow" => {
            let identity = str_field(map, "identity").map(identity_from_hex);
            let all = str_field(map, "destination").and_then(|d| destinations(shared, d));
            match (identity, all) {
                (Some(Ok(pin)), Some(all)) => {
                    let key = hex(pin.as_bytes());
                    let mut changed = false;
                    let mut failed = None;
                    for destination in &all {
                        let done = if op == "peer.relay.allow" {
                            allow_again(shared, &key, destination).map(|()| true)
                        } else {
                            disallow(shared, &pin, destination)
                        };
                        match done {
                            Ok(c) => changed |= c,
                            Err(e) => failed = Some(e),
                        }
                        if op == "peer.relay.disallow"
                            && !cfg!(mousse_control = "disallow-keeps-paths")
                        {
                            // Paths through it end now, not only new dials.
                            close_relay_paths(shared, &pin, destination);
                        }
                    }
                    if op == "peer.relay.allow" {
                        shared.keep.kick(super::paths::Kick::Reset(Some(pin)));
                    }
                    match failed {
                        None => json!({"re": id, "changed": changed}),
                        Some(e) => error(&id, "store_failed", e),
                    }
                }
                _ => error(
                    &id,
                    "bad_request",
                    format!(
                        "{op} needs identity (hex) and destination (relay://host:port or \
                         {MOUSSE_RELAY_PREFIX}<relay id>)"
                    ),
                ),
            }
        }
        other => error(&id, "unknown_op", format!("unknown op {other:?}")),
    };
    shared.event(reply);
}

/// `relay.enroll {link}`: register on the relay with a new key and the
/// link's code, keep it, and approve its destination.
async fn enroll(shared: Arc<Shared>, id: Value, link: EnrollmentLink) {
    let reply = match enroll_inner(&shared, &link).await {
        Ok(relay) => json!({"re": id, "relay": relay}),
        Err((e, reason)) => error(&id, e, reason),
    };
    shared.event(reply);
}

async fn enroll_inner(
    shared: &Arc<Shared>,
    link: &EnrollmentLink,
) -> Result<Value, (&'static str, String)> {
    if shared.relay.seed().is_err() {
        return Err(("unavailable", "Relays need the keystore".into()));
    }
    let relay_hex = hex(&link.relay.0);
    let endpoint = RelayEndpoint::from_route_host(link.host.clone(), link.port);
    if shared
        .relay
        .files
        .relays()
        .is_ok_and(|f| f.relays.iter().any(|r| r.relay == relay_hex))
    {
        return Err(("already", "This relay is already set up".into()));
    }
    let salt = hex(&random_bytes::<16>());
    let key = shared
        .relay
        .key(REGISTRATION_KEY_INFO, &salt)
        .map_err(|e| ("store_failed", e))?;
    let target = register_on(
        shared,
        link.relay,
        std::slice::from_ref(&endpoint),
        RelayScope::Own,
        key.clone(),
        Proof::Enroll(link.code),
    )
    .await
    .map_err(|e| (e.word(), e.to_string()))?;
    let relay = OwnRelay {
        endpoint: endpoint.to_string(),
        relay: relay_hex,
        relay_key: target.link.relay_key().map(|k| hex(k.as_bytes())),
        salt: salt.clone(),
        old: Vec::new(),
        added_at: now(),
        rotated_at: None,
        pending: None,
        chain_full: false,
        chain_drops: Vec::new(),
    };
    {
        let _io = guard(&shared.relay.io);
        let mut file = shared
            .relay
            .files
            .relays()
            .map_err(|e| ("store_failed", e))?;
        file.relays.push(relay.clone());
        shared
            .relay
            .files
            .save_relays(file)
            .map_err(|e| ("store_failed", e))?;
    }
    let me = hex(shared.info.identity.as_bytes());
    let _ = add_approval(shared, &me, &endpoint.destination(), "owner");
    guard(&shared.relay.status).insert(
        relay.relay.clone(),
        Status {
            state: "registered",
            ..Status::default()
        },
    );
    start_registration(shared, &relay, salt, Some(target));
    rebuild_manifest(shared);
    applog::line(format!("relay {} added", relay.endpoint));
    Ok(status_json(shared, &relay))
}

fn remove_relay(shared: &Arc<Shared>, id: &Value, relay: &str) -> Value {
    let relay = relay.to_lowercase();
    let removed = {
        let _io = guard(&shared.relay.io);
        let Ok(mut file) = shared.relay.files.relays() else {
            return error(id, "store_failed", "Couldn't read the relay list");
        };
        let found = file.relays.iter().find(|r| r.relay == relay).cloned();
        file.relays.retain(|r| r.relay != relay);
        if let Err(e) = shared.relay.files.save_relays(file) {
            return error(id, "store_failed", e);
        }
        found
    };
    let Some(found) = removed else {
        return error(id, "no_relay", "No such relay");
    };
    stop_registrations(shared, &relay, None);
    if !cfg!(mousse_control = "remove-keeps-sessions") {
        close_sessions(shared, &relay);
    }
    guard(&shared.relay.status).remove(&relay);
    if let Some(e) = RelayEndpoint::parse(&found.endpoint) {
        let me = hex(shared.info.identity.as_bytes());
        let _ = remove_approval(shared, &me, &e.destination());
    }
    rebuild_manifest(shared);
    json!({"re": id, "removed": true})
}

/// `relay.rotate {id}` ("New relay key", §B.4, self mode). The new key is
/// journaled first (`pending`); the current key stays current. Then
/// [`finish_rotation`] has the current key vouch for it with `SUCCESSOR`
/// until the new key registers, and only then makes it current, with the
/// old key kept registered and in the manifest through the overlap. While
/// the relay's key chain is known to be full it is refused at once.
fn rotate(shared: &Arc<Shared>, id: &Value, relay: &str) -> Value {
    let relay = relay.to_lowercase();
    if shared.relay.seed().is_err() {
        return error(id, "unavailable", "Relays need the keystore");
    }
    if guard(&shared.relay.status)
        .get(&relay)
        .is_none_or(|s| s.state != "registered")
    {
        return error(
            id,
            "not_registered",
            "The relay isn't connected; try again once it is",
        );
    }
    let updated = {
        let _io = guard(&shared.relay.io);
        let Ok(mut file) = shared.relay.files.relays() else {
            return error(id, "store_failed", "Couldn't read the relay list");
        };
        let Some(r) = file.relays.iter_mut().find(|r| r.relay == relay) else {
            return error(id, "no_relay", "No such relay");
        };
        if r.pending.is_some() {
            return error(id, "rotating", "A new key is already on its way");
        }
        if r.chain_full_until(now()).is_some() {
            return error(
                id,
                "chain_full",
                "The relay holds as many keys as it allows; try again once the old key leaves",
            );
        }
        r.chain_full = false;
        r.pending = Some(PendingKey {
            salt: hex(&random_bytes::<16>()),
            since: now(),
            cancelled: false,
        });
        let r = r.clone();
        if let Err(e) = shared.relay.files.save_relays(file) {
            return error(id, "store_failed", e);
        }
        r
    };
    tokio::spawn(finish_rotation(shared.clone(), relay));
    json!({"re": id, "relay": status_json(shared, &updated)})
}

/// `relay.rotate {relay, cancel: true}`: stop a pending rotation. The
/// current key stays. No more `SUCCESSOR`s are sent; [`finish_rotation`]
/// drops the new key once the relay refuses it, and commits it if the
/// relay took one already sent.
fn cancel_rotation(shared: &Arc<Shared>, id: &Value, relay: &str) -> Value {
    let relay = relay.to_lowercase();
    let updated = {
        let _io = guard(&shared.relay.io);
        let Ok(mut file) = shared.relay.files.relays() else {
            return error(id, "store_failed", "Couldn't read the relay list");
        };
        let Some(r) = file.relays.iter_mut().find(|r| r.relay == relay) else {
            return error(id, "no_relay", "No such relay");
        };
        let Some(pending) = r.pending.as_mut() else {
            return error(id, "not_rotating", "No new key is on its way");
        };
        pending.cancelled = true;
        let r = r.clone();
        if let Err(e) = shared.relay.files.save_relays(file) {
            return error(id, "store_failed", e);
        }
        r
    };
    shared.event(json!({"ev": "relay.state", "relay": status_json(shared, &updated)}));
    json!({"re": id, "relay": status_json(shared, &updated)})
}

/// The pending key of `relay`, as stored now.
fn stored_pending(shared: &Shared, relay: &str) -> Option<PendingKey> {
    shared
        .relay
        .files
        .relays()
        .ok()?
        .relays
        .into_iter()
        .find(|r| r.relay == relay)?
        .pending
}

/// A cancelled rotation the relay refused: it took no `SUCCESSOR`, so the
/// new key is dropped.
fn drop_cancelled(shared: &Arc<Shared>, relay: &str, salt: &str) {
    let updated = {
        let _io = guard(&shared.relay.io);
        let Ok(mut file) = shared.relay.files.relays() else {
            return;
        };
        let Some(r) = file.relays.iter_mut().find(|r| r.relay == relay) else {
            return;
        };
        if r.pending.as_ref().is_none_or(|p| p.salt != salt) {
            return;
        }
        r.pending = None;
        let r = r.clone();
        if shared.relay.files.save_relays(file).is_err() {
            return;
        }
        r
    };
    shared.event(json!({"ev": "relay.state", "relay": status_json(shared, &updated)}));
}

/// Take the pending rotation of `relay` to its end: register the new key;
/// while the relay refuses it, have the current registration send
/// `SUCCESSOR` again; once it registers, make it current. The relay gives
/// no other acknowledgement, and a `SUCCESSOR` it already took is refused,
/// so one is sent only after a refusal of the new key.
async fn finish_rotation(shared: Arc<Shared>, relay: String) {
    let wait = crate::limits::ms(limits().via_relay_rotation_retry_ms());
    loop {
        let Some(r) = shared
            .relay
            .files
            .relays()
            .ok()
            .and_then(|f| f.relays.into_iter().find(|r| r.relay == relay))
        else {
            return;
        };
        let Some(pending) = r.pending.clone() else {
            return;
        };
        let (Some(endpoint), Some(id), Ok(new_key)) = (
            RelayEndpoint::parse(&r.endpoint),
            fixed::<32>(&r.relay).map(RelayId),
            shared.relay.key(REGISTRATION_KEY_INFO, &pending.salt),
        ) else {
            return;
        };
        match register(&shared, &endpoint, id, new_key.clone()).await {
            Ok(registered) => {
                commit_rotation(&shared, &relay, &pending, registered);
                return;
            }
            Err(RelayError::Refused(_)) => {
                // Cancelled, and the relay took no SUCCESSOR: drop the key.
                // A SUCCESSOR sent just before the cancel had a full wait
                // to arrive before this try.
                if pending.cancelled {
                    drop_cancelled(&shared, &relay, &pending.salt);
                    return;
                }
                // Not taken yet: the current key vouches for it (again),
                // unless the rotation ended or was cancelled meanwhile.
                if stored_pending(&shared, &relay) != Some(pending.clone()) {
                    continue;
                }
                let registered = guard(&shared.relay.status)
                    .get(&relay)
                    .is_some_and(|s| s.state == "registered");
                let current = guard(&shared.relay.runs).get(&relay).and_then(|runs| {
                    runs.iter()
                        .find(|run| run.salt == r.salt)
                        .map(|run| run.commands.clone())
                });
                if let (true, Some(commands)) = (registered, current) {
                    let _ = commands.send(TargetCommand::Successor { new_key });
                }
            }
            Err(e) => applog::line(format!("relay {} new key: {e}", r.endpoint)),
        }
        tokio::time::sleep(wait).await;
    }
}

/// The new key registered: it becomes current, and the old key stays
/// registered and in the manifest until its overlap ends. The overlap
/// counts from the rotation's start, before any `SUCCESSOR`, less the
/// clock skew, so the old route leaves the manifest before the relay drops
/// the old key: the overlap is the smaller of `MANIFEST_OVERLAP_SECS` and
/// the relay's `RELAY_SUCCESSOR_OVERLAP_SECS`, which the new key's
/// `REGISTERED` carries. A cancelled rotation the relay took anyway
/// commits too: the relay will drop the current key.
fn commit_rotation(
    shared: &Arc<Shared>,
    relay: &str,
    pending: &PendingKey,
    registered: Registered,
) {
    let committed = {
        let _io = guard(&shared.relay.io);
        let Ok(mut file) = shared.relay.files.relays() else {
            return;
        };
        let Some(r) = file.relays.iter_mut().find(|r| r.relay == relay) else {
            return;
        };
        if r.pending.as_ref().is_none_or(|p| p.salt != pending.salt) {
            return;
        }
        let relay_overlap = registered.link.successor_overlap();
        let overlap = if cfg!(mousse_control = "relay-overlap-ignored") {
            limits().manifest_overlap_secs()
        } else {
            limits()
                .manifest_overlap_secs()
                .min(relay_overlap.unwrap_or(u64::MAX))
        };
        // The control build drops the old key at once: no overlap.
        let until = if cfg!(mousse_control = "no-overlap") {
            now()
        } else {
            (pending.since + overlap).saturating_sub(CLOCK_SKEW_SECS)
        };
        // The relay took the SUCCESSOR by now, so it drops the old key by
        // now plus its overlap (its most when it did not say).
        let dropped_by = now()
            + relay_overlap.unwrap_or(RelayLimits::DEFAULT.successor_overlap_secs())
            + CLOCK_SKEW_SECS;
        r.rotated_out(dropped_by, now());
        r.chain_full = false;
        let old = std::mem::replace(&mut r.salt, pending.salt.clone());
        r.old.push(OldKey { salt: old, until });
        r.rotated_at = Some(now());
        r.pending = None;
        let r = r.clone();
        if shared.relay.files.save_relays(file).is_err() {
            return;
        }
        r
    };
    start_registration(shared, &committed, committed.salt.clone(), Some(registered));
    set_status(
        shared,
        relay,
        Status {
            state: "registered",
            ..Status::default()
        },
    );
    end_overlaps(shared);
    rebuild_manifest(shared);
    applog::line(format!("relay {} has the new key", committed.endpoint));
}

/// Old keys whose overlap ended leave the manifest and stop registering.
fn end_overlaps(shared: &Arc<Shared>) {
    let t = now();
    let ended: Vec<(String, String)> = {
        let _io = guard(&shared.relay.io);
        let Ok(mut file) = shared.relay.files.relays() else {
            return;
        };
        let mut ended = Vec::new();
        for r in &mut file.relays {
            for o in r.old.iter().filter(|o| o.until <= t) {
                ended.push((r.relay.clone(), o.salt.clone()));
            }
            r.old.retain(|o| o.until > t);
        }
        if !ended.is_empty() {
            let _ = shared.relay.files.save_relays(file);
        }
        ended
    };
    for (relay, salt) in &ended {
        stop_registrations(shared, relay, Some(salt));
    }
    if !ended.is_empty() {
        rebuild_manifest(shared);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A refusal of one way is not the host refusing this device: the dial
    /// goes on with the other routes. The host's own refusals still are.
    #[test]
    fn a_route_refusal_is_not_the_host_refusing_the_device() {
        let peer = |code| NetError::Closed(CloseReason::Peer(code));
        assert!(!host_refused(&peer(ErrorCode::RouteNotAllowed)));
        assert!(host_refused(&peer(ErrorCode::NotAuthorized)));
        assert!(host_refused(&peer(ErrorCode::GrantRevoked)));
        // Another major version's ALPN came before step 1, from whatever
        // answered there: one address's answer, not the host's.
        let alpn = || NetError::Version {
            reason: CloseReason::Peer(ErrorCode::UnsupportedVersion),
            peer_minor: None,
        };
        assert!(!host_refused(&alpn()));
        assert!(matches!(step1_failure(alpn()), Attempt::Answer(_)));
    }

    #[test]
    fn mousse_keys_refuses_an_account_grant() {
        use mousse_net_core::account::{AccountId, EndpointId};
        use mousse_net_core::grants::{Grant, GrantId, OwnerRef, Role};
        use mousse_net_core::identity::SoftwareKey;
        let key = SoftwareKey::from_secret_bytes(&[3; 32])
            .unwrap()
            .public_key();
        let grant = |source| Grant {
            id: GrantId(1),
            identity: key,
            name: "phone".into(),
            role: Role::owner(),
            ways: mousse_net_core::route_select::WaySet::ALL,
            revision: 1,
            source,
            authorizing_owner: OwnerRef([1; 16]),
            adopted_into: None,
            granted_at: mousse_net_core::UnixTime(0),
            expires_at: None,
            enrolled_by: None,
            direct: false,
        };
        assert!(keys_allowed(&grant(GrantSource::Local)));
        assert!(!keys_allowed(&grant(GrantSource::Account {
            automatic: None,
            account: AccountId([1; 16]),
            endpoint: EndpointId([2; 16]),
            agreement: key,
        })));
    }

    /// A relayed pipe that passed step 1 and was not let in: the pinned
    /// host's own refusal ends the relay tries at once, so no later address
    /// or route replaces it; anything else moves on.
    #[test]
    fn only_the_hosts_own_refusal_ends_the_relay_tries() {
        let peer = |code| NetError::Closed(CloseReason::Peer(code));
        let rows = [
            (peer(ErrorCode::NotAuthorized), true),
            (peer(ErrorCode::GrantRevoked), true),
            (peer(ErrorCode::UnsupportedVersion), true),
            // The relay way refused: no relay route is tried after it.
            (peer(ErrorCode::RouteNotAllowed), true),
            (
                NetError::Version {
                    reason: CloseReason::Peer(ErrorCode::UnsupportedVersion),
                    peer_minor: Some(2),
                },
                true,
            ),
            (peer(ErrorCode::InternalError), false),
            (NetError::Closed(CloseReason::PipeClosed), false),
            (NetError::Closed(CloseReason::Io("reset".into())), false),
            (NetError::Closed(CloseReason::Unresponsive), false),
            (
                NetError::Closed(CloseReason::Local(ErrorCode::NotAuthorized)),
                false,
            ),
            (NetError::Timeout("peer TLS through the relay"), false),
            (NetError::Relay(RelayError::Unreachable), false),
        ];
        for (e, ends) in rows {
            let text = e.to_string();
            let mut tries = RelayTries::among(Vec::new(), Class::Interactive);
            match tries.failed(e) {
                Err(back) => {
                    assert!(ends, "{text} ended the tries");
                    assert_eq!(back.to_string(), text);
                }
                Ok(()) => {
                    assert!(!ends, "{text} did not end the tries");
                    assert_eq!(tries.last.map(|e| e.to_string()), Some(text));
                }
            }
        }
    }

    /// Of the relay addresses that all failed, the most telling failure is
    /// reported, not the one that ended last: another major version's
    /// ALPN over a later timeout or `UNREACHABLE`, in one race and across
    /// rounds.
    #[test]
    fn a_failed_relay_race_reports_the_most_telling_failure() {
        let alpn = || NetError::Version {
            reason: CloseReason::Peer(ErrorCode::UnsupportedVersion),
            peer_minor: None,
        };
        let at_alpn = |e: &NetError| mousse_net_io::caller::refused_at_alpn(e);
        let raced = race_failure(
            None,
            vec![
                ((), alpn()),
                ((), NetError::Timeout("peer TLS through the relay")),
                ((), NetError::Relay(RelayError::Unreachable)),
            ],
        );
        assert!(at_alpn(&raced), "{raced}");
        let later = race_failure(
            Some(alpn()),
            vec![((), NetError::Relay(RelayError::Unreachable))],
        );
        assert!(at_alpn(&later), "{later}");
        // A wrong peer key through an approved relay is an identity
        // failure: a later timeout never hides it.
        let key = race_failure(
            None,
            vec![
                (
                    (),
                    NetError::PeerCertificate(
                        mousse_net_core::session_cert::CertError::PinMismatch,
                    ),
                ),
                ((), NetError::Timeout("peer TLS through the relay")),
            ],
        );
        assert!(
            matches!(
                key,
                NetError::PeerCertificate(mousse_net_core::session_cert::CertError::PinMismatch)
            ),
            "{key}"
        );
        // Reaching a relay itself: a relay whose key is not the pinned one
        // over a later timeout.
        let relay = race_error(RaceError::Failed {
            errors: vec![((), RelayError::WrongRelay), ((), RelayError::Timeout)],
            timed_out: false,
        });
        assert!(matches!(relay, RelayError::WrongRelay), "{relay}");
        let mut tries = RelayTries::among(Vec::new(), Class::Interactive);
        tries.failed(alpn()).unwrap();
        tries
            .failed(NetError::Timeout("peer TLS through the relay"))
            .unwrap();
        assert!(tries.last.as_ref().is_some_and(at_alpn));
    }

    /// The two rules together: a relay's `UNREACHABLE` is that relay's
    /// answer, and the tries go on with the others, while the host's
    /// `ROUTE_NOT_ALLOWED` (its grant leaves out the relay way) ends every
    /// relay route at once, after admission and during a race alike,
    /// without reading as the host refusing the device: the dial goes on
    /// with its direct ways.
    #[test]
    fn unreachable_skips_one_relay_and_a_refused_relay_way_ends_them_all() {
        let candidate = |relay, ep: &str| Candidate {
            from_ticket: false,
            route: RelayRoute {
                relay,
                handle: [10; 32],
                endpoint: RelayEndpoint::parse(ep).unwrap(),
            },
            kind: RelayKind::Other,
            reached: None,
        };
        let mut tries = RelayTries::among(
            vec![
                candidate(RelayId([1; 32]), "208.84.103.64:7443"),
                candidate(RelayId([2; 32]), "208.84.103.65:7443"),
            ],
            Class::Interactive,
        );
        // One relay's UNREACHABLE: its answer, the others still raced.
        assert!(matches!(
            relay_failure(RelayError::Unreachable),
            Attempt::Answer(_)
        ));
        assert!(tries
            .failed(NetError::Relay(RelayError::Unreachable))
            .is_ok());
        assert_eq!(tries.candidates.len(), 2);
        assert!(matches!(
            step1_failure(NetError::Relay(RelayError::Unreachable)),
            Attempt::Answer(_)
        ));
        // The relay way refused: during a race it stops the race, and
        // after admission it ends every relay route.
        let refused = || NetError::Closed(CloseReason::Peer(ErrorCode::RouteNotAllowed));
        assert!(matches!(step1_failure(refused()), Attempt::Final(_)));
        let back = tries.failed(refused()).unwrap_err();
        assert!(route_refused(&back));
        assert!(!host_refused(&back), "the dial goes on with its other ways");
        assert!(tries.candidates.is_empty());
    }

    /// Waiting account phones follow every granted caller and only fill
    /// the room the cap leaves; one already listed is not listed twice.
    #[test]
    fn waiting_phones_follow_granted_callers_within_the_cap() {
        let fp = |i: u16| {
            let mut f = [0u8; 32];
            f[..2].copy_from_slice(&i.to_be_bytes());
            f
        };
        let granted: Vec<[u8; 32]> = (0..3).map(fp).collect();
        let pending = vec![fp(100), fp(1), fp(101)];
        assert_eq!(
            allow_callers(granted.clone(), pending),
            vec![fp(0), fp(1), fp(2), fp(100), fp(101)]
        );
        let max = ALLOW_CALLERS_MAX as u16;
        let full: Vec<[u8; 32]> = (0..max - 1).map(fp).collect();
        let got = allow_callers(full.clone(), vec![fp(1000), fp(1001)]);
        assert_eq!(got.len(), ALLOW_CALLERS_MAX);
        assert_eq!(&got[..full.len()], &full[..]);
        assert_eq!(got.last(), Some(&fp(1000)));
        let over: Vec<[u8; 32]> = (0..max + 5).map(fp).collect();
        let got = allow_callers(over, vec![fp(2000)]);
        assert_eq!(got.len(), ALLOW_CALLERS_MAX);
        assert!(!got.contains(&fp(2000)));
    }

    /// A full chain has room again once its oldest rotated-out key leaves,
    /// not only once the newest does.
    #[test]
    fn a_full_chain_frees_up_when_the_oldest_rotated_out_key_leaves() {
        let mut r = OwnRelay {
            endpoint: String::new(),
            relay: String::new(),
            relay_key: None,
            salt: String::new(),
            old: Vec::new(),
            added_at: 0,
            rotated_at: None,
            pending: None,
            chain_full: false,
            chain_drops: Vec::new(),
        };
        r.rotated_out(1_000, 10);
        r.rotated_out(2_000, 20);
        assert_eq!(r.chain_full_until(30), None, "not full");
        r.chain_now_full(30);
        assert_eq!(r.chain_full_until(30), Some(1_000));
        assert_eq!(r.chain_full_until(1_500), None, "the oldest left");
        // A key dropped by now is forgotten at the next rotation.
        r.rotated_out(3_000, 1_500);
        assert_eq!(r.chain_drops, vec![2_000, 3_000]);
        // Full again: the oldest key still in the chain counts.
        r.chain_now_full(1_600);
        assert_eq!(r.chain_full_until(1_600), Some(2_000));
    }
}
