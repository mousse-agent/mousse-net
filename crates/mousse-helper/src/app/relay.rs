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
use std::net::{IpAddr, SocketAddr};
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
use mousse_net_core::{ConnectionId, ErrorCode};
use mousse_net_io::caller::route_refused;
use mousse_net_io::pipe::{test_egress, AddrClass, AddrPolicy};
use mousse_net_io::relay::{
    dial_join, AllowSet, Proof, RelayAddr, RelayError, TargetCommand, TargetEvent, TargetLink,
    WsPipe,
};
use mousse_net_io::rng::random_bytes;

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

/// The engine stream a caller opens to enroll its caller key.
pub const KEYS_LABEL: &str = "mousse-keys";
/// The engine stream a host opens to send its manifest.
pub const MANIFEST_LABEL: &str = "mousse-manifest";
/// The wire minor version that has both.
pub const KEYS_MINOR: u64 = 1;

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

/// The registration or trusted directory that identified a relay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RelaySource {
    MousseId,
    UserConfigured,
}

impl RelaySource {
    fn as_str(self) -> &'static str {
        match self {
            Self::MousseId => "mousse_id",
            Self::UserConfigured => "user_configured",
        }
    }
}

struct FleetRelay {
    key: PublicKey,
    region: String,
    endpoints: Vec<String>,
}

struct FleetSnapshot {
    endpoint: [u8; 16],
    by_id: HashMap<RelayId, FleetRelay>,
}

/// The relay side of one app channel.
pub struct State {
    seed: Result<Zeroizing<[u8; 32]>, String>,
    files: Files,
    /// File read-change-write steps run one at a time.
    io: Mutex<()>,
    allow: watch::Sender<AllowSet>,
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
    bulk: tokio::sync::Mutex<HashMap<u64, Arc<Connection>>>,
    /// Inbound sessions through each own relay (by relay id), by
    /// connection number, so removing the relay ends them.
    sessions: Mutex<HashMap<String, HashSet<u64>>>,
    /// The hosted relays' registrations (Phase 4).
    hosted: Mutex<hosted::Runtime>,
    fleet: Mutex<Option<FleetSnapshot>>,
    preferred: Mutex<HashMap<RelayId, RelayEndpoint>>,
    fleet_refresh: tokio::sync::Mutex<Option<([u8; 16], tokio::time::Instant)>>,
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
            runs: Mutex::new(HashMap::new()),
            status: Mutex::new(HashMap::new()),
            invites: Mutex::new(Vec::new()),
            join_circuits: Mutex::new(HashMap::new()),
            manifest: Mutex::new(None),
            manifest_sent: Mutex::new(HashSet::new()),
            bulk: tokio::sync::Mutex::new(HashMap::new()),
            sessions: Mutex::new(HashMap::new()),
            hosted: Mutex::new(hosted::Runtime::default()),
            fleet: Mutex::new(None),
            preferred: Mutex::default(),
            fleet_refresh: tokio::sync::Mutex::new(None),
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

fn connect_budget(endpoint: &RelayEndpoint, front_available: bool) -> Duration {
    if endpoint.front.is_none() && front_available {
        dial_within().min(Duration::from_secs(2))
    } else {
        dial_within()
    }
}

fn dial_within() -> Duration {
    crate::limits::ms(limits().via_relay_dial_ms())
}

// ---------------------------------------------------------------------------
// Address classes (Phase 1b §1.2)

/// Whether a relay endpoint address of `class` may be dialled. The owner's
/// own relay (`own`) may be any class the policy dials; a peer's relay
/// route only public or tailnet (§B.11), so a host's ticket or manifest
/// cannot point its callers at their LAN. Debug builds also take loopback,
/// for tests on one computer.
pub(super) fn relay_class_ok(class: AddrClass, own: bool, loopback: bool) -> bool {
    match class {
        AddrClass::Forbidden => false,
        AddrClass::Public | AddrClass::Tailnet => true,
        AddrClass::Lan => own || (loopback && cfg!(debug_assertions)),
    }
}

/// Resolve an endpoint once and keep the addresses that may be dialled,
/// each classed by the caller's address policy (Phase 1b §1.2). A check's
/// egress fence (debug builds) applies here too.
async fn resolve(
    policy: &AddrPolicy,
    endpoint: &RelayEndpoint,
    own: bool,
) -> Result<Vec<RelayAddr>, RelayError> {
    let fenced = |e: NetError| RelayError::Io(std::io::Error::other(e.to_string()));
    let name = match &endpoint.host {
        mousse_net_core::relay_endpoint::EndpointHost::Dns(name) => Some(name.clone()),
        _ => None,
    };
    let addrs: Vec<SocketAddr> = match &name {
        Some(name) => {
            test_egress::check_name(name, endpoint.port).map_err(fenced)?;
            tokio::net::lookup_host((name.as_str(), endpoint.port))
                .await
                .map_err(RelayError::Io)?
                .collect()
        }
        None => match endpoint.host_text().parse::<IpAddr>() {
            Ok(ip) => vec![SocketAddr::new(ip, endpoint.port)],
            Err(_) => Vec::new(),
        },
    };
    let mut out = Vec::new();
    let mut fence = None;
    for addr in addrs {
        let class = policy.class_of(addr);
        let loopback = addr.ip().to_canonical().is_loopback();
        if !relay_class_ok(class, own, loopback) {
            continue;
        }
        if let Err(e) = test_egress::check_ip(addr.ip(), addr.port()) {
            fence = Some(fenced(e));
            continue;
        }
        out.push(RelayAddr {
            addr,
            name: name.clone(),
            front: endpoint.front.clone(),
            udp_ip: None,
        });
    }
    match (out.is_empty(), fence) {
        (true, Some(e)) => Err(e),
        _ => Ok(out),
    }
}

/// Through a front, the relay's own IPv4 address (relay observation is
/// IPv4 only): the first one any direct endpoint among `endpoints` (the same
/// relay's) gives, classed by `policy` as a relay address is. Each fronted
/// address then observes there (`relay.md` 16). The lookups share one
/// dial-length bound; without an answer the link speaks version 1.
pub(super) async fn with_udp_ip(
    policy: &AddrPolicy,
    addrs: &mut [RelayAddr],
    endpoints: &[RelayEndpoint],
) {
    if addrs.iter().all(|a| a.front.is_none()) {
        return;
    }
    let find = async {
        for direct in endpoints.iter().filter(|e| e.front.is_none()) {
            if let Ok(found) = resolve(policy, direct, false).await {
                if let Some(a) = found.iter().find(|a| a.addr.is_ipv4()) {
                    return Some(a.addr.ip());
                }
            }
        }
        None
    };
    let ip = tokio::time::timeout(dial_within(), find)
        .await
        .ok()
        .flatten();
    for a in addrs.iter_mut().filter(|a| a.front.is_some()) {
        a.udp_ip = ip;
    }
}

/// The endpoints this binding's Plus fleet lists for `relay`.
fn fleet_endpoints(shared: &Shared, relay: &RelayId) -> Vec<RelayEndpoint> {
    with_fleet(shared, |fleet| {
        fleet.by_id.get(relay).map(|r| {
            r.endpoints
                .iter()
                .filter_map(|e| RelayEndpoint::parse(e))
                .collect()
        })
    })
    .flatten()
    .unwrap_or_default()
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
        && with_fleet(shared, |fleet| {
            fleet.by_id.values().any(|r| {
                r.endpoints
                    .iter()
                    .filter_map(|e| RelayEndpoint::parse(e))
                    .any(|e| e.destination() == destination)
            })
        })
        .unwrap_or(false)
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
        "relay_source": RelaySource::UserConfigured.as_str(),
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
    let mut fleet = tokio::time::interval(Duration::from_secs(limits().plus_fleet_refresh_secs()));
    fleet.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            changed = removals.changed() => {
                if changed.is_err() {
                    return;
                }
                on_removal(&shared).await;
            }
            _ = fleet.tick() => {
                tokio::spawn(refresh_fleet(shared.clone()));
            }
            _ = tick.tick() => {
                // The helper can become linked between fleet ticks.
                if let Some(endpoint) = fleet_endpoint(&shared) {
                    if shared.relay.fleet_refresh.try_lock().is_ok_and(|last|
                        last.is_none_or(|(previous, _)| previous != endpoint))
                    {
                        tokio::spawn(refresh_fleet(shared.clone()));
                    }
                }
                refresh_allow(&shared);
                end_overlaps(&shared);
                renew_manifest(&shared);
            }
        }
    }
}

fn fleet_endpoint(shared: &Shared) -> Option<[u8; 16]> {
    shared.engine.plus()?.endpoint_id()
}

fn with_fleet<T>(shared: &Shared, read: impl FnOnce(&FleetSnapshot) -> T) -> Option<T> {
    let endpoint = fleet_endpoint(shared)?;
    let fleet = guard(&shared.relay.fleet);
    fleet
        .as_ref()
        .filter(|fleet| fleet.endpoint == endpoint)
        .map(read)
}

async fn refresh_fleet(shared: Arc<Shared>) {
    let Some(plus) = shared.engine.plus() else {
        return;
    };
    let Some(endpoint) = plus.endpoint_id() else {
        return;
    };
    let Ok(mut last) = shared.relay.fleet_refresh.try_lock() else {
        return;
    };
    let now = tokio::time::Instant::now();
    let refresh = Duration::from_secs(limits().plus_fleet_refresh_secs());
    if last.is_some_and(|(previous, at)| previous == endpoint && now < at + refresh) {
        return;
    }
    *last = Some((endpoint, now));
    if let Ok(rows) = plus.relays().await {
        let by_id = rows
            .into_iter()
            .filter_map(|(key, region, endpoints)| {
                let key = PublicKey::from_sec1(&key).ok()?;
                Some((
                    RelayId::of(&key),
                    FleetRelay {
                        key,
                        region,
                        endpoints,
                    },
                ))
            })
            .collect();
        if plus.endpoint_id() == Some(endpoint) {
            *guard(&shared.relay.fleet) = Some(FleetSnapshot { endpoint, by_id });
        }
    }
}

fn route_source(shared: &Shared, relay: &RelayId, configured: bool) -> Option<RelaySource> {
    if with_fleet(shared, |fleet| fleet.by_id.contains_key(relay)).unwrap_or(false) {
        Some(RelaySource::MousseId)
    } else {
        configured.then_some(RelaySource::UserConfigured)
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
    first: Option<TargetLink>,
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
    mut first: Option<TargetLink>,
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
            Ok(link) => {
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
                hold(&shared, &relay.relay, &salt, link, &mut commands).await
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

/// Register this helper's accept leg at a relay. Every path that registers
/// goes through here, so each leg asks for an observe token when direct
/// QUIC is on (the host's public address comes from it, §4.2).
pub(crate) async fn register_target(
    shared: &Shared,
    addr: &RelayAddr,
    id: RelayId,
    key: Arc<RelayClientKey>,
    proof: Proof,
) -> Result<TargetLink, RelayError> {
    let link = TargetLink::register(addr, id, key, proof, dial_within()).await?;
    Ok(link.with_observe(shared.quic.puncher().is_some()))
}

async fn register(
    shared: &Shared,
    endpoint: &RelayEndpoint,
    id: RelayId,
    key: Arc<RelayClientKey>,
) -> Result<TargetLink, RelayError> {
    // The owner pasted this endpoint: any class it resolves to is theirs.
    let addrs = resolve(shared.caller.addr_policy(), endpoint, true).await?;
    let mut last = RelayError::Unreachable;
    for addr in addrs {
        match register_target(shared, &addr, id, key.clone(), Proof::Register).await {
            Ok(link) => return Ok(link),
            Err(e) => last = e,
        }
    }
    Err(last)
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
                        (relay.to_owned(), RelaySource::UserConfigured),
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
        (relay, RelaySource::MousseId),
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
    (relay, source): (String, RelaySource),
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
    let destination = destination_of(&shared, &relay);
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
                "relay_source": source.as_str(),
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
    let mut listed = Vec::new();
    let mut over = Vec::new();
    for g in grants {
        // Must-fail control (tests only): a grant without the relay way is
        // listed too.
        if !g.ways.contains(mousse_net_core::route_select::Way::Relay)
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
            .is_some_and(|g| !g.ways.contains(mousse_net_core::route_select::Way::Relay))
    };
    if listed.iter().any(|(g, _)| *g == grant) {
        "listed"
    } else if over.contains(&grant) {
        "limit"
    } else if relay_off() {
        "way_off"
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

/// Host: a caller enrolls its caller key for this pairing.
/// Whether `mousse-keys` may enroll a caller key for `grant`: pairing
/// grants only. An account grant's caller key and slot come from the
/// account pair secret (docs/account-trust-design.md §7.1).
fn keys_allowed(grant: &mousse_net_core::grants::Grant) -> bool {
    grant.source == GrantSource::Local || cfg!(mousse_control = "account-keys-enroll")
}

pub async fn serve_keys(shared: Arc<Shared>, conn: Arc<Connection>, stream: MuxStream) {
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
    let Some(grant) = shared.host.grant_of(conn.id()) else {
        refuse(ErrorCode::RefusedStream, "no live grant on the connection");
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
        if shared.host.grant_of(conn.id()).map(|g| g.id) != Some(grant.id) {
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

/// The fingerprint of this device's caller key for `pin` (tests and
/// `peers.list`).
pub fn caller_fingerprint(shared: &Shared, pin: &IdentityPublicKey) -> Option<String> {
    caller_key(shared, pin)
        .ok()
        .map(|k| hex(&k.public_key().fingerprint()))
}

/// Caller: on every new outbound connection, enroll the caller key, beside
/// the app's streams (an engine stream takes an engine place, not one of
/// the app's). The host keeps the same pair secret for the same grant, so
/// this only confirms a key it has; it fills in an answer that is missing,
/// heals a host that lost its copy, and is a caller stream, after which
/// the host may open `mousse-manifest` (the engine lets a host open
/// streams only once its caller has opened one).
pub async fn ensure_keys(shared: &Arc<Shared>, conn: &Connection) {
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
        // A host from before minor 1 has no `mousse-keys`.
        if conn.hello_minor().await.unwrap_or(0) < KEYS_MINOR {
            return Err("the host has no relay keys".to_owned());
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
        }
        Ok(false) => {}
    }
}

/// Host: send the current manifest on an inbound connection (once the
/// caller has opened a stream on it).
pub fn send_manifest(shared: &Arc<Shared>, no: u64, conn: Arc<Connection>) {
    if guard(&shared.relay.manifest).is_none() {
        return;
    }
    let shared = shared.clone();
    tokio::spawn(async move {
        // A caller from before minor 1 resets streams a host opens.
        if conn.hello_minor().await.unwrap_or(0) < KEYS_MINOR {
            return;
        }
        let Some((_, envelope)) = guard(&shared.relay.manifest).clone() else {
            return;
        };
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

/// A connection went down: forget what was sent on it.
pub fn conn_gone(shared: &Shared, no: u64) {
    guard(&shared.relay.manifest_sent).remove(&no);
    for list in guard(&shared.relay.sessions).values_mut() {
        list.remove(&no);
    }
}

fn broadcast_manifest(shared: &Arc<Shared>) {
    guard(&shared.relay.manifest_sent).clear();
    let inbound: Vec<(u64, Arc<Connection>)> = super::lock(&shared.core)
        .conns
        .iter()
        .filter(|(_, e)| e.inbound && e.caller_opened)
        .map(|(no, e)| (*no, e.conn.clone()))
        .collect();
    for (no, conn) in inbound {
        send_manifest(shared, no, conn);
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
    let mut offered = Vec::new();
    for r in &manifest.routes {
        for e in &r.endpoints {
            let destination = e.destination();
            if !approved(shared, &pin, &destination) && !offered.contains(&destination) {
                offered.push(destination);
            }
        }
    }
    shared.event(json!({
        "ev": "peer.manifest",
        "identity": hex(pin.as_bytes()),
        "manifest": manifest_json(&manifest),
    }));
    for destination in offered {
        shared.event(json!({
            "ev": "peer.relay.offered",
            "identity": hex(pin.as_bytes()),
            "destination": destination,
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
    source: Option<RelaySource>,
}

impl Candidate {
    fn remaining_group<'a>(&self, pending: &'a [Self]) -> &'a [Self] {
        let n = pending
            .iter()
            .take_while(|c| {
                c.from_ticket == self.from_ticket
                    && c.route.relay == self.route.relay
                    && c.route.handle == self.route.handle
            })
            .count();
        &pending[..n]
    }

    fn new(shared: &Shared, route: RelayRoute, configured: bool) -> Self {
        let source = route_source(shared, &route.relay, configured);
        Self {
            route,
            source,
            from_ticket: false,
        }
    }

    /// Whether it is a Mousse ID (Plus) relay: the host is Plus-linked.
    pub(super) fn is_mousse_id(&self) -> bool {
        self.source == Some(RelaySource::MousseId)
    }

    pub(super) fn route_json(&self) -> Value {
        let mut value = route_json(&self.route, false);
        if let Some(source) = self.source {
            value["relay_source"] = json!(source.as_str());
        }
        value
    }
}

fn direct_probes(routes: Vec<Candidate>, relay: RelayId) -> Vec<RelayEndpoint> {
    let mut targets = Vec::new();
    for c in routes {
        let endpoint = c.route.endpoint;
        if c.route.relay == relay && endpoint.front.is_none() && !targets.contains(&endpoint) {
            targets.push(endpoint);
        }
    }
    targets
}

// Only published outbound paths run this future. Closing the session
// cancels it, including an in-flight resolve or pinned handshake.
pub(super) async fn probe_outbound(shared: &Shared, no: u64, pin: &IdentityPublicKey) {
    loop {
        tokio::time::sleep(Duration::from_secs(60)).await;
        let via = super::lock(&shared.core)
            .conns
            .get(&no)
            .and_then(|e| e.via.clone());
        let Some(via) = via.filter(|r| r.endpoint.front.is_some()) else {
            return;
        };
        if guard(&shared.relay.preferred).get(&via.relay) != Some(&via.endpoint) {
            return;
        }
        for direct in direct_probes(candidates(shared, pin), via.relay) {
            let Ok(addrs) = resolve(shared.caller.addr_policy(), &direct, false).await else {
                continue;
            };
            for addr in addrs {
                if !approved(shared, pin, &direct.destination()) {
                    break;
                }
                if mousse_net_io::relay::RelayLink::connect(&addr, via.relay, dial_within())
                    .await
                    .is_ok()
                {
                    let mut prefs = guard(&shared.relay.preferred);
                    if prefs.get(&via.relay) == Some(&via.endpoint) {
                        prefs.insert(via.relay, direct);
                    }
                    return;
                }
            }
        }
    }
}

// Preserve source, relay and handle priority. Only reorder alternatives
// for the same registration after filtering destinations for approval.
fn prefer_working(routes: &mut [Candidate], preferred: &HashMap<RelayId, RelayEndpoint>) {
    for group in routes
        .chunk_by_mut(|a, b| a.route.relay == b.route.relay && a.route.handle == b.route.handle)
    {
        if let Some(best) = preferred.get(&group[0].route.relay) {
            group.sort_by_key(|c| &c.route.endpoint != best);
        }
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
    let configured: HashSet<_> = entry
        .ticket_routes
        .iter()
        .filter_map(|hint| RelayRoute::parse_hint(hint).map(|route| route.relay))
        .collect();
    if let Some(m) = stored_manifest(&entry, pin) {
        let is_stale = m.is_stale(t);
        for r in &m.routes {
            for route in r.routes() {
                let ok = cfg!(mousse_control = "manifest-unapproved")
                    || approved(shared, pin, &route.endpoint.destination());
                if !ok {
                    continue;
                }
                let is_configured = configured.contains(&route.relay);
                let candidate = Candidate::new(shared, route, is_configured);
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
    let manifest_len = fresh.len();
    for hint in &entry.ticket_routes {
        if let Some(route) = RelayRoute::parse_hint(hint) {
            if approved(shared, pin, &route.endpoint.destination())
                && !fresh.iter().any(|c| c.route == route)
            {
                let mut ticket = Candidate::new(shared, route, true);
                ticket.from_ticket = true;
                fresh.push(ticket);
            }
        }
    }
    prefer_working(&mut fresh[manifest_len..], &guard(&shared.relay.preferred));
    prefer_working(&mut fresh[..manifest_len], &guard(&shared.relay.preferred));
    prefer_working(&mut stale, &guard(&shared.relay.preferred));
    fresh.extend(stale);
    fresh
}

/// One relay route's tries, an address at a time, each up to step 1
/// pinned to the host: `CALL` with the caller key, or, when the relay does
/// not admit it and the ticket's tag is still current, `JOIN` with the
/// tag; then the peer TLS. `CALL` comes first because the host may list
/// the key before this device stored the pair secret, and then holds the
/// tag no more. Nothing is admitted into the host's session here.
struct RouteTries {
    retry_queued: bool,
    front_available: bool,
    candidate: Candidate,
    class: Class,
    key: Arc<RelayClientKey>,
    join_tag: Option<Zeroizing<[u8; 32]>>,
    addrs: std::vec::IntoIter<RelayAddr>,
}

impl RouteTries {
    /// The route's approval, caller key and tag as they are now, and the
    /// relay's addresses.
    async fn new(
        shared: &Shared,
        pin: &IdentityPublicKey,
        candidate: Candidate,
        class: Class,
    ) -> Result<Self, NetError> {
        let route = &candidate.route;
        // Every dial, a bulk companion's too, needs the approval as it is now.
        let destination = route.endpoint.destination();
        if !cfg!(mousse_control = "manifest-unapproved") && !approved(shared, pin, &destination) {
            return Err(NetError::Forbidden(format!(
                "{destination} is not approved for this host"
            )));
        }
        let entry = peer_entry(shared, pin).map_err(NetError::Store)?;
        let key = caller_key(shared, pin).map_err(NetError::Store)?;
        let join_tag = entry
            .tag_is_current()
            .then(|| open_secret(shared, pin, SEALED_JOIN_TAG, entry.join_tag.as_deref()))
            .flatten();
        let mut addrs = resolve(shared.caller.addr_policy(), &route.endpoint, false).await?;
        with_udp_ip(
            shared.caller.addr_policy(),
            &mut addrs,
            &fleet_endpoints(shared, &route.relay),
        )
        .await;
        if addrs.is_empty() {
            return Err(NetError::Relay(RelayError::Unreachable));
        }
        Ok(Self {
            retry_queued: false,
            front_available: false,
            candidate,
            class,
            key,
            join_tag,
            addrs: addrs.into_iter(),
        })
    }

    /// The next address, up to step 1; `None` once every address was
    /// tried.
    async fn next(
        &mut self,
        shared: &Shared,
        pin: &IdentityPublicKey,
    ) -> Option<Result<RelayPassed, NetError>> {
        let addr = self.addrs.next()?;
        let route = &self.candidate.route;
        // With direct QUIC on, offer relay v2 so the leg gets an observe
        // token for the punch (§2).
        let called = mousse_net_io::relay::dial_call_with_limits(
            &addr,
            route.relay,
            route.handle,
            &self.key,
            self.class,
            (
                dial_within(),
                connect_budget(&route.endpoint, self.front_available),
            ),
            shared.quic.puncher().is_some(),
        )
        .await;
        let pipe = match (called, &self.join_tag) {
            // A refusal the relay delays past our dial limit ends in a
            // timeout, so that falls back to the tag too.
            (Err(RelayError::Unreachable | RelayError::Timeout), Some(tag))
                if self.class == Class::Interactive =>
            {
                dial_join(&addr, route.relay, route.handle, **tag, dial_within()).await
            }
            (called, _) => called,
        };
        let mut pipe = match pipe {
            Ok(p) => p,
            Err(e) => {
                let path = if addr.front.is_some() {
                    "front"
                } else {
                    "direct"
                };
                applog::line(format!("relay dial failed via {path}: {}", e.word()));
                return Some(Err(NetError::Relay(e)));
            }
        };
        let token = pipe.take_observe_token();
        // Step 1, `HELLO` and the host's answer share one dial limit.
        let started = tokio::time::Instant::now();
        let passed =
            match tokio::time::timeout(dial_within(), shared.caller.step1(pipe, *pin)).await {
                Ok(Ok(passed)) => passed,
                Ok(Err(e)) => return Some(Err(e)),
                Err(_) => return Some(Err(NetError::Timeout("peer TLS through the relay"))),
            };
        Some(Ok(RelayPassed {
            passed,
            token,
            started,
            candidate: self.candidate.clone(),
        }))
    }
}

/// A relayed pipe that passed step 1 pinned to the host, not admitted
/// into its session: dropping it closes the circuit, and the host
/// announces nothing for it. [`admit`] goes on with it.
pub struct RelayPassed {
    passed: mousse_net_io::Step1<WsPipe>,
    /// The leg's observe token, for the punch.
    token: Option<mousse_net_io::relay::ObserveToken>,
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
        let left = dial_within().saturating_sub(relayed.started.elapsed());
        let admitted = match tokio::time::timeout(left, caller.dial_passed(relayed.passed)).await {
            Ok(Ok(conn)) => {
                if let (Some(puncher), Some(token)) = (shared.quic.puncher(), relayed.token) {
                    puncher.set_token(mousse_net_io::punch::Leg::Caller, conn.id(), token);
                }
                Ok(conn)
            }
            Ok(Err(e)) => Err(e),
            Err(_) => Err(NetError::Timeout("peer TLS through the relay")),
        };
        match admitted {
            Ok(conn) => return Ok(conn),
            Err(e) => tries.failed(e)?,
        }
    }
}

/// Whether `e` ends a relay route's tries: the pinned host itself shares
/// no version with this computer, or the relay explicitly answered
/// `UNREACHABLE`, which another address of the same relay and handle does
/// not change.
fn ends_route(e: &NetError) -> bool {
    matches!(
        e,
        NetError::Version { .. } | NetError::Relay(RelayError::Unreachable)
    )
}

/// Whether `e`, from a relayed pipe that passed step 1, is the pinned
/// host's own refusal of this device: a `GOAWAY` inside the peer TLS that
/// says `NOT_AUTHORIZED`, `GRANT_REVOKED` or `UNSUPPORTED_VERSION`, or a
/// version refusal. No other address or route changes it.
/// `ROUTE_NOT_ALLOWED` is not one: the host refuses only the relay way,
/// and the dial goes on with its other routes.
pub fn host_refused(e: &NetError) -> bool {
    matches!(
        e,
        NetError::Version { .. }
            | NetError::Closed(CloseReason::Peer(
                ErrorCode::NotAuthorized | ErrorCode::GrantRevoked | ErrorCode::UnsupportedVersion
            ))
    )
}

/// Dial one relay route to `pin` ([`RouteTries`]), each address in turn,
/// and admit the first that passes step 1 and is let in.
pub async fn dial_route(
    shared: &Shared,
    pin: &IdentityPublicKey,
    route: &RelayRoute,
    class: Class,
) -> Result<Connection, NetError> {
    let mut tries = RouteTries::new(
        shared,
        pin,
        Candidate::new(shared, route.clone(), false),
        class,
    )
    .await?;
    let mut last = NetError::Relay(RelayError::Unreachable);
    while let Some(tried) = tries.next(shared, pin).await {
        let done = match tried {
            Ok(relayed) => admit(shared, relayed).await,
            Err(e) => Err(e),
        };
        match done {
            Ok(conn) => return Ok(conn),
            // The host refuses the relay way itself: no address changes it.
            Err(e) if ends_route(&e) || route_refused(&e) => return Err(e),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// Dial the approved candidates at one destination, preserving their relay metadata.
pub(super) async fn reach_destination(
    shared: &Shared,
    pin: &IdentityPublicKey,
    destination: &str,
    probe: Option<&mousse_net_io::Caller>,
) -> Result<(Connection, Candidate), NetError> {
    let mut last = NetError::Refused("no approved relay at that destination".into());
    let mut unreachable = HashSet::new();
    for candidate in candidates(shared, pin) {
        if candidate.route.endpoint.destination() != destination {
            continue;
        }
        let key = (candidate.route.relay, candidate.route.handle);
        if unreachable.contains(&key) {
            continue;
        }
        let mut tries =
            match RouteTries::new(shared, pin, candidate.clone(), Class::Interactive).await {
                Ok(tries) => tries,
                Err(error) => {
                    last = error;
                    continue;
                }
            };
        while let Some(result) = tries.next(shared, pin).await {
            let from_relay = result.is_err();
            let result = match result {
                Ok(passed) => match probe {
                    Some(caller) => admit_on(caller, passed, None).await,
                    None => admit(shared, passed).await,
                },
                Err(error) => Err(error),
            };
            match result {
                Ok(conn) => return Ok((conn, candidate)),
                // The host's refusal, or its refusal of the relay way: the
                // same at every relay route.
                Err(error) if host_refused(&error) || route_refused(&error) => return Err(error),
                Err(error) if from_relay && ends_route(&error) => {
                    unreachable.insert(key);
                    last = error;
                    break;
                }
                Err(error) => last = error,
            }
        }
    }
    Err(last)
}

/// Every relay route to `pin` ([`candidates`]), in order, an address at a
/// time, each up to step 1: [`reach`] admits them one at a time, and a
/// dial races them against the host's own routes. Ends as [`reach`] does:
/// with the host's own refusal at once, else with the last route's error.
pub struct RelayTries {
    candidates: std::vec::IntoIter<Candidate>,
    current: Option<RouteTries>,
    /// `(relay, handle)` pairs where the relay itself answered `UNREACHABLE`.
    unreachable: HashSet<(RelayId, [u8; 32])>,
    /// How the current route's tries ended so far.
    route_last: NetError,
    /// How the last route that was done ended.
    last: Option<NetError>,
}

impl RelayTries {
    pub fn new(shared: &Shared, pin: &IdentityPublicKey) -> Self {
        Self {
            candidates: candidates(shared, pin).into_iter(),
            current: None,
            unreachable: HashSet::new(),
            route_last: NetError::Relay(RelayError::Unreachable),
            last: None,
        }
    }

    fn next_candidate(&mut self) -> Option<Candidate> {
        self.candidates
            .find(|c| !self.unreachable.contains(&(c.route.relay, c.route.handle)))
    }

    fn mark_unreachable(&mut self, relay: RelayId, handle: [u8; 32], e: NetError) {
        self.unreachable.insert((relay, handle));
        self.current = None;
        self.route_last = NetError::Relay(RelayError::Unreachable);
        self.last = Some(e);
    }

    /// The next relayed pipe that passed step 1, or how the relay routes
    /// ended: then no more is tried.
    pub async fn next(
        &mut self,
        shared: &Shared,
        pin: &IdentityPublicKey,
    ) -> Result<RelayPassed, NetError> {
        loop {
            let Some(route) = self.current.as_mut() else {
                let Some(c) = self.next_candidate() else {
                    return Err(self
                        .last
                        .take()
                        .unwrap_or(NetError::Relay(RelayError::Unreachable)));
                };
                match RouteTries::new(shared, pin, c, Class::Interactive).await {
                    Ok(mut tries) => {
                        tries.front_available = tries.candidate.route.endpoint.front.is_none()
                            && tries
                                .candidate
                                .remaining_group(self.candidates.as_slice())
                                .iter()
                                .any(|c| c.route.endpoint.front.is_some());
                        self.current = Some(tries);
                        self.route_last = NetError::Relay(RelayError::Unreachable);
                    }
                    Err(e) => self.route_done(e)?,
                }
                continue;
            };
            match route.next(shared, pin).await {
                Some(Ok(relayed)) => return Ok(relayed),
                Some(Err(e)) => {
                    if matches!(&e, NetError::Relay(RelayError::Unreachable)) {
                        let (relay, handle) =
                            (route.candidate.route.relay, route.candidate.route.handle);
                        self.mark_unreachable(relay, handle, e);
                        continue;
                    }
                    if route.front_available
                        && !route.retry_queued
                        && matches!(&e, NetError::Relay(RelayError::Io(err)) if err.kind() == std::io::ErrorKind::TimedOut)
                    {
                        // Retry once after all fronts, with the original budget.
                        let mut pending: Vec<_> = self.candidates.by_ref().collect();
                        let at = route.candidate.remaining_group(&pending).len();
                        pending.insert(at, route.candidate.clone());
                        self.candidates = pending.into_iter();
                        route.retry_queued = true;
                    }
                    self.failed(e)?;
                }
                None => {
                    self.current = None;
                    let e = std::mem::replace(
                        &mut self.route_last,
                        NetError::Relay(RelayError::Unreachable),
                    );
                    self.route_done(e)?;
                }
            }
        }
    }

    /// The pipe [`RelayTries::next`] gave was not let in, with `e`: the
    /// error the tries end with at once, or `Ok` to go on. They end at once
    /// on the pinned host's own refusal ([`host_refused`]), and on its
    /// refusal of the relay way (`ROUTE_NOT_ALLOWED`): every relay route is
    /// that way, so none is tried after it, while the caller goes on with
    /// its other ways. A pipe that ended, a local close or a timeout moves
    /// on; a relay's `UNREACHABLE` skips that relay and handle only
    /// ([`RelayTries::next`]).
    pub fn failed(&mut self, e: NetError) -> Result<(), NetError> {
        if host_refused(&e) || route_refused(&e) {
            self.current = None;
            self.candidates = Vec::new().into_iter();
            return Err(e);
        }
        self.route_last = e;
        Ok(())
    }

    /// A route was done with `e`. The host itself refused, or refused the
    /// relay way: no other relay route changes that.
    fn route_done(&mut self, e: NetError) -> Result<(), NetError> {
        if host_refused(&e) || route_refused(&e) {
            self.candidates = Vec::new().into_iter();
            return Err(e);
        }
        self.last = Some(e);
        Ok(())
    }
}

/// The relay routes, in order, each admitted as soon as it passed step 1.
pub async fn reach(
    shared: &Shared,
    pin: &IdentityPublicKey,
) -> Result<(Connection, Candidate), NetError> {
    let mut tries = RelayTries::new(shared, pin);
    loop {
        let relayed = tries.next(shared, pin).await?;
        let candidate = relayed.candidate().clone();
        match admit(shared, relayed).await {
            Ok(conn) => {
                let route = &candidate.route;
                guard(&shared.relay.preferred).insert(route.relay, route.endpoint.clone());
                return Ok((conn, candidate));
            }
            Err(e) => tries.failed(e)?,
        }
    }
}

/// The connection.up route object of a relay route.
pub fn route_json(route: &RelayRoute, bulk: bool) -> Value {
    json!({
        "kind": "relay",
        "class": if bulk { "relay_bulk" } else { "relay" },
        "destination": route.endpoint.destination(),
        "relay": hex(&route.relay.0),
    })
}

/// The bulk companion of the relay connection `no`: a second call of class
/// bulk with its own peer session (§B.6).
pub async fn bulk_companion(
    shared: &Arc<Shared>,
    no: u64,
    pin: IdentityPublicKey,
    route: RelayRoute,
) -> Result<Arc<Connection>, NetError> {
    let mut bulk = shared.relay.bulk.lock().await;
    if let Some(conn) = bulk.get(&no) {
        if !matches!(conn.status(), ConnStatus::Closed(_)) {
            return Ok(conn.clone());
        }
    }
    let conn = Arc::new(dial_route(shared, &pin, &route, Class::Bulk).await?);
    bulk.insert(no, conn.clone());
    // The host opens nothing on it the caller wants.
    let watch = conn.clone();
    tokio::spawn(async move {
        while let Some(stream) = watch.accept_stream().await {
            stream.writer.reset(ErrorCode::RefusedStream);
        }
    });
    Ok(conn)
}

/// The main connection `no` went down: its companion goes too.
pub async fn drop_companion(shared: &Shared, no: u64) {
    if let Some(conn) = shared.relay.bulk.lock().await.remove(&no) {
        conn.close(ErrorCode::NoError);
    }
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

/// Dial a join circuit for `route`.
pub async fn dial_join_route(
    policy: &AddrPolicy,
    route: &RelayRoute,
    tag: [u8; 32],
) -> Result<WsPipe, NetError> {
    let addrs = resolve(policy, &route.endpoint, false).await?;
    let mut last = NetError::Relay(RelayError::Unreachable);
    for addr in addrs {
        match dial_join(&addr, route.relay, route.handle, tag, dial_within()).await {
            Ok(pipe) => return Ok(pipe),
            Err(e) => last = NetError::Relay(e),
        }
    }
    Err(last)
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
    let mut routes = Vec::new();
    let mut seen = HashSet::new();
    let approvals = approvals(shared);
    let pin_hex = hex(pin.as_bytes());
    let tickets: Vec<_> = entry
        .ticket_routes
        .iter()
        .filter_map(|r| RelayRoute::parse_hint(r))
        .collect();
    let mut push = |destination: String, relay: &RelayId, from: &str| {
        if !seen.insert((destination.clone(), *relay)) {
            return;
        }
        let source = approvals
            .iter()
            .find(|a| a.identity == pin_hex && a.destination == destination)
            .map(|a| a.source.clone());
        let mut route = json!({
            "destination": destination,
            "relay": hex(&relay.0),
            "from": from,
            "approved": approved(shared, pin, &destination),
            "source": source,
        });
        let configured = tickets.iter().any(|ticket| ticket.relay == *relay);
        if let Some(relay_source) = route_source(shared, relay, configured) {
            route["relay_source"] = json!(relay_source.as_str());
        }
        routes.push(route);
    };
    if let Some(m) = &manifest {
        for r in &m.routes {
            for e in &r.endpoints {
                push(e.destination(), &r.relay(), "manifest");
            }
        }
    }
    for route in &tickets {
        push(route.endpoint.destination(), &route.relay, "ticket");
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
    let mut managed = with_fleet(shared, |fleet| {
        fleet
            .by_id
            .iter()
            .map(|(id, relay)| {
                json!({
                    "id": hex(&id.0),
                    "relay_key": hex(relay.key.as_bytes()),
                    "relay_source": RelaySource::MousseId.as_str(),
                    "region": relay.region,
                    "endpoints": relay.endpoints,
                })
            })
            .collect::<Vec<_>>()
    })
    .unwrap_or_default();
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
            if fleet_endpoint(shared).is_some() && with_fleet(shared, |_| ()).is_none() {
                let shared = shared.clone();
                tokio::spawn(async move {
                    refresh_fleet(shared.clone()).await;
                    shared.event(list_json(&shared, &id));
                });
                return;
            }
            list_json(shared, &id)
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
            let destination = str_field(map, "destination")
                .and_then(RelayEndpoint::from_destination)
                .map(|e| e.destination());
            match (identity, destination) {
                (Some(Ok(pin)), Some(destination)) => {
                    let key = hex(pin.as_bytes());
                    let done = if op == "peer.relay.allow" {
                        allow_again(shared, &key, &destination).map(|()| true)
                    } else {
                        disallow(shared, &pin, &destination)
                    };
                    match done {
                        Ok(changed) => {
                            if op == "peer.relay.allow" {
                                shared.keep.kick(super::paths::Kick::Reset(Some(pin)));
                            } else if !cfg!(mousse_control = "disallow-keeps-paths") {
                                // Paths through it end now, not only new dials.
                                close_relay_paths(shared, &pin, &destination);
                            }
                            json!({"re": id, "changed": changed})
                        }
                        Err(e) => error(&id, "store_failed", e),
                    }
                }
                _ => error(
                    &id,
                    "bad_request",
                    format!("{op} needs identity (hex) and destination (relay://host:port)"),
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
    let addrs = resolve(shared.caller.addr_policy(), &endpoint, true)
        .await
        .map_err(|e| (e.word(), e.to_string()))?;
    let mut last = RelayError::Unreachable;
    let mut registered = None;
    for addr in addrs {
        match register_target(
            shared,
            &addr,
            link.relay,
            key.clone(),
            Proof::Enroll(link.code),
        )
        .await
        {
            Ok(l) => {
                registered = Some(l);
                break;
            }
            Err(e) => last = e,
        }
    }
    let Some(target) = registered else {
        return Err((last.word(), last.to_string()));
    };
    let relay = OwnRelay {
        endpoint: endpoint.to_string(),
        relay: relay_hex,
        relay_key: target.relay_key().map(|k| hex(k.as_bytes())),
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
            Ok(link) => {
                commit_rotation(&shared, &relay, &pending, link);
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
fn commit_rotation(shared: &Arc<Shared>, relay: &str, pending: &PendingKey, link: TargetLink) {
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
        let relay_overlap = link.successor_overlap();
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
    start_registration(shared, &committed, committed.salt.clone(), Some(link));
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
    }

    #[test]
    fn prefer_working_preserves_registration_priority() {
        let id = RelayId([7; 32]);
        let direct = RelayEndpoint::parse("208.84.103.64:7443").unwrap();
        let front = RelayEndpoint::parse("wss://front.example:443/relay-a").unwrap();
        assert_eq!(connect_budget(&direct, false), dial_within());
        assert_eq!(connect_budget(&front, true), dial_within());
        assert!(connect_budget(&direct, true) <= Duration::from_secs(2));
        let candidate = |handle, endpoint| Candidate {
            from_ticket: false,
            route: RelayRoute {
                relay: id,
                handle: [handle; 32],
                endpoint,
            },
            source: None,
        };
        let mut routes = [
            candidate(1, direct.clone()),
            candidate(2, direct.clone()),
            candidate(2, front.clone()),
        ];
        let second = RelayEndpoint::parse("208.84.103.64:2288").unwrap();
        let mut ticket = candidate(2, second.clone());
        ticket.from_ticket = true;
        let pending = [routes[2].clone(), ticket];
        assert_eq!(routes[1].remaining_group(&pending).len(), 1);
        assert!(routes[0].remaining_group(&pending).is_empty());
        let mut probes = routes.to_vec();
        probes.push(candidate(2, second.clone()));
        assert_eq!(direct_probes(probes, id), vec![direct.clone(), second]);
        prefer_working(&mut routes, &HashMap::from([(id, front.clone())]));
        assert_eq!(routes[0].route.handle, [1; 32]);
        assert_eq!(routes[1].route.endpoint, front);
        assert_eq!(routes[2].route.endpoint, direct);
    }

    #[test]
    fn a_fronted_address_takes_the_relays_direct_ipv4() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let front = RelayEndpoint::parse("wss://front.example/relay-a").unwrap();
        let fronted = || RelayAddr {
            addr: "192.0.2.1:443".parse().unwrap(),
            name: Some("front.example".into()),
            front: Some("relay-a".into()),
            udp_ip: None,
        };
        let pick = |list: &[&str]| {
            let eps: Vec<RelayEndpoint> = std::iter::once(front.clone())
                .chain(list.iter().map(|e| RelayEndpoint::parse(e).unwrap()))
                .collect();
            let mut addrs = vec![fronted()];
            rt.block_on(with_udp_ip(&AddrPolicy::release(), &mut addrs, &eps));
            addrs[0].udp_ip
        };
        assert_eq!(pick(&["9.9.9.9:7000"]), Some("9.9.9.9".parse().unwrap()));
        assert_eq!(pick(&[]), None);
        assert_eq!(
            pick(&["[2606:4700::1111]:7000", "1.1.1.1:7000"]),
            Some("1.1.1.1".parse().unwrap())
        );
        // A LAN address is not a relay address for this.
        assert_eq!(pick(&["192.168.1.5:7000"]), None);
        assert_eq!(pick(&["[2606:4700::1111]:7000"]), None);
    }

    /// `mousse-keys` enrolls keys for pairing grants only; an account
    /// grant's are derived (docs/account-trust-design.md §7.1).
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
                    peer_minor: 2,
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
            let mut tries = RelayTries {
                candidates: Vec::new().into_iter(),
                current: None,
                unreachable: HashSet::new(),
                route_last: NetError::Relay(RelayError::Unreachable),
                last: None,
            };
            match tries.failed(e) {
                Err(back) => {
                    assert!(ends, "{text} ended the tries");
                    assert_eq!(back.to_string(), text);
                }
                Ok(()) => {
                    assert!(!ends, "{text} did not end the tries");
                    assert_eq!(tries.route_last.to_string(), text);
                }
            }
        }
    }

    /// The two rules together: a relay's `UNREACHABLE` skips that relay
    /// and handle and the tries go on with the others, while the host's
    /// `ROUTE_NOT_ALLOWED` (its grant leaves out the relay way) ends every
    /// relay route at once, without reading as the host refusing the
    /// device, so the dial goes on with its direct ways.
    #[test]
    fn unreachable_skips_one_relay_and_a_refused_relay_way_ends_them_all() {
        let candidate = |relay, handle, ep: &str| Candidate {
            from_ticket: false,
            source: None,
            route: RelayRoute {
                relay,
                handle,
                endpoint: RelayEndpoint::parse(ep).unwrap(),
            },
        };
        let (relay_a, relay_b) = (RelayId([1; 32]), RelayId([2; 32]));
        let mut tries = RelayTries {
            candidates: vec![
                candidate(relay_a, [10; 32], "208.84.103.64:7443"),
                candidate(relay_b, [10; 32], "208.84.103.65:7443"),
                candidate(relay_b, [20; 32], "208.84.103.66:7443"),
            ]
            .into_iter(),
            current: None,
            unreachable: HashSet::new(),
            route_last: NetError::Relay(RelayError::Unreachable),
            last: None,
        };
        let first = tries.next_candidate().unwrap();
        tries.mark_unreachable(
            first.route.relay,
            first.route.handle,
            NetError::Relay(RelayError::Unreachable),
        );
        // Relay A is skipped; relay B comes next.
        let next = tries.next_candidate().unwrap();
        assert_eq!(next.route.relay, relay_b);
        // Relay B's host refuses the relay way: nothing more is tried.
        let refused = NetError::Closed(CloseReason::Peer(ErrorCode::RouteNotAllowed));
        let back = tries.failed(refused).unwrap_err();
        assert!(route_refused(&back));
        assert!(!host_refused(&back), "the dial goes on with its other ways");
        assert!(tries.next_candidate().is_none());
    }

    #[test]
    fn unreachable_ends_the_current_route_tries() {
        assert!(ends_route(&NetError::Relay(RelayError::Unreachable)));
        assert!(!ends_route(&NetError::Relay(RelayError::Timeout)));
        assert!(!ends_route(&NetError::Relay(RelayError::Io(
            std::io::Error::new(std::io::ErrorKind::TimedOut, "timed out")
        ))));
    }

    #[test]
    fn unreachable_skips_same_relay_handle_but_tries_others() {
        let relay_a = RelayId([1; 32]);
        let relay_b = RelayId([2; 32]);
        let handle_1 = [10; 32];
        let handle_2 = [20; 32];
        let candidate = |relay, handle, ep: &str| Candidate {
            from_ticket: false,
            source: None,
            route: RelayRoute {
                relay,
                handle,
                endpoint: RelayEndpoint::parse(ep).unwrap(),
            },
        };
        let mut tries = RelayTries {
            candidates: vec![
                candidate(relay_a, handle_1, "wss://front.example:443/relay-a"),
                candidate(relay_a, handle_1, "208.84.103.64:7443"),
                candidate(relay_a, handle_2, "wss://front.example:443/relay-a"),
                candidate(relay_b, handle_1, "208.84.103.65:7443"),
            ]
            .into_iter(),
            current: None,
            unreachable: HashSet::new(),
            route_last: NetError::Relay(RelayError::Unreachable),
            last: None,
        };
        tries.mark_unreachable(relay_a, handle_1, NetError::Relay(RelayError::Unreachable));
        let first = tries.next_candidate().unwrap();
        assert_eq!((first.route.relay, first.route.handle), (relay_a, handle_2));
        let second = tries.next_candidate().unwrap();
        assert_eq!(
            (second.route.relay, second.route.handle),
            (relay_b, handle_1)
        );
        assert!(tries.next_candidate().is_none());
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

    #[test]
    fn a_peer_s_relay_route_dials_only_public_or_tailnet_addresses() {
        for own in [false, true] {
            assert!(relay_class_ok(AddrClass::Public, own, false));
            assert!(relay_class_ok(AddrClass::Tailnet, own, false));
            assert!(!relay_class_ok(AddrClass::Forbidden, own, true));
        }
        assert!(!relay_class_ok(AddrClass::Lan, false, false));
        assert!(relay_class_ok(AddrClass::Lan, true, false));
        assert_eq!(
            relay_class_ok(AddrClass::Lan, false, true),
            cfg!(debug_assertions)
        );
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
