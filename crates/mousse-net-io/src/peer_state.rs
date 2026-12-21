//! Unified per-peer networking state store shared by `mousse-helper` and
//! `mousse-phone-net`.
//!
//! Slice 1a introduces the schema, locked mutations, monotonic generation
//! floors, op-id idempotency / tombstone `refused_op_ids`, and replayable
//! durable `unpair` intents without replacing the legacy files yet. Slice 1c
//! cuts the helper over from `peers.json` + `approvals.json` +
//! `route-preference-<fp>.json` to this store (and renames the file to
//! `peers.json`); Slice 6 cuts the phone over from
//! `caller-relay/<hex>/routes.json`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File};
use std::path::{Path, PathBuf};

use mousse_net_core::identity::IdentityPublicKey;
use mousse_net_core::route_select::{Way, WaySet};
use serde::{Deserialize, Serialize};

use crate::error::NetError;
use crate::store::{
    hold_lock, identity_from_hex, read_optional, sealed, store_err, write_atomic, CompletionStore,
    PeersLockHold,
};

/// Schema version of the unified peer-state file.
pub const PEER_STATE_VERSION: u32 = 2;

/// File name while legacy `peers.json` still exists (until Slice 1c cutover).
pub const PEER_STATE_FILE: &str = "peers-v2.json";

/// OS file lock shared with `PeerStore`.
pub const PEER_STATE_LOCK: &str = "peers.lock";

/// Default bounded size of each peer's recent `applied_ops` ledger.
pub const DEFAULT_APPLIED_OPS_LIMIT: usize = 64;

/// Who introduced a route.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteSource {
    Owner,
    Ticket,
    Manifest,
    PairbackOffered,
}

/// Lifecycle state of one route entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteStatus {
    /// Listed and dialable (subject to the peer's `ways`).
    Active,
    /// Durable disable (phone `RouteEdit::Disable`): stays listed, can be
    /// re-enabled back to `Active`, and is never dialed.
    Disabled,
    /// Suggested by a ticket, pairback, or manifest; not dialed until promoted.
    Offered,
    /// User dismissed an unadded offer.
    Dismissed,
    /// Tombstone: hidden, never dialed, and never re-offered unless re-added
    /// with a fresh `op_id` and current generations or lifted by a new pairing.
    Removed,
}

/// Inline SSH binding stored directly on the peer's `ssh://` route entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshRouteBinding {
    pub route_id: String,
    pub selector: String,
    pub shell: String,
}

/// Last typed failure recorded on a route (including persisted `pin_mismatch`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteError {
    pub code: String,
    pub reason: String,
    pub at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_fp: Option<String>,
}

/// One route entry in a peer's `routes` map, keyed by canonical destination.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteEntry {
    #[serde(with = "way_serde")]
    pub way: Way,
    pub source: RouteSource,
    pub status: RouteStatus,
    /// Monotonic per-route generation floor; never reset on unpair/re-pair.
    pub route_gen: u64,
    /// Add `op_id`s refused when this route was removed. Retained across
    /// unpair and re-pair while `status == Removed`.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub refused_op_ids: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh: Option<SshRouteBinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<RouteError>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_good_at: Option<u64>,
}

impl RouteEntry {
    /// Whether this entry must survive `unpair` / `forget`.
    pub fn is_persistent_tombstone(&self) -> bool {
        matches!(self.status, RouteStatus::Removed | RouteStatus::Disabled)
    }
}

/// User's chosen route preference for a peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PreferredRoute {
    /// Automatic mDNS LAN discovery (no fixed address).
    Lan,
    /// A specific canonical destination.
    Destination(String),
}

impl PreferredRoute {
    /// Whether this preference names `destination` literally.
    ///
    /// `Lan` (automatic mDNS discovery) does not match a fixed IP/URI.
    pub fn matches_destination(&self, destination: &str) -> bool {
        match self {
            Self::Lan => false,
            Self::Destination(dest) => dest == destination,
        }
    }

    /// Whether this preference is allowed under `ways` and the peer's routes.
    fn allowed_by(&self, ways: WaySet, routes: &BTreeMap<String, RouteEntry>) -> bool {
        match self {
            Self::Lan => ways.contains(Way::Lan),
            Self::Destination(dest) => routes
                .get(dest)
                .is_some_and(|r| r.status == RouteStatus::Active && ways.contains(r.way)),
        }
    }
}

impl Serialize for PreferredRoute {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Lan => serializer.serialize_str("lan"),
            Self::Destination(dest) => serializer.serialize_str(dest),
        }
    }
}

impl<'de> Deserialize<'de> for PreferredRoute {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        if value == "lan" {
            Ok(Self::Lan)
        } else if value.is_empty() {
            Err(serde::de::Error::custom("preferred route is empty"))
        } else {
            Ok(Self::Destination(value))
        }
    }
}

/// Stored outcome of a committed `add_route` operation for idempotent retries.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RouteOpOutcome {
    Added,
    AlreadyActive,
    Refused { code: String, reason: String },
}

/// Bounded ledger entry mapping a caller `op_id` to its committed outcome.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppliedOp {
    pub op_id: String,
    pub destination: String,
    pub outcome: RouteOpOutcome,
    pub applied_at: u64,
}

/// Durable progress checkpoint for a crash-replayable `unpair` intent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnpairStep {
    /// Intent written and `peer_gen` floor bumped; external effects pending.
    Started,
    /// Joins voided, completions dropped, pending ticket marks settled.
    Fenced,
    /// Live connections bound to the removed source closed.
    ConnectionsClosed,
    /// Local sub-grant revoked (when one existed).
    GrantRevoked,
    /// Durable `Denial` written (when `block == true`).
    DenialWritten,
}

/// Pending durable `unpair` intent replayed at startup after a crash.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnpairIntent {
    /// Unique identifier for this intent (the `peer_gen` set when created).
    pub intent_id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_grant_id: Option<u64>,
    pub block: bool,
    pub started_at: u64,
    pub step: UnpairStep,
}

/// Unified durable record for one peer endpoint (paired, account, or
/// tombstone-only after `unpair` / `forget`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerStateRecord {
    /// Lowercase hex of the 65-byte uncompressed SEC1 `IdentityPublicKey`.
    pub identity: String,
    /// Monotonic peer generation floor (never reset on unpair or re-pair).
    pub peer_gen: u64,
    /// Monotonic route-set generation floor (never reset on unpair or re-pair).
    pub route_gen: u64,
    /// Monotonic policy generation floor (never reset on unpair or re-pair).
    pub policy_gen: u64,
    /// Whether this peer currently has active state (false for tombstone-only).
    pub paired: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paired_at: Option<u64>,
    /// Latest pairing number accepted for completion replay fencing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pairing_number: Option<u64>,
    /// Single per-peer allowed ways set for both inbound and outbound traffic.
    #[serde(with = "way_set_serde")]
    pub ways: WaySet,
    /// True when the user removed an account peer on this computer (`block`).
    #[serde(default)]
    pub blocked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred: Option<PreferredRoute>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_route: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub routes: BTreeMap<String, RouteEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub applied_ops: Vec<AppliedOp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unpair_intent: Option<UnpairIntent>,
}

impl PeerStateRecord {
    /// Parse the peer's uncompressed SEC1 identity key.
    pub fn pin(&self) -> Result<IdentityPublicKey, NetError> {
        identity_from_hex(&self.identity)
    }

    /// Whether this record only retains generation floors / tombstones.
    pub fn is_tombstone_only(&self) -> bool {
        !self.paired && self.unpair_intent.is_none()
    }

    /// Routes eligible to be dialed: `Active` and allowed by `ways`.
    /// Empty while `unpair_intent` is pending, blocked, or unpaired.
    pub fn dialable_routes(&self) -> Vec<(&str, &RouteEntry)> {
        if !self.paired || self.blocked || self.unpair_intent.is_some() {
            return Vec::new();
        }
        self.routes
            .iter()
            .filter(|(_, entry)| {
                entry.status == RouteStatus::Active && self.ways.contains(entry.way)
            })
            .map(|(dest, entry)| (dest.as_str(), entry))
            .collect()
    }

    fn strip_to_tombstone(&mut self, block: bool) {
        self.peer_gen = self.peer_gen.saturating_add(1);
        self.paired = false;
        self.name = None;
        self.paired_at = None;
        self.preferred = None;
        self.last_route = None;
        self.applied_ops.clear();
        self.blocked |= block;
        self.routes
            .retain(|_, entry| entry.is_persistent_tombstone());
        // Generation floors (`peer_gen`, `route_gen`, `policy_gen`),
        // `pairing_number`, and `refused_op_ids` on removed routes stay intact.
    }

    /// Non-blocking local unpair when an account source survives (Slice 1b):
    /// advances `peer_gen` and clears local op history while keeping active
    /// routes, ways, and pairing-number floors intact.
    fn drop_local_only(&mut self) {
        self.peer_gen = self.peer_gen.saturating_add(1);
        self.applied_ops.clear();
    }
}

/// Errors returned by [`PeerStateStore`] mutations.
#[derive(Debug)]
pub enum PeerStateError {
    NoPeer,
    StaleRoute { reason: String },
    RefusedOp { op_id: String },
    WayNotAllowed { way: Way },
    InvalidInput(String),
    Store(NetError),
}

impl PeerStateError {
    /// Wire/helper error code matching the plan contract.
    pub fn code(&self) -> &'static str {
        match self {
            Self::NoPeer => "no_peer",
            Self::StaleRoute { .. } => "stale_route",
            Self::RefusedOp { .. } => "stale_route",
            Self::WayNotAllowed { .. } => "route_not_allowed",
            Self::InvalidInput(_) => "bad_request",
            Self::Store(_) => "store_error",
        }
    }
}

impl fmt::Display for PeerStateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoPeer => f.write_str("peer not found"),
            Self::StaleRoute { reason } => write!(f, "stale route: {reason}"),
            Self::RefusedOp { op_id } => {
                write!(f, "route add operation {op_id} was refused by removal")
            }
            Self::WayNotAllowed { way } => {
                write!(f, "way {} is not allowed for this peer", way.name())
            }
            Self::InvalidInput(reason) => write!(f, "invalid input: {reason}"),
            Self::Store(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for PeerStateError {}

impl From<NetError> for PeerStateError {
    fn from(value: NetError) -> Self {
        Self::Store(value)
    }
}

/// Request to add or update a route atomically under `peers.lock`.
#[derive(Clone, Debug)]
pub struct AddRouteRequest {
    pub identity: String,
    pub destination: String,
    pub way: Way,
    pub source: RouteSource,
    pub op_id: String,
    pub expected_peer_gen: u64,
    pub expected_route_gen: u64,
    pub expected_policy_gen: Option<u64>,
    pub ssh: Option<SshRouteBinding>,
    /// Optional error committed atomically with an offline route ("Save anyway").
    pub last_error: Option<RouteError>,
    pub now: u64,
}

/// Result of [`PeerStateStore::add_route`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddRouteResult {
    pub outcome: RouteOpOutcome,
    /// True when the call returned a previously committed ledger entry.
    pub replayed: bool,
    pub peer_gen: u64,
    pub route_gen: u64,
    pub policy_gen: u64,
}

/// Initial/updated route passed to [`PeerStateStore::pair_peer`] or
/// [`PeerStateStore::lift_route_on_pairing`].
#[derive(Clone, Debug)]
pub struct PairingRoute {
    pub destination: String,
    pub way: Way,
    pub source: RouteSource,
}

/// External side effects executed idempotently while replaying an
/// [`UnpairIntent`]. Every callback receives the held [`PeerStateLock`] so
/// cleanup that touches `ApprovalStore` or `CompletionStore` reuses the lock
/// instead of re-acquiring `peers.lock`. Returning `Err` simulates or reports
/// a failure before the corresponding checkpoint advances, leaving the intent
/// durable on disk.
pub trait UnpairEffects {
    fn void_joins_and_completions(
        &mut self,
        held: &PeerStateLock<'_>,
        identity: &str,
        peer_gen: u64,
    ) -> Result<(), String>;
    fn close_connections(
        &mut self,
        held: &PeerStateLock<'_>,
        identity: &str,
        local_grant_id: Option<u64>,
        block: bool,
    ) -> Result<(), String>;
    fn revoke_grant(
        &mut self,
        held: &PeerStateLock<'_>,
        identity: &str,
        local_grant_id: Option<u64>,
    ) -> Result<(), String>;
    fn write_denial(&mut self, held: &PeerStateLock<'_>, identity: &str) -> Result<(), String>;
    /// Whether an active account source still authorizes this peer after a
    /// non-blocking local unpair (used by Slice 1b).
    fn account_source_survives(&self, _identity: &str) -> bool {
        false
    }
}

/// External replay-fence actions run during [`PeerStateStore::forget_peer`].
pub trait ForgetFence {
    /// Called while `peers.lock` is held, right after the tombstone and
    /// bumped `peer_gen` are written. Void any in-flight joins for `identity`
    /// and advance any in-memory generation floor to at least `peer_gen`.
    fn void_joins(&mut self, identity: &str, peer_gen: u64);

    /// Called while `peers.lock` is held, after `void_joins`, so callers can
    /// reuse helper cleanup (such as `direct::forget_pending` and
    /// `ApprovalStore::remove_identity`) without acquiring a second lock.
    fn drop_completions_locked(
        &mut self,
        _held: &PeerStateLock<'_>,
        _identity: &str,
    ) -> Result<(), NetError> {
        Ok(())
    }

    /// Called after `peers.lock` is released with the ticket hashes of all
    /// `joins/*.done` completion records deleted during forget.
    fn settle_tickets(&mut self, _tickets: &[[u8; 32]]) {}
}

/// Outcome of [`PeerStateStore::forget_peer`].
#[derive(Debug)]
pub struct ForgetResult {
    /// Stripped tombstone record, or `None` if no record existed.
    pub record: Option<PeerStateRecord>,
    /// Tickets of deleted `joins/*.done` completion records.
    pub tickets: Vec<[u8; 32]>,
    /// Outcome of [`ForgetFence::drop_completions_locked`]. Link completion
    /// records are dropped regardless of this result.
    pub extra: Result<(), NetError>,
}

#[cfg(test)]
#[derive(Debug, Default)]
struct WriteFault {
    fail_on_step: Option<UnpairStep>,
    fail_on_finalize: bool,
}

#[derive(Serialize, Deserialize)]
struct PeerStateFile {
    version: u32,
    peers: Vec<PeerStateRecord>,
}

/// OS-lock-serialized store for unified per-peer state.
#[derive(Clone, Debug)]
pub struct PeerStateStore {
    path: PathBuf,
    lock_path: PathBuf,
    op_ledger_limit: usize,
    #[cfg(test)]
    write_fault: Option<std::sync::Arc<std::sync::Mutex<WriteFault>>>,
}

impl PeerStateStore {
    /// Store `peers-v2.json` locked by `peers.lock` in `dir`.
    pub fn in_dir(dir: &Path) -> Self {
        Self::at(dir.join(PEER_STATE_FILE), dir.join(PEER_STATE_LOCK))
    }

    /// Store at explicit file and lock paths.
    pub fn at(path: PathBuf, lock_path: PathBuf) -> Self {
        Self {
            path,
            lock_path,
            op_ledger_limit: DEFAULT_APPLIED_OPS_LIMIT,
            #[cfg(test)]
            write_fault: None,
        }
    }

    /// Override the bounded `applied_ops` ring size (used to test eviction).
    pub fn with_op_ledger_limit(mut self, limit: usize) -> Self {
        self.op_ledger_limit = limit.max(1);
        self
    }

    #[cfg(test)]
    fn with_write_fault(mut self, fault: std::sync::Arc<std::sync::Mutex<WriteFault>>) -> Self {
        self.write_fault = Some(fault);
        self
    }

    /// Path of the state file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Current monotonic `peer_gen` for `identity`, or `0` when absent.
    pub fn current_peer_gen(&self, identity: &str) -> Result<u64, PeerStateError> {
        Ok(self.get(identity)?.map_or(0, |p| p.peer_gen))
    }

    /// Load all peer records (including tombstone-only entries) and validate them.
    pub fn load(&self) -> Result<Vec<PeerStateRecord>, PeerStateError> {
        self.load_inner()
    }

    /// Load one peer record by lowercase hex identity.
    pub fn get(&self, identity: &str) -> Result<Option<PeerStateRecord>, PeerStateError> {
        let peers = self.load_inner()?;
        Ok(peers.into_iter().find(|p| p.identity == identity))
    }

    /// List peers that have an incomplete durable `unpair_intent`.
    pub fn pending_unpairs(&self) -> Result<Vec<(String, UnpairIntent)>, PeerStateError> {
        Ok(self
            .load_inner()?
            .into_iter()
            .filter_map(|p| p.unpair_intent.map(|intent| (p.identity, intent)))
            .collect())
    }

    /// Hold the exclusive OS lock on `peers.lock`.
    pub fn lock(&self) -> Result<PeerStateLock<'_>, PeerStateError> {
        if let Some(dir) = self.lock_path.parent() {
            fs::create_dir_all(dir).map_err(|e| store_err(dir, e))?;
        }
        Ok(PeerStateLock {
            store: self,
            _file: hold_lock(&self.lock_path)?,
        })
    }

    /// Create or re-pair a peer while preserving monotonic generation floors,
    /// `status: Removed` tombstones (with `refused_op_ids`), and `status: Disabled`
    /// entries. `expected_peer_gen` must match the stored `peer_gen` (`0` if
    /// absent). A replay with the same/older `pairing_number`, or with `None`
    /// against a numbered peer or a removed route, is rejected.
    #[allow(clippy::too_many_arguments)]
    pub fn pair_peer(
        &self,
        identity: &str,
        name: Option<String>,
        ways: WaySet,
        expected_peer_gen: u64,
        pairing_number: Option<u64>,
        reached_route: Option<PairingRoute>,
        now: u64,
    ) -> Result<PeerStateRecord, PeerStateError> {
        validate_identity(identity)?;
        if ways.is_empty() {
            return Err(PeerStateError::InvalidInput("ways cannot be empty".into()));
        }
        let guard = self.lock()?;
        let mut peers = guard.load()?;
        let record = match peers.iter_mut().find(|p| p.identity == identity) {
            Some(existing) => {
                if existing.unpair_intent.is_some() {
                    return Err(PeerStateError::StaleRoute {
                        reason: "unpair is pending".into(),
                    });
                }
                if existing.peer_gen != expected_peer_gen {
                    return Err(PeerStateError::StaleRoute {
                        reason: format!(
                            "peer_gen mismatch: expected {expected_peer_gen}, current {}",
                            existing.peer_gen
                        ),
                    });
                }
                match (pairing_number, existing.pairing_number) {
                    (Some(incoming), Some(current)) if incoming <= current => {
                        return Err(PeerStateError::StaleRoute {
                            reason: format!(
                                "pairing number {incoming} is not newer than current {current}"
                            ),
                        });
                    }
                    (None, Some(current)) => {
                        return Err(PeerStateError::StaleRoute {
                            reason: format!(
                                "unnumbered pairing cannot replay over pairing {current}"
                            ),
                        });
                    }
                    (None, None) => {
                        if let Some(ref route) = reached_route {
                            if existing
                                .routes
                                .get(&route.destination)
                                .is_some_and(|r| r.status == RouteStatus::Removed)
                            {
                                return Err(PeerStateError::StaleRoute {
                                    reason: "unnumbered pairing cannot lift a removed route".into(),
                                });
                            }
                        }
                    }
                    _ => {}
                }
                existing.peer_gen = existing.peer_gen.saturating_add(1);
                existing.paired = true;
                existing.blocked = false;
                existing.name = name;
                existing.paired_at = Some(now);
                existing.ways = ways;
                if let Some(num) = pairing_number {
                    existing.pairing_number = Some(num);
                }
                existing
            }
            None => {
                if expected_peer_gen != 0 {
                    return Err(PeerStateError::StaleRoute {
                        reason: format!(
                            "peer_gen mismatch: expected {expected_peer_gen}, peer absent"
                        ),
                    });
                }
                peers.push(PeerStateRecord {
                    identity: identity.to_owned(),
                    peer_gen: 1,
                    route_gen: 1,
                    policy_gen: 1,
                    paired: true,
                    name,
                    paired_at: Some(now),
                    pairing_number,
                    ways,
                    blocked: false,
                    preferred: None,
                    last_route: None,
                    routes: BTreeMap::new(),
                    applied_ops: Vec::new(),
                    unpair_intent: None,
                });
                peers.last_mut().expect("just pushed peer record")
            }
        };

        if let Some(route) = reached_route {
            lift_single_route(record, route, now)?;
        }
        let out = record.clone();
        guard.write(&peers)?;
        Ok(out)
    }

    /// Atomically add/update a route under `peers.lock` with idempotency,
    /// tombstone `refused_op_ids`, and caller-supplied generation checks.
    /// Never substitutes fresh generations on a retry.
    pub fn add_route(&self, req: AddRouteRequest) -> Result<AddRouteResult, PeerStateError> {
        validate_identity(&req.identity)?;
        if req.op_id.trim().is_empty() {
            return Err(PeerStateError::InvalidInput("op_id is empty".into()));
        }
        if req.destination.trim().is_empty() {
            return Err(PeerStateError::InvalidInput("destination is empty".into()));
        }

        let guard = self.lock()?;
        let mut peers = guard.load()?;
        let record = peers
            .iter_mut()
            .find(|p| p.identity == req.identity)
            .ok_or(PeerStateError::NoPeer)?;

        // 1. Idempotent replay of a still-retained op_id (no mutation, no gen bump).
        if let Some(applied) = record.applied_ops.iter().find(|op| op.op_id == req.op_id) {
            return Ok(AddRouteResult {
                outcome: applied.outcome.clone(),
                replayed: true,
                peer_gen: record.peer_gen,
                route_gen: record.route_gen,
                policy_gen: record.policy_gen,
            });
        }

        // 2. Refused-op tombstone check survives unpair, re-pair, and eviction.
        if record.routes.get(&req.destination).is_some_and(|r| {
            r.status == RouteStatus::Removed && r.refused_op_ids.contains(&req.op_id)
        }) {
            return Err(PeerStateError::RefusedOp { op_id: req.op_id });
        }

        // 3. Monotonic generation floor check (caller's captured generations only).
        if record.peer_gen != req.expected_peer_gen {
            return Err(PeerStateError::StaleRoute {
                reason: format!(
                    "peer_gen mismatch: expected {}, current {}",
                    req.expected_peer_gen, record.peer_gen
                ),
            });
        }
        if record.route_gen != req.expected_route_gen {
            return Err(PeerStateError::StaleRoute {
                reason: format!(
                    "route_gen mismatch: expected {}, current {}",
                    req.expected_route_gen, record.route_gen
                ),
            });
        }
        if let Some(expected_policy) = req.expected_policy_gen {
            if record.policy_gen != expected_policy {
                return Err(PeerStateError::StaleRoute {
                    reason: format!(
                        "policy_gen mismatch: expected {expected_policy}, current {}",
                        record.policy_gen
                    ),
                });
            }
        }

        // 4. Peer must be paired, have no pending unpair, and allow this way.
        if !record.paired {
            return Err(PeerStateError::NoPeer);
        }
        if record.unpair_intent.is_some() {
            return Err(PeerStateError::StaleRoute {
                reason: "unpair is pending".into(),
            });
        }
        if !record.ways.contains(req.way) {
            return Err(PeerStateError::WayNotAllowed { way: req.way });
        }

        // 5. Commit atomically.
        let outcome = if record.routes.get(&req.destination).is_some_and(|r| {
            r.status == RouteStatus::Active
                && r.way == req.way
                && r.ssh == req.ssh
                && r.last_error == req.last_error
        }) {
            RouteOpOutcome::AlreadyActive
        } else {
            let next_entry_gen = record
                .routes
                .get(&req.destination)
                .map_or(1, |r| r.route_gen.saturating_add(1));
            let entry = RouteEntry {
                way: req.way,
                source: req.source,
                status: RouteStatus::Active,
                route_gen: next_entry_gen,
                refused_op_ids: BTreeSet::new(),
                ssh: req.ssh,
                ms: None,
                last_error: req.last_error,
                last_good_at: None,
            };
            record.routes.insert(req.destination.clone(), entry);
            record.route_gen = record.route_gen.saturating_add(1);
            RouteOpOutcome::Added
        };

        record.applied_ops.push(AppliedOp {
            op_id: req.op_id,
            destination: req.destination,
            outcome: outcome.clone(),
            applied_at: req.now,
        });
        while record.applied_ops.len() > self.op_ledger_limit {
            record.applied_ops.remove(0);
        }

        let result = AddRouteResult {
            outcome,
            replayed: false,
            peer_gen: record.peer_gen,
            route_gen: record.route_gen,
            policy_gen: record.policy_gen,
        };
        guard.write(&peers)?;
        Ok(result)
    }

    /// Tombstone `destination`, bump `route_gen`, record any `refused_op_ids`
    /// on the tombstone, clear inline SSH binding, and clear matching
    /// `preferred` / `last_route`.
    pub fn remove_route(
        &self,
        identity: &str,
        destination: &str,
        way_if_missing: Way,
        refused_op_ids: &[String],
    ) -> Result<PeerStateRecord, PeerStateError> {
        validate_identity(identity)?;
        if destination.trim().is_empty() {
            return Err(PeerStateError::InvalidInput("destination is empty".into()));
        }
        let guard = self.lock()?;
        let mut peers = guard.load()?;
        let record = peers
            .iter_mut()
            .find(|p| p.identity == identity)
            .ok_or(PeerStateError::NoPeer)?;

        match record.routes.get_mut(destination) {
            Some(entry) => {
                entry.status = RouteStatus::Removed;
                entry.route_gen = entry.route_gen.saturating_add(1);
                entry.ssh = None;
                entry.ms = None;
                entry.last_error = None;
                for op_id in refused_op_ids {
                    if !op_id.trim().is_empty() {
                        entry.refused_op_ids.insert(op_id.clone());
                    }
                }
            }
            None => {
                let mut refused = BTreeSet::new();
                for op_id in refused_op_ids {
                    if !op_id.trim().is_empty() {
                        refused.insert(op_id.clone());
                    }
                }
                record.routes.insert(
                    destination.to_owned(),
                    RouteEntry {
                        way: way_if_missing,
                        source: RouteSource::Owner,
                        status: RouteStatus::Removed,
                        route_gen: 1,
                        refused_op_ids: refused,
                        ssh: None,
                        ms: None,
                        last_error: None,
                        last_good_at: None,
                    },
                );
            }
        }
        record.route_gen = record.route_gen.saturating_add(1);
        if record.last_route.as_deref() == Some(destination) {
            record.last_route = None;
        }
        if record
            .preferred
            .as_ref()
            .is_some_and(|p| p.matches_destination(destination))
        {
            record.preferred = None;
        }

        let out = record.clone();
        guard.write(&peers)?;
        Ok(out)
    }

    /// Durable disable (phone `RouteEdit::Disable`): keeps the route listed,
    /// clears matching `preferred` / `last_route`, bumps `route_gen`, and
    /// excludes it from dialing.
    pub fn disable_route(
        &self,
        identity: &str,
        destination: &str,
    ) -> Result<PeerStateRecord, PeerStateError> {
        let guard = self.lock()?;
        let mut peers = guard.load()?;
        let record = peers
            .iter_mut()
            .find(|p| p.identity == identity)
            .ok_or(PeerStateError::NoPeer)?;
        let entry =
            record
                .routes
                .get_mut(destination)
                .ok_or_else(|| PeerStateError::StaleRoute {
                    reason: "route does not exist".into(),
                })?;
        if entry.status == RouteStatus::Removed {
            return Err(PeerStateError::StaleRoute {
                reason: "cannot disable a removed route".into(),
            });
        }
        entry.status = RouteStatus::Disabled;
        entry.route_gen = entry.route_gen.saturating_add(1);
        record.route_gen = record.route_gen.saturating_add(1);
        if record.last_route.as_deref() == Some(destination) {
            record.last_route = None;
        }
        if record
            .preferred
            .as_ref()
            .is_some_and(|p| p.matches_destination(destination))
        {
            record.preferred = None;
        }
        let out = record.clone();
        guard.write(&peers)?;
        Ok(out)
    }

    /// Re-enable a `Disabled` route back to `Active`. Refuses `Removed` routes.
    pub fn enable_route(
        &self,
        identity: &str,
        destination: &str,
    ) -> Result<PeerStateRecord, PeerStateError> {
        let guard = self.lock()?;
        let mut peers = guard.load()?;
        let record = peers
            .iter_mut()
            .find(|p| p.identity == identity)
            .ok_or(PeerStateError::NoPeer)?;
        if record.unpair_intent.is_some() {
            return Err(PeerStateError::StaleRoute {
                reason: "unpair is pending".into(),
            });
        }
        let entry =
            record
                .routes
                .get_mut(destination)
                .ok_or_else(|| PeerStateError::StaleRoute {
                    reason: "route does not exist".into(),
                })?;
        if entry.status != RouteStatus::Disabled {
            return Err(PeerStateError::StaleRoute {
                reason: format!("cannot enable route in status {:?}", entry.status),
            });
        }
        entry.status = RouteStatus::Active;
        entry.route_gen = entry.route_gen.saturating_add(1);
        record.route_gen = record.route_gen.saturating_add(1);
        let out = record.clone();
        guard.write(&peers)?;
        Ok(out)
    }

    /// Promote an `Offered` route to `Active`.
    pub fn use_offered(
        &self,
        identity: &str,
        destination: &str,
    ) -> Result<PeerStateRecord, PeerStateError> {
        let guard = self.lock()?;
        let mut peers = guard.load()?;
        let record = peers
            .iter_mut()
            .find(|p| p.identity == identity)
            .ok_or(PeerStateError::NoPeer)?;
        if record.unpair_intent.is_some() {
            return Err(PeerStateError::StaleRoute {
                reason: "unpair is pending".into(),
            });
        }
        let entry =
            record
                .routes
                .get_mut(destination)
                .ok_or_else(|| PeerStateError::StaleRoute {
                    reason: "offered route does not exist".into(),
                })?;
        if entry.status != RouteStatus::Offered {
            return Err(PeerStateError::StaleRoute {
                reason: format!("route is not offered (status {:?})", entry.status),
            });
        }
        if !record.ways.contains(entry.way) {
            return Err(PeerStateError::WayNotAllowed { way: entry.way });
        }
        entry.status = RouteStatus::Active;
        entry.route_gen = entry.route_gen.saturating_add(1);
        record.route_gen = record.route_gen.saturating_add(1);
        let out = record.clone();
        guard.write(&peers)?;
        Ok(out)
    }

    /// Ingest ticket, manifest, or pairback offers under `peers.lock` without
    /// replacing the record. Existing entries in any status (`Active`,
    /// `Disabled`, `Offered`, `Dismissed`, `Removed`) are left untouched.
    pub fn ingest_offered_routes(
        &self,
        identity: &str,
        offers: &[PairingRoute],
    ) -> Result<PeerStateRecord, PeerStateError> {
        validate_identity(identity)?;
        for offer in offers {
            if offer.destination.trim().is_empty() {
                return Err(PeerStateError::InvalidInput(
                    "offered destination is empty".into(),
                ));
            }
        }
        let guard = self.lock()?;
        let mut peers = guard.load()?;
        let record = peers
            .iter_mut()
            .find(|p| p.identity == identity)
            .ok_or(PeerStateError::NoPeer)?;
        if !record.paired || record.blocked {
            return Err(PeerStateError::NoPeer);
        }
        if record.unpair_intent.is_some() {
            return Err(PeerStateError::StaleRoute {
                reason: "unpair is pending".into(),
            });
        }
        let mut changed = false;
        for offer in offers {
            if record.routes.contains_key(&offer.destination) {
                continue;
            }
            record.routes.insert(
                offer.destination.clone(),
                RouteEntry {
                    way: offer.way,
                    source: offer.source,
                    status: RouteStatus::Offered,
                    route_gen: 1,
                    refused_op_ids: BTreeSet::new(),
                    ssh: None,
                    ms: None,
                    last_error: None,
                    last_good_at: None,
                },
            );
            record.route_gen = record.route_gen.saturating_add(1);
            changed = true;
        }
        let out = record.clone();
        if changed {
            guard.write(&peers)?;
        }
        Ok(out)
    }

    /// Dismiss an `Offered` route so it stays suppressed.
    pub fn dismiss_route(
        &self,
        identity: &str,
        destination: &str,
    ) -> Result<PeerStateRecord, PeerStateError> {
        let guard = self.lock()?;
        let mut peers = guard.load()?;
        let record = peers
            .iter_mut()
            .find(|p| p.identity == identity)
            .ok_or(PeerStateError::NoPeer)?;
        let entry =
            record
                .routes
                .get_mut(destination)
                .ok_or_else(|| PeerStateError::StaleRoute {
                    reason: "route does not exist".into(),
                })?;
        if entry.status != RouteStatus::Offered {
            return Err(PeerStateError::StaleRoute {
                reason: format!("route is not offered (status {:?})", entry.status),
            });
        }
        entry.status = RouteStatus::Dismissed;
        entry.route_gen = entry.route_gen.saturating_add(1);
        record.route_gen = record.route_gen.saturating_add(1);
        let out = record.clone();
        guard.write(&peers)?;
        Ok(out)
    }

    /// Update per-peer allowed `ways`, bump `policy_gen`, and clear
    /// `preferred` / `last_route` if their way is no longer allowed.
    pub fn set_ways(
        &self,
        identity: &str,
        ways: WaySet,
        expected_policy_gen: Option<u64>,
    ) -> Result<PeerStateRecord, PeerStateError> {
        if ways.is_empty() {
            return Err(PeerStateError::InvalidInput("ways cannot be empty".into()));
        }
        let guard = self.lock()?;
        let mut peers = guard.load()?;
        let record = peers
            .iter_mut()
            .find(|p| p.identity == identity)
            .ok_or(PeerStateError::NoPeer)?;
        if record.unpair_intent.is_some() {
            return Err(PeerStateError::StaleRoute {
                reason: "unpair is pending".into(),
            });
        }
        if let Some(expected) = expected_policy_gen {
            if record.policy_gen != expected {
                return Err(PeerStateError::StaleRoute {
                    reason: format!(
                        "policy_gen mismatch: expected {expected}, current {}",
                        record.policy_gen
                    ),
                });
            }
        }
        record.ways = ways;
        record.policy_gen = record.policy_gen.saturating_add(1);
        if record
            .last_route
            .as_deref()
            .and_then(|d| record.routes.get(d))
            .is_some_and(|r| !ways.contains(r.way))
        {
            record.last_route = None;
        }
        if record
            .preferred
            .as_ref()
            .is_some_and(|p| !p.allowed_by(ways, &record.routes))
        {
            record.preferred = None;
        }
        let out = record.clone();
        guard.write(&peers)?;
        Ok(out)
    }

    /// Commit `preferred` after validating captured `(peer_gen, route_gen, policy_gen)`
    /// under `peers.lock` (N3 fence).
    pub fn choose_preferred(
        &self,
        identity: &str,
        choice: Option<PreferredRoute>,
        expected_peer_gen: u64,
        expected_route_gen: u64,
        expected_policy_gen: u64,
    ) -> Result<PeerStateRecord, PeerStateError> {
        let guard = self.lock()?;
        let mut peers = guard.load()?;
        let record = peers
            .iter_mut()
            .find(|p| p.identity == identity)
            .ok_or(PeerStateError::NoPeer)?;
        if !record.paired {
            return Err(PeerStateError::NoPeer);
        }
        if record.unpair_intent.is_some() {
            return Err(PeerStateError::StaleRoute {
                reason: "unpair is pending".into(),
            });
        }
        if record.peer_gen != expected_peer_gen
            || record.route_gen != expected_route_gen
            || record.policy_gen != expected_policy_gen
        {
            return Err(PeerStateError::StaleRoute {
                reason: "peer, route, or policy changed during selection".into(),
            });
        }
        if let Some(ref pref) = choice {
            match pref {
                PreferredRoute::Lan => {
                    if !record.ways.contains(Way::Lan) {
                        return Err(PeerStateError::WayNotAllowed { way: Way::Lan });
                    }
                }
                PreferredRoute::Destination(dest) => {
                    let entry =
                        record
                            .routes
                            .get(dest)
                            .ok_or_else(|| PeerStateError::StaleRoute {
                                reason: "chosen route is not present".into(),
                            })?;
                    if entry.status != RouteStatus::Active {
                        return Err(PeerStateError::StaleRoute {
                            reason: format!("chosen route is {:?}", entry.status),
                        });
                    }
                    if !record.ways.contains(entry.way) {
                        return Err(PeerStateError::WayNotAllowed { way: entry.way });
                    }
                }
            }
        }
        record.preferred = choice;
        let out = record.clone();
        guard.write(&peers)?;
        Ok(out)
    }

    /// Record a successful route without bumping `route_gen` or reviving
    /// `Removed` / `Disabled` entries. Rejects late results whose captured
    /// `(expected_peer_gen, expected_route_gen)` no longer match.
    pub fn note_last_route(
        &self,
        identity: &str,
        destination: &str,
        expected_peer_gen: u64,
        expected_route_gen: u64,
        now: u64,
        ms: Option<u64>,
    ) -> Result<bool, PeerStateError> {
        let guard = self.lock()?;
        let mut peers = guard.load()?;
        let Some(record) = peers.iter_mut().find(|p| p.identity == identity) else {
            return Ok(false);
        };
        if !record.paired
            || record.unpair_intent.is_some()
            || record.peer_gen != expected_peer_gen
            || record.route_gen != expected_route_gen
        {
            return Ok(false);
        }
        let Some(entry) = record.routes.get_mut(destination) else {
            return Ok(false);
        };
        if entry.status != RouteStatus::Active || !record.ways.contains(entry.way) {
            return Ok(false);
        }
        entry.last_good_at = Some(now);
        entry.last_error = None;
        if let Some(rtt) = ms {
            entry.ms = Some(rtt);
        }
        record.last_route = Some(destination.to_owned());
        guard.write(&peers)?;
        Ok(true)
    }

    /// Lift only the single reached route on a pairing completion, rejecting
    /// stale `expected_peer_gen`, pending unpairs, and equal-or-older
    /// completion replays (`#159` invariant).
    pub fn lift_route_on_pairing(
        &self,
        identity: &str,
        route: PairingRoute,
        expected_peer_gen: u64,
        pairing_number: u64,
        now: u64,
    ) -> Result<PeerStateRecord, PeerStateError> {
        let guard = self.lock()?;
        let mut peers = guard.load()?;
        let record = peers
            .iter_mut()
            .find(|p| p.identity == identity)
            .ok_or(PeerStateError::NoPeer)?;
        if record.unpair_intent.is_some() {
            return Err(PeerStateError::StaleRoute {
                reason: "unpair is pending".into(),
            });
        }
        if record.peer_gen != expected_peer_gen {
            return Err(PeerStateError::StaleRoute {
                reason: format!(
                    "peer_gen mismatch: expected {expected_peer_gen}, current {}",
                    record.peer_gen
                ),
            });
        }
        if let Some(current) = record.pairing_number {
            if pairing_number <= current {
                return Err(PeerStateError::StaleRoute {
                    reason: format!(
                        "pairing completion {pairing_number} is not newer than current {current}"
                    ),
                });
            }
        }
        record.pairing_number = Some(pairing_number);
        lift_single_route(record, route, now)?;
        let out = record.clone();
        guard.write(&peers)?;
        Ok(out)
    }

    /// Step 0 of durable `unpair`: persist `UnpairIntent` and bump `peer_gen`.
    pub fn begin_unpair(
        &self,
        identity: &str,
        local_grant_id: Option<u64>,
        block: bool,
        now: u64,
    ) -> Result<PeerStateRecord, PeerStateError> {
        validate_identity(identity)?;
        let guard = self.lock()?;
        let mut peers = guard.load()?;
        let mut changed = false;
        let out = {
            let record = peers
                .iter_mut()
                .find(|p| p.identity == identity)
                .ok_or(PeerStateError::NoPeer)?;
            if record.unpair_intent.is_none() {
                record.peer_gen = record.peer_gen.saturating_add(1);
                let intent_id = record.peer_gen;
                record.unpair_intent = Some(UnpairIntent {
                    intent_id,
                    local_grant_id,
                    block,
                    started_at: now,
                    step: UnpairStep::Started,
                });
                changed = true;
            }
            record.clone()
        };
        if changed {
            guard.write(&peers)?;
        }
        Ok(out)
    }

    /// Drive a durable `unpair_intent` idempotently to completion while
    /// holding `peers.lock` across every effect callback, checkpoint write,
    /// and final strip. Holding the lock guarantees no competing replay or
    /// fresh pairing can interleave between the ownership check and any side
    /// effect (such as `close_connections`).
    pub fn replay_unpair(
        &self,
        identity: &str,
        effects: &mut impl UnpairEffects,
    ) -> Result<PeerStateRecord, String> {
        let guard = self.lock().map_err(|e| e.to_string())?;
        let mut peers = guard.load().map_err(|e| e.to_string())?;
        let Some(idx) = peers.iter().position(|p| p.identity == identity) else {
            return Err("peer not found".to_owned());
        };
        let Some(intent) = peers[idx].unpair_intent.clone() else {
            return Ok(peers[idx].clone());
        };
        let start_peer_gen = peers[idx].peer_gen;
        let intent_id = intent.intent_id;
        let local_grant_id = intent.local_grant_id;
        let block = intent.block;
        let mut step = intent.step;

        if step < UnpairStep::Fenced {
            effects.void_joins_and_completions(&guard, identity, start_peer_gen)?;
            step = UnpairStep::Fenced;
            if let Some(i) = peers[idx].unpair_intent.as_mut() {
                i.step = step;
            }
            self.write_step(&guard, &peers, step)
                .map_err(|e| e.to_string())?;
        }
        if step < UnpairStep::ConnectionsClosed {
            effects.close_connections(&guard, identity, local_grant_id, block)?;
            step = UnpairStep::ConnectionsClosed;
            if let Some(i) = peers[idx].unpair_intent.as_mut() {
                i.step = step;
            }
            self.write_step(&guard, &peers, step)
                .map_err(|e| e.to_string())?;
        }
        if step < UnpairStep::GrantRevoked {
            effects.revoke_grant(&guard, identity, local_grant_id)?;
            step = UnpairStep::GrantRevoked;
            if let Some(i) = peers[idx].unpair_intent.as_mut() {
                i.step = step;
            }
            self.write_step(&guard, &peers, step)
                .map_err(|e| e.to_string())?;
        }
        if block && step < UnpairStep::DenialWritten {
            effects.write_denial(&guard, identity)?;
            step = UnpairStep::DenialWritten;
            if let Some(i) = peers[idx].unpair_intent.as_mut() {
                i.step = step;
            }
            self.write_step(&guard, &peers, step)
                .map_err(|e| e.to_string())?;
        }

        // Still under the same exclusive lock and owning the same intent_id.
        debug_assert_eq!(
            peers[idx].unpair_intent.as_ref().map(|i| i.intent_id),
            Some(intent_id)
        );
        if !block && effects.account_source_survives(identity) {
            peers[idx].drop_local_only();
        } else {
            peers[idx].strip_to_tombstone(block);
        }
        peers[idx].unpair_intent = None;
        let out = peers[idx].clone();
        self.write_finalize(&guard, &peers)
            .map_err(|e| e.to_string())?;
        Ok(out)
    }

    /// Narrow A12 `forget_peer` (outbound-only cleanup / SSH rollback): strips
    /// active state while keeping monotonic generation floors, `Removed`
    /// tombstones (with `refused_op_ids`), and `Disabled` routes, and completes
    /// the pairing replay fence (void joins, drop completion records under the
    /// same `peers.lock`, settle pending ticket marks after unlock).
    ///
    /// When no row exists yet, persists a minimal tombstone-only record with
    /// `peer_gen: 1` so an unfinished first pairing that captured `0` cannot
    /// commit after the forget.
    pub fn forget_peer(
        &self,
        identity: &str,
        fence: &mut impl ForgetFence,
    ) -> Result<ForgetResult, PeerStateError> {
        validate_identity(identity)?;
        let state_dir = self
            .lock_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        let guard = self.lock()?;
        let mut peers = guard.load()?;
        let (out, next_peer_gen) = match peers.iter_mut().find(|p| p.identity == identity) {
            Some(record) => {
                if record.unpair_intent.is_some() {
                    return Err(PeerStateError::StaleRoute {
                        reason: "unpair is pending".into(),
                    });
                }
                record.strip_to_tombstone(false);
                let out = record.clone();
                let next_gen = record.peer_gen;
                guard.write(&peers)?;
                (Some(out), next_gen)
            }
            None => {
                peers.push(PeerStateRecord {
                    identity: identity.to_owned(),
                    peer_gen: 1,
                    route_gen: 1,
                    policy_gen: 1,
                    paired: false,
                    name: None,
                    paired_at: None,
                    pairing_number: None,
                    ways: WaySet::ALL,
                    blocked: false,
                    preferred: None,
                    last_route: None,
                    routes: BTreeMap::new(),
                    applied_ops: Vec::new(),
                    unpair_intent: None,
                });
                let out = peers.last().expect("just pushed tombstone").clone();
                guard.write(&peers)?;
                (Some(out), 1)
            }
        };
        fence.void_joins(identity, next_peer_gen);
        let extra = fence.drop_completions_locked(&guard, identity);
        let tickets = CompletionStore::in_dir(&state_dir).remove_naming(&guard, identity)?;
        drop(guard);
        fence.settle_tickets(&tickets);
        Ok(ForgetResult {
            record: out,
            tickets,
            extra,
        })
    }

    fn write_step(
        &self,
        guard: &PeerStateLock<'_>,
        peers: &[PeerStateRecord],
        step: UnpairStep,
    ) -> Result<(), PeerStateError> {
        #[cfg(test)]
        if let Some(fault) = &self.write_fault {
            let mut f = fault.lock().unwrap();
            if f.fail_on_step == Some(step) {
                f.fail_on_step = None;
                return Err(NetError::Store(format!("injected write failure at {step:?}")).into());
            }
        }
        let _ = step;
        guard.write(peers)
    }

    fn write_finalize(
        &self,
        guard: &PeerStateLock<'_>,
        peers: &[PeerStateRecord],
    ) -> Result<(), PeerStateError> {
        #[cfg(test)]
        if let Some(fault) = &self.write_fault {
            let mut f = fault.lock().unwrap();
            if f.fail_on_finalize {
                f.fail_on_finalize = false;
                return Err(NetError::Store("injected final write failure".into()).into());
            }
        }
        guard.write(peers)
    }

    fn load_inner(&self) -> Result<Vec<PeerStateRecord>, PeerStateError> {
        let Some(bytes) = read_optional(&self.path)? else {
            return Ok(Vec::new());
        };
        let file: PeerStateFile =
            serde_json::from_slice(&bytes).map_err(|e| store_err(&self.path, e.into()))?;
        if file.version != PEER_STATE_VERSION {
            return Err(NetError::Store(format!(
                "{}: unsupported peer state version {} (expected {})",
                self.path.display(),
                file.version,
                PEER_STATE_VERSION
            ))
            .into());
        }
        let mut seen = BTreeSet::new();
        for peer in &file.peers {
            peer.pin()?;
            if !seen.insert(&peer.identity) {
                return Err(NetError::Store(format!(
                    "{}: duplicate peer identity {}",
                    self.path.display(),
                    peer.identity
                ))
                .into());
            }
            if peer.ways.is_empty() {
                return Err(NetError::Store(format!(
                    "{}: peer {} has empty ways",
                    self.path.display(),
                    peer.identity
                ))
                .into());
            }
            if peer.peer_gen == 0 || peer.route_gen == 0 || peer.policy_gen == 0 {
                return Err(NetError::Store(format!(
                    "{}: peer {} has zero generation floor",
                    self.path.display(),
                    peer.identity
                ))
                .into());
            }
            if peer
                .unpair_intent
                .as_ref()
                .is_some_and(|i| i.intent_id == 0)
            {
                return Err(NetError::Store(format!(
                    "{}: peer {} has zero unpair intent_id",
                    self.path.display(),
                    peer.identity
                ))
                .into());
            }
        }
        Ok(file.peers)
    }

    fn write_inner(&self, peers: &[PeerStateRecord]) -> Result<(), PeerStateError> {
        let file = PeerStateFile {
            version: PEER_STATE_VERSION,
            peers: peers.to_vec(),
        };
        let bytes =
            serde_json::to_vec_pretty(&file).map_err(|e| store_err(&self.path, e.into()))?;
        write_atomic(&self.path, &bytes)?;
        Ok(())
    }
}

/// Exclusive lock guard for [`PeerStateStore`].
pub struct PeerStateLock<'a> {
    store: &'a PeerStateStore,
    _file: File,
}

impl sealed::Sealed for PeerStateLock<'_> {}
impl PeersLockHold for PeerStateLock<'_> {
    fn lock_path(&self) -> &Path {
        &self.store.lock_path
    }
}

impl PeerStateLock<'_> {
    pub fn load(&self) -> Result<Vec<PeerStateRecord>, PeerStateError> {
        self.store.load_inner()
    }

    pub fn write(&self, peers: &[PeerStateRecord]) -> Result<(), PeerStateError> {
        self.store.write_inner(peers)
    }
}

fn lift_single_route(
    record: &mut PeerStateRecord,
    route: PairingRoute,
    now: u64,
) -> Result<(), PeerStateError> {
    if route.destination.trim().is_empty() {
        return Err(PeerStateError::InvalidInput("destination is empty".into()));
    }
    if record
        .routes
        .get(&route.destination)
        .is_some_and(|r| r.status == RouteStatus::Disabled)
    {
        // Durable user disable survives re-pair until explicitly re-enabled.
        return Ok(());
    }
    let next_entry_gen = record
        .routes
        .get(&route.destination)
        .map_or(1, |r| r.route_gen.saturating_add(1));
    // Only the reached route transitions to Active and clears `refused_op_ids`.
    // Every other `Removed` or `Disabled` route stays untouched.
    record.routes.insert(
        route.destination.clone(),
        RouteEntry {
            way: route.way,
            source: route.source,
            status: RouteStatus::Active,
            route_gen: next_entry_gen,
            refused_op_ids: BTreeSet::new(),
            ssh: None,
            ms: None,
            last_error: None,
            last_good_at: Some(now),
        },
    );
    record.route_gen = record.route_gen.saturating_add(1);
    record.last_route = Some(route.destination);
    Ok(())
}

fn validate_identity(identity: &str) -> Result<(), PeerStateError> {
    identity_from_hex(identity)?;
    if identity != identity.to_ascii_lowercase() {
        return Err(PeerStateError::InvalidInput(
            "peer identity must be lowercase hex".into(),
        ));
    }
    Ok(())
}

mod way_serde {
    use mousse_net_core::route_select::Way;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(way: &Way, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(way.name())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Way, D::Error> {
        let name = String::deserialize(deserializer)?;
        Way::from_name(&name)
            .ok_or_else(|| serde::de::Error::custom(format!("unknown way {name:?}")))
    }
}

mod way_set_serde {
    use mousse_net_core::route_select::WaySet;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S: Serializer>(ways: &WaySet, serializer: S) -> Result<S::Ok, S::Error> {
        ways.names().serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<WaySet, D::Error> {
        let names = Vec::<String>::deserialize(deserializer)?;
        WaySet::from_names(names.iter().map(String::as_str)).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::hex;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_DIR: AtomicU64 = AtomicU64::new(1);

    fn temp_dir(label: &str) -> PathBuf {
        let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "mousse-peer-state-1a-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn peer_hex(_label: u8) -> String {
        let key = mousse_net_core::identity::SoftwareKey::generate(&mut crate::rng::os_rng());
        hex(key.public_key().as_bytes())
    }

    fn add_req(
        identity: &str,
        destination: &str,
        way: Way,
        op_id: &str,
        peer_gen: u64,
        route_gen: u64,
    ) -> AddRouteRequest {
        AddRouteRequest {
            identity: identity.to_owned(),
            destination: destination.to_owned(),
            way,
            source: RouteSource::Owner,
            op_id: op_id.to_owned(),
            expected_peer_gen: peer_gen,
            expected_route_gen: route_gen,
            expected_policy_gen: None,
            ssh: None,
            last_error: None,
            now: 1_700_000_000,
        }
    }

    #[derive(Default)]
    struct NoopFence;
    impl ForgetFence for NoopFence {
        fn void_joins(&mut self, _identity: &str, _peer_gen: u64) {}
    }

    #[derive(Default)]
    struct RecordingEffects {
        fail_at: Option<UnpairStep>,
        calls: Vec<UnpairStep>,
        keep_account: bool,
    }

    impl UnpairEffects for RecordingEffects {
        fn void_joins_and_completions(
            &mut self,
            _held: &PeerStateLock<'_>,
            _id: &str,
            _gen: u64,
        ) -> Result<(), String> {
            if self.fail_at == Some(UnpairStep::Fenced) {
                return Err("crash before Fenced".into());
            }
            self.calls.push(UnpairStep::Fenced);
            Ok(())
        }

        fn close_connections(
            &mut self,
            _held: &PeerStateLock<'_>,
            _id: &str,
            _grant: Option<u64>,
            _block: bool,
        ) -> Result<(), String> {
            if self.fail_at == Some(UnpairStep::ConnectionsClosed) {
                return Err("crash before ConnectionsClosed".into());
            }
            self.calls.push(UnpairStep::ConnectionsClosed);
            Ok(())
        }

        fn revoke_grant(
            &mut self,
            _held: &PeerStateLock<'_>,
            _id: &str,
            _grant: Option<u64>,
        ) -> Result<(), String> {
            if self.fail_at == Some(UnpairStep::GrantRevoked) {
                return Err("crash before GrantRevoked".into());
            }
            self.calls.push(UnpairStep::GrantRevoked);
            Ok(())
        }

        fn write_denial(&mut self, _held: &PeerStateLock<'_>, _id: &str) -> Result<(), String> {
            if self.fail_at == Some(UnpairStep::DenialWritten) {
                return Err("crash before DenialWritten".into());
            }
            self.calls.push(UnpairStep::DenialWritten);
            Ok(())
        }

        fn account_source_survives(&self, _id: &str) -> bool {
            self.keep_account
        }
    }

    /// Input list for Slice 1a replay/eviction/tombstone tests:
    /// - immediate lost-reply retry of an add (op still in ledger)
    /// - delayed retry after remove_route while op is still in ledger
    /// - delayed retry after remove_route AND forced applied_ops eviction
    /// - retry of an op_id explicitly listed in refused_op_ids (before and
    ///   after unpair/re-pair, even with fresh generations)
    /// - fresh add with a new op_id and current generations after removal
    #[test]
    fn add_route_idempotent_replay_and_eviction_blocks_delayed_retry() {
        let dir = temp_dir("replay-evict");
        let store = PeerStateStore::in_dir(&dir).with_op_ledger_limit(2);
        let id = peer_hex(0x11);
        let rec = store
            .pair_peer(&id, Some("mac".into()), WaySet::ALL, 0, Some(1), None, 100)
            .unwrap();

        // Commit op-1.
        let first = store
            .add_route(add_req(
                &id,
                "tcp://192.168.0.9:38753",
                Way::Lan,
                "op-1",
                rec.peer_gen,
                rec.route_gen,
            ))
            .unwrap();
        assert_eq!(first.outcome, RouteOpOutcome::Added);
        assert!(!first.replayed);

        // Immediate retry before removal replays stored outcome with no gen bump.
        let replay = store
            .add_route(add_req(
                &id,
                "tcp://192.168.0.9:38753",
                Way::Lan,
                "op-1",
                rec.peer_gen,
                rec.route_gen,
            ))
            .unwrap();
        assert!(replay.replayed);
        assert_eq!(replay.outcome, RouteOpOutcome::Added);
        assert_eq!(replay.route_gen, first.route_gen);

        // Remove the route; delayed retry while op-1 is still in ledger leaves it Removed.
        let after_rm = store
            .remove_route(&id, "tcp://192.168.0.9:38753", Way::Lan, &[])
            .unwrap();
        assert_eq!(
            after_rm.routes["tcp://192.168.0.9:38753"].status,
            RouteStatus::Removed
        );
        let replay_after_rm = store
            .add_route(add_req(
                &id,
                "tcp://192.168.0.9:38753",
                Way::Lan,
                "op-1",
                rec.peer_gen,
                rec.route_gen,
            ))
            .unwrap();
        assert!(replay_after_rm.replayed);
        assert_eq!(
            store.get(&id).unwrap().unwrap().routes["tcp://192.168.0.9:38753"].status,
            RouteStatus::Removed
        );

        // Force op-1 out of the bounded ledger (limit = 2) by adding two other routes.
        let mut rg = after_rm.route_gen;
        let r2 = store
            .add_route(add_req(
                &id,
                "tcp://10.0.0.2:38753",
                Way::Lan,
                "op-2",
                rec.peer_gen,
                rg,
            ))
            .unwrap();
        rg = r2.route_gen;
        let _r3 = store
            .add_route(add_req(
                &id,
                "tcp://10.0.0.3:38753",
                Way::Lan,
                "op-3",
                rec.peer_gen,
                rg,
            ))
            .unwrap();
        assert!(
            !store
                .get(&id)
                .unwrap()
                .unwrap()
                .applied_ops
                .iter()
                .any(|o| o.op_id == "op-1"),
            "op-1 must be evicted from bounded ledger"
        );

        // Retrying evicted op-1 with its original generations MUST fail StaleRoute.
        let evicted = store.add_route(add_req(
            &id,
            "tcp://192.168.0.9:38753",
            Way::Lan,
            "op-1",
            rec.peer_gen,
            rec.route_gen,
        ));
        assert!(matches!(evicted, Err(PeerStateError::StaleRoute { .. })));
        assert_eq!(
            store.get(&id).unwrap().unwrap().routes["tcp://192.168.0.9:38753"].status,
            RouteStatus::Removed
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tombstone_refused_op_ids_survive_unpair_and_repair() {
        let dir = temp_dir("refused-ops");
        let store = PeerStateStore::in_dir(&dir);
        let id = peer_hex(0x22);
        let rec = store
            .pair_peer(&id, Some("mac".into()), WaySet::ALL, 0, Some(1), None, 100)
            .unwrap();

        // Remove the route while recording in-flight op "op-inflight" as refused.
        let after_rm = store
            .remove_route(
                &id,
                "tcp://100.89.27.27:57989",
                Way::Tailscale,
                &["op-inflight".to_owned()],
            )
            .unwrap();
        assert!(after_rm.routes["tcp://100.89.27.27:57989"]
            .refused_op_ids
            .contains("op-inflight"));

        // Unpair (with no block) and re-pair.
        store.begin_unpair(&id, Some(7), false, 110).unwrap();
        let mut fx = RecordingEffects::default();
        let tombstone = store.replay_unpair(&id, &mut fx).unwrap();
        assert!(tombstone.is_tombstone_only());
        assert!(tombstone.routes["tcp://100.89.27.27:57989"]
            .refused_op_ids
            .contains("op-inflight"));

        let repaired = store
            .pair_peer(
                &id,
                Some("mac".into()),
                WaySet::ALL,
                tombstone.peer_gen,
                Some(2),
                None,
                120,
            )
            .unwrap();
        assert!(repaired.peer_gen > tombstone.peer_gen);
        assert!(repaired.route_gen >= tombstone.route_gen);
        assert_eq!(
            repaired.routes["tcp://100.89.27.27:57989"].status,
            RouteStatus::Removed
        );

        // Even with FRESH current generations, refused op_id is rejected!
        let err = store.add_route(add_req(
            &id,
            "tcp://100.89.27.27:57989",
            Way::Tailscale,
            "op-inflight",
            repaired.peer_gen,
            repaired.route_gen,
        ));
        assert!(matches!(err, Err(PeerStateError::RefusedOp { .. })));
        assert_eq!(
            store.get(&id).unwrap().unwrap().routes["tcp://100.89.27.27:57989"].status,
            RouteStatus::Removed
        );

        // A genuinely new op_id with current generations succeeds.
        let added = store
            .add_route(add_req(
                &id,
                "tcp://100.89.27.27:57989",
                Way::Tailscale,
                "op-fresh",
                repaired.peer_gen,
                repaired.route_gen,
            ))
            .unwrap();
        assert_eq!(added.outcome, RouteOpOutcome::Added);
        assert_eq!(
            store.get(&id).unwrap().unwrap().routes["tcp://100.89.27.27:57989"].status,
            RouteStatus::Active
        );
        assert!(rec.peer_gen < repaired.peer_gen);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn generation_floors_survive_unpair_and_forget_without_tombstones() {
        let dir = temp_dir("gen-floors");
        let store = PeerStateStore::in_dir(&dir);
        let id = peer_hex(0x33);
        let r0 = store
            .pair_peer(&id, Some("pc".into()), WaySet::ALL, 0, Some(1), None, 10)
            .unwrap();
        let r1 = store
            .add_route(add_req(
                &id,
                "tcp://192.168.0.5:38753",
                Way::Lan,
                "op-a",
                r0.peer_gen,
                r0.route_gen,
            ))
            .unwrap();
        let r2 = store
            .set_ways(
                &id,
                WaySet::of(&[Way::Lan, Way::Relay]),
                Some(r0.policy_gen),
            )
            .unwrap();

        // Forget peer (no Removed/Disabled entries exist).
        let forgotten = store
            .forget_peer(&id, &mut NoopFence)
            .unwrap()
            .record
            .unwrap();
        assert!(forgotten.is_tombstone_only());
        assert!(forgotten.peer_gen > r0.peer_gen);
        assert_eq!(forgotten.route_gen, r1.route_gen);
        assert_eq!(forgotten.policy_gen, r2.policy_gen);
        assert!(forgotten.routes.is_empty());

        // Re-pair advances peer_gen again and never resets route_gen or policy_gen.
        let repaired = store
            .pair_peer(
                &id,
                Some("pc".into()),
                WaySet::ALL,
                forgotten.peer_gen,
                Some(2),
                None,
                20,
            )
            .unwrap();
        assert!(repaired.peer_gen > forgotten.peer_gen);
        assert_eq!(repaired.route_gen, r1.route_gen);
        assert_eq!(repaired.policy_gen, r2.policy_gen);

        // Delayed pre-forget add fails with StaleRoute.
        let err = store.add_route(add_req(
            &id,
            "tcp://192.168.0.5:38753",
            Way::Lan,
            "op-old",
            r0.peer_gen,
            r0.route_gen,
        ));
        assert!(matches!(err, Err(PeerStateError::StaleRoute { .. })));

        // Reopen from disk to prove floors persisted.
        let reloaded = PeerStateStore::in_dir(&dir).get(&id).unwrap().unwrap();
        assert_eq!(reloaded.peer_gen, repaired.peer_gen);
        assert_eq!(reloaded.route_gen, repaired.route_gen);
        assert_eq!(reloaded.policy_gen, repaired.policy_gen);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn disabled_route_persists_stays_listed_and_is_never_dialed() {
        let dir = temp_dir("disabled-route");
        let store = PeerStateStore::in_dir(&dir);
        let id = peer_hex(0x44);
        let rec = store
            .pair_peer(&id, Some("phone".into()), WaySet::ALL, 0, Some(1), None, 10)
            .unwrap();
        let added = store
            .add_route(add_req(
                &id,
                "wss://relay.example/r",
                Way::Relay,
                "op-r",
                rec.peer_gen,
                rec.route_gen,
            ))
            .unwrap();
        store
            .choose_preferred(
                &id,
                Some(PreferredRoute::Destination("wss://relay.example/r".into())),
                added.peer_gen,
                added.route_gen,
                added.policy_gen,
            )
            .unwrap();
        store
            .note_last_route(
                &id,
                "wss://relay.example/r",
                added.peer_gen,
                added.route_gen,
                15,
                Some(22),
            )
            .unwrap();

        let disabled = store.disable_route(&id, "wss://relay.example/r").unwrap();
        assert_eq!(
            disabled.routes["wss://relay.example/r"].status,
            RouteStatus::Disabled
        );
        assert_eq!(disabled.preferred, None);
        assert_eq!(disabled.last_route, None);
        assert!(disabled.dialable_routes().is_empty());

        // Survives unpair + re-pair (even when reached over it) + reload from disk.
        let forgotten = store
            .forget_peer(&id, &mut NoopFence)
            .unwrap()
            .record
            .unwrap();
        let repaired = PeerStateStore::in_dir(&dir)
            .pair_peer(
                &id,
                Some("phone".into()),
                WaySet::ALL,
                forgotten.peer_gen,
                Some(2),
                Some(PairingRoute {
                    destination: "wss://relay.example/r".into(),
                    way: Way::Relay,
                    source: RouteSource::Ticket,
                }),
                20,
            )
            .unwrap();
        assert_eq!(
            repaired.routes["wss://relay.example/r"].status,
            RouteStatus::Disabled
        );
        assert!(repaired.dialable_routes().is_empty());

        // Re-enable restores dialability.
        let enabled = store.enable_route(&id, "wss://relay.example/r").unwrap();
        assert_eq!(enabled.dialable_routes().len(), 1);

        // Cannot enable a Removed route.
        store
            .remove_route(&id, "wss://relay.example/r", Way::Relay, &[])
            .unwrap();
        assert!(matches!(
            store.enable_route(&id, "wss://relay.example/r"),
            Err(PeerStateError::StaleRoute { .. })
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pairing_lift_only_clears_reached_route_and_rejects_older_completion() {
        let dir = temp_dir("pairing-lift");
        let store = PeerStateStore::in_dir(&dir);
        let id = peer_hex(0x55);
        let initial = store
            .pair_peer(&id, Some("mac".into()), WaySet::ALL, 0, Some(5), None, 10)
            .unwrap();
        store
            .remove_route(
                &id,
                "tcp://100.89.27.27:57989",
                Way::Tailscale,
                &["op-x".into()],
            )
            .unwrap();
        store
            .remove_route(&id, "tcp://192.168.0.20:38753", Way::Lan, &[])
            .unwrap();

        // Older completion replay (pairing_number 4 < 5) must NOT lift anything.
        let stale = store.lift_route_on_pairing(
            &id,
            PairingRoute {
                destination: "tcp://100.89.27.27:57989".into(),
                way: Way::Tailscale,
                source: RouteSource::Ticket,
            },
            initial.peer_gen,
            4,
            11,
        );
        assert!(matches!(stale, Err(PeerStateError::StaleRoute { .. })));
        assert_eq!(
            store.get(&id).unwrap().unwrap().routes["tcp://100.89.27.27:57989"].status,
            RouteStatus::Removed
        );

        // Newer pairing lifts ONLY the reached route; sibling stays Removed.
        let lifted = store
            .lift_route_on_pairing(
                &id,
                PairingRoute {
                    destination: "tcp://100.89.27.27:57989".into(),
                    way: Way::Tailscale,
                    source: RouteSource::Ticket,
                },
                initial.peer_gen,
                6,
                12,
            )
            .unwrap();
        assert_eq!(
            lifted.routes["tcp://100.89.27.27:57989"].status,
            RouteStatus::Active
        );
        assert!(lifted.routes["tcp://100.89.27.27:57989"]
            .refused_op_ids
            .is_empty());
        assert_eq!(
            lifted.routes["tcp://192.168.0.20:38753"].status,
            RouteStatus::Removed
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn remove_and_set_ways_clear_matching_preferred_and_fence_choose() {
        let dir = temp_dir("preferred-ways");
        let store = PeerStateStore::in_dir(&dir);
        let id = peer_hex(0x66);
        let r0 = store
            .pair_peer(&id, Some("mac".into()), WaySet::ALL, 0, Some(1), None, 10)
            .unwrap();
        let a = store
            .add_route(add_req(
                &id,
                "tcp://100.100.1.1:38753",
                Way::Tailscale,
                "op-ts",
                r0.peer_gen,
                r0.route_gen,
            ))
            .unwrap();
        store
            .choose_preferred(
                &id,
                Some(PreferredRoute::Destination(
                    "tcp://100.100.1.1:38753".into(),
                )),
                a.peer_gen,
                a.route_gen,
                a.policy_gen,
            )
            .unwrap();
        store
            .note_last_route(
                &id,
                "tcp://100.100.1.1:38753",
                a.peer_gen,
                a.route_gen,
                11,
                Some(9),
            )
            .unwrap();

        // Removing preferred route clears preferred and last_route.
        let after_rm = store
            .remove_route(&id, "tcp://100.100.1.1:38753", Way::Tailscale, &[])
            .unwrap();
        assert_eq!(after_rm.preferred, None);
        assert_eq!(after_rm.last_route, None);

        // Stale generation fence on choose_preferred (N3).
        assert!(matches!(
            store.choose_preferred(
                &id,
                Some(PreferredRoute::Lan),
                a.peer_gen,
                a.route_gen,
                a.policy_gen,
            ),
            Err(PeerStateError::StaleRoute { .. })
        ));

        // Choosing automatic Lan, then turning Lan off, clears preferred.
        store
            .choose_preferred(
                &id,
                Some(PreferredRoute::Lan),
                after_rm.peer_gen,
                after_rm.route_gen,
                after_rm.policy_gen,
            )
            .unwrap();
        let after_ways = store
            .set_ways(&id, WaySet::only(Way::Relay), Some(after_rm.policy_gen))
            .unwrap();
        assert_eq!(after_ways.preferred, None);
        assert!(after_ways.policy_gen > after_rm.policy_gen);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unpair_intent_recovers_from_crash_at_every_step() {
        let fail_steps = [
            UnpairStep::Fenced,
            UnpairStep::ConnectionsClosed,
            UnpairStep::GrantRevoked,
            UnpairStep::DenialWritten,
        ];
        for (idx, fail_at) in fail_steps.into_iter().enumerate() {
            let dir = temp_dir(&format!("unpair-crash-{idx}"));
            let store = PeerStateStore::in_dir(&dir);
            let id = peer_hex(0x70 + idx as u8);
            let r0 = store
                .pair_peer(&id, Some("acct".into()), WaySet::ALL, 0, Some(1), None, 10)
                .unwrap();
            store
                .add_route(add_req(
                    &id,
                    "tcp://192.168.0.9:38753",
                    Way::Lan,
                    "op-1",
                    r0.peer_gen,
                    r0.route_gen,
                ))
                .unwrap();
            store
                .remove_route(
                    &id,
                    "tcp://100.89.0.1:38753",
                    Way::Tailscale,
                    &["op-bad".into()],
                )
                .unwrap();

            store.begin_unpair(&id, Some(42), true, 20).unwrap();
            let mut failing = RecordingEffects {
                fail_at: Some(fail_at),
                calls: Vec::new(),
                keep_account: false,
            };
            assert!(store.replay_unpair(&id, &mut failing).is_err());

            // Fresh handle simulates helper restart: intent is still durable.
            let restarted = PeerStateStore::in_dir(&dir);
            let pending = restarted.pending_unpairs().unwrap();
            assert_eq!(pending.len(), 1);
            assert_eq!(pending[0].0, id);
            assert!(pending[0].1.step < fail_at);

            let mut recovering = RecordingEffects::default();
            let finished = restarted.replay_unpair(&id, &mut recovering).unwrap();
            assert!(finished.unpair_intent.is_none());
            assert!(finished.is_tombstone_only());
            assert!(finished.blocked);
            assert!(!finished.routes.contains_key("tcp://192.168.0.9:38753"));
            assert_eq!(
                finished.routes["tcp://100.89.0.1:38753"].status,
                RouteStatus::Removed
            );
            assert!(finished.routes["tcp://100.89.0.1:38753"]
                .refused_op_ids
                .contains("op-bad"));
            assert!(restarted.pending_unpairs().unwrap().is_empty());

            // Earlier completed steps were NOT re-run after restart.
            assert!(recovering.calls.contains(&fail_at));
            assert!(recovering.calls.iter().all(|s| *s >= fail_at));

            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn note_last_route_never_revives_removed_or_disabled_and_keeps_route_gen() {
        let dir = temp_dir("note-route");
        let store = PeerStateStore::in_dir(&dir);
        let id = peer_hex(0x88);
        let r0 = store
            .pair_peer(&id, Some("mac".into()), WaySet::ALL, 0, Some(1), None, 10)
            .unwrap();
        let added = store
            .add_route(add_req(
                &id,
                "tcp://192.168.0.9:38753",
                Way::Lan,
                "op-1",
                r0.peer_gen,
                r0.route_gen,
            ))
            .unwrap();

        assert!(store
            .note_last_route(
                &id,
                "tcp://192.168.0.9:38753",
                added.peer_gen,
                added.route_gen,
                50,
                Some(7)
            )
            .unwrap());
        let after = store.get(&id).unwrap().unwrap();
        assert_eq!(after.route_gen, added.route_gen);
        assert_eq!(after.last_route.as_deref(), Some("tcp://192.168.0.9:38753"));
        assert_eq!(after.routes["tcp://192.168.0.9:38753"].ms, Some(7));

        let disabled = store.disable_route(&id, "tcp://192.168.0.9:38753").unwrap();
        assert!(!store
            .note_last_route(
                &id,
                "tcp://192.168.0.9:38753",
                disabled.peer_gen,
                disabled.route_gen,
                60,
                Some(8)
            )
            .unwrap());
        assert_eq!(
            store.get(&id).unwrap().unwrap().routes["tcp://192.168.0.9:38753"].status,
            RouteStatus::Disabled
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn add_route_checks_way_paired_and_inline_ssh_binding() {
        let dir = temp_dir("ssh-way");
        let store = PeerStateStore::in_dir(&dir);
        let id = peer_hex(0x99);
        let rec = store
            .pair_peer(
                &id,
                Some("mac".into()),
                WaySet::of(&[Way::Lan, Way::Ssh]),
                0,
                Some(1),
                None,
                10,
            )
            .unwrap();

        // Disallowed way returns WayNotAllowed and stores nothing.
        assert!(matches!(
            store.add_route(add_req(
                &id,
                "tcp://100.1.1.1:38753",
                Way::Tailscale,
                "op-ts",
                rec.peer_gen,
                rec.route_gen,
            )),
            Err(PeerStateError::WayNotAllowed {
                way: Way::Tailscale
            })
        ));
        assert!(store.get(&id).unwrap().unwrap().routes.is_empty());

        // SSH route stores binding inline; remove clears it.
        let mut req = add_req(
            &id,
            "ssh://mousse-7fd6026d",
            Way::Ssh,
            "op-ssh",
            rec.peer_gen,
            rec.route_gen,
        );
        req.ssh = Some(SshRouteBinding {
            route_id: "7fd6026d".into(),
            selector: "animatrix@192.168.0.9".into(),
            shell: "posix".into(),
        });
        store.add_route(req).unwrap();
        assert_eq!(
            store.get(&id).unwrap().unwrap().routes["ssh://mousse-7fd6026d"]
                .ssh
                .as_ref()
                .map(|s| s.route_id.as_str()),
            Some("7fd6026d")
        );
        let after_rm = store
            .remove_route(&id, "ssh://mousse-7fd6026d", Way::Ssh, &[])
            .unwrap();
        assert!(after_rm.routes["ssh://mousse-7fd6026d"].ssh.is_none());

        // Unpaired tombstone-only peer rejects new route with NoPeer.
        let tombstone = store
            .forget_peer(&id, &mut NoopFence)
            .unwrap()
            .record
            .unwrap();
        assert!(matches!(
            store.add_route(add_req(
                &id,
                "tcp://192.168.0.9:38753",
                Way::Lan,
                "op-after-forget",
                tombstone.peer_gen,
                tombstone.route_gen,
            )),
            Err(PeerStateError::NoPeer)
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_or_unknown_version_store_is_refused() {
        let dir = temp_dir("bad-version");
        let store = PeerStateStore::in_dir(&dir);
        fs::write(store.path(), br#"{"version":99,"peers":[]}"#).unwrap();
        assert!(matches!(store.load(), Err(PeerStateError::Store(_))));

        fs::write(
            store.path(),
            br#"{"version":2,"peers":[{"identity":"bad","peer_gen":1,"route_gen":1,"policy_gen":1,"paired":true,"ways":["lan"]}]}"#,
        )
        .unwrap();
        assert!(matches!(store.load(), Err(PeerStateError::Store(_))));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn two_store_handles_preserve_concurrent_updates() {
        let dir = temp_dir("two-handles");
        let s1 = PeerStateStore::in_dir(&dir);
        let s2 = PeerStateStore::in_dir(&dir);
        let id_a = peer_hex(0xaa);
        let id_b = peer_hex(0xbb);

        std::thread::scope(|scope| {
            let t1 = scope.spawn(|| {
                let r = s1
                    .pair_peer(&id_a, Some("a".into()), WaySet::ALL, 0, Some(1), None, 10)
                    .unwrap();
                s1.add_route(add_req(
                    &id_a,
                    "tcp://192.168.0.10:38753",
                    Way::Lan,
                    "op-a",
                    r.peer_gen,
                    r.route_gen,
                ))
                .unwrap();
            });
            let t2 = scope.spawn(|| {
                let r = s2
                    .pair_peer(&id_b, Some("b".into()), WaySet::ALL, 0, Some(1), None, 10)
                    .unwrap();
                s2.add_route(add_req(
                    &id_b,
                    "tcp://192.168.0.11:38753",
                    Way::Lan,
                    "op-b",
                    r.peer_gen,
                    r.route_gen,
                ))
                .unwrap();
            });
            t1.join().unwrap();
            t2.join().unwrap();
        });

        let loaded = PeerStateStore::in_dir(&dir).load().unwrap();
        assert_eq!(loaded.len(), 2);
        assert!(loaded.iter().any(|p| p.identity == id_a));
        assert!(loaded.iter().any(|p| p.identity == id_b));

        let _ = fs::remove_dir_all(&dir);
    }

    // ---- R1: Equal-number and None pairing replays never lift tombstones ----

    #[test]
    fn pairing_equal_number_and_none_cannot_lift_tombstone() {
        let dir = temp_dir("r1-pairing-replay");
        let store = PeerStateStore::in_dir(&dir);
        let id = peer_hex(0xc1);
        let dest = "tcp://100.89.27.27:57989";

        let r0 = store
            .pair_peer(&id, Some("mac".into()), WaySet::ALL, 0, Some(5), None, 10)
            .unwrap();
        let after_rm = store
            .remove_route(&id, dest, Way::Tailscale, &["op-rm".into()])
            .unwrap();

        // 1. lift_route_on_pairing at EQUAL pairing_number (5 == 5) must fail.
        let eq_lift = store.lift_route_on_pairing(
            &id,
            PairingRoute {
                destination: dest.into(),
                way: Way::Tailscale,
                source: RouteSource::Ticket,
            },
            after_rm.peer_gen,
            5,
            11,
        );
        assert!(matches!(eq_lift, Err(PeerStateError::StaleRoute { .. })));

        // 2. pair_peer at EQUAL pairing_number (5 == 5) must fail.
        let eq_pair = store.pair_peer(
            &id,
            Some("mac".into()),
            WaySet::ALL,
            after_rm.peer_gen,
            Some(5),
            Some(PairingRoute {
                destination: dest.into(),
                way: Way::Tailscale,
                source: RouteSource::Ticket,
            }),
            12,
        );
        assert!(matches!(eq_pair, Err(PeerStateError::StaleRoute { .. })));

        // 3. pair_peer with None against numbered peer (5) must fail.
        let none_pair = store.pair_peer(
            &id,
            Some("mac".into()),
            WaySet::ALL,
            after_rm.peer_gen,
            None,
            Some(PairingRoute {
                destination: dest.into(),
                way: Way::Tailscale,
                source: RouteSource::Ticket,
            }),
            13,
        );
        assert!(matches!(none_pair, Err(PeerStateError::StaleRoute { .. })));

        // Tombstone and refused_op_ids remain intact.
        let cur = store.get(&id).unwrap().unwrap();
        assert_eq!(cur.routes[dest].status, RouteStatus::Removed);
        assert!(cur.routes[dest].refused_op_ids.contains("op-rm"));
        assert_eq!(cur.peer_gen, r0.peer_gen);

        // 4. Unnumbered peer + unnumbered replay cannot lift a Removed tombstone.
        let id2 = peer_hex(0xc2);
        let u0 = store
            .pair_peer(&id2, Some("unnum".into()), WaySet::ALL, 0, None, None, 20)
            .unwrap();
        let u_rm = store
            .remove_route(&id2, dest, Way::Tailscale, &["op-u".into()])
            .unwrap();
        let u_replay = store.pair_peer(
            &id2,
            Some("unnum".into()),
            WaySet::ALL,
            u_rm.peer_gen,
            None,
            Some(PairingRoute {
                destination: dest.into(),
                way: Way::Tailscale,
                source: RouteSource::Ticket,
            }),
            21,
        );
        assert!(matches!(u_replay, Err(PeerStateError::StaleRoute { .. })));
        let u_cur = store.get(&id2).unwrap().unwrap();
        assert_eq!(u_cur.routes[dest].status, RouteStatus::Removed);
        assert!(u_cur.routes[dest].refused_op_ids.contains("op-u"));
        assert_eq!(u_cur.peer_gen, u0.peer_gen);

        let _ = fs::remove_dir_all(&dir);
    }

    // ---- R2: Overlapping unpair replays cannot close or strip a newer pairing ----

    #[test]
    fn overlapping_replay_cannot_close_new_pairing_connection() {
        use std::sync::atomic::AtomicBool;
        use std::sync::{mpsc, Arc};
        use std::time::Duration;

        struct PausingCloseEffects {
            entered_close: mpsc::Sender<()>,
            release_close: mpsc::Receiver<()>,
            new_conn_open: Arc<AtomicBool>,
            closed_new_conn: Arc<AtomicBool>,
        }
        impl UnpairEffects for PausingCloseEffects {
            fn void_joins_and_completions(
                &mut self,
                _held: &PeerStateLock<'_>,
                _id: &str,
                _gen: u64,
            ) -> Result<(), String> {
                Ok(())
            }
            fn close_connections(
                &mut self,
                _held: &PeerStateLock<'_>,
                _id: &str,
                _grant: Option<u64>,
                _block: bool,
            ) -> Result<(), String> {
                let _ = self.entered_close.send(());
                let _ = self.release_close.recv_timeout(Duration::from_secs(5));
                if self.new_conn_open.swap(false, Ordering::SeqCst) {
                    self.closed_new_conn.store(true, Ordering::SeqCst);
                }
                Ok(())
            }
            fn revoke_grant(
                &mut self,
                _held: &PeerStateLock<'_>,
                _id: &str,
                _grant: Option<u64>,
            ) -> Result<(), String> {
                Ok(())
            }
            fn write_denial(&mut self, _held: &PeerStateLock<'_>, _id: &str) -> Result<(), String> {
                Ok(())
            }
        }

        let dir = temp_dir("r2-overlap-unpair");
        let store = PeerStateStore::in_dir(&dir);
        let id = peer_hex(0xd1);
        store
            .pair_peer(
                &id,
                Some("old-mac".into()),
                WaySet::ALL,
                0,
                Some(1),
                None,
                10,
            )
            .unwrap();
        store.begin_unpair(&id, Some(1), false, 20).unwrap();

        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let new_conn_open = Arc::new(AtomicBool::new(false));
        let closed_new_conn = Arc::new(AtomicBool::new(false));

        let store_b = store.clone();
        let id_b = id.clone();
        let open_b = Arc::clone(&new_conn_open);
        let closed_b = Arc::clone(&closed_new_conn);
        let thread_b = std::thread::spawn(move || {
            let mut fx_b = PausingCloseEffects {
                entered_close: entered_tx,
                release_close: release_rx,
                new_conn_open: open_b,
                closed_new_conn: closed_b,
            };
            store_b.replay_unpair(&id_b, &mut fx_b).unwrap()
        });

        // Wait until Replay B is inside close_connections.
        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("Replay B entered close_connections");

        let (a_done_tx, a_done_rx) = mpsc::channel();
        let store_a = store.clone();
        let id_a = id.clone();
        let open_a = Arc::clone(&new_conn_open);
        let thread_a = std::thread::spawn(move || {
            let mut fx_a = RecordingEffects::default();
            let tomb = store_a.replay_unpair(&id_a, &mut fx_a).unwrap();
            let new_pair = store_a
                .pair_peer(
                    &id_a,
                    Some("new-mac".into()),
                    WaySet::ALL,
                    tomb.peer_gen,
                    Some(2),
                    None,
                    200,
                )
                .unwrap();
            store_a
                .add_route(add_req(
                    &id_a,
                    "tcp://192.168.0.55:38753",
                    Way::Lan,
                    "op-new",
                    new_pair.peer_gen,
                    new_pair.route_gen,
                ))
                .unwrap();
            open_a.store(true, Ordering::SeqCst);
            let _ = a_done_tx.send((fx_a.calls, new_pair.peer_gen));
        });

        // While B is paused in close_connections, A must not be able to finish
        // unpair, commit the new pairing, and open the new connection.
        let a_raced_ahead = a_done_rx.recv_timeout(Duration::from_millis(80)).is_ok();
        let _ = release_tx.send(());

        let _ = thread_b.join().unwrap();
        let (a_calls, repaired_gen) = a_done_rx
            .recv_timeout(Duration::from_secs(5))
            .or_else(|_| {
                if a_raced_ahead {
                    Ok((Vec::new(), 0))
                } else {
                    Err(mpsc::RecvTimeoutError::Timeout)
                }
            })
            .unwrap();
        thread_a.join().unwrap();

        assert!(
            !a_raced_ahead,
            "competing replay and new pairing must wait until close_connections completes"
        );
        assert!(
            !closed_new_conn.load(Ordering::SeqCst),
            "stale replay closed the new pairing's connection"
        );
        assert!(
            new_conn_open.load(Ordering::SeqCst),
            "new pairing's connection must remain open"
        );
        assert!(
            a_calls.is_empty(),
            "second replay must run zero callbacks after first finishes"
        );

        let on_disk = store.get(&id).unwrap().unwrap();
        assert!(on_disk.paired, "newer pairing must survive on disk");
        assert_eq!(on_disk.name.as_deref(), Some("new-mac"));
        assert_eq!(on_disk.peer_gen, repaired_gen);
        assert!(on_disk.routes.contains_key("tcp://192.168.0.55:38753"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pending_unpair_is_not_dialable_and_rejects_mutations() {
        let dir = temp_dir("r2-pending-dialable");
        let store = PeerStateStore::in_dir(&dir);
        let id = peer_hex(0xd2);
        let r0 = store
            .pair_peer(&id, Some("mac".into()), WaySet::ALL, 0, Some(1), None, 10)
            .unwrap();
        let added = store
            .add_route(add_req(
                &id,
                "tcp://192.168.0.9:38753",
                Way::Lan,
                "op-1",
                r0.peer_gen,
                r0.route_gen,
            ))
            .unwrap();
        assert_eq!(store.get(&id).unwrap().unwrap().dialable_routes().len(), 1);

        let pending = store.begin_unpair(&id, Some(3), false, 20).unwrap();
        assert!(pending.dialable_routes().is_empty());
        assert!(pending.unpair_intent.as_ref().unwrap().intent_id > 0);

        // Mutations using even fresh generations fail while unpair is pending.
        assert!(matches!(
            store.add_route(add_req(
                &id,
                "tcp://192.168.0.10:38753",
                Way::Lan,
                "op-2",
                pending.peer_gen,
                added.route_gen,
            )),
            Err(PeerStateError::StaleRoute { .. })
        ));
        assert!(matches!(
            store.pair_peer(
                &id,
                Some("mac".into()),
                WaySet::ALL,
                pending.peer_gen,
                Some(2),
                None,
                30,
            ),
            Err(PeerStateError::StaleRoute { .. })
        ));
        assert!(matches!(
            store.forget_peer(&id, &mut NoopFence),
            Err(PeerStateError::StaleRoute { .. })
        ));
        assert!(matches!(
            store.set_ways(&id, WaySet::only(Way::Lan), Some(pending.policy_gen)),
            Err(PeerStateError::StaleRoute { .. })
        ));
        assert!(!store
            .note_last_route(
                &id,
                "tcp://192.168.0.9:38753",
                pending.peer_gen,
                added.route_gen,
                30,
                Some(5),
            )
            .unwrap());

        let _ = fs::remove_dir_all(&dir);
    }

    // ---- R3: forget_peer replay fence + captured peer_gen on pairing ----

    #[test]
    fn forget_peer_fences_joins_drops_completions_and_settles_after_unlock() {
        use crate::store::{CompletionRecord, PeerRecord};

        struct RecordingFence {
            store: PeerStateStore,
            voided: Option<(String, u64)>,
            extra_called: bool,
            settled: Vec<[u8; 32]>,
            lock_was_released: bool,
        }
        impl ForgetFence for RecordingFence {
            fn void_joins(&mut self, identity: &str, peer_gen: u64) {
                self.voided = Some((identity.to_owned(), peer_gen));
            }
            fn drop_completions_locked(
                &mut self,
                held: &PeerStateLock<'_>,
                identity: &str,
            ) -> Result<(), NetError> {
                // Confirm we can reuse ApprovalStore under the same PeerStateLock
                // with no second lock acquisition.
                let _ = crate::store::ApprovalStore::in_dir(held.lock_path().parent().unwrap())
                    .remove_identity(held, identity);
                self.extra_called = true;
                Ok(())
            }
            fn settle_tickets(&mut self, tickets: &[[u8; 32]]) {
                self.settled = tickets.to_vec();
                // Lock must already be released when settling pending marks.
                let file = File::options()
                    .write(true)
                    .open(self.store.lock_path.as_path())
                    .unwrap();
                self.lock_was_released = file.try_lock().is_ok();
            }
        }

        let dir = temp_dir("r3-forget-fence");
        let store = PeerStateStore::in_dir(&dir);
        let id = peer_hex(0xe1);
        let other_id = peer_hex(0xe2);
        let r0 = store
            .pair_peer(&id, Some("mac".into()), WaySet::ALL, 0, Some(1), None, 10)
            .unwrap();

        let make_done = |ticket: [u8; 32], host_id: &str| CompletionRecord {
            ticket_hash: hex(&ticket),
            host_identity: host_id.to_owned(),
            outcome: crate::store::COMPLETION_PAIRED.into(),
            peer: PeerRecord {
                name: "mac".into(),
                identity: host_id.to_owned(),
                role: "owner".into(),
                routes: vec![],
                last_route: None,
                addresses: vec![],
                offered: vec![],
                paired_at: 10,
            },
            approvals: vec![],
            expires_at: 1_000,
            at: 10,
            relay: None,
        };
        let t_target = [0x11u8; 32];
        let t_other = [0x22u8; 32];
        let completions = CompletionStore::in_dir(&dir);
        completions.save(&make_done(t_target, &id)).unwrap();
        completions.save(&make_done(t_other, &other_id)).unwrap();

        let mut fence = RecordingFence {
            store: store.clone(),
            voided: None,
            extra_called: false,
            settled: Vec::new(),
            lock_was_released: false,
        };
        let res = store.forget_peer(&id, &mut fence).unwrap();
        let tomb = res.record.unwrap();
        assert!(tomb.is_tombstone_only());
        assert!(tomb.peer_gen > r0.peer_gen);
        assert_eq!(fence.voided, Some((id.clone(), tomb.peer_gen)));
        assert!(fence.extra_called);
        assert_eq!(res.tickets, vec![t_target]);
        assert_eq!(fence.settled, vec![t_target]);
        assert!(fence.lock_was_released);
        assert!(completions.load(&t_target).unwrap().is_none());
        assert!(completions.load(&t_other).unwrap().is_some());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unfinished_pairing_cannot_commit_after_forget_even_with_newer_number() {
        let dir = temp_dir("r3-pairing-after-forget");
        let store = PeerStateStore::in_dir(&dir);
        let id = peer_hex(0xe3);
        let r0 = store
            .pair_peer(&id, Some("mac".into()), WaySet::ALL, 0, Some(1), None, 10)
            .unwrap();
        let captured_peer_gen = r0.peer_gen;

        store.forget_peer(&id, &mut NoopFence).unwrap();

        // Unfinished pairing with a strictly newer number (2 > 1) but stale
        // captured peer_gen MUST fail.
        assert!(matches!(
            store.pair_peer(
                &id,
                Some("mac".into()),
                WaySet::ALL,
                captured_peer_gen,
                Some(2),
                Some(PairingRoute {
                    destination: "tcp://192.168.0.9:38753".into(),
                    way: Way::Lan,
                    source: RouteSource::Ticket,
                }),
                20,
            ),
            Err(PeerStateError::StaleRoute { .. })
        ));
        assert!(matches!(
            store.lift_route_on_pairing(
                &id,
                PairingRoute {
                    destination: "tcp://192.168.0.9:38753".into(),
                    way: Way::Lan,
                    source: RouteSource::Ticket,
                },
                captured_peer_gen,
                2,
                21,
            ),
            Err(PeerStateError::StaleRoute { .. })
        ));
        assert!(store.get(&id).unwrap().unwrap().is_tombstone_only());

        // A brand-new pairing that captured the post-forget peer_gen succeeds.
        let fresh_gen = store.current_peer_gen(&id).unwrap();
        let repaired = store
            .pair_peer(
                &id,
                Some("mac".into()),
                WaySet::ALL,
                fresh_gen,
                Some(2),
                None,
                22,
            )
            .unwrap();
        assert!(repaired.paired);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn forget_peer_on_absent_row_fences_first_pairing_at_gen_zero() {
        #[derive(Default)]
        struct RecordingVoidFence {
            voided: Option<(String, u64)>,
        }
        impl ForgetFence for RecordingVoidFence {
            fn void_joins(&mut self, identity: &str, peer_gen: u64) {
                self.voided = Some((identity.to_owned(), peer_gen));
            }
        }

        let dir = temp_dir("r3-forget-absent");
        let store = PeerStateStore::in_dir(&dir);
        let id = peer_hex(0xe4);

        // First pairing starts before any row exists and captures gen 0.
        let captured = store.current_peer_gen(&id).unwrap();
        assert_eq!(captured, 0);

        // Forget runs while the row is absent.
        let mut fence = RecordingVoidFence::default();
        let res = store.forget_peer(&id, &mut fence).unwrap();
        let tomb = res
            .record
            .expect("absent-row forget must persist a tombstone");
        assert!(tomb.is_tombstone_only());
        assert!(tomb.peer_gen >= 1);
        assert_eq!(fence.voided, Some((id.clone(), tomb.peer_gen)));

        // Unfinished first pairing capturing 0 MUST fail with StaleRoute.
        let err = store.pair_peer(
            &id,
            Some("mac".into()),
            WaySet::ALL,
            captured,
            Some(1),
            Some(PairingRoute {
                destination: "tcp://192.168.0.9:38753".into(),
                way: Way::Lan,
                source: RouteSource::Ticket,
            }),
            20,
        );
        assert!(matches!(err, Err(PeerStateError::StaleRoute { .. })));
        assert!(store.get(&id).unwrap().unwrap().is_tombstone_only());

        // A fresh pairing started after forget captures the persisted floor and succeeds.
        let fresh_gen = store.current_peer_gen(&id).unwrap();
        assert_eq!(fresh_gen, tomb.peer_gen);
        let paired = store
            .pair_peer(
                &id,
                Some("mac".into()),
                WaySet::ALL,
                fresh_gen,
                Some(1),
                None,
                21,
            )
            .unwrap();
        assert!(paired.paired);
        assert!(paired.peer_gen > tomb.peer_gen);

        let _ = fs::remove_dir_all(&dir);
    }

    // ---- R4: effect-to-checkpoint and final-write crash windows ----

    #[test]
    fn unpair_recovers_when_effect_succeeds_but_checkpoint_fails() {
        let dir = temp_dir("r4-checkpoint-fail");
        let fault = std::sync::Arc::new(std::sync::Mutex::new(WriteFault {
            fail_on_step: Some(UnpairStep::Fenced),
            fail_on_finalize: false,
        }));
        let store = PeerStateStore::in_dir(&dir).with_write_fault(fault);
        let id = peer_hex(0xf1);
        store
            .pair_peer(&id, Some("acct".into()), WaySet::ALL, 0, Some(1), None, 10)
            .unwrap();
        store.begin_unpair(&id, Some(9), true, 20).unwrap();

        // Effect returns Ok(()) for Fenced, then persisting the Fenced checkpoint fails.
        let mut first = RecordingEffects::default();
        assert!(store.replay_unpair(&id, &mut first).is_err());
        assert_eq!(first.calls, vec![UnpairStep::Fenced]);

        // Reopen fresh from disk: step is still Started.
        let restarted = PeerStateStore::in_dir(&dir);
        let pending = restarted.pending_unpairs().unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].1.step, UnpairStep::Started);

        // Recovery repeats Fenced idempotently and finishes cleanly.
        let mut second = RecordingEffects::default();
        let done = restarted.replay_unpair(&id, &mut second).unwrap();
        assert!(done.is_tombstone_only());
        assert!(done.blocked);
        assert_eq!(
            second.calls,
            vec![
                UnpairStep::Fenced,
                UnpairStep::ConnectionsClosed,
                UnpairStep::GrantRevoked,
                UnpairStep::DenialWritten,
            ]
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unpair_recovers_when_final_write_fails_without_rerunning_effects() {
        let dir = temp_dir("r4-finalize-fail");
        let fault = std::sync::Arc::new(std::sync::Mutex::new(WriteFault {
            fail_on_step: None,
            fail_on_finalize: true,
        }));
        let store = PeerStateStore::in_dir(&dir).with_write_fault(fault);
        let id = peer_hex(0xf2);
        let r0 = store
            .pair_peer(&id, Some("acct".into()), WaySet::ALL, 0, Some(1), None, 10)
            .unwrap();
        store
            .add_route(add_req(
                &id,
                "tcp://192.168.0.9:38753",
                Way::Lan,
                "op-1",
                r0.peer_gen,
                r0.route_gen,
            ))
            .unwrap();
        store.begin_unpair(&id, Some(9), true, 20).unwrap();

        let mut first = RecordingEffects::default();
        assert!(store.replay_unpair(&id, &mut first).is_err());
        assert_eq!(
            first.calls,
            vec![
                UnpairStep::Fenced,
                UnpairStep::ConnectionsClosed,
                UnpairStep::GrantRevoked,
                UnpairStep::DenialWritten,
            ]
        );

        // Reopen fresh from disk: all checkpoints persisted, still not stripped,
        // and still not dialable.
        let restarted = PeerStateStore::in_dir(&dir);
        let mid = restarted.get(&id).unwrap().unwrap();
        assert_eq!(
            mid.unpair_intent.as_ref().unwrap().step,
            UnpairStep::DenialWritten
        );
        assert!(mid.dialable_routes().is_empty());

        // Recovery re-runs zero effects and commits the final tombstone.
        let mut second = RecordingEffects::default();
        let done = restarted.replay_unpair(&id, &mut second).unwrap();
        assert!(second.calls.is_empty());
        assert!(done.is_tombstone_only());
        assert!(done.blocked);
        assert!(done.unpair_intent.is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    // ---- Test-the-claim: independent peer_gen, route_gen, policy_gen checks ----

    #[test]
    fn add_route_checks_peer_route_and_policy_generations_independently() {
        let dir = temp_dir("independent-gens");
        let store = PeerStateStore::in_dir(&dir);
        let id = peer_hex(0xf3);
        let r0 = store
            .pair_peer(&id, Some("mac".into()), WaySet::ALL, 0, Some(1), None, 10)
            .unwrap();

        // 1. Change ONLY peer_gen (route_gen and policy_gen stay equal).
        let r_peer = store
            .pair_peer(
                &id,
                Some("mac-2".into()),
                WaySet::ALL,
                r0.peer_gen,
                Some(2),
                None,
                11,
            )
            .unwrap();
        assert_ne!(r_peer.peer_gen, r0.peer_gen);
        assert_eq!(r_peer.route_gen, r0.route_gen);
        assert_eq!(r_peer.policy_gen, r0.policy_gen);
        let mut req = add_req(
            &id,
            "tcp://192.168.0.1:38753",
            Way::Lan,
            "op-stale-peer",
            r0.peer_gen,
            r_peer.route_gen,
        );
        req.expected_policy_gen = Some(r_peer.policy_gen);
        assert!(matches!(
            store.add_route(req),
            Err(PeerStateError::StaleRoute { .. })
        ));

        // 2. Change ONLY policy_gen (peer_gen and route_gen stay equal).
        let r_pol = store
            .set_ways(
                &id,
                WaySet::of(&[Way::Lan, Way::Relay]),
                Some(r_peer.policy_gen),
            )
            .unwrap();
        assert_eq!(r_pol.peer_gen, r_peer.peer_gen);
        assert_eq!(r_pol.route_gen, r_peer.route_gen);
        assert_ne!(r_pol.policy_gen, r_peer.policy_gen);
        let mut req = add_req(
            &id,
            "tcp://192.168.0.1:38753",
            Way::Lan,
            "op-stale-policy",
            r_pol.peer_gen,
            r_pol.route_gen,
        );
        req.expected_policy_gen = Some(r_peer.policy_gen);
        assert!(matches!(
            store.add_route(req),
            Err(PeerStateError::StaleRoute { .. })
        ));

        // 3. Change ONLY route_gen (peer_gen and policy_gen stay equal).
        let r_route = store
            .add_route(add_req(
                &id,
                "tcp://192.168.0.2:38753",
                Way::Lan,
                "op-bump-route",
                r_pol.peer_gen,
                r_pol.route_gen,
            ))
            .unwrap();
        assert_eq!(r_route.peer_gen, r_pol.peer_gen);
        assert_ne!(r_route.route_gen, r_pol.route_gen);
        assert_eq!(r_route.policy_gen, r_pol.policy_gen);
        let mut req = add_req(
            &id,
            "tcp://192.168.0.3:38753",
            Way::Lan,
            "op-stale-route",
            r_route.peer_gen,
            r_pol.route_gen,
        );
        req.expected_policy_gen = Some(r_route.policy_gen);
        assert!(matches!(
            store.add_route(req),
            Err(PeerStateError::StaleRoute { .. })
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    // ---- R5: ingest offers, offline last_error, note_last_route gen, account survive ----

    #[test]
    fn ingest_offered_routes_preserves_existing_states_and_offline_add_commits_error() {
        let dir = temp_dir("r5-offers-offline");
        let store = PeerStateStore::in_dir(&dir);
        let id = peer_hex(0xf4);
        let r0 = store
            .pair_peer(&id, Some("mac".into()), WaySet::ALL, 0, Some(1), None, 10)
            .unwrap();
        let err = RouteError {
            code: "unreachable".into(),
            reason: "timed out".into(),
            at: 11,
            key_fp: None,
        };
        let mut offline = add_req(
            &id,
            "tcp://192.168.0.9:38753",
            Way::Lan,
            "op-offline",
            r0.peer_gen,
            r0.route_gen,
        );
        offline.last_error = Some(err.clone());
        store.add_route(offline).unwrap();
        assert_eq!(
            store.get(&id).unwrap().unwrap().routes["tcp://192.168.0.9:38753"].last_error,
            Some(err)
        );

        store
            .remove_route(&id, "tcp://100.1.1.1:38753", Way::Tailscale, &[])
            .unwrap();
        let after = store
            .ingest_offered_routes(
                &id,
                &[
                    PairingRoute {
                        destination: "tcp://192.168.0.9:38753".into(),
                        way: Way::Lan,
                        source: RouteSource::Manifest,
                    },
                    PairingRoute {
                        destination: "tcp://100.1.1.1:38753".into(),
                        way: Way::Tailscale,
                        source: RouteSource::Ticket,
                    },
                    PairingRoute {
                        destination: "wss://relay.example/new".into(),
                        way: Way::Relay,
                        source: RouteSource::Manifest,
                    },
                ],
            )
            .unwrap();
        assert_eq!(
            after.routes["tcp://192.168.0.9:38753"].status,
            RouteStatus::Active
        );
        assert_eq!(
            after.routes["tcp://100.1.1.1:38753"].status,
            RouteStatus::Removed
        );
        assert_eq!(
            after.routes["wss://relay.example/new"].status,
            RouteStatus::Offered
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn note_last_route_rejects_stale_peer_or_route_generation() {
        let dir = temp_dir("r5-note-gen");
        let store = PeerStateStore::in_dir(&dir);
        let id = peer_hex(0xf5);
        let r0 = store
            .pair_peer(&id, Some("mac".into()), WaySet::ALL, 0, Some(1), None, 10)
            .unwrap();
        let a = store
            .add_route(add_req(
                &id,
                "tcp://192.168.0.9:38753",
                Way::Lan,
                "op-1",
                r0.peer_gen,
                r0.route_gen,
            ))
            .unwrap();

        // Stale route_gen rejected.
        assert!(!store
            .note_last_route(
                &id,
                "tcp://192.168.0.9:38753",
                a.peer_gen,
                r0.route_gen,
                20,
                Some(5),
            )
            .unwrap());
        // Stale peer_gen rejected.
        assert!(!store
            .note_last_route(
                &id,
                "tcp://192.168.0.9:38753",
                a.peer_gen + 1,
                a.route_gen,
                20,
                Some(5),
            )
            .unwrap());
        assert!(store.get(&id).unwrap().unwrap().last_route.is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn nonblocking_unpair_keeps_active_state_when_account_source_survives() {
        let dir = temp_dir("r5-account-survives");
        let store = PeerStateStore::in_dir(&dir);
        let id = peer_hex(0xf6);
        let r0 = store
            .pair_peer(&id, Some("acct".into()), WaySet::ALL, 0, Some(1), None, 10)
            .unwrap();
        store
            .add_route(add_req(
                &id,
                "tcp://192.168.0.9:38753",
                Way::Lan,
                "op-1",
                r0.peer_gen,
                r0.route_gen,
            ))
            .unwrap();
        let pending = store.begin_unpair(&id, Some(4), false, 20).unwrap();

        let mut fx = RecordingEffects {
            keep_account: true,
            ..Default::default()
        };
        let done = store.replay_unpair(&id, &mut fx).unwrap();
        assert!(done.paired);
        assert!(done.unpair_intent.is_none());
        assert!(done.peer_gen > pending.peer_gen);
        assert_eq!(done.dialable_routes().len(), 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn replay_unpair_approval_cleanup_reuses_held_lock_without_deadlock() {
        use crate::store::{
            Approval, ApprovalStore, CompletionRecord, PeerRecord, APPROVAL_SOURCE_REMOVED,
            APPROVAL_SOURCE_TICKET, COMPLETION_PAIRED,
        };
        use std::sync::mpsc;
        use std::time::Duration;

        struct ApprovalCleanupEffects {
            dir: PathBuf,
            dropped_tickets: Vec<[u8; 32]>,
        }
        impl UnpairEffects for ApprovalCleanupEffects {
            fn void_joins_and_completions(
                &mut self,
                held: &PeerStateLock<'_>,
                identity: &str,
                _peer_gen: u64,
            ) -> Result<(), String> {
                ApprovalStore::in_dir(&self.dir)
                    .remove_identity(held, identity)
                    .map_err(|e| e.to_string())?;
                self.dropped_tickets = CompletionStore::in_dir(&self.dir)
                    .remove_naming(held, identity)
                    .map_err(|e| e.to_string())?;
                Ok(())
            }
            fn close_connections(
                &mut self,
                _held: &PeerStateLock<'_>,
                _id: &str,
                _grant: Option<u64>,
                _block: bool,
            ) -> Result<(), String> {
                Ok(())
            }
            fn revoke_grant(
                &mut self,
                _held: &PeerStateLock<'_>,
                _id: &str,
                _grant: Option<u64>,
            ) -> Result<(), String> {
                Ok(())
            }
            fn write_denial(&mut self, _held: &PeerStateLock<'_>, _id: &str) -> Result<(), String> {
                Ok(())
            }
        }

        let dir = temp_dir("unpair-approval-lock");
        let store = PeerStateStore::in_dir(&dir);
        let id = peer_hex(0xf7);
        let other_id = peer_hex(0xf8);

        store
            .pair_peer(&id, Some("acct".into()), WaySet::ALL, 0, Some(1), None, 10)
            .unwrap();

        let approvals = ApprovalStore::in_dir(&dir);
        let peer_store = crate::store::PeerStore::in_dir(&dir);
        let held_seed = peer_store.lock().unwrap();
        approvals
            .add(
                &held_seed,
                &[
                    Approval {
                        identity: id.clone(),
                        destination: "tcp://192.168.0.9:38753".into(),
                        source: APPROVAL_SOURCE_TICKET.into(),
                        at: 10,
                    },
                    Approval {
                        identity: id.clone(),
                        destination: "tcp://100.89.0.1:38753".into(),
                        source: APPROVAL_SOURCE_REMOVED.into(),
                        at: 11,
                    },
                    Approval {
                        identity: other_id.clone(),
                        destination: "tcp://192.168.0.20:38753".into(),
                        source: APPROVAL_SOURCE_TICKET.into(),
                        at: 12,
                    },
                ],
            )
            .unwrap();
        drop(held_seed);

        let make_done = |ticket: [u8; 32], host_id: &str| CompletionRecord {
            ticket_hash: hex(&ticket),
            host_identity: host_id.to_owned(),
            outcome: COMPLETION_PAIRED.into(),
            peer: PeerRecord {
                name: "acct".into(),
                identity: host_id.to_owned(),
                role: "owner".into(),
                routes: vec![],
                last_route: None,
                addresses: vec![],
                offered: vec![],
                paired_at: 10,
            },
            approvals: vec![],
            expires_at: 1_000,
            at: 10,
            relay: None,
        };
        let t_target = [0x33u8; 32];
        let t_other = [0x44u8; 32];
        let completions = CompletionStore::in_dir(&dir);
        completions.save(&make_done(t_target, &id)).unwrap();
        completions.save(&make_done(t_other, &other_id)).unwrap();

        store.begin_unpair(&id, Some(4), false, 20).unwrap();

        // Run under a bounded timeout so any lock re-entry fails fast instead of hanging.
        let (done_tx, done_rx) = mpsc::channel();
        let store_run = store.clone();
        let dir_run = dir.clone();
        let id_run = id.clone();
        std::thread::spawn(move || {
            let mut fx = ApprovalCleanupEffects {
                dir: dir_run,
                dropped_tickets: Vec::new(),
            };
            let out = store_run.replay_unpair(&id_run, &mut fx);
            let _ = done_tx.send((out, fx.dropped_tickets));
        });

        let (result, dropped_tickets) = done_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("replay_unpair must not deadlock on peers.lock during approval cleanup");
        let finished = result.unwrap();
        assert!(finished.is_tombstone_only());
        assert!(finished.unpair_intent.is_none());
        assert_eq!(dropped_tickets, vec![t_target]);

        let remaining_approvals = approvals.load().unwrap();
        assert!(!remaining_approvals
            .iter()
            .any(|a| a.identity == id && a.source == APPROVAL_SOURCE_TICKET));
        assert!(remaining_approvals
            .iter()
            .any(|a| a.identity == id && a.source == APPROVAL_SOURCE_REMOVED));
        assert!(remaining_approvals.iter().any(|a| a.identity == other_id));
        assert!(completions.load(&t_target).unwrap().is_none());
        assert!(completions.load(&t_other).unwrap().is_some());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wrong_directory_guard_is_refused_without_deleting_records() {
        use crate::store::{
            Approval, ApprovalStore, CompletionRecord, PeerRecord, PeerStore,
            APPROVAL_SOURCE_TICKET, COMPLETION_PAIRED,
        };

        struct CrossDirEffects {
            dir_b: PathBuf,
            errors: Vec<String>,
        }
        impl UnpairEffects for CrossDirEffects {
            fn void_joins_and_completions(
                &mut self,
                held_a: &PeerStateLock<'_>,
                identity: &str,
                _peer_gen: u64,
            ) -> Result<(), String> {
                let err_rm = ApprovalStore::in_dir(&self.dir_b)
                    .remove_identity(held_a, identity)
                    .err()
                    .map(|e| e.to_string())
                    .unwrap_or_default();
                let err_comp = CompletionStore::in_dir(&self.dir_b)
                    .remove_naming(held_a, identity)
                    .err()
                    .map(|e| e.to_string())
                    .unwrap_or_default();
                let err_dest = CompletionStore::in_dir(&self.dir_b)
                    .drop_destination(held_a, identity, "tcp://192.168.0.9:38753")
                    .err()
                    .map(|e| e.to_string())
                    .unwrap_or_default();
                self.errors = vec![err_rm, err_comp, err_dest];
                Ok(())
            }
            fn close_connections(
                &mut self,
                _held: &PeerStateLock<'_>,
                _id: &str,
                _grant: Option<u64>,
                _block: bool,
            ) -> Result<(), String> {
                Ok(())
            }
            fn revoke_grant(
                &mut self,
                _held: &PeerStateLock<'_>,
                _id: &str,
                _grant: Option<u64>,
            ) -> Result<(), String> {
                Ok(())
            }
            fn write_denial(&mut self, _held: &PeerStateLock<'_>, _id: &str) -> Result<(), String> {
                Ok(())
            }
        }

        let dir_a = temp_dir("cross-dir-a");
        let dir_b = temp_dir("cross-dir-b");
        let store_a = PeerStateStore::in_dir(&dir_a);
        let id = peer_hex(0xf9);

        store_a
            .pair_peer(&id, Some("acct".into()), WaySet::ALL, 0, Some(1), None, 10)
            .unwrap();
        store_a.begin_unpair(&id, Some(4), false, 20).unwrap();

        // Seed dir B's approval and completion record while holding B's lock independently.
        let approvals_b = ApprovalStore::in_dir(&dir_b);
        let peer_store_b = PeerStore::in_dir(&dir_b);
        let held_b = peer_store_b.lock().unwrap();
        approvals_b
            .add(
                &held_b,
                &[Approval {
                    identity: id.clone(),
                    destination: "tcp://192.168.0.9:38753".into(),
                    source: APPROVAL_SOURCE_TICKET.into(),
                    at: 10,
                }],
            )
            .unwrap();
        let t_b = [0x55u8; 32];
        let completions_b = CompletionStore::in_dir(&dir_b);
        completions_b
            .save(&CompletionRecord {
                ticket_hash: hex(&t_b),
                host_identity: id.clone(),
                outcome: COMPLETION_PAIRED.into(),
                peer: PeerRecord {
                    name: "acct".into(),
                    identity: id.clone(),
                    role: "owner".into(),
                    routes: vec![],
                    last_route: None,
                    addresses: vec![],
                    offered: vec![],
                    paired_at: 10,
                },
                approvals: vec![Approval {
                    identity: id.clone(),
                    destination: "tcp://192.168.0.9:38753".into(),
                    source: APPROVAL_SOURCE_TICKET.into(),
                    at: 10,
                }],
                expires_at: 1_000,
                at: 10,
                relay: None,
            })
            .unwrap();

        // Replay in A attempting to clean B with A's guard must refuse all three ops.
        let mut fx = CrossDirEffects {
            dir_b: dir_b.clone(),
            errors: Vec::new(),
        };
        let finished = store_a.replay_unpair(&id, &mut fx).unwrap();
        assert!(finished.is_tombstone_only());
        assert!(
            fx.errors.iter().all(|e| e.contains("does not guard")),
            "expected wrong-directory errors, got: {:?}",
            fx.errors
        );

        // B's approval and completion must be completely untouched.
        assert_eq!(approvals_b.load().unwrap().len(), 1);
        let kept = completions_b
            .load(&t_b)
            .unwrap()
            .expect("B completion must survive");
        assert_eq!(kept.approvals.len(), 1);

        // PeersLock from A is also refused by ApprovalStore::add and update on B.
        let peer_store_a = PeerStore::in_dir(&dir_a);
        let held_a = peer_store_a.lock().unwrap();
        assert!(approvals_b
            .add(
                &held_a,
                &[Approval {
                    identity: id.clone(),
                    destination: "tcp://10.0.0.2:38753".into(),
                    source: APPROVAL_SOURCE_TICKET.into(),
                    at: 11,
                }],
            )
            .is_err());
        assert!(approvals_b.update(&held_a, |list| list.clear()).is_err());
        assert_eq!(approvals_b.load().unwrap().len(), 1);
        drop(held_a);
        drop(held_b);

        let _ = fs::remove_dir_all(&dir_a);
        let _ = fs::remove_dir_all(&dir_b);
    }
}
