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
use crate::store::{hold_lock, identity_from_hex, read_optional, store_err, write_atomic};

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
    pub fn dialable_routes(&self) -> Vec<(&str, &RouteEntry)> {
        if !self.paired || self.blocked {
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
/// [`UnpairIntent`]. Returning `Err` simulates or reports a failure before the
/// corresponding checkpoint advances, leaving the intent durable on disk.
pub trait UnpairEffects {
    fn void_joins_and_completions(&mut self, identity: &str, peer_gen: u64) -> Result<(), String>;
    fn close_connections(
        &mut self,
        identity: &str,
        local_grant_id: Option<u64>,
        block: bool,
    ) -> Result<(), String>;
    fn revoke_grant(&mut self, identity: &str, local_grant_id: Option<u64>) -> Result<(), String>;
    fn write_denial(&mut self, identity: &str) -> Result<(), String>;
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
        }
    }

    /// Override the bounded `applied_ops` ring size (used to test eviction).
    pub fn with_op_ledger_limit(mut self, limit: usize) -> Self {
        self.op_ledger_limit = limit.max(1);
        self
    }

    /// Path of the state file.
    pub fn path(&self) -> &Path {
        &self.path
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
    /// entries. If `reached_route` is given, only that route is lifted.
    pub fn pair_peer(
        &self,
        identity: &str,
        name: Option<String>,
        ways: WaySet,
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
                if let (Some(incoming), Some(current)) = (pairing_number, existing.pairing_number) {
                    if incoming < current {
                        return Err(PeerStateError::StaleRoute {
                            reason: format!(
                                "pairing number {incoming} is older than current {current}"
                            ),
                        });
                    }
                }
                existing.peer_gen = existing.peer_gen.saturating_add(1);
                existing.paired = true;
                existing.blocked = false;
                existing.name = name;
                existing.paired_at = Some(now);
                existing.ways = ways;
                if let Some(num) = pairing_number {
                    existing.pairing_number =
                        Some(existing.pairing_number.map_or(num, |c| c.max(num)));
                }
                existing
            }
            None => {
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

        // 4. Peer must be paired and allow this route's way.
        if !record.paired {
            return Err(PeerStateError::NoPeer);
        }
        if !record.ways.contains(req.way) {
            return Err(PeerStateError::WayNotAllowed { way: req.way });
        }

        // 5. Commit atomically.
        let outcome = if record.routes.get(&req.destination).is_some_and(|r| {
            r.status == RouteStatus::Active && r.way == req.way && r.ssh == req.ssh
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
                last_error: None,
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
    /// `Removed` / `Disabled` entries.
    pub fn note_last_route(
        &self,
        identity: &str,
        destination: &str,
        now: u64,
        ms: Option<u64>,
    ) -> Result<bool, PeerStateError> {
        let guard = self.lock()?;
        let mut peers = guard.load()?;
        let Some(record) = peers.iter_mut().find(|p| p.identity == identity) else {
            return Ok(false);
        };
        let Some(entry) = record.routes.get_mut(destination) else {
            return Ok(false);
        };
        if !record.paired || entry.status != RouteStatus::Active || !record.ways.contains(entry.way)
        {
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
    /// older completion replays (`#159` invariant).
    pub fn lift_route_on_pairing(
        &self,
        identity: &str,
        route: PairingRoute,
        pairing_number: u64,
        now: u64,
    ) -> Result<PeerStateRecord, PeerStateError> {
        let guard = self.lock()?;
        let mut peers = guard.load()?;
        let record = peers
            .iter_mut()
            .find(|p| p.identity == identity)
            .ok_or(PeerStateError::NoPeer)?;
        if let Some(current) = record.pairing_number {
            if pairing_number < current {
                return Err(PeerStateError::StaleRoute {
                    reason: format!(
                        "pairing completion {pairing_number} is older than current {current}"
                    ),
                });
            }
        }
        record.pairing_number = Some(
            record
                .pairing_number
                .map_or(pairing_number, |c| c.max(pairing_number)),
        );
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
                record.unpair_intent = Some(UnpairIntent {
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

    /// Drive a durable `unpair_intent` idempotently to completion. If any
    /// effect fails, the last completed step remains durable on disk so the
    /// next startup resumes from that point.
    pub fn replay_unpair(
        &self,
        identity: &str,
        effects: &mut impl UnpairEffects,
    ) -> Result<PeerStateRecord, String> {
        let record = self
            .get(identity)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "peer not found".to_owned())?;
        let Some(intent) = record.unpair_intent.clone() else {
            return Ok(record);
        };

        if intent.step < UnpairStep::Fenced {
            effects.void_joins_and_completions(identity, record.peer_gen)?;
            self.set_unpair_step(identity, UnpairStep::Fenced)
                .map_err(|e| e.to_string())?;
        }
        if intent.step < UnpairStep::ConnectionsClosed {
            effects.close_connections(identity, intent.local_grant_id, intent.block)?;
            self.set_unpair_step(identity, UnpairStep::ConnectionsClosed)
                .map_err(|e| e.to_string())?;
        }
        if intent.step < UnpairStep::GrantRevoked {
            effects.revoke_grant(identity, intent.local_grant_id)?;
            self.set_unpair_step(identity, UnpairStep::GrantRevoked)
                .map_err(|e| e.to_string())?;
        }
        if intent.block && intent.step < UnpairStep::DenialWritten {
            effects.write_denial(identity)?;
            self.set_unpair_step(identity, UnpairStep::DenialWritten)
                .map_err(|e| e.to_string())?;
        }

        let guard = self.lock().map_err(|e| e.to_string())?;
        let mut peers = guard.load().map_err(|e| e.to_string())?;
        let target = peers
            .iter_mut()
            .find(|p| p.identity == identity)
            .ok_or_else(|| "peer disappeared during unpair".to_owned())?;
        let block = target.unpair_intent.as_ref().is_some_and(|i| i.block);
        target.strip_to_tombstone(block);
        target.unpair_intent = None;
        let out = target.clone();
        guard.write(&peers).map_err(|e| e.to_string())?;
        Ok(out)
    }

    /// Narrow A12 `forget_peer` (outbound-only cleanup / SSH rollback): clears
    /// active state while keeping monotonic generation floors, `Removed`
    /// tombstones (with `refused_op_ids`), and `Disabled` routes.
    pub fn forget_peer(&self, identity: &str) -> Result<Option<PeerStateRecord>, PeerStateError> {
        validate_identity(identity)?;
        let guard = self.lock()?;
        let mut peers = guard.load()?;
        let Some(record) = peers.iter_mut().find(|p| p.identity == identity) else {
            return Ok(None);
        };
        record.strip_to_tombstone(false);
        let out = record.clone();
        guard.write(&peers)?;
        Ok(Some(out))
    }

    fn set_unpair_step(
        &self,
        identity: &str,
        step: UnpairStep,
    ) -> Result<PeerStateRecord, PeerStateError> {
        let guard = self.lock()?;
        let mut peers = guard.load()?;
        let mut changed = false;
        let out = {
            let record = peers
                .iter_mut()
                .find(|p| p.identity == identity)
                .ok_or(PeerStateError::NoPeer)?;
            if let Some(intent) = record.unpair_intent.as_mut() {
                if intent.step < step {
                    intent.step = step;
                    changed = true;
                }
            }
            record.clone()
        };
        if changed {
            guard.write(&peers)?;
        }
        Ok(out)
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
            now: 1_700_000_000,
        }
    }

    #[derive(Default)]
    struct RecordingEffects {
        fail_at: Option<UnpairStep>,
        calls: Vec<UnpairStep>,
    }

    impl UnpairEffects for RecordingEffects {
        fn void_joins_and_completions(&mut self, _id: &str, _gen: u64) -> Result<(), String> {
            if self.fail_at == Some(UnpairStep::Fenced) {
                return Err("crash before Fenced".into());
            }
            self.calls.push(UnpairStep::Fenced);
            Ok(())
        }

        fn close_connections(
            &mut self,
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

        fn revoke_grant(&mut self, _id: &str, _grant: Option<u64>) -> Result<(), String> {
            if self.fail_at == Some(UnpairStep::GrantRevoked) {
                return Err("crash before GrantRevoked".into());
            }
            self.calls.push(UnpairStep::GrantRevoked);
            Ok(())
        }

        fn write_denial(&mut self, _id: &str) -> Result<(), String> {
            if self.fail_at == Some(UnpairStep::DenialWritten) {
                return Err("crash before DenialWritten".into());
            }
            self.calls.push(UnpairStep::DenialWritten);
            Ok(())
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
            .pair_peer(&id, Some("mac".into()), WaySet::ALL, Some(1), None, 100)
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
            .pair_peer(&id, Some("mac".into()), WaySet::ALL, Some(1), None, 100)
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
            .pair_peer(&id, Some("mac".into()), WaySet::ALL, Some(2), None, 120)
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
            .pair_peer(&id, Some("pc".into()), WaySet::ALL, Some(1), None, 10)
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
        let forgotten = store.forget_peer(&id).unwrap().unwrap();
        assert!(forgotten.is_tombstone_only());
        assert!(forgotten.peer_gen > r0.peer_gen);
        assert_eq!(forgotten.route_gen, r1.route_gen);
        assert_eq!(forgotten.policy_gen, r2.policy_gen);
        assert!(forgotten.routes.is_empty());

        // Re-pair advances peer_gen again and never resets route_gen or policy_gen.
        let repaired = store
            .pair_peer(&id, Some("pc".into()), WaySet::ALL, Some(2), None, 20)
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
            .pair_peer(&id, Some("phone".into()), WaySet::ALL, Some(1), None, 10)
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
            .note_last_route(&id, "wss://relay.example/r", 15, Some(22))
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
        store.forget_peer(&id).unwrap();
        let repaired = PeerStateStore::in_dir(&dir)
            .pair_peer(
                &id,
                Some("phone".into()),
                WaySet::ALL,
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
        store
            .pair_peer(&id, Some("mac".into()), WaySet::ALL, Some(5), None, 10)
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
            .pair_peer(&id, Some("mac".into()), WaySet::ALL, Some(1), None, 10)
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
            .note_last_route(&id, "tcp://100.100.1.1:38753", 11, Some(9))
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
                .pair_peer(&id, Some("acct".into()), WaySet::ALL, Some(1), None, 10)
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
            .pair_peer(&id, Some("mac".into()), WaySet::ALL, Some(1), None, 10)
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
            .note_last_route(&id, "tcp://192.168.0.9:38753", 50, Some(7))
            .unwrap());
        let after = store.get(&id).unwrap().unwrap();
        assert_eq!(after.route_gen, added.route_gen);
        assert_eq!(after.last_route.as_deref(), Some("tcp://192.168.0.9:38753"));
        assert_eq!(after.routes["tcp://192.168.0.9:38753"].ms, Some(7));

        store.disable_route(&id, "tcp://192.168.0.9:38753").unwrap();
        assert!(!store
            .note_last_route(&id, "tcp://192.168.0.9:38753", 60, Some(8))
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
        let tombstone = store.forget_peer(&id).unwrap().unwrap();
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
                    .pair_peer(&id_a, Some("a".into()), WaySet::ALL, Some(1), None, 10)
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
                    .pair_peer(&id_b, Some("b".into()), WaySet::ALL, Some(1), None, 10)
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
}
