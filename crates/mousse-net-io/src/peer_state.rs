//! `peers.json`: one durable record per device, shared by `mousse-helper`
//! and `mousse-phone-net`.
//!
//! A record holds everything this computer keeps about one device: how it
//! is linked (paired by us, let in by a grant here, linked by the account),
//! its one list of ways, its routes with their state, the chosen route and
//! the last one that worked. Every change is one write under `peers.lock`.
//!
//! **No half links.** A device is listed only while it has a source: a
//! pairing, a grant, or the account. [`PeerStateLock::settle`] brings the
//! records in line with the grants, at start before anything is served and
//! after every change of either, so a crash between the two leaves nothing
//! behind: a grant without a record gets one, and a record without any
//! source becomes a tombstone (generation floors and removed routes only),
//! which is never listed. An unpair is written down first and finished at
//! the next start.
//!
//! **Lock order.** `peers.lock`, then the app's state, then the host. The
//! host never takes `peers.lock`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File};
use std::path::{Path, PathBuf};

use mousse_net_core::identity::IdentityPublicKey;
use mousse_net_core::route_select::{Way, WaySet};
use serde::{Deserialize, Serialize};

use crate::error::NetError;
use crate::store::{
    hold_lock, identity_from_hex, read_optional, sealed, store_err, write_atomic_checked,
    CompletionStore, PeersLockHold,
};

/// The version written to `peers.json`. A later format gets a new number
/// and reads this one.
pub const PEER_STATE_VERSION: u32 = 2;

/// The last version from before devices had one record each. Its pairings
/// are not carried over: such a file reads as empty.
const PEER_LIST_VERSION: u32 = 1;

/// The file name.
pub const PEER_STATE_FILE: &str = "peers.json";

/// The OS file lock every change is made under, which also guards the
/// completion records in `joins/` and `direct/`.
pub const PEER_STATE_LOCK: &str = "peers.lock";

/// Default bounded size of each peer's recent `applied_ops` ledger.
pub const DEFAULT_APPLIED_OPS_LIMIT: usize = 64;

/// How many addresses of one device are remembered as removed before one it
/// never had can no longer be added to them.
pub const MAX_REMOVED_ROUTES: usize = 128;

/// Addresses kept per device from finding it on the local network. One
/// more takes the place of the one that worked longest ago.
pub const MAX_FOUND_ROUTES: usize = 4;

/// How many of the invitations it paired with a record remembers.
pub const PAIRINGS_KEPT: usize = 8;

/// How many receipts of adds to a standing pairing it remembers.
const RECEIPTS_KEPT: usize = 2;

/// Who introduced a route.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteSource {
    Owner,
    Ticket,
    PairbackOffered,
    /// Said by the device itself since the pairing: in use while it says
    /// so.
    Device,
    /// An address the device was found and reached at on the local network.
    Found,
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
    /// Suggested by a ticket or a pairing back; not dialed until promoted.
    Offered,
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

/// The [`RouteError::code`] of a route where another device answered.
pub const PIN_MISMATCH: &str = "pin_mismatch";

/// The [`RouteError::code`] of a device whose owner blocked this computer
/// there ([`PeerStateRecord::keeps_out`]).
pub const KEPT_OUT: &str = "kept_out";

/// What only the owner can settle about an `ssh` host's key.
const HOST_KEY_CODES: [&str; 2] = ["host_key_unknown", "host_key_changed"];

impl RouteError {
    /// Whether waiting alone cannot change it: another device answers
    /// there, the device refused the way or this computer, or the owner
    /// has to act.
    pub fn settled(&self) -> bool {
        self.code == PIN_MISMATCH
            || self.proven()
            || self.code == "auth_denied"
            || HOST_KEY_CODES.contains(&self.code.as_str())
    }

    /// Whether the device itself said so, after it proved its key.
    fn proven(&self) -> bool {
        matches!(
            self.code.as_str(),
            "route_not_allowed" | "not_authorized" | "grant_revoked" | "unsupported_version"
        )
    }

    /// Whether this failure takes the place of `kept` on the same route.
    /// One that may pass (a timeout) never hides one that does not, only
    /// the device's own answer ends a mismatch, and the same one again
    /// keeps the time it began.
    pub fn replaces(&self, kept: &Self) -> bool {
        // Must-fail control (tests only): a later timeout hides that
        // another device answered.
        if cfg!(mousse_control = "timeout-hides-mismatch") {
            return true;
        }
        self.code != kept.code
            && if kept.code == PIN_MISMATCH {
                self.proven()
            } else {
                self.settled() || !kept.settled()
            }
    }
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

/// Who ended a pairing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EndedBy {
    /// The owner, here: the device is to hear of it ([`EndedLink`]).
    Here,
    /// The device itself.
    Device,
    /// A new key of the same computer took its place: there is nobody left
    /// to tell.
    Replaced,
}

/// Pending durable `unpair` intent replayed at startup after a crash.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnpairIntent {
    /// Unique identifier for this intent (the `peer_gen` set when created).
    pub intent_id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_grant_id: Option<u64>,
    pub block: bool,
    pub by: EndedBy,
    pub started_at: u64,
    pub step: UnpairStep,
}

/// A pairing that ended here and that the device may not know of yet: what
/// it takes to tell it. Not a link: nothing is listed, let in or called for
/// it, except that one call. Gone once the device knows, or the two pair
/// again.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndedLink {
    /// When it ended.
    pub at: u64,
    /// The record's `peer_gen` when it ended ([`EndedLink::end`]).
    #[serde(default)]
    pub peer_gen: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// This computer could call the device, over `routes` and `ways`: it
    /// calls once more to say so. Else the device hears it when it calls.
    pub can_dial: bool,
    /// The grant the device had: what lets its call through a relay reach
    /// this computer, to be refused here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant: Option<u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub routes: BTreeMap<String, RouteEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_route: Option<String>,
    #[serde(with = "way_set_serde")]
    pub ways: WaySet,
    /// When it first called and was refused as not paired any more.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub told_at: Option<u64>,
    /// The device knows that the pairing ended, and is still to be told of
    /// `membership`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pairing_told: bool,
    /// The device was taken off this computer's account too: the membership
    /// that ended (its endpoint id, hex). What is said names it, so a device
    /// that is on the account anew goes by its new one. Without `can_dial`
    /// it is called as a computer of the account.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub membership: Option<String>,
}

/// Which end an [`EndedLink`] is. Whatever is heard of an end names it: a
/// word about one end says nothing of a later one with the same device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndName {
    peer_gen: u64,
    membership: Option<String>,
}

impl EndedLink {
    /// The name of this end.
    pub fn end(&self) -> EndName {
        EndName {
            peer_gen: self.peer_gen,
            membership: self.membership.clone(),
        }
    }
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
    /// This computer is paired with the device: it may dial it under its
    /// own pairing.
    pub paired: bool,
    /// The grant the device's pairing here gave it: it may come in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant: Option<u64>,
    /// The account links the two.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub account: bool,
    /// The role the device gave this computer when it paired.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paired_at: Option<u64>,
    /// Latest pairing number accepted for completion replay fencing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pairing_number: Option<u64>,
    /// The invitations (hex) the two paired with, in either direction, the
    /// newest last: names of a pairing that both sides know. Stays with the
    /// floors, at most [`PAIRINGS_KEPT`]. A pairing over SSH has the receipt
    /// the app gave both sides.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pairings: Vec<String>,
    /// The receipts of adds to the pairing while it stood
    /// ([`PeerStateRecord::note_receipt`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub receipts: Vec<String>,
    /// The device's one list of allowed ways, for both directions: every
    /// way, except those the owner turned off. Empty: every way is off, and
    /// the pairing stays.
    #[serde(with = "way_set_serde")]
    pub ways: WaySet,
    /// The device is blocked here (mirrors the host's denials).
    #[serde(default)]
    pub blocked: bool,
    /// When the blocked device first called and was told that it is out
    /// ([`PeerStateLock::block_told`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block_told_at: Option<u64>,
    /// The device refused this computer. It stands until the device takes
    /// it again, or the two pair again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refused: Option<RouteError>,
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
    /// The pairing ended here, and the device may not know it yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended: Option<EndedLink>,
    /// Its pairing with this computer ended, and there was none since: what
    /// it is told when it calls ([`Host::set_links`](crate::Host::set_links)).
    /// Stays with the floors, for a device that comes back much later.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pairing_over: bool,
    /// The account linked it to this computer and does no longer, and the
    /// two were not paired since.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub account_over: bool,
    /// It was blocked when this computer paired with it again: the block at
    /// the host goes ([`PeerStateLock::block_lifted`]).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub lift_block: bool,
}

impl PeerStateRecord {
    /// Parse the peer's uncompressed SEC1 identity key.
    pub fn pin(&self) -> Result<IdentityPublicKey, NetError> {
        identity_from_hex(&self.identity)
    }

    /// A record of nothing yet: floors only.
    fn empty(identity: &str) -> Self {
        Self {
            identity: identity.to_owned(),
            peer_gen: 1,
            route_gen: 1,
            policy_gen: 1,
            paired: false,
            grant: None,
            account: false,
            role: None,
            name: None,
            paired_at: None,
            pairing_number: None,
            pairings: Vec::new(),
            receipts: Vec::new(),
            ways: WaySet::ALL,
            blocked: false,
            block_told_at: None,
            refused: None,
            preferred: None,
            last_route: None,
            routes: BTreeMap::new(),
            applied_ops: Vec::new(),
            unpair_intent: None,
            ended: None,
            pairing_over: false,
            account_over: false,
            lift_block: false,
        }
    }

    /// Whether the two are paired, in either direction, whatever the
    /// account says.
    pub fn is_paired(&self) -> bool {
        self.paired || self.grant.is_some()
    }

    /// The two paired with the invitation `name`. `None`: made without one,
    /// so what is said of its end names nothing, and is about the pairing
    /// there was when the connection came up. Call before the record says
    /// that they are paired.
    fn note_pairing(&mut self, name: Option<&String>) {
        let Some(name) = name else {
            // The other direction of a pairing that stands keeps its name.
            if !self.is_paired() {
                self.nameless();
            }
            return;
        };
        // One known already: the other direction of the same pairing.
        if self.pairings.contains(name) || self.receipts.contains(name) {
            return;
        }
        self.receipts.clear();
        self.pairings.push(name.clone());
        let over = self.pairings.len().saturating_sub(PAIRINGS_KEPT);
        self.pairings.drain(..over);
    }

    fn nameless(&mut self) {
        self.pairings.clear();
        self.receipts.clear();
    }

    /// An app adds the device, or lets it in, with `receipt`. While a pairing
    /// stands that is said of its end as well, and not looked for in what the
    /// other side says: that one may not have got as far.
    pub fn note_receipt(&mut self, receipt: &String) {
        // Must-fail control (tests only): it counts like an invitation.
        if !self.is_paired() || cfg!(mousse_control = "receipt-counts-as-pairing") {
            return self.note_pairing(Some(receipt));
        }
        if self.pairings.contains(receipt) || self.receipts.contains(receipt) {
            return;
        }
        self.receipts.push(receipt.clone());
        let over = self.receipts.len().saturating_sub(RECEIPTS_KEPT);
        self.receipts.drain(..over);
    }

    /// What names the pairing when its end is said, at most
    /// [`PAIRINGS_KEPT`].
    pub fn names(&self) -> Vec<String> {
        let room = PAIRINGS_KEPT - self.receipts.len().min(PAIRINGS_KEPT);
        let old = self.pairings.len().saturating_sub(room);
        [&self.receipts[..], &self.pairings[old..]].concat()
    }

    /// Whether the two paired again since the device wrote down an end that
    /// it says is of the pairings `ended`: it does not name the newest one
    /// here, so it is not about that. A word that names none says nothing of
    /// it either way.
    pub fn paired_since(&self, ended: &[String]) -> bool {
        self.is_paired()
            // Must-fail control (tests only): no name reads as an older one.
            && (!ended.is_empty() || cfg!(mousse_control = "nameless-end-ignored"))
            && self.pairings.last().is_some_and(|n| !ended.contains(n))
            // Must-fail control (tests only): the word ends whatever is there.
            && !cfg!(mousse_control = "end-names-no-pairing")
    }

    /// The record to call the device with once more, to tell it that the
    /// pairing ended. `None` while something links it (an account's
    /// connection carries the message), while its removal is still under
    /// way, or when this computer could never call it. And once it was told
    /// by a refusal: it had called, so it calls again if it did not write
    /// that down.
    pub fn to_tell(&self) -> Option<Self> {
        let calls = |e: &&EndedLink| (e.can_dial || e.membership.is_some()) && e.told_at.is_none();
        let ended = self.ended.as_ref().filter(calls)?;
        if self.is_linked() || self.unpair_intent.is_some() {
            return None;
        }
        Some(Self {
            paired: true,
            blocked: false,
            name: ended.name.clone(),
            routes: ended.routes.clone(),
            last_route: ended.last_route.clone(),
            ways: ended.ways,
            ended: None,
            ..self.clone()
        })
    }

    /// The pairing ends now: keep what telling the device takes. Call
    /// before the record is stripped.
    fn note_ended(&mut self, grant: Option<u64>, now: u64) {
        let grant = self.grant.or(grant);
        // Must-fail control (tests only): the end stays on this side.
        if !(self.paired || grant.is_some()) || cfg!(mousse_control = "end-not-kept") {
            return;
        }
        let membership = self.ended.take().and_then(|e| e.membership);
        self.ended = Some(EndedLink {
            membership,
            ..self.end_of(grant, now)
        });
    }

    /// What telling the device takes, as the record is now.
    fn end_of(&self, grant: Option<u64>, now: u64) -> EndedLink {
        EndedLink {
            at: now,
            peer_gen: self.peer_gen,
            name: self.name.clone(),
            can_dial: self.paired,
            grant,
            routes: self
                .routes
                .iter()
                .filter(|(_, r)| r.status == RouteStatus::Active)
                .map(|(d, r)| (d.clone(), r.clone()))
                .collect(),
            last_route: self.last_route.clone(),
            ways: self.ways,
            told_at: None,
            pairing_told: false,
            membership: None,
        }
    }

    /// Whether something links the device to this computer.
    pub fn is_linked(&self) -> bool {
        self.paired || self.grant.is_some() || self.account
    }

    /// Whether the device is on its way out: its removal is written down
    /// and not finished, and nothing links it that stays. The account does,
    /// unless the device is blocked as well.
    pub fn is_leaving(&self) -> bool {
        self.unpair_intent
            .as_ref()
            .is_some_and(|intent| intent.block || !self.account)
    }

    /// Whether the device is one: linked, not on its way out, and not one
    /// that keeps this computer out. Only these are listed.
    pub fn is_listed(&self) -> bool {
        self.is_linked() && !self.is_leaving() && !self.keeps_out()
    }

    /// Whether the owner blocked this computer there, and only the account
    /// links the two: it is no device here. It is still dialled now and then,
    /// and is one again once it takes this computer
    /// ([`PeerStateLock::note_kept_out`]).
    pub fn keeps_out(&self) -> bool {
        let code = self.refused.as_ref().map(|r| r.code.as_str());
        code == Some(KEPT_OUT)
            && !self.is_paired()
            // Must-fail control (tests only): it stays listed for good.
            && !cfg!(mousse_control = "kept-out-stays-listed")
    }

    /// Whether this computer may dial the device at all.
    pub fn can_dial(&self) -> bool {
        (self.paired || self.account) && !self.blocked && !self.is_leaving()
    }

    /// Whether this record only retains generation floors / tombstones.
    pub fn is_tombstone_only(&self) -> bool {
        !self.is_linked() && self.unpair_intent.is_none()
    }

    /// Whether the owner removed or disabled `destination`: it is never
    /// dialled, whoever names it again.
    pub fn is_off(&self, destination: &str) -> bool {
        self.routes
            .get(destination)
            .is_some_and(RouteEntry::is_persistent_tombstone)
    }

    /// Whether `destination` is in use.
    pub fn is_active(&self, destination: &str) -> bool {
        self.routes
            .get(destination)
            .is_some_and(|r| r.status == RouteStatus::Active)
    }

    /// The device's name, or nothing when it never gave one.
    pub fn shown_name(&self) -> &str {
        self.name.as_deref().unwrap_or("")
    }

    /// The role the device gave this computer; `unknown` when it never
    /// said.
    pub fn role_name(&self) -> &str {
        self.role.as_deref().unwrap_or("unknown")
    }

    /// The ways the host holds for the device, while anything links it.
    pub fn enforced_ways(&self) -> Option<WaySet> {
        self.is_linked().then_some(self.ways)
    }

    /// Every way is on, as for a new device.
    fn start_from_every_way(&mut self) {
        if self.ways != WaySet::ALL {
            self.ways = WaySet::ALL;
            self.policy_gen = self.policy_gen.saturating_add(1);
        }
    }

    /// Whether another device answered at `destination`: it is not dialled
    /// on its own again ([`RouteError::settled`]).
    pub fn is_mismatched(&self, destination: &str) -> bool {
        self.routes.get(destination).is_some_and(|r| {
            r.last_error
                .as_ref()
                .is_some_and(|e| e.code == PIN_MISMATCH)
        })
    }

    /// The routes that may be dialled where another device answered.
    pub fn mismatched(&self) -> Vec<&str> {
        let mut out: Vec<&str> = self.dialable_routes().into_iter().map(|(d, _)| d).collect();
        out.retain(|d| self.is_mismatched(d));
        out
    }

    /// Clear `last_route` and `preferred` when they no longer may be used.
    fn drop_unusable_choices(&mut self) {
        let gone = |r: &RouteEntry| r.status != RouteStatus::Active || !self.ways.contains(r.way);
        if self
            .last_route
            .as_ref()
            .and_then(|d| self.routes.get(d))
            .is_some_and(gone)
        {
            self.last_route = None;
        }
        if self
            .preferred
            .as_ref()
            .is_some_and(|p| !p.allowed_by(self.ways, &self.routes))
        {
            self.preferred = None;
        }
    }

    /// Routes eligible to be dialed: `Active` and allowed by `ways`.
    /// Empty while the device is on its way out, blocked, or unpaired.
    pub fn dialable_routes(&self) -> Vec<(&str, &RouteEntry)> {
        if !self.can_dial() {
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

    /// Its grant here is `grant` from now on. A device that paired again
    /// with it (`invitation`) starts from every way.
    fn add_grant(&mut self, grant: u64, invitation: Option<&String>) {
        if invitation.is_some() && self.is_linked() {
            self.start_from_every_way();
        }
        self.note_pairing(invitation);
        // Paired: that it kept this computer out is over.
        self.refused = self.refused.take().filter(|r| r.code != KEPT_OUT);
        self.grant = Some(grant);
        self.ended = None;
        self.nothing_over();
        self.policy_gen = self.policy_gen.saturating_add(1);
    }

    /// The two are paired from now on: no earlier end counts any more.
    fn nothing_over(&mut self) {
        self.pairing_over = false;
        self.account_over = false;
    }

    /// Whether the device is told, when it calls and nothing links the two,
    /// that its pairing with this computer ended. Also while the removal is
    /// being finished.
    pub fn is_pairing_over(&self) -> bool {
        // Must-fail control (tests only): nothing is kept to say so.
        if cfg!(mousse_control = "removed-not-kept") {
            return false;
        }
        match &self.unpair_intent {
            Some(_) => self.is_paired() || self.pairing_over,
            None => !self.is_linked() && self.pairing_over,
        }
    }

    /// The account links the device from now on. Its list stays as it is.
    fn add_account(&mut self) {
        self.account = true;
        self.account_over = false;
        // On the account anew: only what a pairing left is still to be told.
        self.ended = self.ended.take().and_then(|mut e| {
            let only_member = e.membership.take().is_some() && !e.can_dial && e.grant.is_none();
            (!only_member).then_some(e)
        });
        self.policy_gen = self.policy_gen.saturating_add(1);
    }

    /// The account links the device no longer.
    fn drop_account(&mut self) {
        self.account_over |= self.account;
        self.account = false;
        self.policy_gen = self.policy_gen.saturating_add(1);
    }

    fn strip_to_tombstone(&mut self, block: bool) {
        self.peer_gen = self.peer_gen.saturating_add(1);
        self.pairing_over |= self.is_paired();
        self.account_over |= self.account;
        self.paired = false;
        self.grant = None;
        self.account = false;
        self.role = None;
        self.ways = WaySet::ALL;
        self.refused = None;
        self.name = None;
        self.paired_at = None;
        self.preferred = None;
        self.last_route = None;
        self.applied_ops.clear();
        self.blocked |= block;
        self.lift_block &= !block;
        self.routes
            .retain(|_, entry| entry.is_persistent_tombstone());
        // Generation floors (`peer_gen`, `route_gen`, `policy_gen`),
        // `pairing_number`, `pairings`, and `refused_op_ids` on removed routes stay intact.
    }

    /// The pairing goes in both directions and the account's link stays:
    /// routes, ways and floors are kept.
    fn drop_local_only(&mut self) {
        self.peer_gen = self.peer_gen.saturating_add(1);
        self.pairing_over |= self.is_paired();
        self.paired = false;
        self.grant = None;
        self.role = None;
        self.paired_at = None;
        // That the device keeps this computer out is about the account too.
        self.refused = self.refused.take().filter(|r| r.code == KEPT_OUT);
        self.applied_ops.clear();
    }

    /// This computer stops dialling the device under its own pairing; what
    /// lets the device in, and the account's link, stay. With no grant left
    /// either, that is the end of the pairing.
    fn drop_outbound(&mut self, now: u64) {
        if self.paired && self.grant.is_none() {
            self.note_ended(None, now);
        }
        let (grant, account, name) = (self.grant, self.account, self.name.clone());
        let ways = self.ways;
        self.strip_to_tombstone(false);
        if grant.is_some() || account {
            (self.grant, self.account, self.name) = (grant, account, name);
            self.ways = ways;
            self.pairing_over &= grant.is_none();
            self.account_over &= !account;
        }
    }
}

/// Errors returned by [`PeerStateStore`] mutations.
#[derive(Debug)]
pub enum PeerStateError {
    NoPeer,
    StaleRoute {
        reason: String,
    },
    RefusedOp {
        op_id: String,
    },
    WayNotAllowed {
        way: Way,
    },
    InvalidInput(String),
    /// [`MAX_REMOVED_ROUTES`] addresses of the device are removed already.
    TooManyRemoved,
    /// The device is blocked, and what a pairing back brought is about the
    /// pairing before.
    Blocked,
    /// The save failed and the file is as it was.
    Store(NetError),
    /// The save failed after the new content was in place: it is what the
    /// file says now, and may not survive a power loss.
    Unsettled(NetError),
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
            Self::TooManyRemoved => "too_many_removed",
            Self::Blocked => "blocked",
            Self::Store(_) | Self::Unsettled(_) => "store_error",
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
            Self::Blocked => {
                f.write_str("the device is blocked: pair with it again to let it back")
            }
            Self::TooManyRemoved => write!(
                f,
                "{MAX_REMOVED_ROUTES} addresses of this device are removed already; use one again before removing another it never had"
            ),
            Self::Store(err) | Self::Unsettled(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for PeerStateError {}

impl From<NetError> for PeerStateError {
    fn from(value: NetError) -> Self {
        Self::Store(value)
    }
}

impl From<PeerStateError> for NetError {
    fn from(value: PeerStateError) -> Self {
        match value {
            PeerStateError::Store(e) | PeerStateError::Unsettled(e) => e,
            other => Self::Store(other.to_string()),
        }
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
    /// The round trip measured on it just now, when it answered.
    pub ms: Option<u64>,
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

/// A finished pairing with a device this computer may dial, applied by
/// [`PeerStateLock::apply_pairing`]. Completion records keep it, so a
/// helper that stopped part way applies it once and never again.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairedPeer {
    pub identity: String,
    pub name: String,
    pub role: String,
    /// Its number, above every earlier pairing with the device
    /// ([`PeerStateLock::next_pairing_number`]).
    pub number: u64,
    /// The invitation (hex) it was made with, or the receipt the app gave
    /// both sides, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invitation: Option<String>,
    pub at: u64,
    /// Who named `routes` and `reached`.
    pub source: RouteSource,
    /// The routes it brought, each in use or only offered.
    #[serde(default)]
    pub routes: Vec<PairedRoute>,
    /// The route it went over: tried first next time, and in use again
    /// even when it had been removed. No other removed route comes back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reached: Option<PairedRoute>,
}

/// One route of a [`PairedPeer`], or one a device named later.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairedRoute {
    pub destination: String,
    #[serde(with = "way_serde")]
    pub way: Way,
    /// In use now; else only offered.
    pub active: bool,
    /// What an `ssh` route is bound to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh: Option<SshRouteBinding>,
}

/// A grant from a pairing, as [`PeerStateLock::settle`] reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantSeen {
    pub identity: String,
    pub grant: u64,
    pub name: String,
    /// The invitation (hex) of the pairing it is from, if any.
    pub invitation: Option<String>,
}

/// What links devices to this computer besides its own pairings, read
/// from the host for [`PeerStateLock::settle`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Sources {
    /// The grants from pairings.
    pub grants: Vec<GrantSeen>,
    /// The devices the account links now, with the name of each.
    pub account: Vec<(String, String)>,
    /// `account` is all of them. `false` while the account's list is not
    /// known (just started, or it ran out): a device missing from it may
    /// still be linked.
    pub account_known: bool,
    /// The devices blocked here.
    pub denied: BTreeSet<String>,
    /// When this was read (unix seconds).
    pub now: u64,
}

/// External side effects executed idempotently while replaying an
/// [`UnpairIntent`]. Every callback receives the held [`PeerStateLock`] so
/// cleanup that touches `CompletionStore` reuses the lock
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
}

/// External replay-fence actions run during [`PeerStateStore::forget_peer`].
pub trait ForgetFence {
    /// The highest number of a saved pairing with `identity`, applied to
    /// its record or not; 0 when there is none, and an error while one may
    /// be there that cannot be read now.
    fn last_number(&mut self, held: &PeerStateLock<'_>, identity: &str) -> Result<u64, NetError>;

    /// Called while `peers.lock` is held, right after the tombstone and
    /// bumped `peer_gen` are written. Void any in-flight joins for `identity`
    /// and advance any in-memory generation floor to at least `peer_gen`.
    fn void_joins(&mut self, identity: &str, peer_gen: u64);

    /// Called while `peers.lock` is held, after `void_joins`, so callers can
    /// reuse helper cleanup (such as `direct::forget_pending`) without acquiring a second lock.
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
    /// What could not be saved or dropped for good. The device is forgotten
    /// all the same, and whatever could be dropped is.
    pub extra: Result<(), NetError>,
}

#[cfg(test)]
#[derive(Debug, Default)]
struct WriteFault {
    fail_on_step: Option<UnpairStep>,
    fail_on_finalize: bool,
    /// Every write fails; `true`: once the new content is in place.
    fail_writes: Option<bool>,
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
    /// Store `peers.json` locked by `peers.lock` in `dir`.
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

        // 4. A device, no pending unpair, and the way on.
        if !record.is_linked() || record.blocked {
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
            // The owner's from now on, whoever named it first.
            if let Some(entry) = record.routes.get_mut(&req.destination) {
                if req.source == RouteSource::Owner {
                    entry.source = RouteSource::Owner;
                }
            }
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
                ms: req.ms,
                last_error: req.last_error,
                last_good_at: req.ms.map(|_| req.now),
            };
            record.routes.insert(req.destination.clone(), entry);
            record.route_gen = record.route_gen.saturating_add(1);
            RouteOpOutcome::Added
        };

        // A device that was only let in so far: a route to it is how this
        // computer starts to dial it.
        if !record.paired && !record.account {
            record.paired = true;
            record.nothing_over();
            record.paired_at = Some(req.now);
        }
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

        tombstone_route(record, destination, way_if_missing, refused_op_ids, false)?;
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

    /// The owner sets the device's one list of ways, for both directions.
    /// Bumps `policy_gen` and clears `preferred` / `last_route` when their
    /// way is no longer allowed. An empty list turns every way off and
    /// keeps the pairing.
    pub fn set_ways(
        &self,
        identity: &str,
        ways: WaySet,
        expected_policy_gen: Option<u64>,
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
        if !record.is_linked() {
            return Err(PeerStateError::NoPeer);
        }
        if record.ways != ways {
            record.policy_gen = record.policy_gen.saturating_add(1);
        }
        record.ways = ways;
        record.drop_unusable_choices();
        let out = record.clone();
        guard.write(&peers)?;
        Ok(out)
    }

    /// Commit `preferred` after validating captured `(peer_gen, route_gen, policy_gen)`
    /// under `peers.lock` (N3 fence).
    ///
    /// `named`: the way of a route the device names itself (one of its
    /// relays, or an address found on the LAN), which has no entry of its
    /// own until the owner chooses it: it gets one.
    pub fn choose_preferred(
        &self,
        identity: &str,
        choice: Option<PreferredRoute>,
        named: Option<Way>,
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
        if !record.paired && !record.account {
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
                    if let Some(way) = named {
                        name_route(
                            record,
                            RouteSource::Owner,
                            &PairedRoute {
                                destination: dest.clone(),
                                way,
                                active: true,
                                ssh: None,
                            },
                        );
                    }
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

    /// Step 0 of durable `unpair`: persist `UnpairIntent` and bump `peer_gen`.
    pub fn begin_unpair(
        &self,
        identity: &str,
        local_grant_id: Option<u64>,
        block: bool,
        now: u64,
    ) -> Result<PeerStateRecord, PeerStateError> {
        validate_identity(identity)?;
        self.lock()?.edit(identity, |record| {
            if record.unpair_intent.is_none() {
                record.grant = record.grant.or(local_grant_id);
            }
            intend(record, block, EndedBy::Here, now);
            Ok(())
        })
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
        let UnpairIntent {
            intent_id,
            local_grant_id,
            block,
            step: done,
            ..
        } = intent;
        // The removal is written down, so nothing that follows waits for
        // another write: a part that fails, or a checkpoint that cannot be
        // saved, never keeps the parts after it from taking effect. Only the
        // end of the removal does: it is not written while a part is not
        // done, and the next replay starts at the first such part.
        let mut failed: Option<String> = None;
        let steps = [
            UnpairStep::Fenced,
            UnpairStep::ConnectionsClosed,
            UnpairStep::GrantRevoked,
            UnpairStep::DenialWritten,
        ];
        for step in steps {
            if step <= done || (step == UnpairStep::DenialWritten && !block) {
                continue;
            }
            let ended = match step {
                UnpairStep::Started => Ok(()),
                UnpairStep::Fenced => {
                    effects.void_joins_and_completions(&guard, identity, start_peer_gen)
                }
                UnpairStep::ConnectionsClosed => {
                    effects.close_connections(&guard, identity, local_grant_id, block)
                }
                UnpairStep::GrantRevoked => effects.revoke_grant(&guard, identity, local_grant_id),
                UnpairStep::DenialWritten => effects.write_denial(&guard, identity),
            };
            if let Err(e) = ended {
                failed = failed.or(Some(e));
            }
            if failed.is_some() {
                continue;
            }
            if let Some(i) = peers[idx].unpair_intent.as_mut() {
                i.step = step;
            }
            let saved = self.write_step(&guard, &peers, step);
            // Must-fail control (tests only): a checkpoint that cannot be
            // saved leaves the connections and the grant.
            if cfg!(mousse_control = "unpair-stops-at-checkpoint") {
                saved.map_err(|e| e.to_string())?;
            }
        }
        if let Some(e) = failed {
            return Err(e);
        }

        // Still under the same exclusive lock and owning the same intent_id.
        debug_assert_eq!(
            peers[idx].unpair_intent.as_ref().map(|i| i.intent_id),
            Some(intent_id)
        );
        if !block && peers[idx].account {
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
        now: u64,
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
        // A pairing with the device that is saved and not dropped yet is
        // older than this: replayed after a stop, it changes nothing. One
        // that cannot be read now may be replayed later, so nothing is
        // forgotten until every one is counted.
        let last = fence.last_number(&guard, identity);
        // Must-fail control (tests only): what cannot be read is not there.
        let last = if cfg!(mousse_control = "forget-uncounted") {
            last.unwrap_or(0)
        } else {
            last?
        };
        let record = match peers.iter().position(|p| p.identity == identity) {
            Some(at) => {
                let record = &mut peers[at];
                if record.unpair_intent.is_some() {
                    return Err(PeerStateError::StaleRoute {
                        reason: "unpair is pending".into(),
                    });
                }
                record.drop_outbound(now);
                record
            }
            None => record_of(&mut peers, identity),
        };
        // Must-fail control (tests only): the number stays as it was.
        if last > record.pairing_number.unwrap_or(0)
            && !cfg!(mousse_control = "forget-keeps-number")
        {
            record.pairing_number = Some(last);
        }
        let out = record.clone();
        // Once it is what the file says, the rest follows.
        let saved = match guard.write(&peers) {
            Err(PeerStateError::Unsettled(e)) => Err(e),
            other => {
                other?;
                Ok(())
            }
        };
        fence.void_joins(identity, out.peer_gen);
        let extra = fence.drop_completions_locked(&guard, identity);
        let (tickets, named) =
            match CompletionStore::in_dir(&state_dir).remove_naming(&guard, identity) {
                Ok(tickets) => (tickets, Ok(())),
                Err(e) => (Vec::new(), Err(e)),
            };
        drop(guard);
        fence.settle_tickets(&tickets);
        Ok(ForgetResult {
            record: Some(out),
            tickets,
            extra: saved.and(extra).and(named),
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
        #[derive(Deserialize)]
        struct Versioned {
            version: u32,
        }
        let versioned: Versioned =
            serde_json::from_slice(&bytes).map_err(|e| store_err(&self.path, e.into()))?;
        if versioned.version == PEER_LIST_VERSION {
            return Ok(Vec::new());
        }
        if versioned.version != PEER_STATE_VERSION {
            return Err(NetError::Store(format!(
                "{}: unsupported peer state version {} (expected {})",
                self.path.display(),
                versioned.version,
                PEER_STATE_VERSION
            ))
            .into());
        }
        let file: PeerStateFile =
            serde_json::from_slice(&bytes).map_err(|e| store_err(&self.path, e.into()))?;
        let mut seen = BTreeSet::new();
        for peer in &file.peers {
            // Must-fail control (tests only): any spelling reads.
            if cfg!(mousse_control = "identity-any-case") {
                peer.pin()?;
            } else {
                validate_identity(&peer.identity)
                    .map_err(|e| NetError::Store(format!("{}: {e}", self.path.display())))?;
            }
            if !seen.insert(&peer.identity) {
                return Err(NetError::Store(format!(
                    "{}: duplicate peer identity {}",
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
        let fault = self.write_fault_now();
        if fault == Some(false) {
            return Err(NetError::Store("the save failed (test)".into()).into());
        }
        write_atomic_checked(&self.path, &bytes).map_err(|f| {
            if f.in_place {
                PeerStateError::Unsettled(f.error)
            } else {
                PeerStateError::Store(f.error)
            }
        })?;
        if fault == Some(true) {
            let late = "making the save durable failed (test)";
            return Err(PeerStateError::Unsettled(NetError::Store(late.into())));
        }
        Ok(())
    }

    /// Test hook: whether every save fails now, before (`false`) or after
    /// (`true`) the new content is in place. In debug builds
    /// `MOUSSE_HELPER_TEST_PEERS_SAVE_FAILS=<file>` says so while `<file>`
    /// exists, after when it holds `late`.
    fn write_fault_now(&self) -> Option<bool> {
        #[cfg(test)]
        if let Some(fault) = &self.write_fault {
            return fault.lock().unwrap().fail_writes;
        }
        #[cfg(debug_assertions)]
        if let Some(marker) = std::env::var_os("MOUSSE_HELPER_TEST_PEERS_SAVE_FAILS") {
            return fs::read(marker).ok().map(|text| text == b"late");
        }
        None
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

    /// Load one record.
    pub fn get(&self, identity: &str) -> Result<Option<PeerStateRecord>, PeerStateError> {
        self.store.get(identity)
    }

    /// Change the record of `identity` with `change` and write it when it
    /// changed. Returns the record as it is now; no record is
    /// [`PeerStateError::NoPeer`].
    pub fn edit(
        &self,
        identity: &str,
        change: impl FnOnce(&mut PeerStateRecord) -> Result<(), PeerStateError>,
    ) -> Result<PeerStateRecord, PeerStateError> {
        let mut peers = self.load()?;
        let record = peers
            .iter_mut()
            .find(|p| p.identity == identity)
            .ok_or(PeerStateError::NoPeer)?;
        let before = record.clone();
        change(record)?;
        let now = record.clone();
        if now != before {
            self.write(&peers)?;
        }
        Ok(now)
    }

    /// The number the next pairing with `identity` takes.
    pub fn next_pairing_number(&self, identity: &str) -> Result<u64, PeerStateError> {
        Ok(self
            .get(identity)?
            .and_then(|p| p.pairing_number)
            .unwrap_or(0)
            + 1)
    }

    /// Apply a finished pairing, once: `false` when it, or a later one, is
    /// already in the record (a replay after a crash, or after the device
    /// was removed and paired again), which changes nothing. The routes it
    /// reached and brought, its name and role land in one write.
    ///
    /// Only the route it went over comes back from removed. A route the
    /// owner disabled stays disabled.
    pub fn apply_pairing(&self, pairing: &PairedPeer) -> Result<bool, PeerStateError> {
        validate_identity(&pairing.identity)?;
        let mut peers = self.load()?;
        let at = match peers.iter().position(|p| p.identity == pairing.identity) {
            Some(at) => at,
            None => {
                peers.push(PeerStateRecord {
                    // `apply` bumps it to the first generation.
                    peer_gen: 0,
                    ..PeerStateRecord::empty(&pairing.identity)
                });
                peers.len() - 1
            }
        };
        let record = &mut peers[at];
        if record.unpair_intent.is_some() {
            return Err(PeerStateError::StaleRoute {
                reason: "unpair is pending".into(),
            });
        }
        // Must-fail control (tests only): an older pairing's record is
        // applied again, and brings back what the owner removed since.
        if record.pairing_number.is_some_and(|n| n >= pairing.number)
            && !cfg!(mousse_control = "older-pairing-replays")
        {
            return Ok(false);
        }
        // A pairing back is part of the pairing it answers. Only a pairing
        // completed since the block lifts it: with the device's grant the
        // block is gone by now, and the owner's own join has another source.
        // Must-fail control (tests only): a late pairing back does too.
        if pairing.source == RouteSource::PairbackOffered
            && record.blocked
            && !cfg!(mousse_control = "late-add-lifts-block")
        {
            return Err(PeerStateError::Blocked);
        }
        let routes_before = record.routes.clone();
        // Pairing again starts from every way. A pairing back is part of
        // the pairing it answers, so it leaves the owner's list alone.
        if pairing.source != RouteSource::PairbackOffered {
            record.start_from_every_way();
        }
        record.refused = None;
        record.ended = None;
        // Must-fail control (tests only): a block from before outlives the
        // owner's new pairing with the device.
        if !cfg!(mousse_control = "old-block-outlives-pairing") {
            record.lift_block |= record.blocked;
            record.blocked = false;
        }
        record.peer_gen = record.peer_gen.saturating_add(1);
        record.pairing_number = Some(pairing.number);
        let over_ssh = pairing.reached.as_ref().is_some_and(|r| r.ssh.is_some());
        let added = over_ssh || pairing.source == RouteSource::PairbackOffered;
        match &pairing.invitation {
            Some(name) if added => record.note_receipt(name),
            // The other side may know it by a name that is not known here.
            None if over_ssh => record.nameless(),
            name => record.note_pairing(name.as_ref()),
        }
        record.paired = true;
        record.nothing_over();
        record.name = Some(pairing.name.clone());
        record.role = Some(pairing.role.clone());
        record.paired_at = Some(pairing.at);
        // The hints of the pairing before go; what the owner added stays.
        let named = |d: &String| pairing.routes.iter().any(|r| r.destination == *d);
        record.routes.retain(|destination, r| {
            r.is_persistent_tombstone()
                || matches!(r.source, RouteSource::Owner | RouteSource::Found)
                || named(destination)
        });
        for route in &pairing.routes {
            name_route(record, pairing.source, route);
        }
        if let Some(reached) = &pairing.reached {
            lift_reached(record, pairing.source, reached, pairing.at)?;
        }
        if record.routes != routes_before {
            record.route_gen = record.route_gen.saturating_add(1);
        }
        // The device proved its key in the pairing.
        for route in record.routes.values_mut() {
            if route
                .last_error
                .as_ref()
                .is_some_and(|e| e.code == PIN_MISMATCH)
            {
                route.last_error = None;
            }
        }
        record.drop_unusable_choices();
        self.write(&peers)?;
        Ok(true)
    }

    /// Note routes the device named (a pairing back). One the
    /// record has keeps its state, except that an offered one a source now
    /// puts in use is in use. Of `source`, any not named again that was
    /// only offered goes. Returns the record.
    pub fn name_routes(
        &self,
        identity: &str,
        source: RouteSource,
        routes: &[PairedRoute],
    ) -> Result<PeerStateRecord, PeerStateError> {
        self.edit(identity, |record| {
            if !record.is_listed() || record.blocked {
                return Err(PeerStateError::NoPeer);
            }
            record.routes.retain(|destination, r| {
                r.source != source
                    || r.status != RouteStatus::Offered
                    || routes.iter().any(|n| n.destination == *destination)
            });
            for route in routes {
                name_route(record, source, route);
            }
            Ok(())
        })
    }

    /// The addresses the device says it has now, as a whole. Each is in
    /// use from now on, unless the owner removed or disabled it. One it said
    /// before and does not say any more goes. What the owner added, and what
    /// only a ticket or a pairing back named, stays as it is. Returns the
    /// record and whether anything changed.
    pub fn set_device_routes(
        &self,
        identity: &str,
        routes: &[(String, Way)],
    ) -> Result<(PeerStateRecord, bool), PeerStateError> {
        let mut changed = false;
        let record = self.edit(identity, |record| {
            if !record.is_listed() || record.blocked {
                return Err(PeerStateError::NoPeer);
            }
            let before = record.routes.clone();
            record.routes.retain(|destination, r| {
                r.source != RouteSource::Device
                    || r.is_persistent_tombstone()
                    || routes.iter().any(|(d, _)| d == destination)
                    // Must-fail control (tests only): an address the device
                    // left stays.
                    || cfg!(mousse_control = "device-route-stays")
            });
            for (destination, way) in routes {
                say_route(record, destination, *way);
            }
            changed = record.routes != before;
            if !changed {
                return Ok(());
            }
            record.route_gen = record.route_gen.saturating_add(1);
            let known = |d: &String| record.routes.contains_key(d) || !before.contains_key(d);
            if !record.last_route.as_ref().is_none_or(known) {
                record.last_route = None;
            }
            record.drop_unusable_choices();
            Ok(())
        })?;
        Ok((record, changed))
    }

    /// Remove `destinations` for good: each is a tombstone from now on,
    /// whoever names it again. The adds under way for them
    /// (`refused_op_ids`) are refused, also after a restart. `listed`: the
    /// device's list shows them, stored here or not, so they can always go.
    pub fn remove_routes(
        &self,
        identity: &str,
        destinations: &[(String, Way)],
        refused_op_ids: &[String],
        listed: bool,
    ) -> Result<PeerStateRecord, PeerStateError> {
        self.edit(identity, |record| {
            if !record.is_listed() {
                return Err(PeerStateError::NoPeer);
            }
            for (destination, way) in destinations {
                tombstone_route(record, destination, *way, refused_op_ids, listed)?;
            }
            Ok(())
        })
    }

    /// Note that `destination` reached the device: tried first next time. An
    /// address found on the local network is kept as a route of the device,
    /// so it is tried again after another route worked since. That changes
    /// nothing a route change is decided against, so `route_gen` stays.
    /// `false`, and nothing is noted, when it may not be used any more: the
    /// device or the route was removed, or its way turned off.
    pub fn note_reached(
        &self,
        identity: &str,
        destination: &str,
        way: Way,
        now: u64,
    ) -> Result<bool, PeerStateError> {
        let mut peers = self.load()?;
        let Some(record) = peers.iter_mut().find(|p| p.identity == identity) else {
            return Ok(false);
        };
        if !record.can_dial() || record.is_off(destination) || !record.ways.contains(way) {
            return Ok(false);
        }
        let before = record.clone();
        if let Some(entry) = record.routes.get_mut(destination) {
            // The way of a name is known once it was resolved.
            entry.way = way;
            entry.last_good_at = Some(now);
            entry.last_error = None;
        } else if way == Way::Lan && !cfg!(mousse_control = "found-address-forgotten") {
            // Must-fail control (tests only): it is known only while it is
            // the last route that worked.
            keep_found(record, destination, now);
        }
        record.refused = None;
        record.last_route = Some(destination.to_owned());
        if *record != before {
            self.write(&peers)?;
        }
        Ok(true)
    }

    /// Note how a try of `destination` ended: the round trip it took, when
    /// it was measured, or why it failed. Only a route in use keeps either. `false`: nothing
    /// new.
    pub fn note_try(
        &self,
        identity: &str,
        destination: &str,
        outcome: Result<Option<u64>, RouteError>,
        now: u64,
    ) -> Result<bool, PeerStateError> {
        let mut new = false;
        self.edit(identity, |record| {
            let Some(entry) = record
                .routes
                .get_mut(destination)
                .filter(|r| r.status == RouteStatus::Active)
            else {
                return Ok(());
            };
            match outcome {
                Ok(ms) => {
                    new = true;
                    entry.ms = ms.or(entry.ms);
                    entry.last_good_at = Some(now);
                    entry.last_error = None;
                }
                Err(error) => {
                    if entry.last_error.as_ref().is_none_or(|e| error.replaces(e)) {
                        new = true;
                        entry.last_error = Some(error);
                    }
                }
            }
            Ok(())
        })?;
        Ok(new)
    }

    /// Note that the device took this computer in, on a route with no
    /// address of its own (a relay, `destination`): what it refused before
    /// stands no more.
    pub fn note_accepted(
        &self,
        identity: &str,
        destination: Option<&str>,
        now: u64,
    ) -> Result<(), PeerStateError> {
        self.edit(identity, |record| {
            record.refused = None;
            if let Some(entry) = destination.and_then(|d| record.routes.get_mut(d)) {
                entry.last_error = None;
                entry.last_good_at = Some(now);
            }
            Ok(())
        })?;
        Ok(())
    }

    /// Note that the device refused this computer, on a dial that started
    /// at `peer_gen`. `false`, and nothing is noted, when the two were
    /// paired again since: the refusal is about the pairing before.
    pub fn note_refused(
        &self,
        identity: &str,
        peer_gen: u64,
        error: RouteError,
    ) -> Result<bool, PeerStateError> {
        let mut now = false;
        self.edit(identity, |record| {
            // Must-fail control (tests only): a refusal of an earlier
            // pairing counts against the new one.
            now = record.can_dial()
                && (record.peer_gen == peer_gen || cfg!(mousse_control = "late-refusal-sticks"));
            if now && record.refused.as_ref().map(|r| &r.code) != Some(&error.code) {
                record.refused = Some(error);
            }
            Ok(())
        })?;
        Ok(now)
    }

    /// Note that the device keeps this computer out, on a dial that started
    /// when the record said `(peer_gen, grant)`: from now on it is not listed
    /// while only the account links the two. Whether that took it off the
    /// list now; a pairing that stands has to end for it first.
    pub fn note_kept_out(
        &self,
        identity: &str,
        (peer_gen, grant): (u64, Option<u64>),
        error: RouteError,
    ) -> Result<bool, PeerStateError> {
        let mut now = false;
        self.edit(identity, |record| {
            let listed = record.is_listed();
            if listed && record.account && (record.peer_gen, record.grant) == (peer_gen, grant) {
                record.refused = Some(error);
            }
            now = listed && !record.is_listed();
            Ok(())
        })?;
        Ok(now)
    }

    /// The device uses this computer again: it does not keep it out any
    /// more. `false`: it did not.
    pub fn takes_again(&self, identity: &str) -> Result<bool, PeerStateError> {
        let mut now = false;
        self.edit(identity, |record| {
            now = record.keeps_out();
            if now {
                record.refused = None;
            }
            Ok(())
        })?;
        Ok(now)
    }

    /// The owner trusted the key of the `ssh` route `route_id`, or of a
    /// host it stands for (`same_host`): what waited for that on any
    /// device's route is over. Returns the devices.
    pub fn note_trusted(
        &self,
        same_host: impl Fn(&str) -> bool,
    ) -> Result<Vec<String>, PeerStateError> {
        let mut peers = self.load()?;
        let mut out = Vec::new();
        for record in &mut peers {
            let mut waited = false;
            for route in record.routes.values_mut() {
                if route.ssh.as_ref().is_some_and(|s| same_host(&s.route_id))
                    && route
                        .last_error
                        .as_ref()
                        .is_some_and(|e| HOST_KEY_CODES.contains(&e.code.as_str()))
                {
                    route.last_error = None;
                    waited = true;
                }
            }
            if waited {
                out.push(record.identity.clone());
            }
        }
        if !out.is_empty() {
            self.write(&peers)?;
        }
        Ok(out)
    }

    /// Bring every record in line with what links devices to this computer
    /// (see the module): the one repair, run before anything is served and
    /// after every change of the grants. Writes only when something
    /// changed. Returns the records.
    ///
    /// Nothing that links a device takes a way away: a new one has every
    /// way, and one that paired again too.
    pub fn settle(&self, sources: &Sources) -> Result<Vec<PeerStateRecord>, PeerStateError> {
        let (peers, saved) = self.settled(sources)?;
        saved.map(|()| peers)
    }

    /// [`PeerStateLock::settle`], returning the records also when saving
    /// them failed: what links the devices is what `sources` says either
    /// way, and the next settle writes it.
    pub fn settled(
        &self,
        sources: &Sources,
    ) -> Result<(Vec<PeerStateRecord>, Result<(), PeerStateError>), PeerStateError> {
        let mut peers = self.load()?;
        let before = peers.clone();
        for seen in &sources.grants {
            validate_identity(&seen.identity)?;
            let record = record_of(&mut peers, &seen.identity);
            // An unpair under way ends this grant.
            if record.unpair_intent.is_some() || record.grant == Some(seen.grant) {
                continue;
            }
            record.add_grant(seen.grant, seen.invitation.as_ref());
            if !record.paired {
                record.name = Some(seen.name.clone());
            }
        }
        for (identity, name) in &sources.account {
            validate_identity(identity)?;
            let record = record_of(&mut peers, identity);
            if record.unpair_intent.is_some() || record.account {
                continue;
            }
            record.add_account();
            if record.name.is_none() {
                record.name = Some(name.clone());
            }
        }
        for record in &mut peers {
            record.blocked = sources.denied.contains(&record.identity) && !record.lift_block;
            record.block_told_at = record.block_told_at.filter(|_| record.blocked);
            let ending = record.unpair_intent.is_some();
            let linked = record.is_linked();
            let (was_paired, had) = (record.is_paired(), record.grant);
            if !ending {
                record.grant = record.grant.filter(|id| {
                    sources
                        .grants
                        .iter()
                        .any(|g| g.grant == *id && g.identity == record.identity)
                });
            }
            let still = sources
                .account
                .iter()
                .any(|(identity, _)| *identity == record.identity);
            if sources.account_known && record.account && !still {
                record.drop_account();
            }
            if was_paired && !record.is_paired() {
                record.pairing_over = true;
                record.note_ended(had, sources.now);
            }
            // Must-fail control (tests only): a record nothing links any
            // more stays listed. An unpair under way ends its record itself.
            if !ending && linked && !record.is_linked() && !cfg!(mousse_control = "half-link-stays")
            {
                record.strip_to_tombstone(false);
            }
        }
        // A tombstone that holds nothing back is still kept: its floors
        // are what makes a late answer stale.
        let saved = if peers == before {
            Ok(())
        } else {
            self.write(&peers)
        };
        Ok((peers, saved))
    }

    /// Write down that the device is to be unpaired, bumping `peer_gen`:
    /// from here on it is not listed, not dialled and not paired again
    /// until [`PeerStateStore::replay_unpair`] finished. One already
    /// written down stays, and `block` is added to it.
    pub fn intend_unpair(
        &self,
        identity: &str,
        block: bool,
        now: u64,
    ) -> Result<PeerStateRecord, PeerStateError> {
        self.edit(identity, |record| {
            intend(record, block, EndedBy::Here, now);
            Ok(())
        })
    }

    /// The grant `seen` counts as the device's pairing from here on, before
    /// it is committed: what ends the pairing ends it too.
    pub fn count_grant(&self, seen: &GrantSeen) -> Result<(), PeerStateError> {
        validate_identity(&seen.identity)?;
        let mut peers = self.load()?;
        let record = record_of(&mut peers, &seen.identity);
        if record.unpair_intent.is_none() {
            record.add_grant(seen.grant, seen.invitation.as_ref());
        }
        self.write(&peers)
    }

    /// The device was taken off the account here, as its member `endpoint`:
    /// until it is known to know, that is to be told. `before` is its record
    /// from before the account link went, for how to reach it.
    pub fn note_taken_off(
        &self,
        identity: &str,
        endpoint: &str,
        before: Option<&PeerStateRecord>,
        now: u64,
    ) -> Result<(), PeerStateError> {
        // Must-fail control (tests only): nobody tells the device.
        if cfg!(mousse_control = "taken-off-untold") {
            return Ok(());
        }
        validate_identity(identity)?;
        let mut peers = self.load()?;
        let record = record_of(&mut peers, identity);
        let of = before.filter(|b| b.is_linked()).unwrap_or(&*record);
        let grant = of.grant.or(record.ended.as_ref().and_then(|e| e.grant));
        let ended = EndedLink {
            membership: Some(endpoint.to_owned()),
            peer_gen: record.peer_gen,
            ..of.end_of(grant, now)
        };
        record.ended = Some(ended);
        self.write(&peers)
    }

    /// The device ended the pairing itself: like
    /// [`PeerStateLock::intend_unpair`], and nobody is told. `false`, and
    /// nothing is written, when the pairing is not the one it speaks of:
    /// `peer_gen` and `grant` are the record's from when its answer was
    /// asked for or its connection came up.
    pub fn intend_ended_by_peer(
        &self,
        identity: &str,
        (peer_gen, grant): (u64, Option<u64>),
        now: u64,
    ) -> Result<bool, PeerStateError> {
        let mut ends = false;
        self.edit(identity, |record| {
            // Must-fail control (tests only): a late word about an earlier
            // pairing ends the new one.
            let same = (record.peer_gen, record.grant) == (peer_gen, grant)
                || cfg!(mousse_control = "late-end-sticks");
            ends = record.is_paired() && record.unpair_intent.is_none() && same;
            if ends {
                intend(record, false, EndedBy::Device, now);
            }
            Ok(())
        })?;
        Ok(ends)
    }

    /// The device knows of the end `end`: nothing of it is kept any more.
    /// `false`: nothing was kept, or another end since.
    pub fn end_known(&self, identity: &str, end: &EndName) -> Result<bool, PeerStateError> {
        let mut now = false;
        self.edit(identity, |record| {
            now = record.ended.as_ref().is_some_and(|e| e.end() == *end);
            if now {
                record.ended = None;
            }
            Ok(())
        })?;
        Ok(now)
    }

    /// The device called and was refused, and heard of the end `end` so.
    /// Another end since is still to be told.
    pub fn end_told(&self, identity: &str, end: &EndName, now: u64) -> Result<(), PeerStateError> {
        self.edit(identity, |record| {
            if let Some(ended) = record.ended.as_mut().filter(|e| e.end() == *end) {
                ended.told_at.get_or_insert(now);
            }
            Ok(())
        })?;
        Ok(())
    }

    /// The device knows that the pairing of the end `end` is over, and not
    /// yet that it was taken off the account too.
    pub fn pairing_end_told(&self, identity: &str, end: &EndName) -> Result<(), PeerStateError> {
        self.edit(identity, |record| {
            if let Some(ended) = record.ended.as_mut().filter(|e| e.end() == *end) {
                ended.pairing_told = true;
            }
            Ok(())
        })?;
        Ok(())
    }

    /// The blocked device called, and was told that it is out.
    pub fn block_told(&self, identity: &str, now: u64) -> Result<(), PeerStateError> {
        validate_identity(identity)?;
        let mut peers = self.load()?;
        // One blocked before it ever was a device has no record.
        let known = peers.iter().any(|p| p.identity == identity);
        let record = record_of(&mut peers, identity);
        if record.block_told_at.is_some() || (known && !record.blocked) {
            return Ok(());
        }
        record.blocked = true;
        record.block_told_at = Some(now);
        self.write(&peers)
    }

    /// The host let go of the block of a device that was paired again.
    pub fn block_lifted(&self, identity: &str) -> Result<(), PeerStateError> {
        self.edit(identity, |record| {
            record.lift_block = false;
            Ok(())
        })?;
        Ok(())
    }

    /// The device `new` stands in for `old` (the same computer with a new
    /// key): in one write `old` is on its way out, exactly as
    /// [`PeerStateLock::intend_unpair`] leaves it. Refused, with nothing
    /// changed, unless `new` is linked now, so there is never neither.
    /// `old` is blocked as well when the account still links it, or it
    /// would come back with the next list.
    pub fn replace(&self, old: &str, new: &str, now: u64) -> Result<(), PeerStateError> {
        if old == new {
            return Err(PeerStateError::InvalidInput(
                "a device cannot replace itself".into(),
            ));
        }
        let peers = self.load()?;
        if !peers
            .iter()
            .any(|p| p.identity == new && p.is_listed() && !p.blocked)
        {
            return Err(PeerStateError::NoPeer);
        }
        self.edit(old, |record| {
            if record.is_linked() {
                intend(record, record.account, EndedBy::Replaced, now);
            }
            Ok(())
        })?;
        Ok(())
    }
}

/// The record of `identity`, made empty when there is none.
fn record_of<'a>(peers: &'a mut Vec<PeerStateRecord>, identity: &str) -> &'a mut PeerStateRecord {
    let at = peers
        .iter()
        .position(|p| p.identity == identity)
        .unwrap_or_else(|| {
            peers.push(PeerStateRecord::empty(identity));
            peers.len() - 1
        });
    &mut peers[at]
}

fn intend(record: &mut PeerStateRecord, block: bool, by: EndedBy, now: u64) {
    if let Some(intent) = &mut record.unpair_intent {
        if block && !intent.block {
            // What the account linked ends now as well.
            intent.block = true;
            intent.step = UnpairStep::Started;
        }
        return;
    }
    record.peer_gen = record.peer_gen.saturating_add(1);
    record.unpair_intent = Some(UnpairIntent {
        intent_id: record.peer_gen,
        local_grant_id: record.grant,
        block,
        by,
        started_at: now,
        step: UnpairStep::Started,
    });
    // What telling the device takes, before anything of it goes.
    record.ended = record
        .ended
        .take()
        .filter(|e| e.membership.is_some() && by != EndedBy::Replaced);
    if by == EndedBy::Here {
        record.note_ended(None, now);
    }
    if !record.is_leaving() {
        // The account keeps the device: only what the pairing brought is on
        // its way out, and it is gone from the record at once.
        record.drop_local_only();
    }
}

/// Add `route` to the record, unless it has the destination already: an
/// entry keeps its state, but one only offered is in use once a source
/// that may puts it in use.
fn name_route(record: &mut PeerStateRecord, source: RouteSource, route: &PairedRoute) {
    let status = if route.active {
        RouteStatus::Active
    } else {
        RouteStatus::Offered
    };
    match record.routes.get_mut(&route.destination) {
        Some(entry) => {
            if entry.status == RouteStatus::Offered && route.active {
                entry.status = status;
                entry.source = source;
                entry.route_gen = entry.route_gen.saturating_add(1);
            }
        }
        None => {
            record.routes.insert(
                route.destination.clone(),
                RouteEntry {
                    way: route.way,
                    source,
                    status,
                    route_gen: 1,
                    refused_op_ids: BTreeSet::new(),
                    ssh: route.ssh.clone(),
                    ms: None,
                    last_error: None,
                    last_good_at: None,
                },
            );
        }
    }
}

/// The device of `record` says it is at `destination`. What the owner did
/// with that address stands; one a ticket or a pairing back named, or where it
/// was found, is the device's own word from now on.
fn say_route(record: &mut PeerStateRecord, destination: &str, way: Way) {
    match record.routes.get_mut(destination) {
        // Must-fail control (tests only): the device brings back what the
        // owner removed.
        Some(entry)
            if entry.is_persistent_tombstone()
                && !cfg!(mousse_control = "device-undoes-removal") => {}
        Some(entry)
            if entry.source == RouteSource::Owner && entry.status == RouteStatus::Active => {}
        Some(entry) => {
            if entry.status != RouteStatus::Active {
                entry.status = RouteStatus::Active;
                entry.route_gen = entry.route_gen.saturating_add(1);
            }
            entry.source = RouteSource::Device;
        }
        None => {
            record.routes.insert(
                destination.to_owned(),
                RouteEntry {
                    way,
                    source: RouteSource::Device,
                    status: RouteStatus::Active,
                    route_gen: 1,
                    refused_op_ids: BTreeSet::new(),
                    ssh: None,
                    ms: None,
                    last_error: None,
                    last_good_at: None,
                },
            );
        }
    }
}

/// Keep `destination`, where the device was just found on the local network,
/// at most [`MAX_FOUND_ROUTES`] of them.
fn keep_found(record: &mut PeerStateRecord, destination: &str, now: u64) {
    let mut found: Vec<(Option<u64>, String)> = record
        .routes
        .iter()
        .filter(|(_, r)| r.source == RouteSource::Found && r.status == RouteStatus::Active)
        .map(|(d, r)| (r.last_good_at, d.clone()))
        .collect();
    found.sort();
    let over = (found.len() + 1).saturating_sub(MAX_FOUND_ROUTES);
    for (_, oldest) in found.into_iter().take(over) {
        record.routes.remove(&oldest);
    }
    record.routes.insert(
        destination.to_owned(),
        RouteEntry {
            way: Way::Lan,
            source: RouteSource::Found,
            status: RouteStatus::Active,
            route_gen: 1,
            refused_op_ids: BTreeSet::new(),
            ssh: None,
            ms: None,
            last_error: None,
            last_good_at: Some(now),
        },
    );
}

/// Make `destination` a tombstone and clear what pointed at it. `listed`:
/// the device names it, without an entry here.
fn tombstone_route(
    record: &mut PeerStateRecord,
    destination: &str,
    way: Way,
    refused: &[String],
    listed: bool,
) -> Result<(), PeerStateError> {
    // An address the device has or names can always go. One it never had
    // needs room: every such entry stays for good. Must-fail control (tests
    // only): no limit.
    let had = listed || record.routes.contains_key(destination);
    if !had && !cfg!(mousse_control = "tombstones-unlimited") {
        let removed = |r: &&RouteEntry| r.status == RouteStatus::Removed;
        if record.routes.values().filter(removed).count() >= MAX_REMOVED_ROUTES {
            return Err(PeerStateError::TooManyRemoved);
        }
    }
    let entry = record
        .routes
        .entry(destination.to_owned())
        .or_insert_with(|| RouteEntry {
            way,
            source: RouteSource::Owner,
            status: RouteStatus::Removed,
            route_gen: 0,
            refused_op_ids: BTreeSet::new(),
            ssh: None,
            ms: None,
            last_error: None,
            last_good_at: None,
        });
    entry.status = RouteStatus::Removed;
    entry.route_gen = entry.route_gen.saturating_add(1);
    entry.ssh = None;
    entry.ms = None;
    entry.last_error = None;
    entry
        .refused_op_ids
        .extend(refused.iter().filter(|o| !o.trim().is_empty()).cloned());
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
    Ok(())
}

/// The route a pairing went over is in use again and tried first, also
/// when it had been removed. Every other removed route stays removed, and
/// one the owner disabled stays disabled.
fn lift_reached(
    record: &mut PeerStateRecord,
    source: RouteSource,
    route: &PairedRoute,
    now: u64,
) -> Result<(), PeerStateError> {
    if route.destination.trim().is_empty() {
        return Err(PeerStateError::InvalidInput("destination is empty".into()));
    }
    let before = record.routes.get(&route.destination);
    if before.is_some_and(|r| r.status == RouteStatus::Disabled) {
        return Ok(());
    }
    let active = before.filter(|r| r.status == RouteStatus::Active);
    let entry = RouteEntry {
        way: route.way,
        source: active.map_or(source, |r| r.source),
        status: RouteStatus::Active,
        route_gen: before.map_or(1, |r| r.route_gen.saturating_add(1)),
        refused_op_ids: BTreeSet::new(),
        ssh: route
            .ssh
            .clone()
            .or_else(|| active.and_then(|r| r.ssh.clone())),
        ms: active.and_then(|r| r.ms),
        last_error: None,
        last_good_at: Some(now),
    };
    record.routes.insert(route.destination.clone(), entry);
    record.last_route = Some(route.destination.clone());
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
        if names.is_empty() {
            return Ok(WaySet::EMPTY);
        }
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
            ms: None,
            now: 1_700_000_000,
        }
    }

    const MAC: &str = "tcp://192.168.0.9:38753";
    const TAILNET: &str = "tcp://100.89.27.27:57989";

    fn route(destination: &str, way: Way, active: bool) -> PairedRoute {
        PairedRoute {
            ssh: None,
            destination: destination.into(),
            way,
            active,
        }
    }

    fn pairing(identity: &str, number: u64) -> PairedPeer {
        PairedPeer {
            identity: identity.into(),
            name: "mac".into(),
            role: "owner".into(),
            number,
            invitation: None,
            at: 10,
            source: RouteSource::Ticket,
            routes: Vec::new(),
            reached: None,
        }
    }

    /// A device that paired here with an invitation holds `grant`.
    fn granted(identity: &str, grant: u64) -> Sources {
        Sources {
            grants: vec![GrantSeen {
                identity: identity.into(),
                grant,
                name: "phone".into(),
                invitation: Some("0a".repeat(16)),
            }],
            account_known: true,
            ..Sources::default()
        }
    }

    fn nothing() -> Sources {
        Sources {
            account_known: true,
            ..Sources::default()
        }
    }

    impl PeerStateStore {
        /// A pairing numbered `number` that brought no route, applied.
        fn paired(&self, identity: &str, name: &str, number: u64, at: u64) -> PeerStateRecord {
            let held = self.lock().unwrap();
            let applied = held.apply_pairing(&PairedPeer {
                name: name.into(),
                at,
                ..pairing(identity, number)
            });
            assert!(applied.unwrap(), "pairing {number} was applied before");
            held.get(identity).unwrap().unwrap()
        }

        fn note(&self, identity: &str, destination: &str, way: Way, now: u64) -> bool {
            let held = self.lock().unwrap();
            held.note_reached(identity, destination, way, now).unwrap()
        }
    }

    #[derive(Default)]
    struct NoopFence;
    impl ForgetFence for NoopFence {
        fn last_number(&mut self, _: &PeerStateLock<'_>, _: &str) -> Result<u64, NetError> {
            Ok(0)
        }
        fn void_joins(&mut self, _identity: &str, _peer_gen: u64) {}
    }

    #[derive(Default)]
    struct RecordingEffects {
        fail_at: Option<UnpairStep>,
        calls: Vec<UnpairStep>,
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
        let rec = store.paired(&id, "mac", 1, 100);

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
        let rec = store.paired(&id, "mac", 1, 100);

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

        let repaired = store.paired(&id, "mac", 2, 120);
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
        let r0 = store.paired(&id, "pc", 1, 10);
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
            .forget_peer(&id, 100, &mut NoopFence)
            .unwrap()
            .record
            .unwrap();
        assert!(forgotten.is_tombstone_only());
        assert!(forgotten.peer_gen > r0.peer_gen);
        assert_eq!(forgotten.route_gen, r1.route_gen);
        assert_eq!(forgotten.policy_gen, r2.policy_gen);
        assert!(forgotten.routes.is_empty());

        // Re-pair advances peer_gen again and never resets route_gen or policy_gen.
        let repaired = store.paired(&id, "pc", 2, 20);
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
        let rec = store.paired(&id, "phone", 1, 10);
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
                None,
                added.peer_gen,
                added.route_gen,
                added.policy_gen,
            )
            .unwrap();
        store.note(&id, "wss://relay.example/r", Way::Relay, 15);

        let disabled = store.disable_route(&id, "wss://relay.example/r").unwrap();
        assert_eq!(
            disabled.routes["wss://relay.example/r"].status,
            RouteStatus::Disabled
        );
        assert_eq!(disabled.preferred, None);
        assert_eq!(disabled.last_route, None);
        assert!(disabled.dialable_routes().is_empty());

        // Survives unpair + re-pair (even when reached over it) + reload from disk.
        store
            .forget_peer(&id, 100, &mut NoopFence)
            .unwrap()
            .record
            .unwrap();
        let again = PeerStateStore::in_dir(&dir);
        assert!(again
            .lock()
            .unwrap()
            .apply_pairing(&PairedPeer {
                reached: Some(route("wss://relay.example/r", Way::Relay, true)),
                ..pairing(&id, 2)
            })
            .unwrap());
        let repaired = again.get(&id).unwrap().unwrap();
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

    /// A new pairing brings back the one removed route it went over, and
    /// no other. The same pairing, or one before it, brings nothing back.
    #[test]
    fn a_pairing_lifts_only_the_route_it_went_over_and_never_twice() {
        let dir = temp_dir("pairing-lift");
        let store = PeerStateStore::in_dir(&dir);
        let id = peer_hex(0x55);
        store.paired(&id, "mac", 5, 10);
        store
            .remove_route(&id, TAILNET, Way::Tailscale, &["op-x".into()])
            .unwrap();
        store.remove_route(&id, MAC, Way::Lan, &[]).unwrap();
        let before = store.get(&id).unwrap().unwrap();

        let over = |number| PairedPeer {
            routes: vec![
                route(MAC, Way::Lan, true),
                route(TAILNET, Way::Tailscale, true),
            ],
            reached: Some(route(TAILNET, Way::Tailscale, true)),
            ..pairing(&id, number)
        };
        for number in [4, 5] {
            assert!(!store.lock().unwrap().apply_pairing(&over(number)).unwrap());
            assert_eq!(store.get(&id).unwrap().unwrap(), before);
        }
        assert!(store.lock().unwrap().apply_pairing(&over(6)).unwrap());
        let now = store.get(&id).unwrap().unwrap();
        assert_eq!(now.routes[TAILNET].status, RouteStatus::Active);
        assert!(now.routes[TAILNET].refused_op_ids.is_empty());
        assert_eq!(now.last_route.as_deref(), Some(TAILNET));
        assert_eq!(now.routes[MAC].status, RouteStatus::Removed);
        assert!(now.peer_gen > before.peer_gen && now.route_gen > before.route_gen);

        let _ = fs::remove_dir_all(&dir);
    }

    /// Pairing again replaces the hints of the pairing before. What the
    /// owner added or disabled stays.
    #[test]
    fn a_new_pairing_replaces_old_hints_and_keeps_the_owners_routes() {
        let dir = temp_dir("pairing-hints");
        let store = PeerStateStore::in_dir(&dir);
        let id = peer_hex(0x56);
        let old_hint = "tcp://192.168.0.7:1";
        let own = "tcp://192.168.0.8:1";
        let held = store.lock().unwrap();
        held.apply_pairing(&PairedPeer {
            routes: vec![route(old_hint, Way::Lan, true), route(MAC, Way::Lan, false)],
            ..pairing(&id, 1)
        })
        .unwrap();
        let r = held.get(&id).unwrap().unwrap();
        drop(held);
        store
            .add_route(add_req(&id, own, Way::Lan, "op", r.peer_gen, r.route_gen))
            .unwrap();
        let held = store.lock().unwrap();
        held.apply_pairing(&PairedPeer {
            routes: vec![route(MAC, Way::Lan, true)],
            ..pairing(&id, 2)
        })
        .unwrap();
        let r = held.get(&id).unwrap().unwrap();
        assert!(!r.routes.contains_key(old_hint));
        assert!(r.is_active(own) && r.is_active(MAC));
        drop(held);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn remove_and_set_ways_clear_matching_preferred_and_fence_choose() {
        let dir = temp_dir("preferred-ways");
        let store = PeerStateStore::in_dir(&dir);
        let id = peer_hex(0x66);
        let r0 = store.paired(&id, "mac", 1, 10);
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
                None,
                a.peer_gen,
                a.route_gen,
                a.policy_gen,
            )
            .unwrap();
        assert!(store.note(&id, "tcp://100.100.1.1:38753", Way::Tailscale, 11));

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
                None,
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
                None,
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
            let r0 = store.paired(&id, "acct", 1, 10);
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

    /// Where a device was found on the local network stays known when another
    /// way worked since, over a new pairing too, a few of them, until the
    /// owner removes it. Any other address is not kept by being reached.
    #[test]
    fn a_found_address_stays_known_until_it_is_removed() {
        let dir = temp_dir("found-address");
        let store = PeerStateStore::in_dir(&dir);
        let id = peer_hex(0x89);
        let before = store.paired(&id, "mac", 1, 10);
        let at = |n: usize| format!("tcp://192.168.0.{n}:1");
        let kept = || {
            let r = store.get(&id).unwrap().unwrap();
            let active = r.routes.iter().filter(|(d, _)| r.is_active(d));
            active.map(|(d, r)| (d.clone(), r.source)).collect()
        };
        assert!(store.note(&id, &at(1), Way::Lan, 20));
        assert!(store.note(&id, TAILNET, Way::Tailscale, 21));
        let found = vec![(at(1), RouteSource::Found)];
        assert_eq!(kept(), found, "found, then the tailnet worked");
        assert_eq!(
            store.get(&id).unwrap().unwrap().route_gen,
            before.route_gen,
            "a change of the owner's under way still holds"
        );
        store.paired(&id, "mac", 2, 22);
        assert_eq!(kept(), found, "after a new pairing");

        for n in 2..=MAX_FOUND_ROUTES {
            assert!(store.note(&id, &at(n), Way::Lan, 20 + n as u64));
        }
        // The first works again, so the second is the oldest.
        assert!(store.note(&id, &at(1), Way::Lan, 40));
        assert!(store.note(&id, &at(9), Way::Lan, 41));
        let now: Vec<(String, RouteSource)> = kept();
        assert_eq!(now.len(), MAX_FOUND_ROUTES);
        let has = |n: usize| now.iter().any(|(d, _)| *d == at(n));
        assert!(has(1) && !has(2) && has(9), "{now:?}");

        store.remove_route(&id, &at(1), Way::Lan, &[]).unwrap();
        assert!(!store.note(&id, &at(1), Way::Lan, 50), "it stays removed");
        assert!(!kept().contains(&found[0]));
        let _ = fs::remove_dir_all(&dir);
    }

    /// Only a route that may still be used becomes the last one: never a
    /// removed or disabled one, never over a way that is off, never for a
    /// device that is gone.
    #[test]
    fn a_reached_route_is_noted_only_while_it_may_be_used() {
        let dir = temp_dir("note-route");
        let store = PeerStateStore::in_dir(&dir);
        let id = peer_hex(0x88);
        let r0 = store.paired(&id, "mac", 1, 10);
        let added = store
            .add_route(add_req(
                &id,
                MAC,
                Way::Public,
                "op-1",
                r0.peer_gen,
                r0.route_gen,
            ))
            .unwrap();
        assert!(store.note(&id, MAC, Way::Lan, 50));
        let after = store.get(&id).unwrap().unwrap();
        assert_eq!(after.route_gen, added.route_gen);
        assert_eq!(after.last_route.as_deref(), Some(MAC));
        assert_eq!(after.routes[MAC].last_good_at, Some(50));
        assert_eq!(
            after.routes[MAC].way,
            Way::Lan,
            "the way it was reached over"
        );

        store.disable_route(&id, MAC).unwrap();
        assert!(!store.note(&id, MAC, Way::Lan, 60));
        store
            .remove_route(&id, TAILNET, Way::Tailscale, &[])
            .unwrap();
        assert!(!store.note(&id, TAILNET, Way::Tailscale, 60));
        store.set_ways(&id, WaySet::only(Way::Relay), None).unwrap();
        assert!(!store.note(&id, "tcp://192.168.0.3:1", Way::Lan, 60));
        let now = store.get(&id).unwrap().unwrap();
        assert_eq!(now.last_route, None);
        assert_eq!(now.routes[MAC].status, RouteStatus::Disabled);
        store.forget_peer(&id, 100, &mut NoopFence).unwrap();
        assert!(!store.note(&id, "wss://relay.example/a", Way::Relay, 70));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn add_route_checks_way_paired_and_inline_ssh_binding() {
        let dir = temp_dir("ssh-way");
        let store = PeerStateStore::in_dir(&dir);
        let id = peer_hex(0x99);
        store.paired(&id, "mac", 1, 10);
        let rec = store
            .set_ways(&id, WaySet::of(&[Way::Lan, Way::Ssh]), None)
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
            .forget_peer(&id, 100, &mut NoopFence)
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
                let r = s1.paired(&id_a, "a", 1, 10);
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
                let r = s2.paired(&id_b, "b", 1, 10);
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
        store.paired(&id, "old-mac", 1, 10);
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
            store_a.replay_unpair(&id_a, &mut fx_a).unwrap();
            let new_pair = store_a.paired(&id_a, "new-mac", 2, 200);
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
        let r0 = store.paired(&id, "mac", 1, 10);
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
            store.lock().unwrap().apply_pairing(&pairing(&id, 2)),
            Err(PeerStateError::StaleRoute { .. })
        ));
        assert!(matches!(
            store.forget_peer(&id, 100, &mut NoopFence),
            Err(PeerStateError::StaleRoute { .. })
        ));
        assert!(matches!(
            store.set_ways(&id, WaySet::only(Way::Lan), Some(pending.policy_gen)),
            Err(PeerStateError::StaleRoute { .. })
        ));
        assert!(!store.note(&id, "tcp://192.168.0.9:38753", Way::Lan, 30));

        let _ = fs::remove_dir_all(&dir);
    }

    // ---- R3: forget_peer replay fence + captured peer_gen on pairing ----

    #[test]
    fn forget_peer_fences_joins_drops_completions_and_settles_after_unlock() {
        struct RecordingFence {
            store: PeerStateStore,
            voided: Option<(String, u64)>,
            extra_called: bool,
            settled: Vec<[u8; 32]>,
            lock_was_released: bool,
        }
        impl ForgetFence for RecordingFence {
            fn last_number(&mut self, _: &PeerStateLock<'_>, _: &str) -> Result<u64, NetError> {
                Ok(0)
            }
            fn void_joins(&mut self, identity: &str, peer_gen: u64) {
                self.voided = Some((identity.to_owned(), peer_gen));
            }
            fn drop_completions_locked(
                &mut self,
                held: &PeerStateLock<'_>,
                identity: &str,
            ) -> Result<(), NetError> {
                // The same hold guards the completion records.
                CompletionStore::in_dir(held.lock_path().parent().unwrap()).list()?;
                self.extra_called = identity.len() == 130;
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
        let r0 = store.paired(&id, "mac", 1, 10);

        let t_target = [0x11u8; 32];
        let t_other = [0x22u8; 32];
        let completions = CompletionStore::in_dir(&dir);
        completions.save(&done_of(t_target, &id)).unwrap();
        completions.save(&done_of(t_other, &other_id)).unwrap();

        let mut fence = RecordingFence {
            store: store.clone(),
            voided: None,
            extra_called: false,
            settled: Vec::new(),
            lock_was_released: false,
        };
        let res = store.forget_peer(&id, 100, &mut fence).unwrap();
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

    // ---- R4: effect-to-checkpoint and final-write crash windows ----

    const ALL_STEPS: [UnpairStep; 4] = [
        UnpairStep::Fenced,
        UnpairStep::ConnectionsClosed,
        UnpairStep::GrantRevoked,
        UnpairStep::DenialWritten,
    ];

    /// A checkpoint that cannot be saved keeps nothing after it from taking
    /// effect, and the later write says it all.
    #[test]
    fn an_unpair_goes_on_when_a_checkpoint_cannot_be_saved() {
        let dir = temp_dir("r4-checkpoint-fail");
        let fault = std::sync::Arc::new(std::sync::Mutex::new(WriteFault {
            fail_on_step: Some(UnpairStep::Fenced),
            ..WriteFault::default()
        }));
        let store = PeerStateStore::in_dir(&dir).with_write_fault(fault);
        let id = peer_hex(0xf1);
        store.paired(&id, "acct", 1, 10);
        store.begin_unpair(&id, Some(9), true, 20).unwrap();
        let mut effects = RecordingEffects::default();
        let done = store.replay_unpair(&id, &mut effects).unwrap();
        assert_eq!(effects.calls, ALL_STEPS);
        assert!(done.is_tombstone_only() && done.blocked);
        assert!(store.pending_unpairs().unwrap().is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    /// Nothing can be saved once the unpair is written down: everything it
    /// ends ends all the same, now and at the next start. A device the
    /// account links stays one, without its pairing.
    #[test]
    fn an_unpair_that_cannot_be_saved_further_still_takes_effect() {
        for account in [false, true] {
            let dir = temp_dir(&format!("r4-nothing-saved-{account}"));
            let fault = std::sync::Arc::new(std::sync::Mutex::new(WriteFault::default()));
            let store = PeerStateStore::in_dir(&dir).with_write_fault(fault.clone());
            let id = peer_hex(0xf3);
            store.paired(&id, "mac", 1, 10);
            let held = store.lock().unwrap();
            held.edit(&id, |r| {
                r.account = account;
                Ok(())
            })
            .unwrap();
            drop(held);
            store.begin_unpair(&id, Some(9), false, 20).unwrap();
            fault.lock().unwrap().fail_writes = Some(false);
            for _start in 0..2 {
                let mut effects = RecordingEffects::default();
                assert!(store.replay_unpair(&id, &mut effects).is_err());
                assert_eq!(effects.calls, ALL_STEPS[..3]);
                let r = store.get(&id).unwrap().unwrap();
                assert!(r.unpair_intent.is_some());
                assert_eq!((r.is_listed(), r.can_dial()), (account, account));
                assert!(!account || !r.paired);
            }
            // The account goes meanwhile: nothing links it any more.
            fault.lock().unwrap().fail_writes = None;
            let none = Sources {
                account_known: true,
                ..Sources::default()
            };
            let left = store.lock().unwrap().settle(&none).unwrap().remove(0);
            assert!(!left.is_listed() && !left.can_dial());
            let mut effects = RecordingEffects::default();
            assert!(store
                .replay_unpair(&id, &mut effects)
                .unwrap()
                .is_tombstone_only());
            let _ = fs::remove_dir_all(&dir);
        }
    }

    /// Blocked while a plain unpair that keeps the account's link is under
    /// way: every part runs again, for the account's side as well.
    #[test]
    fn a_block_starts_an_unpair_under_way_again() {
        let dir = temp_dir("unpair-then-block");
        let store = PeerStateStore::in_dir(&dir);
        let id = peer_hex(0xf4);
        store.paired(&id, "mac", 1, 10);
        let held = store.lock().unwrap();
        held.edit(&id, |r| {
            r.account = true;
            Ok(())
        })
        .unwrap();
        held.intend_unpair(&id, false, 20).unwrap();
        held.edit(&id, |r| {
            r.unpair_intent.as_mut().unwrap().step = UnpairStep::GrantRevoked;
            Ok(())
        })
        .unwrap();
        assert!(held.get(&id).unwrap().unwrap().is_listed());
        assert!(!held.intend_unpair(&id, true, 21).unwrap().is_listed());
        drop(held);
        let mut effects = RecordingEffects::default();
        store.replay_unpair(&id, &mut effects).unwrap();
        assert_eq!(effects.calls, ALL_STEPS);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A pairing was saved with its number, but not into the record, when
    /// the device is forgotten, and a stop follows before that save is
    /// dropped: its replay brings nothing back. A new pairing does.
    #[test]
    fn a_pairing_saved_before_the_device_was_forgotten_brings_nothing_back() {
        struct Stops;
        impl ForgetFence for Stops {
            fn last_number(&mut self, _: &PeerStateLock<'_>, _: &str) -> Result<u64, NetError> {
                Ok(5)
            }
            fn void_joins(&mut self, _: &str, _: u64) {}
        }
        for known in [false, true] {
            let dir = temp_dir(&format!("forget-number-{known}"));
            let store = PeerStateStore::in_dir(&dir);
            let id = peer_hex(0xf5);
            if known {
                store
                    .lock()
                    .unwrap()
                    .apply_pairing(&pairing(&id, 1))
                    .unwrap();
            }
            store.forget_peer(&id, 12, &mut Stops).unwrap();
            let held = store.lock().unwrap();
            assert!(!held.apply_pairing(&pairing(&id, 5)).unwrap());
            assert!(!held.get(&id).unwrap().unwrap().is_listed());
            assert!(held.apply_pairing(&pairing(&id, 6)).unwrap());
            assert!(held.get(&id).unwrap().unwrap().is_listed());
            drop(held);
            let _ = fs::remove_dir_all(&dir);
        }
    }

    /// A save that fails once the new content is in place says so, and the
    /// record is what the file says. A forgotten device's fence follows it.
    #[test]
    fn a_save_that_fails_late_is_told_apart_and_holds() {
        let dir = temp_dir("late-save");
        let fault = std::sync::Arc::new(std::sync::Mutex::new(WriteFault::default()));
        let store = PeerStateStore::in_dir(&dir).with_write_fault(fault.clone());
        let id = peer_hex(0xf6);
        store.paired(&id, "mac", 1, 10);
        let ways = |ways| store.set_ways(&id, ways, None);
        fault.lock().unwrap().fail_writes = Some(false);
        assert!(matches!(ways(WaySet::EMPTY), Err(PeerStateError::Store(_))));
        assert_eq!(store.get(&id).unwrap().unwrap().ways, WaySet::ALL);
        fault.lock().unwrap().fail_writes = Some(true);
        assert!(matches!(
            ways(WaySet::EMPTY),
            Err(PeerStateError::Unsettled(_))
        ));
        assert_eq!(store.get(&id).unwrap().unwrap().ways, WaySet::EMPTY);

        #[derive(Default)]
        struct Fenced(bool);
        impl ForgetFence for Fenced {
            fn last_number(&mut self, _: &PeerStateLock<'_>, _: &str) -> Result<u64, NetError> {
                Ok(0)
            }
            fn void_joins(&mut self, _: &str, _: u64) {
                self.0 = true;
            }
        }
        let mut fence = Fenced::default();
        assert!(store
            .forget_peer(&id, 12, &mut fence)
            .unwrap()
            .extra
            .is_err());
        assert!(fence.0);
        assert!(!store.get(&id).unwrap().unwrap().is_listed());
        let _ = fs::remove_dir_all(&dir);
    }

    /// One device, one spelling: a record under another would be a second
    /// one of the same device.
    #[test]
    fn an_identity_that_is_not_lower_case_is_refused() {
        let dir = temp_dir("identity-case");
        let store = PeerStateStore::in_dir(&dir);
        let id = peer_hex(0xf7);
        store.paired(&id, "mac", 1, 10);
        let text = fs::read_to_string(store.path()).unwrap();
        fs::write(store.path(), text.replace(&id, &id.to_uppercase())).unwrap();
        assert!(matches!(store.load(), Err(PeerStateError::Store(_))));
        let _ = fs::remove_dir_all(&dir);
    }

    /// An address the device has can always be removed; ones it never had
    /// only up to the limit, and what was removed before stays so.
    #[test]
    fn addresses_a_device_never_had_are_not_removed_without_end() {
        let dir = temp_dir("tombstone-limit");
        let store = PeerStateStore::in_dir(&dir);
        let id = peer_hex(0xf8);
        let r = store.paired(&id, "mac", 1, 10);
        store
            .add_route(add_req(&id, MAC, Way::Lan, "op-1", r.peer_gen, r.route_gen))
            .unwrap();
        let held = store.lock().unwrap();
        let remove = |n: usize| {
            let gone = (format!("tcp://10.0.{}.{}:9", n / 250, n % 250), Way::Lan);
            held.remove_routes(&id, &[gone], &[], false)
        };
        for n in 0..MAX_REMOVED_ROUTES {
            remove(n).unwrap();
        }
        let over = remove(MAX_REMOVED_ROUTES);
        assert!(matches!(over, Err(PeerStateError::TooManyRemoved)));
        remove(0).unwrap();
        let r = held.remove_routes(&id, &[(MAC.into(), Way::Lan)], &[], false);
        let r = r.unwrap();
        assert!(r.is_off(MAC) && r.is_off("tcp://10.0.0.0:9"));
        assert_eq!(r.routes.len(), MAX_REMOVED_ROUTES + 1);
        drop(held);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unpair_recovers_when_final_write_fails_without_rerunning_effects() {
        let dir = temp_dir("r4-finalize-fail");
        let fault = std::sync::Arc::new(std::sync::Mutex::new(WriteFault {
            fail_on_finalize: true,
            ..WriteFault::default()
        }));
        let store = PeerStateStore::in_dir(&dir).with_write_fault(fault);
        let id = peer_hex(0xf2);
        let r0 = store.paired(&id, "acct", 1, 10);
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
        let r0 = store.paired(&id, "mac", 1, 10);

        // 1. Change ONLY peer_gen (route_gen and policy_gen stay equal).
        let r_peer = store.paired(&id, "mac-2", 2, 11);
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

    // ---- R5: routes named again, offline last_error, account survive ----

    /// Routes a device names again keep their state: one in use stays, a
    /// removed one stays removed, a new one is only offered.
    #[test]
    fn routes_named_again_keep_their_state_and_an_offline_add_keeps_its_error() {
        let dir = temp_dir("r5-offers-offline");
        let store = PeerStateStore::in_dir(&dir);
        let id = peer_hex(0xf4);
        let r0 = store.paired(&id, "mac", 1, 10);
        let err = RouteError {
            code: "unreachable".into(),
            reason: "timed out".into(),
            at: 11,
            key_fp: None,
        };
        let mut offline = add_req(&id, MAC, Way::Lan, "op", r0.peer_gen, r0.route_gen);
        offline.last_error = Some(err.clone());
        store.add_route(offline).unwrap();
        store
            .remove_route(&id, TAILNET, Way::Tailscale, &[])
            .unwrap();
        let fresh = "tcp://203.0.113.9:1";
        let after = store
            .lock()
            .unwrap()
            .name_routes(
                &id,
                RouteSource::PairbackOffered,
                &[
                    route(MAC, Way::Lan, false),
                    route(TAILNET, Way::Tailscale, true),
                    route(fresh, Way::Public, false),
                ],
            )
            .unwrap();
        assert_eq!(after.routes[MAC].status, RouteStatus::Active);
        assert_eq!(after.routes[MAC].last_error, Some(err));
        assert_eq!(after.routes[TAILNET].status, RouteStatus::Removed);
        assert_eq!(after.routes[fresh].status, RouteStatus::Offered);
        assert_eq!(after.dialable_routes().len(), 1);

        let _ = fs::remove_dir_all(&dir);
    }

    /// A word of the device that a pairing ended is about the pairing it
    /// knew: one made since stays. Control `late-end-sticks`.
    #[test]
    fn a_late_word_does_not_end_a_new_pairing() {
        let dir = temp_dir("late-word");
        let store = PeerStateStore::in_dir(&dir);
        let id = peer_hex(0xf6);
        let first = store.paired(&id, "mac", 1, 10);
        let seen = (first.peer_gen, first.grant);
        let held = store.lock().unwrap();
        held.intend_unpair(&id, false, 11).unwrap();
        drop(held);
        store
            .replay_unpair(&id, &mut RecordingEffects::default())
            .unwrap();
        let again = store.paired(&id, "mac", 2, 12);
        assert_ne!((again.peer_gen, again.grant), seen);
        let held = store.lock().unwrap();
        assert!(!held.intend_ended_by_peer(&id, seen, 13).unwrap());
        assert!(held.get(&id).unwrap().unwrap().is_paired());
        // About this pairing it counts, and nobody is told of it.
        let now = (again.peer_gen, again.grant);
        assert!(held.intend_ended_by_peer(&id, now, 14).unwrap());
        assert!(!held.intend_ended_by_peer(&id, now, 15).unwrap());
        let record = held.get(&id).unwrap().unwrap();
        assert!(record.unpair_intent.is_some() && record.ended.is_none());
        drop(held);
        let _ = fs::remove_dir_all(&dir);
    }

    /// The word about an end names the pairings that ended, by the
    /// invitations both sides know them by. One made since is not among them,
    /// whichever direction it was made in. Control `end-names-no-pairing`.
    #[test]
    fn a_word_names_the_pairings_that_ended() {
        let dir = temp_dir("word-names");
        let store = PeerStateStore::in_dir(&dir);
        let id = peer_hex(0xf7);
        let name = |n: u8| format!("{n:02x}").repeat(16);
        let held = store.lock().unwrap();
        let get = || held.get(&id).unwrap().unwrap();
        let dials = |n: u8| {
            let invitation = Some(name(n));
            held.apply_pairing(&PairedPeer {
                invitation,
                ..pairing(&id, u64::from(n))
            })
            .unwrap()
        };
        let lets_in = |n: u8| {
            let mut sources = granted(&id, u64::from(n));
            sources.grants[0].invitation = Some(name(n));
            held.settle(&sources).unwrap();
        };
        // One with no invitation has no name: the word may be about it.
        held.settle(&{
            let mut sources = granted(&id, 90);
            sources.grants[0].invitation = None;
            sources
        })
        .unwrap();
        assert!(!get().paired_since(&[]));
        assert!(dials(1));
        lets_in(2);
        // In either order: the two may have paired both ways at once.
        for ended in [[name(1), name(2)], [name(2), name(1)]] {
            assert!(!get().paired_since(&ended));
        }
        assert!(get().paired_since(&[name(1)]));
        assert!(!get().paired_since(&[]), "no name says nothing of it");
        assert!(dials(3));
        assert!(get().paired_since(&[name(1), name(2)]));
        // Paired back with the same invitation: the same pairing.
        lets_in(3);
        assert_eq!(get().pairings, [name(1), name(2), name(3)]);
        // The names stay with the floors, and end nothing once it ended.
        held.intend_unpair(&id, false, 20).unwrap();
        drop(held);
        store
            .replay_unpair(&id, &mut RecordingEffects::default())
            .unwrap();
        let record = store.get(&id).unwrap().unwrap();
        assert_eq!(record.pairings.len(), 3);
        assert!(!record.paired_since(&[]));
        let held = store.lock().unwrap();
        for n in 4..=20 {
            held.apply_pairing(&PairedPeer {
                invitation: Some(name(n)),
                ..pairing(&id, u64::from(n))
            })
            .unwrap();
        }
        let kept = held.get(&id).unwrap().unwrap().pairings;
        assert_eq!((kept.len(), kept.last()), (PAIRINGS_KEPT, Some(&name(20))));

        // Added over SSH while it stands: both sides may say the receipt,
        // and this one does not look for it. Control
        // `receipt-counts-as-pairing`.
        let get = || held.get(&id).unwrap().unwrap();
        let note = |n: Option<u8>| {
            held.edit(&id, |record| {
                match n {
                    Some(n) => record.note_receipt(&name(n)),
                    None => record.nameless(),
                }
                Ok(())
            })
            .unwrap();
        };
        for n in [30, 31, 31, 32] {
            note(Some(n));
        }
        assert_eq!(get().names().len(), PAIRINGS_KEPT);
        assert_eq!(get().names()[..2], [name(31), name(32)]);
        assert_eq!(get().names().last(), Some(&name(20)));
        assert!(!get().paired_since(&[name(20)]));
        assert!(get().paired_since(&[name(19)]));
        // An app that names none: whatever the device says is about it.
        note(None);
        assert_eq!(get().names(), Vec::<String>::new());
        assert!(!get().paired_since(&[name(1)]));
        note(Some(33));
        assert_eq!(get().names(), [name(33)]);
        assert!(!get().paired_since(&[name(1)]));
        drop(held);
        let _ = fs::remove_dir_all(&dir);
    }

    /// The addresses a device says it has replace those it said before, and
    /// nothing else: not what the owner typed, removed or disabled. Controls
    /// `device-route-stays` and `device-undoes-removal`.
    #[test]
    fn what_a_device_says_replaces_only_what_it_said_before() {
        let dir = temp_dir("device-said");
        let store = PeerStateStore::in_dir(&dir);
        let id = peer_hex(0xf5);
        let r0 = store.paired(&id, "mac", 1, 10);
        store
            .add_route(add_req(&id, MAC, Way::Lan, "op", r0.peer_gen, r0.route_gen))
            .unwrap();
        let say = |list: &[(&str, Way)]| {
            let list: Vec<(String, Way)> = list.iter().map(|(d, w)| ((*d).into(), *w)).collect();
            store.lock().unwrap().set_device_routes(&id, &list).unwrap()
        };
        let (public, tunnel) = ("tcp://203.0.113.9:1", "wss://a.example/");
        let (after, changed) = say(&[
            (MAC, Way::Lan),
            (TAILNET, Way::Tailscale),
            (public, Way::Public),
        ]);
        assert!(changed);
        assert_eq!(after.routes[MAC].source, RouteSource::Owner);
        for said in [TAILNET, public] {
            assert_eq!(after.routes[said].source, RouteSource::Device);
            assert_eq!(after.routes[said].status, RouteStatus::Active);
        }
        let held = store.lock().unwrap();
        held.note_reached(&id, TAILNET, Way::Tailscale, 11).unwrap();
        drop(held);
        // The same again is no change, whatever the order.
        let (same, changed) = say(&[
            (public, Way::Public),
            (TAILNET, Way::Tailscale),
            (MAC, Way::Lan),
        ]);
        assert!(!changed);
        assert_eq!(same.route_gen, after.route_gen);

        // The owner removes one, types another themselves, and the device
        // moves: it names neither the owner's nor the one before.
        store.remove_route(&id, public, Way::Public, &[]).unwrap();
        let now = store.get(&id).unwrap().unwrap();
        let (after, _) = say(&[(public, Way::Public), (tunnel, Way::Tunnel)]);
        assert!(now.routes.contains_key(TAILNET));
        assert!(!after.routes.contains_key(TAILNET), "it left that address");
        assert_eq!(after.last_route, None);
        assert_eq!(after.routes[public].status, RouteStatus::Removed);
        assert_eq!(after.routes[MAC].status, RouteStatus::Active);

        // An address the owner types too is the owner's, and stays.
        store
            .add_route(add_req(
                &id,
                tunnel,
                Way::Tunnel,
                "op-2",
                after.peer_gen,
                after.route_gen,
            ))
            .unwrap();
        let (last, _) = say(&[]);
        assert_eq!(last.routes[tunnel].source, RouteSource::Owner);
        assert_eq!(last.routes[tunnel].status, RouteStatus::Active);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn nonblocking_unpair_keeps_active_state_when_account_source_survives() {
        let dir = temp_dir("r5-account-survives");
        let store = PeerStateStore::in_dir(&dir);
        let id = peer_hex(0xf6);
        let r0 = store.paired(&id, "acct", 1, 10);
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
            .lock()
            .unwrap()
            .edit(&id, |r| {
                r.account = true;
                Ok(())
            })
            .unwrap();
        let pending = store.begin_unpair(&id, Some(4), false, 20).unwrap();

        let mut fx = RecordingEffects::default();
        let done = store.replay_unpair(&id, &mut fx).unwrap();
        assert!(!done.paired && done.grant.is_none() && done.account);
        assert!(done.unpair_intent.is_none());
        assert!(done.peer_gen > pending.peer_gen);
        assert_eq!(done.dialable_routes().len(), 1);

        let _ = fs::remove_dir_all(&dir);
    }

    fn done_of(ticket: [u8; 32], host: &str) -> crate::store::CompletionRecord {
        crate::store::CompletionRecord {
            ticket_hash: hex(&ticket),
            outcome: crate::store::COMPLETION_PAIRED.into(),
            peer: pairing(host, 1),
            expires_at: 1_000,
            relay: None,
        }
    }

    /// An unpair's effects drop the device's completion records under the
    /// same hold, and only in the folder the hold guards.
    #[test]
    fn an_unpair_drops_completions_under_its_own_hold_and_no_other_folders() {
        struct Drop {
            dirs: Vec<PathBuf>,
            results: Vec<Result<Vec<[u8; 32]>, String>>,
        }
        impl UnpairEffects for Drop {
            fn void_joins_and_completions(
                &mut self,
                held: &PeerStateLock<'_>,
                identity: &str,
                _peer_gen: u64,
            ) -> Result<(), String> {
                for dir in &self.dirs {
                    self.results.push(
                        CompletionStore::in_dir(dir)
                            .remove_naming(held, identity)
                            .map_err(|e| e.to_string()),
                    );
                }
                Ok(())
            }
            fn close_connections(
                &mut self,
                _: &PeerStateLock<'_>,
                _: &str,
                _: Option<u64>,
                _: bool,
            ) -> Result<(), String> {
                Ok(())
            }
            fn revoke_grant(
                &mut self,
                _: &PeerStateLock<'_>,
                _: &str,
                _: Option<u64>,
            ) -> Result<(), String> {
                Ok(())
            }
            fn write_denial(&mut self, _: &PeerStateLock<'_>, _: &str) -> Result<(), String> {
                Ok(())
            }
        }

        let (dir, elsewhere) = (temp_dir("unpair-hold"), temp_dir("unpair-elsewhere"));
        let store = PeerStateStore::in_dir(&dir);
        let (id, other) = (peer_hex(0xf7), peer_hex(0xf8));
        store.paired(&id, "mac", 1, 10);
        let (mine, others) = ([0x33u8; 32], [0x44u8; 32]);
        let here = CompletionStore::in_dir(&dir);
        here.save(&done_of(mine, &id)).unwrap();
        here.save(&done_of(others, &other)).unwrap();
        let there = CompletionStore::in_dir(&elsewhere);
        there.save(&done_of(mine, &id)).unwrap();
        store.begin_unpair(&id, None, false, 20).unwrap();

        // On a thread, so that taking the lock again fails instead of
        // hanging.
        let (tx, rx) = std::sync::mpsc::channel();
        let (run, run_id, dirs) = (
            store.clone(),
            id.clone(),
            vec![dir.clone(), elsewhere.clone()],
        );
        std::thread::spawn(move || {
            let mut fx = Drop {
                dirs,
                results: Vec::new(),
            };
            let out = run.replay_unpair(&run_id, &mut fx);
            let _ = tx.send((out, fx.results));
        });
        let (out, results) = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("the unpair took its own lock again");
        assert!(out.unwrap().is_tombstone_only());
        assert_eq!(results[0], Ok(vec![mine]));
        assert!(results[1].as_ref().unwrap_err().contains("does not guard"));
        assert!(here.load(&mine).unwrap().is_none());
        assert!(here.load(&others).unwrap().is_some());
        assert!(there.load(&mine).unwrap().is_some());

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&elsewhere);
    }

    // ---- No half links ----

    /// The process stopped after the grant was saved and before the record
    /// was: the next start writes the record.
    #[test]
    fn settle_gives_a_grant_without_a_record_one() {
        let dir = temp_dir("settle-grant");
        let store = PeerStateStore::in_dir(&dir);
        let id = peer_hex(1);
        let peers = store.lock().unwrap().settle(&granted(&id, 7)).unwrap();
        assert_eq!(peers.len(), 1);
        assert!(peers[0].is_listed() && !peers[0].can_dial());
        assert_eq!(peers[0].grant, Some(7));
        assert_eq!(peers[0].name.as_deref(), Some("phone"));
        assert_eq!(peers[0].enforced_ways(), Some(WaySet::ALL));
        assert_eq!(store.load().unwrap(), peers, "it is on disk");
        let _ = fs::remove_dir_all(&dir);
    }

    /// A record whose grant is gone, and which nothing else links, is not
    /// a device any more. Its floors and removed routes stay.
    #[test]
    fn settle_ends_a_record_nothing_links_any_more() {
        let dir = temp_dir("settle-orphan");
        let store = PeerStateStore::in_dir(&dir);
        let id = peer_hex(2);
        let held = store.lock().unwrap();
        held.settle(&granted(&id, 7)).unwrap();
        held.remove_routes(&id, &[(MAC.into(), Way::Lan)], &["op".into()], false)
            .unwrap();
        let before = held.get(&id).unwrap().unwrap();
        let after = held.settle(&nothing()).unwrap().remove(0);
        assert!(!after.is_listed() && after.is_tombstone_only());
        assert!(after.peer_gen > before.peer_gen);
        assert!(after.is_off(MAC));
        assert_eq!(after.enforced_ways(), None);
        // Once: another run changes nothing.
        assert_eq!(held.settle(&nothing()).unwrap(), vec![after]);
        drop(held);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A device we paired with stays when the grant it held goes, and the
    /// account's link goes only once the account's list says so.
    #[test]
    fn settle_ends_only_the_source_that_went() {
        let dir = temp_dir("settle-sources");
        let store = PeerStateStore::in_dir(&dir);
        let (id, linked) = (peer_hex(3), peer_hex(4));
        store.paired(&id, "mac", 1, 10);
        let held = store.lock().unwrap();
        let mut sources = granted(&id, 7);
        sources.account = vec![(linked.clone(), "desk".into())];
        held.settle(&sources).unwrap();
        sources.grants.clear();
        sources.account.clear();
        sources.account_known = false;
        held.settle(&sources).unwrap();
        let mac = held.get(&id).unwrap().unwrap();
        assert!(mac.is_listed() && mac.paired && mac.grant.is_none());
        assert!(held.get(&linked).unwrap().unwrap().is_listed());
        sources.account_known = true;
        held.settle(&sources).unwrap();
        assert!(!held.get(&linked).unwrap().unwrap().is_listed());
        assert!(held.get(&id).unwrap().unwrap().is_listed());
        drop(held);
        let _ = fs::remove_dir_all(&dir);
    }

    /// An unpair written down holds: the grant it ends does not come back
    /// into the record, whatever the host still says.
    #[test]
    fn settle_leaves_an_unpair_under_way_alone() {
        let dir = temp_dir("settle-unpair");
        let store = PeerStateStore::in_dir(&dir);
        let id = peer_hex(5);
        let held = store.lock().unwrap();
        held.settle(&granted(&id, 7)).unwrap();
        held.intend_unpair(&id, false, 20).unwrap();
        for grant in [7, 8] {
            let r = held.settle(&granted(&id, grant)).unwrap().remove(0);
            assert_eq!(r.grant, Some(7));
            assert!(!r.is_listed());
        }
        drop(held);
        let _ = fs::remove_dir_all(&dir);
    }

    // ---- Ways ----

    /// A device starts with every way, and nothing that links it takes one
    /// away: not a grant, not the account coming or going. Only the owner
    /// does, and pairing again starts from every way.
    #[test]
    fn only_the_owner_takes_a_way_away() {
        let dir = temp_dir("ways-owner");
        let store = PeerStateStore::in_dir(&dir);
        let id = peer_hex(6);
        let settle = |sources: &Sources| {
            let held = store.lock().unwrap();
            held.settle(sources).unwrap();
            held.get(&id).unwrap().unwrap()
        };
        let mut sources = granted(&id, 7);
        assert_eq!(settle(&sources).ways, WaySet::ALL);
        store.paired(&id, "mac", 1, 10);
        let lan = WaySet::only(Way::Lan);
        let set = store.set_ways(&id, lan, None).unwrap();
        // The account comes and goes, and the device pairs back: the
        // owner's list stands.
        sources.account = vec![(id.clone(), "mac".into())];
        assert_eq!(settle(&sources).ways, lan);
        sources.account.clear();
        assert_eq!(settle(&sources).ways, lan);
        sources.grants[0].grant = 8;
        sources.grants[0].invitation = None;
        assert_eq!(settle(&sources).ways, lan, "a pairing back");
        let held = store.lock().unwrap();
        held.apply_pairing(&PairedPeer {
            source: RouteSource::PairbackOffered,
            ..pairing(&id, 2)
        })
        .unwrap();
        assert_eq!(held.get(&id).unwrap().unwrap().ways, lan, "a pairing back");
        drop(held);
        // The device pairs here again with an invitation.
        sources.grants[0].grant = 9;
        sources.grants[0].invitation = Some("0b".repeat(16));
        let now = settle(&sources);
        assert_eq!(now.ways, WaySet::ALL);
        assert!(now.policy_gen > set.policy_gen);
        // And this computer with one of the device's.
        store.set_ways(&id, WaySet::EMPTY, None).unwrap();
        assert_eq!(store.paired(&id, "mac", 3, 20).ways, WaySet::ALL);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A route to a device that was only let in makes it one this computer
    /// dials. A tombstone and a blocked device take none.
    #[test]
    fn a_route_can_be_added_to_a_device_that_was_only_let_in() {
        let dir = temp_dir("let-in");
        let store = PeerStateStore::in_dir(&dir);
        let id = peer_hex(17);
        let mut sources = granted(&id, 7);
        let settle = |sources: &Sources| {
            let held = store.lock().unwrap();
            held.settle(sources).unwrap();
            held.get(&id).unwrap().unwrap()
        };
        let r = settle(&sources);
        assert!(!r.can_dial());
        let add = |op: &str, r: &PeerStateRecord| {
            store.add_route(add_req(&id, MAC, Way::Lan, op, r.peer_gen, r.route_gen))
        };
        add("op-1", &r).unwrap();
        let r = settle(&sources);
        assert!(r.can_dial() && r.paired && r.grant == Some(7));
        assert_eq!(r.dialable_routes().len(), 1);
        sources.denied.insert(id.clone());
        let r = settle(&sources);
        assert!(matches!(add("op-2", &r), Err(PeerStateError::NoPeer)));
        let _ = fs::remove_dir_all(&dir);
    }

    // ---- Failures ----

    fn failed(code: &str, at: u64) -> RouteError {
        RouteError {
            code: code.into(),
            reason: code.into(),
            at,
            key_fp: None,
        }
    }

    /// A paired device with a LAN and a tailnet route in use.
    fn two_routes(store: &PeerStateStore, id: &str) {
        let held = store.lock().unwrap();
        held.apply_pairing(&PairedPeer {
            routes: vec![
                route(MAC, Way::Lan, true),
                route(TAILNET, Way::Tailscale, true),
            ],
            ..pairing(id, 1)
        })
        .unwrap();
    }

    impl PeerStateStore {
        fn tried(&self, id: &str, at: &str, outcome: Result<u64, RouteError>) -> PeerStateRecord {
            let held = self.lock().unwrap();
            held.note_try(id, at, outcome.map(Some), 90).unwrap();
            held.get(id).unwrap().unwrap()
        }
    }

    /// That another device answers at an address stays known, also after a
    /// restart, until this one proves its key there or pairs again: no
    /// timeout and no other route clears it.
    #[test]
    fn a_mismatch_stays_until_the_device_proves_its_key() {
        let dir = temp_dir("mismatch");
        let store = PeerStateStore::in_dir(&dir);
        let id = peer_hex(18);
        two_routes(&store, &id);
        let r = store.tried(&id, MAC, Err(failed(PIN_MISMATCH, 50)));
        assert!(r.is_mismatched(MAC) && !r.is_mismatched(TAILNET));
        for later in ["timeout", "unreachable", "auth_denied", PIN_MISMATCH] {
            let r = store.tried(&id, MAC, Err(failed(later, 60)));
            let kept = r.routes[MAC].last_error.clone().unwrap();
            assert_eq!((kept.code.as_str(), kept.at), (PIN_MISMATCH, 50), "{later}");
        }
        assert!(store.note(&id, TAILNET, Way::Tailscale, 70));
        let again = PeerStateStore::in_dir(&dir).get(&id).unwrap().unwrap();
        assert!(again.is_mismatched(MAC), "another route clears nothing");
        // The device itself refused the way there: it has its key.
        let r = store.tried(&id, MAC, Err(failed("route_not_allowed", 80)));
        assert!(!r.is_mismatched(MAC));
        store.tried(&id, MAC, Err(failed(PIN_MISMATCH, 81)));
        assert!(!store.tried(&id, MAC, Ok(4)).is_mismatched(MAC));
        store.tried(&id, MAC, Err(failed(PIN_MISMATCH, 82)));
        assert!(!store.paired(&id, "mac", 2, 90).is_mismatched(MAC));
        let _ = fs::remove_dir_all(&dir);
    }

    /// What the device or its owner has to settle is not hidden by a
    /// timeout after it, and a soft failure gives way to a settled one.
    #[test]
    fn a_failure_that_may_pass_never_hides_one_that_does_not() {
        let dir = temp_dir("settled");
        let store = PeerStateStore::in_dir(&dir);
        let id = peer_hex(19);
        two_routes(&store, &id);
        let code = |r: PeerStateRecord| r.routes[MAC].last_error.clone().unwrap().code;
        for (next, kept) in [
            ("timeout", "timeout"),
            ("unreachable", "unreachable"),
            ("route_not_allowed", "route_not_allowed"),
            ("timeout", "route_not_allowed"),
            ("host_key_changed", "host_key_changed"),
            ("timeout", "host_key_changed"),
        ] {
            assert_eq!(code(store.tried(&id, MAC, Err(failed(next, 50)))), kept);
        }
        assert_eq!(store.tried(&id, MAC, Ok(3)).routes[MAC].last_error, None);
        let _ = fs::remove_dir_all(&dir);
    }

    /// The device's refusal stands through a restart until it takes this
    /// computer again or the two pair again, and one about an earlier
    /// pairing never counts against the new one.
    #[test]
    fn a_refusal_stands_until_the_device_takes_us_and_is_about_one_pairing() {
        let dir = temp_dir("refused");
        let store = PeerStateStore::in_dir(&dir);
        let id = peer_hex(20);
        two_routes(&store, &id);
        let gen = store.current_peer_gen(&id).unwrap();
        let refuse = |gen: u64, at: u64| {
            let held = store.lock().unwrap();
            held.note_refused(&id, gen, failed("not_authorized", at))
                .unwrap()
        };
        let kept = || {
            let again = PeerStateStore::in_dir(&dir).get(&id).unwrap().unwrap();
            again.refused.map(|r| r.at)
        };
        assert!(refuse(gen, 50));
        assert!(refuse(gen, 60));
        assert_eq!(kept(), Some(50), "since the first");
        store.tried(&id, MAC, Err(failed("timeout", 61)));
        assert_eq!(kept(), Some(50));
        assert!(store.note(&id, MAC, Way::Lan, 62));
        assert_eq!(kept(), None);
        assert!(refuse(gen, 63));
        store.lock().unwrap().note_accepted(&id, None, 64).unwrap();
        assert_eq!(kept(), None, "over a relay");
        assert!(refuse(gen, 65));
        store.paired(&id, "mac", 2, 70);
        assert_eq!(kept(), None);
        assert!(!refuse(gen, 71), "about the pairing before");
        assert_eq!(kept(), None);
        let _ = fs::remove_dir_all(&dir);
    }

    /// Trusting a host's key once frees every device that waited for it,
    /// and only for it.
    #[test]
    fn trusting_a_host_frees_every_device_that_waited_for_it() {
        let dir = temp_dir("trusted");
        let store = PeerStateStore::in_dir(&dir);
        let ids = [peer_hex(21), peer_hex(22), peer_hex(23)];
        for (id, (route_id, code)) in ids.iter().zip([
            ("aa", "host_key_unknown"),
            ("bb", "host_key_changed"),
            ("aa", "auth_denied"),
        ]) {
            let r = store.paired(id, "mac", 1, 10);
            let at = format!("ssh://mousse-{route_id}");
            let mut req = add_req(id, &at, Way::Ssh, "op", r.peer_gen, r.route_gen);
            req.ssh = Some(SshRouteBinding {
                route_id: route_id.into(),
                selector: "me@host".into(),
                shell: "posix".into(),
            });
            req.last_error = Some(failed(code, 50));
            store.add_route(req).unwrap();
        }
        let trust = |ok: &str| {
            let held = store.lock().unwrap();
            held.note_trusted(|route| route == ok).unwrap()
        };
        assert_eq!(trust("aa"), [ids[0].clone()]);
        assert!(trust("aa").is_empty());
        assert_eq!(trust("bb"), [ids[1].clone()]);
        let left = store.get(&ids[2]).unwrap().unwrap();
        assert!(left.routes["ssh://mousse-aa"].last_error.is_some());
        let _ = fs::remove_dir_all(&dir);
    }

    /// Every way off keeps the pairing and dials nothing; a way on again
    /// needs no new pairing.
    #[test]
    fn every_way_off_keeps_the_pairing() {
        let dir = temp_dir("ways-off");
        let store = PeerStateStore::in_dir(&dir);
        let id = peer_hex(7);
        store
            .lock()
            .unwrap()
            .apply_pairing(&PairedPeer {
                routes: vec![route(MAC, Way::Lan, true)],
                ..pairing(&id, 1)
            })
            .unwrap();
        store.set_ways(&id, WaySet::EMPTY, None).unwrap();
        let r = store.get(&id).unwrap().unwrap();
        assert!(r.is_listed() && r.paired);
        assert_eq!(r.enforced_ways(), Some(WaySet::EMPTY));
        assert!(r.dialable_routes().is_empty());
        store.set_ways(&id, WaySet::only(Way::Lan), None).unwrap();
        let r = store.get(&id).unwrap().unwrap();
        assert_eq!(r.dialable_routes().len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    // ---- One device, a new key ----

    /// The old record is on its way out in the same write that keeps the
    /// new one, and only while the new one is linked.
    #[test]
    fn a_replacement_retires_the_old_record_and_never_both() {
        let dir = temp_dir("replace");
        let store = PeerStateStore::in_dir(&dir);
        let (old, new) = (peer_hex(8), peer_hex(9));
        store.paired(&old, "mac", 1, 10);
        let refused = store.lock().unwrap().replace(&old, &new, 20);
        assert!(matches!(refused, Err(PeerStateError::NoPeer)));
        assert!(store.get(&old).unwrap().unwrap().is_listed());
        assert!(store.lock().unwrap().replace(&old, &old, 20).is_err());
        store.paired(&new, "mac", 1, 11);
        store.lock().unwrap().replace(&old, &new, 20).unwrap();
        let (o, n) = (
            store.get(&old).unwrap().unwrap(),
            store.get(&new).unwrap().unwrap(),
        );
        assert!(!o.is_listed() && !o.can_dial() && n.is_listed());
        assert_eq!(store.pending_unpairs().unwrap().len(), 1);
        store
            .replay_unpair(&old, &mut RecordingEffects::default())
            .unwrap();
        assert!(store.get(&old).unwrap().unwrap().is_tombstone_only());
        let _ = fs::remove_dir_all(&dir);
    }

    // ---- The file ----

    /// The file as this version writes it. A later version must read this
    /// text: change it only with a new version number and a reader for the
    /// old one.
    #[test]
    fn the_file_format_is_pinned() {
        let id = "04".to_owned() + &hex(&peer_point()[1..]);
        let text = include_str!("../tests/data/peers-v2.json").replace("IDENTITY", &id);
        let dir = temp_dir("format");
        let store = PeerStateStore::in_dir(&dir);
        fs::write(store.path(), &text).unwrap();
        let peers = store.load().unwrap();
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].dialable_routes().len(), 1);
        store.lock().unwrap().write(&peers).unwrap();
        assert_eq!(
            fs::read_to_string(store.path()).unwrap().trim(),
            text.trim()
        );
        // The list from before devices had one record each is dropped.
        fs::write(store.path(), r#"{"version":1,"peers":[{"name":"x"}]}"#).unwrap();
        assert!(store.load().unwrap().is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    fn peer_point() -> [u8; 65] {
        *mousse_net_core::identity::SoftwareKey::generate(&mut crate::rng::os_rng())
            .public_key()
            .as_bytes()
    }
}
