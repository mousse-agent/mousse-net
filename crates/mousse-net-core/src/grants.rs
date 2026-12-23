//! An endpoint's grant table: who may use this endpoint, and which live
//! channels each grant authorized.
//!
//! An **endpoint** is one Mousse profile's helper on one device, with its
//! own identity key, grant and denial table, invitations and pins. A computer
//! with two profiles is two endpoints with two tables; nothing here reaches
//! across them.
//!
//! - A grant is the only source of a device's role on this endpoint.
//! - Every live channel (an authorized connection) is bound to the grant that
//!   authorized it, with the way it came in on. Removing or expiring a grant
//!   closes those channels at once.
//! - A grant lets its device in on its [`Grant::ways`] only: a channel on any
//!   other way is never bound to it ([`GrantError::RouteNotAllowed`]), and an
//!   edit that takes a way away closes the channels on that way
//!   ([`GrantTable::set_ways`]).
//! - A local denial covers the whole endpoint and always wins: it removes the
//!   identity's grant, closes its channels, and blocks new grants until it is
//!   lifted locally. Nothing else clears it.
//!
//! The table is plain state. The caller persists [`GrantTable::grants`],
//! [`GrantTable::denials`] and [`GrantTable::next_grant_id`], and restores
//! them with [`GrantTable::restore`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use rand_core::CryptoRng;
use sha2::{Digest, Sha256};

use crate::account::{AccountId, AccountKind, EndpointId, Me, VerifiedList};
use crate::identity::IdentityPublicKey;
use crate::pairing::InvitationId;
use crate::route_select::{Way, WaySet};
use crate::time::UnixTime;
use crate::{ConnectionId, ErrorCode};

/// Local identifier of a grant. Unique within one table, never reused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GrantId(pub u64);

/// A device's role on this endpoint. The app gives roles their meaning; core
/// only stores and reports them.
///
/// A role is 1 to 32 bytes of lowercase ASCII letters, digits and `-`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Role(String);

impl Role {
    /// The owner's own devices.
    pub const OWNER: &'static str = "owner";
    /// A client-only device such as a browser.
    pub const CLIENT: &'static str = "client";

    /// Validate a role name.
    pub fn new(name: &str) -> Result<Self, GrantError> {
        let ok = !name.is_empty()
            && name.len() <= 32
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if ok {
            Ok(Self(name.to_owned()))
        } else {
            Err(GrantError::InvalidRole)
        }
    }

    /// The owner role.
    pub fn owner() -> Self {
        Self(Self::OWNER.to_owned())
    }

    /// The role name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The profile that authorized a grant: its random 128-bit profile id,
/// drawn once when the profile is created. Never a display name. "Remove on
/// all my hosts" (Phase 4) affects only grants whose authorizing owner
/// matches.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OwnerRef(pub [u8; OwnerRef::LEN]);

impl OwnerRef {
    /// Length of a profile id, in bytes.
    pub const LEN: usize = 16;

    /// A fresh random profile id.
    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> Self {
        let mut id = [0u8; Self::LEN];
        rng.fill_bytes(&mut id);
        Self(id)
    }

    /// Wrap a stored profile id.
    pub fn from_bytes(id: [u8; Self::LEN]) -> Self {
        Self(id)
    }

    /// The profile id.
    pub fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }
}

impl fmt::Debug for OwnerRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OwnerRef(")?;
        for b in &self.0 {
            write!(f, "{b:02x}")?;
        }
        write!(f, ")")
    }
}

/// Where a grant came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantSource {
    /// Approved on this endpoint (pairing or a local action).
    Local,
    /// A device on this computer's Mousse Plus account, from a verified
    /// device list (`docs/account-trust-design.md` §5.2). Only
    /// [`GrantTable::sync_account`] makes, changes or removes these; they
    /// are never stored with local grants, and expire with the list.
    Account {
        /// The account.
        account: AccountId,
        /// The remote endpoint on it.
        endpoint: EndpointId,
        /// The agreement key its statement names: a new one is a new
        /// grant, and the old one's sessions close
        /// ([`GrantTable::sync_account`]).
        agreement: crate::identity::PublicKey,
        /// The local endpoint for an automatic computer link. Never a stored Allow.
        automatic: Option<EndpointId>,
    },
}

/// The authorizing owner of every grant from `account`: the first 16 bytes
/// of `SHA-256("mousse-account-owner-v1" ‖ account id)`. It is no profile's
/// id, so a removal signed under an account grant never matches a paired
/// grant's owner (design D.4 check 5).
pub fn account_owner(account: &AccountId) -> OwnerRef {
    let mut h = Sha256::new();
    h.update(b"mousse-account-owner-v1");
    h.update(account.0);
    let digest = h.finalize();
    let mut id = [0u8; OwnerRef::LEN];
    id.copy_from_slice(&digest[..OwnerRef::LEN]);
    OwnerRef(id)
}

/// The name an account grant gets when the platform text is not a valid
/// device name.
const ACCOUNT_GRANT_NAME: &str = "Mousse app";

/// The display name of a client app whose list entry names `platform`: the
/// platform text when it is a valid device name, else "Mousse app". Account
/// grants and approval cards both use it.
pub fn account_name(platform: &str) -> String {
    if validate_name(platform).is_ok() {
        platform.to_owned()
    } else {
        ACCOUNT_GRANT_NAME.to_owned()
    }
}

/// A shared roster id (Phase 6). Present now so stored grants keep a stable
/// shape; always `None` in `adopted_into` until then.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RosterId(pub [u8; 32]);

/// One grant: `{identity, name, role, source, authorizing owner/profile,
/// adopted_into, granted_at}` plus an optional expiry and the invitation
/// that enrolled it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    /// Local id.
    pub id: GrantId,
    /// The device's identity key.
    pub identity: IdentityPublicKey,
    /// Display name (1 to 128 bytes), as the device or owner gave it.
    pub name: String,
    /// The role on this endpoint.
    pub role: Role,
    /// The ways the device may come in on now. A connection on any other
    /// way is refused with `ROUTE_NOT_ALLOWED`. A device has one list of
    /// ways, whatever grants it holds ([`GrantTable::set_peer_ways`]);
    /// without one, this is [`Grant::enrolled_ways`]. Empty when the owner
    /// turned every way off. Not stored with the grant.
    pub ways: WaySet,
    /// The ways the grant was made with (the pairing's way, the Plus
    /// default...): never empty and never edited. Stored with the grant,
    /// so the device's list can be made from it when a crash came between
    /// the two.
    pub enrolled_ways: WaySet,
    /// Local, never sent: 1 for a new grant (and for one stored before
    /// revisions were kept), one higher after each role edit
    /// ([`GrantTable::set_role`]). An edit names the revision it read, so
    /// a stale edit is refused.
    pub revision: u64,
    /// Where the grant came from.
    pub source: GrantSource,
    /// The profile that authorized it.
    pub authorizing_owner: OwnerRef,
    /// The roster this grant was adopted into. Always `None` before Phase 6.
    pub adopted_into: Option<RosterId>,
    /// When it was granted (this endpoint's clock).
    pub granted_at: UnixTime,
    /// When it stops being valid, if ever (this endpoint's clock). At this second the
    /// grant is already expired.
    pub expires_at: Option<UnixTime>,
    /// The enrollment receipt: the invitation whose pairing created this
    /// grant, if pairing created it (wire.md 7). The host answers a join
    /// proof for that invitation on a connection live under this grant
    /// with `PAIRED` again, so a joiner whose `PAIRED` was lost learns that
    /// this invitation's role took effect. Stored with the grant.
    pub enrolled_by: Option<InvitationId>,
    /// `enrolled_by` names a Pair with IP invitation (kind 3, wire.md 10.9),
    /// not a ticket. Only such a receipt answers a direct recovery, and only
    /// such a grant is ever provisional. Stored with the grant.
    pub direct: bool,
}

impl Grant {
    /// Whether it has not run out at `now`.
    pub fn is_live(&self, now: UnixTime) -> bool {
        self.expires_at.is_none_or(|t| now < t)
    }
}

/// Fields for a new grant; the table assigns the id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewGrant {
    /// The device's identity key.
    pub identity: IdentityPublicKey,
    /// Display name (1 to 128 bytes).
    pub name: String,
    /// The role on this endpoint.
    pub role: Role,
    /// The ways the device may come in on; not empty.
    pub ways: WaySet,
    /// The profile that authorized it.
    pub authorizing_owner: OwnerRef,
    /// Optional expiry.
    pub expires_at: Option<UnixTime>,
    /// The invitation whose pairing creates this grant; `None` for a grant
    /// made any other way.
    pub enrolled_by: Option<InvitationId>,
}

/// The owner's choice for a client app on this computer's Plus account
/// (`docs/account-trust-design.md` §15): allowed here, with this role. The
/// caller stores these with the grants ([`GrantTable::account_choices`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountChoice {
    /// The client app's identity key.
    pub identity: IdentityPublicKey,
    /// The account it was allowed on; a list of another account ignores it.
    pub account: AccountId,
    /// The membership it was allowed for: the phone's endpoint on the
    /// account, new on every link. A phone that left and joined again is
    /// asked again, even between two lists.
    pub endpoint: EndpointId,
    /// The role it gets here.
    pub role: Role,
    /// When it was allowed.
    pub chosen_at: UnixTime,
    /// The other computer of the account whose approval allowed it here
    /// (§16), or `None` when the owner allowed it on this computer.
    pub via: Option<EndpointId>,
    /// The Allow it came from, when that Allow was shared with other
    /// computers (§16): the helper posts the approval it kept for that
    /// Allow only while the choice carries the same intent, so a later,
    /// different Allow of the same phone never sends an older one.
    pub intent: Option<[u8; 16]>,
    /// The grant id this choice's account grant carries, kept with the
    /// choice so a helper restart or a list refresh grants it under the
    /// same id (the app's `row.grant === connection.grant` check holds
    /// until the phone is revoked or allowed anew). `None` until its first
    /// grant, and for a choice stored before ids were kept.
    pub grant: Option<GrantId>,
}

/// A computer of the account that was let in here with no Allow (§17),
/// kept with the grants ([`GrantTable::account_let_in`]). On a list past
/// its time only devices let in before keep their access, with the role
/// they had, so an outage neither cuts one off nor raises what it may do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LetIn {
    /// Its identity key.
    pub identity: IdentityPublicKey,
    /// The account.
    pub account: AccountId,
    /// Its endpoint on the account: linked again, it is a new device.
    pub endpoint: EndpointId,
    /// This computer's own endpoint then: likewise.
    pub local: EndpointId,
    /// The role it has here, the owner's edit included.
    pub role: Role,
}

impl LetIn {
    /// Whether this is what let the device of `source` in.
    fn matches(&self, source: &GrantSource) -> bool {
        matches!(source, GrantSource::Account { account, endpoint, automatic: Some(local), .. }
            if *account == self.account && *endpoint == self.endpoint && *local == self.local)
    }
}

impl AccountChoice {
    /// Whether this choice is for the membership `source` names.
    pub fn matches(&self, source: &GrantSource) -> bool {
        matches!(source, GrantSource::Account { account, endpoint, automatic: None, .. }
            if *account == self.account && *endpoint == self.endpoint)
    }
}

/// A client app on the account's current list that has no grant here yet:
/// the owner has not allowed it on this computer (§15).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingAccount {
    /// Its identity key.
    pub identity: IdentityPublicKey,
    /// The grant source it gets once allowed.
    pub account: AccountId,
    /// Its endpoint on the account.
    pub endpoint: EndpointId,
    /// Its agreement key.
    pub agreement: crate::identity::PublicKey,
    /// Its platform text, as the list gives it.
    pub platform: String,
    /// When it was first seen pending.
    pub since: UnixTime,
    /// When it last dialed while waiting ([`GrantTable::note_account_ask`]):
    /// `since` until it retries.
    pub asked_at: UnixTime,
}

/// How long a waiting device's retries stay quiet after one is reported
/// ([`GrantTable::note_account_ask`]): a phone redialing every few seconds
/// re-opens the owner's card at most this often.
pub const ACCOUNT_ASK_QUIET_SECS: u64 = 30;

/// A local denial: this identity may not hold a grant on this endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Denial {
    /// The denied identity.
    pub identity: IdentityPublicKey,
    /// When it was denied.
    pub denied_at: UnixTime,
}

/// Something the I/O layer must do because the table changed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GrantEvent {
    /// Close these live channels now, with `code` in `GOAWAY`. They were
    /// bound to `grant`, which no longer authorizes them.
    CloseChannels {
        /// The grant that ended or changed.
        grant: GrantId,
        /// The channels it had authorized.
        channels: Vec<ConnectionId>,
        /// [`ErrorCode::GrantRevoked`] when the grant is gone;
        /// [`ErrorCode::Cancelled`] when it is not known which role a role
        /// edit left on disk, so it is served under neither
        /// ([`GrantTable::cut`]);
        /// [`ErrorCode::RouteNotAllowed`] when its ways were edited and
        /// these channels' way is no longer one of them.
        code: ErrorCode,
    },
}

/// What [`GrantTable::set_role`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoleEdit {
    /// The grant's role now.
    pub role: Role,
    /// The grant's revision now.
    pub revision: u64,
    /// Whether the role changed. `false`: the grant already had that role
    /// at the expected revision, and nothing happened.
    pub changed: bool,
}

/// Why a grant-table operation was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantError {
    /// The identity has a local denial. Only a local undeny clears it.
    Denied,
    /// No such grant, or it has expired.
    UnknownGrant,
    /// The channel is already bound to a grant.
    AlreadyBound,
    /// The role name is not valid.
    InvalidRole,
    /// The name is empty or longer than [`MAX_NAME_LEN`] bytes.
    InvalidName,
    /// Restored data has duplicate ids or identities, or a revision of 0.
    Inconsistent,
    /// The grant's expiry is not ahead of now.
    Expired,
    /// A role edit named a revision that is not the grant's current one.
    RevisionConflict,
    /// The grant's revision cannot grow any more.
    RevisionOverflow,
    /// The grant comes from the Plus account; only the account list changes
    /// it (unlink it there, or deny it here).
    ManagedByAccount,
    /// The channel came in on a way the grant does not allow.
    RouteNotAllowed,
    /// A grant needs at least one way.
    NoWays,
}

impl fmt::Display for GrantError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            GrantError::Denied => "identity is denied on this endpoint",
            GrantError::UnknownGrant => "no such live grant",
            GrantError::AlreadyBound => "channel already bound to a grant",
            GrantError::InvalidRole => "invalid role name",
            GrantError::InvalidName => "invalid device name",
            GrantError::Inconsistent => "inconsistent stored grants",
            GrantError::Expired => "the grant's expiry has passed",
            GrantError::ManagedByAccount => "the grant comes from the Plus account",
            GrantError::RevisionConflict => "the grant changed since that revision",
            GrantError::RevisionOverflow => "the grant's revision cannot grow any more",
            GrantError::RouteNotAllowed => "the grant does not allow this way in",
            GrantError::NoWays => "a grant needs at least one way",
        })
    }
}

impl std::error::Error for GrantError {}

/// Whether a grant with `ways` lets a channel in on `way`: the one way
/// check, at step 2 ([`crate::authz`]), at binding and before a pairing
/// enrolls or replaces a grant.
pub fn allows(ways: WaySet, way: Way) -> bool {
    // Must-fail control (tests only): every way is let in.
    ways.contains(way) || cfg!(mousse_control = "grant-ways-ignored")
}

/// Longest display name, in bytes. Room for "<computer> (<profile>)".
pub const MAX_NAME_LEN: usize = 128;

/// Validate a display name: 1 to [`MAX_NAME_LEN`] bytes of UTF-8.
pub fn validate_name(name: &str) -> Result<(), GrantError> {
    if name.is_empty() || name.len() > MAX_NAME_LEN {
        Err(GrantError::InvalidName)
    } else {
        Ok(())
    }
}

/// The role another computer of the account has here until the owner gives
/// it another.
fn automatic_role() -> Role {
    Role::new("work").expect("valid role")
}

/// The committed grants one identity holds: at most one of each source.
/// They never touch each other: each has its own id, role, expiry, owner,
/// receipt and revision, and ends on its own.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Held {
    /// The pairing's grant ([`GrantSource::Local`]).
    local: Option<GrantId>,
    /// The Plus account's grant ([`GrantSource::Account`]).
    account: Option<GrantId>,
}

impl Held {
    fn slot(&mut self, source: &GrantSource) -> &mut Option<GrantId> {
        match source {
            GrantSource::Local => &mut self.local,
            GrantSource::Account { .. } => &mut self.account,
        }
    }

    /// The pairing's grant first, then the account's.
    fn ids(self) -> impl Iterator<Item = GrantId> {
        self.local.into_iter().chain(self.account)
    }
}

/// An endpoint's grant table.
///
/// An identity holds at most one **pairing** grant and one **account** grant
/// ([`GrantSource`]), side by side. A pairing never replaces the account's
/// grant and an account list never touches the pairing's: when one ends,
/// only the channels bound to it close, and the device's next connection
/// is let in under the other. Where one answer is needed the pairing's
/// grant comes first ([`GrantTable::live_grant`]).
///
/// Besides each identity's grant it keeps **provisional** grants (Pair with
/// IP, wire.md 10.9): made by a direct enrollment, stored, but not the
/// identity's grant until they commit. [`GrantTable::live_grant`] never
/// returns one. A connection may be bound to a provisional grant; the first
/// stream frame there commits it ([`GrantTable::commit`]) before anything
/// runs under it.
#[derive(Clone, Debug, Default)]
pub struct GrantTable {
    grants: BTreeMap<GrantId, Grant>,
    by_identity: BTreeMap<IdentityPublicKey, Held>,
    provisional: BTreeMap<GrantId, Grant>,
    provisional_by_identity: BTreeMap<IdentityPublicKey, GrantId>,
    denials: BTreeMap<IdentityPublicKey, UnixTime>,
    /// Each bound channel: its grant, and the way it came in on.
    bindings: BTreeMap<ConnectionId, (GrantId, Way)>,
    next_id: u64,
    /// How often a grant came back under an id used before
    /// ([`GrantTable::returns`]; not stored).
    returns: BTreeMap<GrantId, u64>,
    /// The owner's account choices, by identity (stored by the caller).
    account_choices: BTreeMap<IdentityPublicKey, AccountChoice>,
    /// Each device's one list of ways, whatever grants it holds
    /// ([`GrantTable::set_peer_ways`]; stored by the caller). It may be
    /// empty: every way is off.
    peer_ways: BTreeMap<IdentityPublicKey, WaySet>,
    /// The account's other computers let in here with no Allow, by identity
    /// (stored by the caller): what keeps them in on a list past its time.
    account_let_in: BTreeMap<IdentityPublicKey, LetIn>,
    /// The other devices of the last account list, or none after the
    /// account's end. `None`: not known (no list yet).
    account_members: Option<BTreeSet<IdentityPublicKey>>,
    /// Listed client apps waiting for Allow (rebuilt from each list).
    account_pending: BTreeMap<IdentityPublicKey, PendingAccount>,
    /// Listed devices denied here (rebuilt from each list, and kept by a
    /// denial between lists): what a lifted denial makes pending again at
    /// once, or lets in again, for another computer the account lets in with
    /// no Allow. That one has this device's own membership with it.
    account_blocked: BTreeMap<IdentityPublicKey, (PendingAccount, Option<EndpointId>)>,
    /// Computers of the account's current list, by identity (rebuilt from
    /// each list). One is asked about only once it dials here from
    /// "Your devices" ([`GrantTable::request_account`]).
    account_computers: BTreeMap<IdentityPublicKey, PendingAccount>,
    /// Computers of the account that asked to connect here: pending until
    /// the owner answers or they leave the list (not stored).
    account_requested: BTreeSet<IdentityPublicKey>,
    /// Approvals from the account's other computers are ignored here
    /// (§16): `account_accept_shared` off. `false`, the default, accepts
    /// them (stored by the caller).
    account_refuse_shared: bool,
    /// Until when the current list lets a device in that was not let in
    /// before; `None` when it lets nobody new in.
    account_not_after: Option<UnixTime>,
}

impl GrantTable {
    /// An empty table.
    pub fn new() -> Self {
        Self::default()
    }

    /// Rebuild a table from stored grants, denials and the stored
    /// [`GrantTable::next_grant_id`]. Channels are not stored; they are
    /// rebound as connections arrive.
    ///
    /// Grant ids are never reused, so the id high-water mark is stored on
    /// its own: the grant that last used an id may have been removed before
    /// the restart. A stored grant at or above `next_grant_id` means the
    /// stored state is inconsistent.
    pub fn restore(
        grants: Vec<Grant>,
        denials: Vec<Denial>,
        next_grant_id: u64,
    ) -> Result<Self, GrantError> {
        let mut table = Self::new();
        table.next_id = next_grant_id;
        for d in denials {
            table.denials.insert(d.identity, d.denied_at);
        }
        for g in grants {
            if g.id.0 >= next_grant_id || g.revision == 0 || g.enrolled_ways.is_empty() {
                return Err(GrantError::Inconsistent);
            }
            if table.denials.contains_key(&g.identity) {
                continue; // a denial wins over any stored grant
            }
            if table.grants.contains_key(&g.id) || table.held(&g.identity).slot(&g.source).is_some()
            {
                return Err(GrantError::Inconsistent);
            }
            table.index(g);
        }
        Ok(table)
    }

    fn held(&self, identity: &IdentityPublicKey) -> Held {
        self.by_identity.get(identity).copied().unwrap_or_default()
    }

    fn index(&mut self, grant: Grant) {
        *self
            .by_identity
            .entry(grant.identity)
            .or_default()
            .slot(&grant.source) = Some(grant.id);
        self.grants.insert(grant.id, grant);
    }

    /// Add a local grant. If the identity already has one, the old grant is
    /// replaced and its channels are closed (they must re-authorize). Its
    /// account grant, if any, stays with its channels.
    pub fn add(
        &mut self,
        new: NewGrant,
        now: UnixTime,
    ) -> Result<(GrantId, Vec<GrantEvent>), GrantError> {
        if self.denials.contains_key(&new.identity) {
            return Err(GrantError::Denied);
        }
        validate_name(&new.name)?;
        if new.ways.is_empty() {
            return Err(GrantError::NoWays);
        }
        let ways = self.enroll_ways(&new.identity, new.ways, new.enrolled_by.is_some());
        let mut events = Vec::new();
        if let Some(old) = self.held(&new.identity).local {
            events.extend(self.remove(old));
        }
        // A pairing wins over a pending account phone (§15).
        self.account_pending.remove(&new.identity);
        let id = GrantId(self.next_id);
        self.next_id += 1;
        let grant = Grant {
            id,
            identity: new.identity,
            name: new.name,
            role: new.role,
            ways,
            enrolled_ways: new.ways,
            revision: 1,
            source: GrantSource::Local,
            authorizing_owner: new.authorizing_owner,
            adopted_into: None,
            granted_at: now,
            expires_at: new.expires_at,
            enrolled_by: new.enrolled_by,
            direct: false,
        };
        self.index(grant);
        Ok((id, events))
    }

    /// Pair with IP enrollment (wire.md 10.9): add a provisional grant made
    /// by the direct invitation `new.enrolled_by`, and bind `conn`, which
    /// came in on `way`, to it.
    ///
    /// Everything that can fail is checked first, and a failure changes
    /// nothing: a denial ([`GrantError::Denied`]), the name, a missing
    /// receipt ([`GrantError::Inconsistent`]), an expiry that is not
    /// ahead of `now` ([`GrantError::Expired`]) and a way the new grant
    /// does not allow ([`GrantError::RouteNotAllowed`]). The identity's grant, if
    /// any, and the connections bound to it stay; an older provisional grant
    /// of the identity is replaced (its connections close). `conn` is
    /// unbound from whatever it was bound to.
    pub fn add_provisional(
        &mut self,
        new: NewGrant,
        conn: ConnectionId,
        way: Way,
        now: UnixTime,
    ) -> Result<(GrantId, Vec<GrantEvent>), GrantError> {
        if self.denials.contains_key(&new.identity) {
            return Err(GrantError::Denied);
        }
        validate_name(&new.name)?;
        if new.enrolled_by.is_none() {
            return Err(GrantError::Inconsistent);
        }
        if new.expires_at.is_some_and(|t| now >= t) {
            return Err(GrantError::Expired);
        }
        if new.ways.is_empty() {
            return Err(GrantError::NoWays);
        }
        if !allows(new.ways, way) {
            return Err(GrantError::RouteNotAllowed);
        }
        // Detach the enrolling connection first: removing an older
        // provisional grant must not close the connection being enrolled.
        self.bindings.remove(&conn);
        let mut events = Vec::new();
        if let Some(old) = self.provisional_by_identity.get(&new.identity).copied() {
            events.extend(self.remove(old));
        }
        let id = GrantId(self.next_id);
        self.next_id += 1;
        let grant = Grant {
            id,
            identity: new.identity,
            name: new.name,
            role: new.role,
            ways: new.ways,
            enrolled_ways: new.ways,
            revision: 1,
            source: GrantSource::Local,
            authorizing_owner: new.authorizing_owner,
            adopted_into: None,
            granted_at: now,
            expires_at: new.expires_at,
            enrolled_by: new.enrolled_by,
            direct: true,
        };
        self.provisional_by_identity.insert(grant.identity, id);
        self.provisional.insert(id, grant);
        self.bindings.insert(conn, (id, way));
        Ok((id, events))
    }

    /// Commit a provisional grant (wire.md 10.9): it becomes the identity's
    /// pairing grant, with the same id and receipt, and replaces the
    /// identity's older pairing grant (whose connections close with
    /// `GRANT_REVOKED`). Connections bound to it stay bound, and so does the
    /// identity's account grant with its own.
    ///
    /// A denial ([`GrantError::Denied`]) or a passed expiry
    /// ([`GrantError::Expired`]) is checked first and changes nothing: the
    /// caller removes the provisional grant. A grant that already committed
    /// commits again with nothing to do.
    pub fn commit(&mut self, id: GrantId, now: UnixTime) -> Result<Vec<GrantEvent>, GrantError> {
        if self.grants.contains_key(&id) {
            return Ok(Vec::new());
        }
        let grant = self.provisional.get(&id).ok_or(GrantError::UnknownGrant)?;
        if self.denials.contains_key(&grant.identity) {
            return Err(GrantError::Denied);
        }
        if !grant.is_live(now) {
            return Err(GrantError::Expired);
        }
        let identity = grant.identity;
        let mut events = Vec::new();
        if let Some(old) = self.held(&identity).local {
            events.extend(self.remove(old));
        }
        let Some(mut grant) = self.provisional.remove(&id) else {
            return Err(GrantError::UnknownGrant);
        };
        grant.ways = self.enroll_ways(&identity, grant.enrolled_ways, true);
        self.provisional_by_identity.remove(&identity);
        self.account_pending.remove(&identity);
        self.index(grant);
        Ok(events)
    }

    /// The identity's provisional grant at `now`: present, not expired, not
    /// denied.
    pub fn provisional_grant(&self, identity: &IdentityPublicKey, now: UnixTime) -> Option<&Grant> {
        if self.is_denied(identity) {
            return None;
        }
        let id = self.provisional_by_identity.get(identity)?;
        self.provisional.get(id).filter(|g| g.is_live(now))
    }

    /// A provisional grant by id, live or not.
    pub fn provisional(&self, id: GrantId) -> Option<&Grant> {
        self.provisional.get(&id)
    }

    /// Whether `id` is a provisional grant.
    pub fn is_provisional(&self, id: GrantId) -> bool {
        self.provisional.contains_key(&id)
    }

    /// All provisional grants, for persistence.
    pub fn provisional_grants(&self) -> impl Iterator<Item = &Grant> {
        self.provisional.values()
    }

    /// Put back stored provisional grants after [`GrantTable::restore`].
    /// Each must be a direct grant with a receipt and an id below
    /// [`GrantTable::next_grant_id`], with no other grant of that id and no
    /// other provisional grant of that identity; one of a denied identity is
    /// dropped.
    pub fn restore_provisional(&mut self, grants: Vec<Grant>) -> Result<(), GrantError> {
        for g in grants {
            if g.id.0 >= self.next_id
                || g.revision == 0
                || g.enrolled_ways.is_empty()
                || !g.direct
                || g.enrolled_by.is_none()
                || self.grants.contains_key(&g.id)
                || self.provisional.contains_key(&g.id)
                || self.provisional_by_identity.contains_key(&g.identity)
            {
                return Err(GrantError::Inconsistent);
            }
            if self.denials.contains_key(&g.identity) {
                continue;
            }
            self.provisional_by_identity.insert(g.identity, g.id);
            self.provisional.insert(g.id, g);
        }
        Ok(())
    }

    /// Edit a live grant's role in place, if its revision is still
    /// `expected_revision`. Everything else about the grant stays: its id,
    /// identity, name, receipt, authorizing owner and times (and what the
    /// I/O layer keeps with it). A change raises the revision by one.
    /// The grant's channels stay bound to it: they are live under the
    /// grant, and whatever a role gives is checked when it is used.
    ///
    /// The same role at the expected revision changes nothing
    /// (`changed: false`). Another revision is
    /// [`GrantError::RevisionConflict`], whatever the role.
    pub fn set_role(
        &mut self,
        id: GrantId,
        expected_revision: u64,
        role: Role,
        now: UnixTime,
    ) -> Result<RoleEdit, GrantError> {
        let grant = self
            .grants
            .get_mut(&id)
            .filter(|g| g.is_live(now))
            .ok_or(GrantError::UnknownGrant)?;
        if self.denials.contains_key(&grant.identity) {
            return Err(GrantError::Denied);
        }
        // An explicit Allow follows the edit. An automatic computer's role
        // is kept with what let it in, for this binding only.
        let chosen = self
            .account_choices
            .get_mut(&grant.identity)
            .filter(|c| c.matches(&grant.source));
        let let_in = self
            .account_let_in
            .get_mut(&grant.identity)
            .filter(|l| l.matches(&grant.source));
        if matches!(
            grant.source,
            GrantSource::Account {
                automatic: None,
                ..
            }
        ) && chosen.is_none()
        {
            return Err(GrantError::ManagedByAccount);
        }
        // Must-fail control (tests only): a stale edit is applied.
        if grant.revision != expected_revision
            && !cfg!(mousse_control = "role-edit-ignores-revision")
        {
            return Err(GrantError::RevisionConflict);
        }
        if grant.role == role {
            return Ok(RoleEdit {
                role,
                revision: grant.revision,
                changed: false,
            });
        }
        let revision = grant
            .revision
            .checked_add(1)
            .ok_or(GrantError::RevisionOverflow)?;
        grant.role = role.clone();
        grant.revision = revision;
        if grant.source != GrantSource::Local {
            if let Some(choice) = chosen {
                choice.role = role.clone();
            }
            // Must-fail control (tests only): the edit is forgotten at a
            // restart.
            if let Some(let_in) =
                let_in.filter(|_| !cfg!(mousse_control = "account-let-in-role-forgotten"))
            {
                let_in.role = role.clone();
            }
        }
        Ok(RoleEdit {
            role,
            revision,
            changed: true,
        })
    }

    /// Unbind every channel of grant `id`, and ask for them to close with
    /// `CANCELLED`: the grant is there, and served under no role until it
    /// is known which one is on disk.
    pub fn cut(&mut self, id: GrantId) -> Vec<GrantEvent> {
        self.unbind_where(id, ErrorCode::Cancelled, |_| true)
    }

    /// The ways a new grant gives `identity`, which comes with `ways`. A
    /// device that has its list already keeps it, and gains `ways` on every
    /// grant it holds only when it paired again (`invited`). Nothing is
    /// taken away, so nothing closes.
    fn enroll_ways(&mut self, identity: &IdentityPublicKey, ways: WaySet, invited: bool) -> WaySet {
        let Some(kept) = self.peer_ways.get_mut(identity) else {
            return ways;
        };
        if !invited {
            return *kept;
        }
        *kept = kept.union(ways);
        let now = *kept;
        for id in self.held(identity).ids() {
            if let Some(g) = self.grants.get_mut(&id) {
                g.ways = now;
            }
        }
        now
    }

    /// The one list of ways of the device `identity`, from the caller's
    /// durable record: every grant it holds, now and later, takes exactly
    /// these. `None` drops the list: each grant is back on the ways it was
    /// made with. An empty list turns every way off and keeps the grants.
    /// Closes, with `ROUTE_NOT_ALLOWED`, only the device's channels on a
    /// way no longer listed. A provisional grant keeps its own ways until
    /// it commits.
    pub fn set_peer_ways(
        &mut self,
        identity: &IdentityPublicKey,
        ways: Option<WaySet>,
    ) -> Vec<GrantEvent> {
        match ways {
            Some(ways) => self.peer_ways.insert(*identity, ways),
            None => self.peer_ways.remove(identity),
        };
        let mut events = Vec::new();
        for id in self.held(identity).ids() {
            let Some(grant) = self.grants.get_mut(&id) else {
                continue;
            };
            let now = ways.unwrap_or(grant.enrolled_ways);
            grant.ways = now;
            // Must-fail control (tests only): the channels on a way taken
            // away stay up.
            if !cfg!(mousse_control = "ways-edit-keeps-connections") {
                events.extend(
                    self.unbind_where(id, ErrorCode::RouteNotAllowed, |way| !now.contains(way)),
                );
            }
        }
        events
    }

    /// The device's one list of ways ([`GrantTable::set_peer_ways`]), if
    /// it has one.
    pub fn peer_ways(&self, identity: &IdentityPublicKey) -> Option<WaySet> {
        self.peer_ways.get(identity).copied()
    }

    /// Every device with a list of ways.
    pub fn peers_with_ways(&self) -> impl Iterator<Item = &IdentityPublicKey> {
        self.peer_ways.keys()
    }

    /// The other devices of the last account list, also once its time is
    /// over: empty once the account ended here. `None` when it is not known
    /// (no list yet since the start), which says nothing about who left.
    pub fn account_members(&self) -> Option<&BTreeSet<IdentityPublicKey>> {
        self.account_members.as_ref()
    }

    /// The account's computers let in here with no Allow, for persistence.
    pub fn account_let_in(&self) -> impl Iterator<Item = &LetIn> {
        self.account_let_in.values()
    }

    /// The current list's time is over: nobody new gets in on it, and
    /// nobody waits for an Allow any more. Every device let in before stays
    /// ([`GrantTable::sync_account`]). Whether anything changed.
    pub fn close_account_admission(&mut self) -> bool {
        self.account_blocked.clear();
        self.account_computers.clear();
        self.account_requested.clear();
        let waiting = !self.account_pending.is_empty();
        self.account_pending.clear();
        self.account_not_after.take().is_some() || waiting
    }

    /// Unbind the channels of grant `id` whose way `close` picks, and ask
    /// for them to close with `code`.
    fn unbind_where(
        &mut self,
        id: GrantId,
        code: ErrorCode,
        close: impl Fn(Way) -> bool,
    ) -> Vec<GrantEvent> {
        let channels: Vec<ConnectionId> = self
            .bindings
            .iter()
            .filter(|(_, (g, way))| *g == id && close(*way))
            .map(|(c, _)| *c)
            .collect();
        for c in &channels {
            self.bindings.remove(c);
        }
        if channels.is_empty() {
            Vec::new()
        } else {
            vec![GrantEvent::CloseChannels {
                grant: id,
                channels,
                code,
            }]
        }
    }

    /// Remove a grant, provisional or not, and close every channel bound to
    /// it. The identity's grant from the other source, and its channels,
    /// stay.
    pub fn remove(&mut self, id: GrantId) -> Vec<GrantEvent> {
        if let Some(grant) = self.grants.remove(&id) {
            if let Some(held) = self.by_identity.get_mut(&grant.identity) {
                *held.slot(&grant.source) = None;
                if *held == Held::default() {
                    self.by_identity.remove(&grant.identity);
                }
            }
        } else if let Some(grant) = self.provisional.remove(&id) {
            self.provisional_by_identity.remove(&grant.identity);
        } else {
            return Vec::new();
        }
        self.unbind_where(id, ErrorCode::GrantRevoked, |_| true)
    }

    /// Deny an identity on the whole endpoint: removes its grants, from
    /// both sources, closes their channels and blocks future grants.
    pub fn deny(&mut self, identity: IdentityPublicKey, now: UnixTime) -> Vec<GrantEvent> {
        self.denials.entry(identity).or_insert(now);
        // An account phone blocked here asks again after an undeny.
        self.account_choices.remove(&identity);
        let pending = self.account_pending.remove(&identity).map(|p| (p, None));
        let listed = pending.or_else(|| {
            let g = &self.grants[&self.held(&identity).account?];
            match g.source {
                GrantSource::Account {
                    account,
                    endpoint,
                    agreement,
                    automatic,
                } => Some((
                    PendingAccount {
                        identity,
                        account,
                        endpoint,
                        agreement,
                        platform: g.name.clone(),
                        since: now,
                        asked_at: now,
                    },
                    automatic,
                )),
                GrantSource::Local => None,
            }
        });
        if let Some(p) = listed {
            self.account_blocked.insert(identity, p);
        }
        let mut events = Vec::new();
        if let Some(id) = self.provisional_by_identity.get(&identity).copied() {
            events.extend(self.remove(id));
        }
        for id in self.held(&identity).ids() {
            events.extend(self.remove(id));
        }
        events
    }

    /// Lift a local denial. An account device on the current list that was
    /// blocked here is as before the block, at once: another computer that
    /// the account lets in with no Allow holds its account grant again, and
    /// any other device is pending (asked anew).
    pub fn undeny(&mut self, identity: &IdentityPublicKey, now: UnixTime) -> bool {
        let lifted = self.denials.remove(identity).is_some();
        let listed = self.account_blocked.remove(identity);
        let not_after = self.account_not_after.filter(|t| now < *t);
        if cfg!(mousse_control = "account-unblock-stays-unasked") {
            // Must-fail control (tests only): asked only at the next list.
            return lifted;
        }
        let Some((p, automatic)) = listed.filter(|_| lifted) else {
            return lifted;
        };
        // Must-fail control (tests only): the account links it again only
        // with the next list.
        if let Some(local) = automatic.filter(|_| !cfg!(mousse_control = "unblock-waits-for-list"))
        {
            self.let_in_again(p, local, now);
            return lifted;
        }
        if not_after.is_some() {
            if self.by_identity.contains_key(identity) {
                return lifted;
            }
            self.account_pending.insert(
                p.identity,
                PendingAccount {
                    since: now,
                    asked_at: now,
                    ..p
                },
            );
        }
        lifted
    }

    /// The account's other computer `p` is not blocked any more: it holds the
    /// account's grant as the current list gives it
    /// ([`GrantTable::sync_account_with_computers`]), beside a pairing's.
    /// `local`: this device's own membership.
    fn let_in_again(&mut self, p: PendingAccount, local: EndpointId, now: UnixTime) {
        let before = self
            .account_let_in
            .get(&p.identity)
            .filter(|l| (l.account, l.endpoint, l.local) == (p.account, p.endpoint, local))
            .map(|l| l.role.clone());
        let admits = self.account_not_after.is_some_and(|t| now < t);
        if !(admits || before.is_some()) || self.held(&p.identity).account.is_some() {
            return;
        }
        let role = before.unwrap_or_else(automatic_role);
        self.account_let_in.insert(
            p.identity,
            LetIn {
                identity: p.identity,
                account: p.account,
                endpoint: p.endpoint,
                local,
                role: role.clone(),
            },
        );
        let source = GrantSource::Account {
            account: p.account,
            endpoint: p.endpoint,
            agreement: p.agreement,
            automatic: Some(local),
        };
        let name = account_name(&p.platform);
        self.insert_account_grant(p.identity, name, (role, WaySet::ALL), source, now);
    }

    /// Whether the identity holds a grant here, one still pairing and an
    /// expired one included.
    pub fn holds_grant(&self, identity: &IdentityPublicKey) -> bool {
        self.by_identity.contains_key(identity)
            || self.provisional_by_identity.contains_key(identity)
    }

    /// Whether the identity holds any grant here, one still pairing and an
    /// expired one included, or waits for the owner's Allow.
    pub fn holds_any(&self, identity: &IdentityPublicKey) -> bool {
        self.holds_grant(identity) || self.is_account_pending(identity)
    }

    /// Whether the identity is denied.
    pub fn is_denied(&self, identity: &IdentityPublicKey) -> bool {
        self.denials.contains_key(identity)
    }

    /// Whether the identity may not pair with an invitation made at
    /// `opened`: it was denied then or later. An owner who invites a device
    /// denied before wants it back: the pairing lifts the older denial
    /// ([`GrantTable::lift_older_denial`]).
    pub fn is_denied_since(&self, identity: &IdentityPublicKey, opened: UnixTime) -> bool {
        // Must-fail controls (tests only): an old denial blocks a new
        // invitation, and any invitation lifts any denial.
        if cfg!(mousse_control = "old-block-refuses-pairing") {
            return self.is_denied(identity);
        }
        if cfg!(mousse_control = "any-invitation-lifts-block") {
            return false;
        }
        self.denials.get(identity).is_some_and(|at| *at >= opened)
    }

    /// The identity pairs with an invitation made at `opened`: a denial
    /// from before it is lifted.
    pub(crate) fn lift_older_denial(
        &mut self,
        identity: &IdentityPublicKey,
        opened: UnixTime,
        now: UnixTime,
    ) {
        if self.is_denied(identity) && !self.is_denied_since(identity, opened) {
            self.undeny(identity, now);
        }
    }

    /// The identity's live grants at `now` (present, not expired, not
    /// denied): the pairing's first, then the account's.
    pub fn live_grants(
        &self,
        identity: &IdentityPublicKey,
        now: UnixTime,
    ) -> impl Iterator<Item = &Grant> {
        let held = if self.is_denied(identity) {
            Held::default()
        } else {
            self.held(identity)
        };
        held.ids()
            .filter_map(|id| self.grants.get(&id))
            .filter(move |g| g.is_live(now))
    }

    /// The live grant the identity is served under when no channel says
    /// which: its pairing's, else its account's ([`GrantTable::live_grants`]).
    pub fn live_grant(&self, identity: &IdentityPublicKey, now: UnixTime) -> Option<&Grant> {
        self.live_grants(identity, now).next()
    }

    /// The identity's live pairing grant at `now`, whatever the account
    /// gives it.
    pub fn live_local(&self, identity: &IdentityPublicKey, now: UnixTime) -> Option<&Grant> {
        self.live_grants(identity, now)
            .find(|g| g.source == GrantSource::Local)
    }

    /// The identity's live account grant at `now`, whether it is paired or
    /// not.
    pub fn live_account(&self, identity: &IdentityPublicKey, now: UnixTime) -> Option<&Grant> {
        self.live_grants(identity, now)
            .find(|g| g.source != GrantSource::Local)
    }

    /// Grant `id` if it is live at `now`: committed, not expired, its
    /// identity not denied.
    pub fn live(&self, id: GrantId, now: UnixTime) -> Option<&Grant> {
        self.grants
            .get(&id)
            .filter(|g| g.is_live(now) && !self.is_denied(&g.identity))
    }

    /// A grant by id, live or not.
    pub fn get(&self, id: GrantId) -> Option<&Grant> {
        self.grants.get(&id)
    }

    /// How often grant `id` was gone and came back: an account grant keeps
    /// its id when a list that ran out is followed by a fresh one. Whatever
    /// was let in under a grant compares this too, or it would outlive the
    /// time in between without access.
    pub fn returns(&self, id: GrantId) -> u64 {
        self.returns.get(&id).copied().unwrap_or(0)
    }

    /// Bind a channel that came in on `way` to the grant that authorized
    /// it, or to a provisional grant. The grant must be live and allow
    /// `way` ([`GrantError::RouteNotAllowed`]).
    pub fn bind(
        &mut self,
        channel: ConnectionId,
        id: GrantId,
        way: Way,
        now: UnixTime,
    ) -> Result<(), GrantError> {
        if self.bindings.contains_key(&channel) {
            return Err(GrantError::AlreadyBound);
        }
        let grant = self
            .grants
            .get(&id)
            .or_else(|| self.provisional.get(&id))
            .filter(|g| g.is_live(now))
            .ok_or(GrantError::UnknownGrant)?;
        if self.denials.contains_key(&grant.identity) {
            return Err(GrantError::Denied);
        }
        if !allows(grant.ways, way) {
            return Err(GrantError::RouteNotAllowed);
        }
        self.bindings.insert(channel, (id, way));
        Ok(())
    }

    /// Forget a channel (it closed on its own).
    pub fn unbind(&mut self, channel: ConnectionId) {
        self.bindings.remove(&channel);
    }

    /// The grant a channel is bound to.
    pub fn binding(&self, channel: ConnectionId) -> Option<GrantId> {
        self.bindings.get(&channel).map(|(g, _)| *g)
    }

    /// The way a bound channel came in on.
    pub fn binding_way(&self, channel: ConnectionId) -> Option<Way> {
        self.bindings.get(&channel).map(|(_, w)| *w)
    }

    /// The channels bound to a grant.
    pub fn channels(&self, id: GrantId) -> Vec<ConnectionId> {
        self.bindings
            .iter()
            .filter(|(_, (g, _))| *g == id)
            .map(|(c, _)| *c)
            .collect()
    }

    /// Remove grants, provisional ones too, that expired at or before
    /// `now`, closing their channels.
    pub fn tick(&mut self, now: UnixTime) -> Vec<GrantEvent> {
        let expired: Vec<GrantId> = self
            .grants
            .values()
            .chain(self.provisional.values())
            .filter(|g| !g.is_live(now))
            .map(|g| g.id)
            .collect();
        expired.into_iter().flat_map(|id| self.remove(id)).collect()
    }

    /// Bring the account grants in line with a verified device list
    /// (`docs/account-trust-design.md` §5.2, §15). Every client app on it
    /// other than this device, not denied here and without a local grant:
    /// - with a stored choice for this account, holds a grant with that
    ///   role, under the choice's kept id;
    /// - otherwise holds no grant and is pending
    ///   ([`GrantTable::account_pending`]) until the owner allows it
    ///   ([`GrantTable::allow_account`]).
    ///
    /// A computer of the account counts only once the owner chose it here,
    /// or once it asked to connect ([`GrantTable::request_account`],
    /// "Your devices"): other computers are never asked about.
    ///
    /// A list lets a device in for the first time only until its `not
    /// after`. Past it, only devices let in before, by a choice or as
    /// another computer ([`GrantTable::account_let_in`]), hold a grant, with
    /// the role they had; nobody is asked about. Their grants do not end
    /// with the list: only a newer one that leaves them out ends them
    /// (§5.3).
    ///
    /// Account grants of anyone else, or of another account, are removed
    /// and their channels closed; so are the choices of this account's
    /// devices that left it.
    ///
    /// Only account grants are added, changed or removed here. A device's
    /// local grant (a pairing) stays as it is, with its channels, whether
    /// the device joins the account, leaves it or its list runs out. A
    /// paired device the owner has not allowed here gets no account grant
    /// and is not asked about.
    pub fn sync_account(&mut self, list: &VerifiedList, me: &Me, now: UnixTime) -> Vec<GrantEvent> {
        self.sync_account_with_computers(list, me, now, false, true)
    }

    /// As sync_account, with automatic access for other computers only
    /// when the receiving app enforces the account computer policy (§17),
    /// and letting nobody new in unless `admit`: the list came from this
    /// device's own disk, or its time is over on the monotonic clock.
    pub fn sync_account_with_computers(
        &mut self,
        list: &VerifiedList,
        me: &Me,
        now: UnixTime,
        automatic: bool,
        admit: bool,
    ) -> Vec<GrantEvent> {
        let mut events = Vec::new();
        let mut keep: BTreeSet<IdentityPublicKey> = BTreeSet::new();
        let mut pending: BTreeMap<IdentityPublicKey, PendingAccount> = BTreeMap::new();
        let mut blocked = BTreeMap::new();
        let mut computers: BTreeMap<IdentityPublicKey, PendingAccount> = BTreeMap::new();
        // Must-fail control (tests only): a list past its time still lets
        // new devices in.
        let admits =
            admit && now < list.not_after || cfg!(mousse_control = "account-late-admission");
        self.account_not_after = admits.then_some(list.not_after);
        // Must-fail control (tests only): the end of the list's time cuts
        // off everyone it let in.
        if admits || !cfg!(mousse_control = "account-outage-cuts-off") {
            for m in &list.members {
                let s = m.member.statement();
                if s.identity == me.identity || s.account != me.account {
                    continue;
                }
                let listed = PendingAccount {
                    identity: s.identity,
                    account: s.account,
                    endpoint: s.endpoint,
                    agreement: s.agreement,
                    platform: m.platform.clone(),
                    since: now,
                    asked_at: now,
                };
                if s.kind == AccountKind::Computer {
                    computers.insert(s.identity, listed.clone());
                }
                let chosen = self
                    .account_choices
                    .get(&s.identity)
                    .is_some_and(|c| c.account == s.account && c.endpoint == s.endpoint);
                let auto = me.kind == AccountKind::Computer
                    && s.kind == AccountKind::Computer
                    && !chosen
                    && automatic;
                let let_in = self
                    .account_let_in
                    .get(&s.identity)
                    .filter(|l| {
                        l.account == s.account && l.endpoint == s.endpoint && l.local == me.endpoint
                    })
                    .map(|l| l.role.clone());
                if !(admits || chosen || (auto && let_in.is_some())) {
                    continue;
                }
                let wanted = auto
                    || s.kind == AccountKind::ClientApp
                    || chosen
                    || self.account_requested.contains(&s.identity)
                    || cfg!(mousse_control = "account-grants-computer");
                if !wanted {
                    continue;
                }
                if self.denials.contains_key(&s.identity) {
                    let since = self
                        .account_blocked
                        .get(&s.identity)
                        .filter(|(b, _)| b.endpoint == s.endpoint)
                        .map_or(now, |(b, _)| b.since);
                    let listed = PendingAccount {
                        since,
                        asked_at: since,
                        ..listed.clone()
                    };
                    blocked.insert(s.identity, (listed, auto.then_some(me.endpoint)));
                    continue;
                }
                let source = GrantSource::Account {
                    account: s.account,
                    endpoint: s.endpoint,
                    agreement: s.agreement,
                    automatic: auto.then_some(me.endpoint),
                };
                let held = self.held(&s.identity);
                let existing = held.account;
                // The account's grant stands beside a pairing and never
                // touches it; a paired device not allowed here gets none
                // and is not asked about.
                if let Some(local) = held.local {
                    // Must-fail control (tests only): the account replaces
                    // the pairing.
                    if cfg!(mousse_control = "account-replaces-paired") {
                        events.extend(self.remove(local));
                    } else if !chosen && !auto {
                        continue;
                    }
                }
                let ways = WaySet::ALL;
                let role = self
                    .account_choices
                    .get(&s.identity)
                    .filter(|c| c.account == s.account && c.endpoint == s.endpoint)
                    .map(|c| c.role.clone())
                    // Keep local edits for this exact binding. An
                    // automatic role never becomes a durable phone choice.
                    .or_else(|| auto.then(|| let_in.unwrap_or_else(automatic_role)))
                    // Must-fail control: grant even when switched off.
                    .or_else(|| {
                        (s.kind == AccountKind::Computer
                            && cfg!(mousse_control = "account-grants-computer"))
                        .then(Role::owner)
                    })
                    // Must-fail control (tests only): no Allow is asked for.
                    .or_else(|| cfg!(mousse_control = "account-no-approval").then(Role::owner));
                let Some(role) = role else {
                    // Not allowed here yet: no grant (§15).
                    let (since, asked_at) = self
                        .account_pending
                        .get(&s.identity)
                        .map_or((now, now), |p| (p.since, p.asked_at));
                    pending.insert(
                        s.identity,
                        PendingAccount {
                            since,
                            asked_at,
                            ..listed.clone()
                        },
                    );
                    continue;
                };
                keep.insert(s.identity);
                if auto {
                    self.account_let_in.insert(
                        s.identity,
                        LetIn {
                            identity: s.identity,
                            account: s.account,
                            endpoint: s.endpoint,
                            local: me.endpoint,
                            role: role.clone(),
                        },
                    );
                }
                if let Some(id) = existing {
                    let grant = &self.grants[&id];
                    if grant.source == source && grant.role == role {
                        continue;
                    }
                    let rekeyed = grant.source != source;
                    events.extend(self.remove(id));
                    // A new agreement key is a new grant: a new id.
                    if let Some(c) = self
                        .account_choices
                        .get_mut(&s.identity)
                        .filter(|_| rekeyed)
                    {
                        c.grant = None;
                    }
                }
                self.insert_account_grant(
                    s.identity,
                    account_name(&m.platform),
                    (role, ways),
                    source,
                    now,
                );
            }
            // A choice ends when its membership leaves a list of its
            // account (the phone left, or left and joined again with a new
            // endpoint): a later return asks again.
            let listed: BTreeSet<(IdentityPublicKey, EndpointId)> = list
                .members
                .iter()
                .map(|m| {
                    let s = m.member.statement();
                    (s.identity, s.endpoint)
                })
                .collect();
            self.account_choices
                .retain(|id, c| c.account != me.account || listed.contains(&(*id, c.endpoint)));
            self.account_let_in.retain(|id, l| {
                automatic && l.local == me.endpoint && listed.contains(&(*id, l.endpoint))
            });
            self.account_members = Some(
                list.members
                    .iter()
                    .map(|m| m.member.statement())
                    .filter(|s| s.identity != me.identity && s.account == me.account)
                    .map(|s| s.identity)
                    .collect(),
            );
            // A computer's request ends when it leaves the list.
            self.account_requested
                .retain(|id| computers.contains_key(id));
        }
        self.account_pending = pending;
        self.account_blocked = blocked;
        self.account_computers = computers;
        if cfg!(mousse_control = "account-keep-removed") {
            // Must-fail control (tests only): leavers keep their grants.
            return events;
        }
        let leavers: Vec<GrantId> = self
            .grants
            .values()
            .filter(|g| g.source != GrantSource::Local && !keep.contains(&g.identity))
            .map(|g| g.id)
            .collect();
        for id in leavers {
            events.extend(self.remove(id));
        }
        events
    }

    fn insert_account_grant(
        &mut self,
        identity: IdentityPublicKey,
        name: String,
        (role, ways): (Role, WaySet),
        source: GrantSource,
        now: UnixTime,
    ) -> GrantId {
        let GrantSource::Account { account, .. } = source else {
            unreachable!("an account grant has an account source");
        };
        // The choice keeps its grant's id across lists and restarts: the
        // same Allow is the same grant until it is revoked or made anew.
        let kept = self
            .account_choices
            .get(&identity)
            .filter(|c| c.matches(&source))
            .and_then(|c| c.grant)
            .filter(|id| id.0 < self.next_id && !self.grants.contains_key(id));
        if let Some(id) = kept {
            *self.returns.entry(id).or_default() += 1;
        }
        let id = kept.unwrap_or_else(|| {
            let id = GrantId(self.next_id);
            self.next_id += 1;
            id
        });
        if let Some(c) = self
            .account_choices
            .get_mut(&identity)
            .filter(|c| c.matches(&source))
        {
            c.grant = Some(id);
        }
        self.index(Grant {
            id,
            identity,
            name,
            role,
            ways: self.peer_ways.get(&identity).copied().unwrap_or(ways),
            enrolled_ways: ways,
            revision: 1,
            source,
            authorizing_owner: account_owner(&account),
            adopted_into: None,
            granted_at: now,
            // It ends with the membership, not with the list (§5.3).
            expires_at: None,
            enrolled_by: None,
            direct: false,
        });
        id
    }

    /// The owner allows the pending client app `identity` here with
    /// `role` (§15): the choice is stored ([`GrantTable::account_choices`])
    /// and the phone holds a grant at once. [`GrantError::UnknownGrant`]
    /// when it is not pending (allowed already, left the list, never
    /// listed, or the list's time is over);
    /// [`GrantError::Denied`] when it is denied here.
    pub fn allow_account(
        &mut self,
        identity: &IdentityPublicKey,
        endpoint: &EndpointId,
        role: Role,
        now: UnixTime,
    ) -> Result<GrantId, GrantError> {
        self.allow_account_via(identity, endpoint, role, None, now)
    }

    /// [`GrantTable::allow_account`] made here by the owner, recording the
    /// `intent` of an Allow shared with other computers (§16) in the
    /// choice, in the same step as the grant.
    pub fn allow_account_intent(
        &mut self,
        identity: &IdentityPublicKey,
        endpoint: &EndpointId,
        role: Role,
        intent: Option<[u8; 16]>,
        now: UnixTime,
    ) -> Result<GrantId, GrantError> {
        self.allow_account_as(identity, endpoint, role, (None, intent), now)
    }

    /// [`GrantTable::allow_account`], recording in the choice the other
    /// computer whose approval allowed it (`via`, §16). The same checks
    /// hold: only a pending phone (no grant, no denial, no choice) of that
    /// membership is allowed, so an approval never overrides a block, a
    /// pairing or a choice made here.
    pub fn allow_account_via(
        &mut self,
        identity: &IdentityPublicKey,
        endpoint: &EndpointId,
        role: Role,
        via: Option<EndpointId>,
        now: UnixTime,
    ) -> Result<GrantId, GrantError> {
        self.allow_account_as(identity, endpoint, role, (via, None), now)
    }

    fn allow_account_as(
        &mut self,
        identity: &IdentityPublicKey,
        endpoint: &EndpointId,
        role: Role,
        (via, intent): (Option<EndpointId>, Option<[u8; 16]>),
        now: UnixTime,
    ) -> Result<GrantId, GrantError> {
        if self.denials.contains_key(identity) {
            return Err(GrantError::Denied);
        }
        let admits = self.account_not_after.is_some_and(|t| now < t)
            || cfg!(mousse_control = "account-late-admission");
        let (true, Some(p)) = (admits, self.account_pending.get(identity)) else {
            return Err(GrantError::UnknownGrant);
        };
        // An answer to an earlier membership's card.
        if p.endpoint != *endpoint {
            return Err(GrantError::RevisionConflict);
        }
        if self.by_identity.contains_key(identity) {
            // A pairing came first: it wins, and nothing is pending.
            self.account_pending.remove(identity);
            return Err(GrantError::UnknownGrant);
        }
        let p = p.clone();
        let name = account_name(&p.platform);
        let ways = WaySet::ALL;
        self.account_choices.insert(
            p.identity,
            AccountChoice {
                identity: p.identity,
                account: p.account,
                endpoint: p.endpoint,
                role: role.clone(),
                chosen_at: now,
                via,
                intent,
                // A new Allow is a new grant: never an earlier one's id.
                grant: None,
            },
        );
        self.account_pending.remove(identity);
        self.account_requested.remove(identity);
        let source = GrantSource::Account {
            account: p.account,
            endpoint: p.endpoint,
            agreement: p.agreement,
            automatic: None,
        };
        Ok(self.insert_account_grant(p.identity, name, (role, ways), source, now))
    }

    /// Listed client apps waiting for the owner's Allow here (§15).
    pub fn account_pending(&self) -> impl Iterator<Item = &PendingAccount> {
        self.account_pending.values()
    }

    /// Whether `identity` is a listed client app waiting for Allow here.
    pub fn is_account_pending(&self, identity: &IdentityPublicKey) -> bool {
        self.account_pending.contains_key(identity)
    }

    /// The owner's account choices, for persistence and display.
    pub fn account_choices(&self) -> impl Iterator<Item = &AccountChoice> {
        self.account_choices.values()
    }

    /// `account_accept_shared` (§16): whether approvals from the account's
    /// other computers allow a pending phone here. On by default.
    pub fn account_accept_shared(&self) -> bool {
        !self.account_refuse_shared
    }

    /// Set `account_accept_shared` (stored by the caller). It changes no
    /// grant: phones already allowed stay, pending ones keep asking.
    pub fn set_account_accept_shared(&mut self, on: bool) {
        self.account_refuse_shared = !on;
    }

    /// A device of the account dialed here while it has no grant. A
    /// computer of the current list ("Your devices" Connect) that is not
    /// denied, paired or chosen becomes pending at once and stays pending
    /// across lists until the owner answers or it leaves the list. Whether
    /// anything changed (the caller announces the new card).
    pub fn request_account(&mut self, identity: &IdentityPublicKey, now: UnixTime) -> bool {
        if self.denials.contains_key(identity)
            || self.by_identity.contains_key(identity)
            || self.account_pending.contains_key(identity)
            || self.account_not_after.is_none_or(|t| now >= t)
        {
            return false;
        }
        let Some(p) = self.account_computers.get(identity).cloned() else {
            return false;
        };
        self.account_requested.insert(*identity);
        self.account_pending.insert(
            *identity,
            PendingAccount {
                since: now,
                asked_at: now,
                ..p
            },
        );
        true
    }

    /// A waiting device dialed again: its `asked_at` moves to `now` and it
    /// is returned, so the owner's card can open again, at most once every
    /// [`ACCOUNT_ASK_QUIET_SECS`]. `None` when it is not waiting, or asked
    /// too recently.
    pub fn note_account_ask(
        &mut self,
        identity: &IdentityPublicKey,
        now: UnixTime,
    ) -> Option<PendingAccount> {
        let p = self.account_pending.get_mut(identity)?;
        if now.secs() < p.asked_at.secs().saturating_add(ACCOUNT_ASK_QUIET_SECS) {
            return None;
        }
        p.asked_at = now;
        Some(p.clone())
    }

    /// Put back stored account choices after [`GrantTable::restore`]. A
    /// choice of a denied identity is dropped; two choices for one identity
    /// are [`GrantError::Inconsistent`]. A kept grant id at or above the
    /// stored high-water mark, or one a local grant holds, is dropped (the
    /// next grant gets a new one).
    pub fn restore_account(&mut self, choices: Vec<AccountChoice>) -> Result<(), GrantError> {
        for mut c in choices {
            c.grant = c
                .grant
                .filter(|id| id.0 < self.next_id && !self.grants.contains_key(id));
            if self.account_choices.contains_key(&c.identity) {
                return Err(GrantError::Inconsistent);
            }
            if self.denials.contains_key(&c.identity) {
                continue;
            }
            self.account_choices.insert(c.identity, c);
        }
        Ok(())
    }

    /// Put back the computers let in before ([`GrantTable::account_let_in`])
    /// after [`GrantTable::restore`]; two entries for one identity are
    /// [`GrantError::Inconsistent`].
    pub fn restore_let_in(&mut self, let_in: Vec<LetIn>) -> Result<(), GrantError> {
        for l in let_in {
            if self.account_let_in.insert(l.identity, l).is_some() {
                return Err(GrantError::Inconsistent);
            }
        }
        Ok(())
    }

    /// Remove every account grant and close its channels: a revocation
    /// could not be saved, so account access stays closed until it is.
    pub fn drop_account(&mut self) -> Vec<GrantEvent> {
        // Choices and computers let in stay (the next list comes with the
        // same memberships); nothing is pending without a list.
        self.account_pending.clear();
        self.account_blocked.clear();
        self.account_computers.clear();
        self.account_requested.clear();
        self.account_not_after = None;
        self.account_members = None;
        let ids: Vec<GrantId> = self
            .grants
            .values()
            .filter(|g| g.source != GrantSource::Local)
            .map(|g| g.id)
            .collect();
        ids.into_iter().flat_map(|id| self.remove(id)).collect()
    }

    /// The account binding ends (signed out, unlinked, the account closed,
    /// account access off): [`GrantTable::drop_account`], and the owner's
    /// account choices go too. A later sign-in asks again for every phone:
    /// it may be another account, or the same one with new memberships.
    pub fn forget_account(&mut self) -> Vec<GrantEvent> {
        self.account_choices.clear();
        self.account_let_in.clear();
        let events = self.drop_account();
        self.account_members = Some(BTreeSet::new());
        events
    }

    /// Account access is off on this computer: every account trace goes,
    /// the owner's choices with the grants. Turned
    /// on again later, every phone is asked again. Whether anything was
    /// there to clear (so the caller saves only then).
    pub fn clear_account(&mut self) -> (bool, Vec<GrantEvent>) {
        let had = !self.account_choices.is_empty()
            || !self.account_let_in.is_empty()
            || !self.account_pending.is_empty()
            || self.grants.values().any(|g| g.source != GrantSource::Local);
        (had, self.forget_account())
    }

    /// The earliest grant expiry, so the caller knows when to call `tick`.
    pub fn next_expiry(&self) -> Option<UnixTime> {
        self.grants
            .values()
            .chain(self.provisional.values())
            .filter_map(|g| g.expires_at)
            .min()
    }

    /// The id the next grant will get: one above every id ever issued,
    /// including removed grants. Persist it with the grants.
    pub fn next_grant_id(&self) -> u64 {
        self.next_id
    }

    /// All grants, for persistence and display.
    pub fn grants(&self) -> impl Iterator<Item = &Grant> {
        self.grants.values()
    }

    /// All denials, for persistence and display.
    pub fn denials(&self) -> impl Iterator<Item = Denial> + '_ {
        self.denials.iter().map(|(identity, at)| Denial {
            identity: *identity,
            denied_at: *at,
        })
    }
}

#[cfg(test)]
mod tests {
    #[cfg(target_arch = "wasm32")]
    use wasm_bindgen_test::wasm_bindgen_test as test;

    use super::*;
    use crate::identity::SoftwareKey;
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng;

    fn id(seed: u8) -> IdentityPublicKey {
        SoftwareKey::generate(&mut ChaCha20Rng::from_seed([seed; 32])).public_key()
    }

    fn new_grant(seed: u8, expires_at: Option<UnixTime>) -> NewGrant {
        NewGrant {
            identity: id(seed),
            name: format!("device {seed}"),
            role: Role::owner(),
            ways: WaySet::ALL,
            authorizing_owner: OwnerRef::from_bytes([0x51; 16]),
            expires_at,
            enrolled_by: None,
        }
    }

    const NOW: UnixTime = UnixTime(1_000);

    #[test]
    fn removing_a_grant_closes_exactly_its_channels() {
        let mut t = GrantTable::new();
        let (a, _) = t.add(new_grant(1, None), NOW).unwrap();
        let (b, _) = t.add(new_grant(2, None), NOW).unwrap();
        t.bind(ConnectionId(10), a, Way::Lan, NOW).unwrap();
        t.bind(ConnectionId(11), a, Way::Lan, NOW).unwrap();
        t.bind(ConnectionId(12), b, Way::Lan, NOW).unwrap();
        let events = t.remove(a);
        assert_eq!(
            events,
            vec![GrantEvent::CloseChannels {
                grant: a,
                channels: vec![ConnectionId(10), ConnectionId(11)],
                code: ErrorCode::GrantRevoked
            }]
        );
        assert_eq!(t.binding(ConnectionId(12)), Some(b));
        assert!(t.live_grant(&id(1), NOW).is_none());
    }

    #[test]
    fn expiry_closes_channels_at_the_expiry_second() {
        let mut t = GrantTable::new();
        let (a, _) = t.add(new_grant(1, Some(UnixTime(2_000))), NOW).unwrap();
        t.bind(ConnectionId(1), a, Way::Lan, NOW).unwrap();
        assert!(t.tick(UnixTime(1_999)).is_empty());
        assert!(t.live_grant(&id(1), UnixTime(1_999)).is_some());
        assert!(t.live_grant(&id(1), UnixTime(2_000)).is_none());
        assert_eq!(t.tick(UnixTime(2_000)).len(), 1);
        assert_eq!(t.binding(ConnectionId(1)), None);
    }

    #[test]
    fn local_denial_wins_over_existing_and_new_grants() {
        let mut t = GrantTable::new();
        let (a, _) = t.add(new_grant(1, None), NOW).unwrap();
        t.bind(ConnectionId(1), a, Way::Lan, NOW).unwrap();
        let events = t.deny(id(1), NOW);
        assert_eq!(events.len(), 1);
        assert!(t.live_grant(&id(1), NOW).is_none());
        assert_eq!(
            t.add(new_grant(1, None), NOW).unwrap_err(),
            GrantError::Denied
        );
        // Undeny lifts the block but grants nothing.
        assert!(t.undeny(&id(1), NOW));
        assert!(t.live_grant(&id(1), NOW).is_none());
        assert!(t.add(new_grant(1, None), NOW).is_ok());
    }

    #[test]
    fn restore_drops_grants_of_denied_identities() {
        let mut t = GrantTable::new();
        t.add(new_grant(1, None), NOW).unwrap();
        t.add(new_grant(2, None), NOW).unwrap();
        let grants: Vec<Grant> = t.grants().cloned().collect();
        let restored = GrantTable::restore(
            grants,
            vec![Denial {
                identity: id(2),
                denied_at: NOW,
            }],
            t.next_grant_id(),
        )
        .unwrap();
        assert!(restored.live_grant(&id(1), NOW).is_some());
        assert!(restored.live_grant(&id(2), NOW).is_none());
        // New ids continue after restored ones.
        let mut restored = restored;
        let (next, _) = restored.add(new_grant(3, None), NOW).unwrap();
        assert_eq!(next, GrantId(2));
    }

    /// The newest grant is removed before a restart: its id stays used.
    #[test]
    fn restore_never_reuses_the_id_of_a_grant_removed_before_the_restart() {
        let mut t = GrantTable::new();
        t.add(new_grant(1, None), NOW).unwrap();
        let (newest, _) = t.add(new_grant(2, None), NOW).unwrap();
        t.remove(newest);
        let grants: Vec<Grant> = t.grants().cloned().collect();
        let mut restored = GrantTable::restore(grants, Vec::new(), t.next_grant_id()).unwrap();
        let (next, _) = restored.add(new_grant(3, None), NOW).unwrap();
        assert!(next > newest);
        assert_eq!(restored.next_grant_id(), t.next_grant_id() + 1);
    }

    #[test]
    fn restore_refuses_a_grant_at_or_above_the_stored_high_water_mark() {
        let mut t = GrantTable::new();
        let (only, _) = t.add(new_grant(1, None), NOW).unwrap();
        let grants: Vec<Grant> = t.grants().cloned().collect();
        assert_eq!(
            GrantTable::restore(grants, Vec::new(), only.0).err(),
            Some(GrantError::Inconsistent)
        );
    }

    #[test]
    fn regranting_replaces_the_old_grant_and_closes_its_channels() {
        let mut t = GrantTable::new();
        let (a, _) = t.add(new_grant(1, None), NOW).unwrap();
        t.bind(ConnectionId(5), a, Way::Lan, NOW).unwrap();
        let (b, events) = t.add(new_grant(1, None), NOW).unwrap();
        assert_ne!(a, b);
        assert_eq!(events.len(), 1);
        assert!(t.get(a).is_none());
    }

    fn role(name: &str) -> Role {
        Role::new(name).unwrap()
    }

    /// Only [`GrantTable::cut`] closes a grant's channels; an edit of its
    /// role leaves them bound.
    #[test]
    fn a_role_edit_keeps_the_grant_and_its_channels() {
        let mut t = GrantTable::new();
        let mut new = new_grant(1, None);
        new.enrolled_by = Some(InvitationId([7; 16]));
        let (a, _) = t.add(new, NOW).unwrap();
        let (b, _) = t.add(new_grant(2, None), NOW).unwrap();
        t.bind(ConnectionId(10), a, Way::Lan, NOW).unwrap();
        t.bind(ConnectionId(11), b, Way::Lan, NOW).unwrap();
        let before = t.get(a).cloned().unwrap();
        assert_eq!(before.revision, 1);

        let edit = t.set_role(a, 1, role("viewer"), UnixTime(1_500)).unwrap();
        assert!(edit.changed);
        assert_eq!(edit.revision, 2);
        let after = t.get(a).cloned().unwrap();
        assert_eq!(
            after,
            Grant {
                role: role("viewer"),
                revision: 2,
                ..before
            },
            "only the role and the revision change"
        );
        assert_eq!(t.binding(ConnectionId(10)), Some(a));
        assert_eq!(
            t.cut(a),
            vec![GrantEvent::CloseChannels {
                grant: a,
                channels: vec![ConnectionId(10)],
                code: ErrorCode::Cancelled
            }]
        );
        assert_eq!(t.binding(ConnectionId(10)), None);
        assert_eq!(t.binding(ConnectionId(11)), Some(b));
        assert_eq!(t.live_grant(&id(1), NOW).map(|g| g.id), Some(a));
    }

    #[test]
    fn a_stale_role_edit_is_refused_and_changes_nothing() {
        let mut t = GrantTable::new();
        let (a, _) = t.add(new_grant(1, None), NOW).unwrap();
        t.set_role(a, 1, role("viewer"), NOW).unwrap();
        assert_eq!(
            t.set_role(a, 1, role("owner"), NOW),
            Err(GrantError::RevisionConflict)
        );
        // Even naming the role it has, at an old revision.
        assert_eq!(
            t.set_role(a, 1, role("viewer"), NOW),
            Err(GrantError::RevisionConflict)
        );
        assert_eq!(
            t.get(a).map(|g| (g.role.clone(), g.revision)),
            Some((role("viewer"), 2))
        );
    }

    #[test]
    fn the_same_role_at_the_current_revision_is_not_a_change() {
        let mut t = GrantTable::new();
        let (a, _) = t.add(new_grant(1, None), NOW).unwrap();
        t.bind(ConnectionId(10), a, Way::Lan, NOW).unwrap();
        let edit = t.set_role(a, 1, Role::owner(), NOW).unwrap();
        assert!(!edit.changed);
        assert_eq!(edit.revision, 1);
        assert_eq!(t.binding(ConnectionId(10)), Some(a));
    }

    #[test]
    fn a_role_edit_needs_a_live_grant_and_a_revision_that_can_grow() {
        let mut t = GrantTable::new();
        let (a, _) = t.add(new_grant(1, Some(UnixTime(2_000))), NOW).unwrap();
        assert_eq!(
            t.set_role(a, 1, role("viewer"), UnixTime(2_000)),
            Err(GrantError::UnknownGrant)
        );
        assert_eq!(
            t.set_role(GrantId(99), 1, role("viewer"), NOW),
            Err(GrantError::UnknownGrant)
        );
        let mut top = t.get(a).cloned().unwrap();
        top.revision = u64::MAX;
        let mut t = GrantTable::restore(vec![top], Vec::new(), t.next_grant_id()).unwrap();
        assert_eq!(
            t.set_role(a, u64::MAX, role("viewer"), NOW),
            Err(GrantError::RevisionOverflow)
        );
        assert_eq!(t.get(a).map(|g| g.role.clone()), Some(Role::owner()));
    }

    fn with_ways(seed: u8, ways: WaySet) -> NewGrant {
        NewGrant {
            ways,
            ..new_grant(seed, None)
        }
    }

    /// A channel on a way its grant does not allow is never bound, and a
    /// grant needs at least one way.
    #[test]
    fn a_channel_on_a_way_the_grant_does_not_allow_is_never_bound() {
        // Control `grant-ways-ignored` binds it.
        let mut t = GrantTable::new();
        let (a, _) = t.add(with_ways(1, WaySet::only(Way::Tunnel)), NOW).unwrap();
        assert_eq!(
            t.bind(ConnectionId(1), a, Way::Lan, NOW),
            Err(GrantError::RouteNotAllowed)
        );
        assert_eq!(t.binding(ConnectionId(1)), None);
        t.bind(ConnectionId(2), a, Way::Tunnel, NOW).unwrap();
        assert_eq!(t.binding_way(ConnectionId(2)), Some(Way::Tunnel));
        assert_eq!(
            t.add(with_ways(2, WaySet::EMPTY), NOW).unwrap_err(),
            GrantError::NoWays
        );
    }

    /// A ways edit closes, with `ROUTE_NOT_ALLOWED`, only the device's
    /// channels on a way it took away; its other channels and every other
    /// device's stay. Every way may go, and the grant stays.
    #[test]
    fn a_ways_edit_closes_only_the_channels_on_a_removed_way() {
        // Control `ways-edit-keeps-connections` leaves the tunnel channel.
        let mut t = GrantTable::new();
        let (a, _) = t.add(with_ways(1, WaySet::ALL), NOW).unwrap();
        let (b, _) = t.add(with_ways(2, WaySet::ALL), NOW).unwrap();
        t.bind(ConnectionId(10), a, Way::Lan, NOW).unwrap();
        t.bind(ConnectionId(11), a, Way::Tunnel, NOW).unwrap();
        t.bind(ConnectionId(12), b, Way::Tunnel, NOW).unwrap();
        let before = t.get(a).cloned().unwrap();
        let ways = WaySet::of(&[Way::Lan, Way::Relay]);
        let closed = |channel| {
            vec![GrantEvent::CloseChannels {
                grant: a,
                channels: vec![ConnectionId(channel)],
                code: ErrorCode::RouteNotAllowed,
            }]
        };
        assert_eq!(t.set_peer_ways(&id(1), Some(ways)), closed(11));
        assert_eq!(
            t.get(a).cloned().unwrap(),
            Grant { ways, ..before },
            "only the ways change"
        );
        assert_eq!(t.binding(ConnectionId(10)), Some(a));
        assert_eq!(t.binding(ConnectionId(11)), None);
        assert_eq!(t.binding(ConnectionId(12)), Some(b));
        assert!(t.set_peer_ways(&id(1), Some(ways)).is_empty());
        assert_eq!(
            t.bind(ConnectionId(13), a, Way::Tunnel, NOW),
            Err(GrantError::RouteNotAllowed)
        );
        // Every way off: nothing gets in, the grant stays.
        assert_eq!(t.set_peer_ways(&id(1), Some(WaySet::EMPTY)), closed(10));
        assert_eq!(
            t.bind(ConnectionId(14), a, Way::Lan, NOW),
            Err(GrantError::RouteNotAllowed)
        );
        assert_eq!(t.live_grant(&id(1), NOW).map(|g| g.id), Some(a));
        t.set_peer_ways(&id(1), Some(WaySet::only(Way::Lan)));
        t.bind(ConnectionId(14), a, Way::Lan, NOW).unwrap();
        // No list: back on the ways it was made with.
        t.set_peer_ways(&id(1), None);
        assert_eq!(t.get(a).unwrap().ways, WaySet::ALL);
    }

    /// A new pairing of a device that has its list adds its ways to it, on
    /// every grant the device holds. A grant made any other way leaves the
    /// list as the owner set it.
    #[test]
    fn only_pairing_again_adds_to_the_devices_list() {
        let mut t = GrantTable::new();
        t.add(with_ways(1, WaySet::only(Way::Lan)), NOW).unwrap();
        let (a, _) = t.add(with_ways(1, WaySet::only(Way::Tunnel)), NOW).unwrap();
        assert_eq!(t.get(a).unwrap().ways, WaySet::only(Way::Tunnel));
        t.set_peer_ways(&id(1), Some(WaySet::only(Way::Relay)));
        let (b, _) = t.add(with_ways(1, WaySet::ALL), NOW).unwrap();
        assert_eq!(t.get(b).unwrap().ways, WaySet::only(Way::Relay));
        let mut again = with_ways(1, WaySet::only(Way::Lan));
        again.enrolled_by = Some(InvitationId([2; 16]));
        let (b, _) = t.add(again, NOW).unwrap();
        let both = WaySet::of(&[Way::Lan, Way::Relay]);
        assert_eq!(t.get(b).unwrap().ways, both);
        assert_eq!(t.get(b).unwrap().enrolled_ways, WaySet::only(Way::Lan));
        assert_eq!(t.peer_ways(&id(1)), Some(both));
        // A Pair with IP grant takes the list once it commits.
        let mut new = with_ways(1, WaySet::only(Way::Tailscale));
        new.enrolled_by = Some(InvitationId([3; 16]));
        let (c, _) = t
            .add_provisional(new, ConnectionId(5), Way::Tailscale, NOW)
            .unwrap();
        assert_eq!(t.get(b).unwrap().ways, both);
        t.commit(c, NOW).unwrap();
        assert_eq!(t.get(c).unwrap().ways, both.with(Way::Tailscale));
    }

    #[test]
    fn restore_refuses_a_grant_with_no_way() {
        let mut t = GrantTable::new();
        t.add(new_grant(1, None), NOW).unwrap();
        let mut grants: Vec<Grant> = t.grants().cloned().collect();
        grants[0].enrolled_ways = WaySet::EMPTY;
        assert_eq!(
            GrantTable::restore(grants, Vec::new(), t.next_grant_id()).err(),
            Some(GrantError::Inconsistent)
        );
    }

    #[test]
    fn restore_keeps_revisions_and_refuses_revision_zero() {
        let mut t = GrantTable::new();
        let (a, _) = t.add(new_grant(1, None), NOW).unwrap();
        t.set_role(a, 1, role("viewer"), NOW).unwrap();
        let grants: Vec<Grant> = t.grants().cloned().collect();
        let restored = GrantTable::restore(grants.clone(), Vec::new(), t.next_grant_id()).unwrap();
        assert_eq!(restored.get(a).map(|g| g.revision), Some(2));
        let mut zero = grants;
        zero[0].revision = 0;
        assert_eq!(
            GrantTable::restore(zero, Vec::new(), t.next_grant_id()).err(),
            Some(GrantError::Inconsistent)
        );
    }

    fn direct_grant(seed: u8, expires_at: Option<UnixTime>) -> NewGrant {
        NewGrant {
            role: role("viewer"),
            ways: WaySet::ALL,
            enrolled_by: Some(InvitationId([3; 16])),
            ..new_grant(seed, expires_at)
        }
    }

    /// Pair with IP (wire.md 10.9): a provisional grant leaves the
    /// identity's grant and its connections alone until it commits; then it
    /// replaces that grant in one step, with the same id and receipt.
    #[test]
    fn a_provisional_grant_replaces_the_old_one_only_when_it_commits() {
        let mut t = GrantTable::new();
        let (old, _) = t.add(new_grant(1, None), NOW).unwrap();
        t.bind(ConnectionId(1), old, Way::Lan, NOW).unwrap();
        t.bind(ConnectionId(2), old, Way::Lan, NOW).unwrap();
        let (p, events) = t
            .add_provisional(direct_grant(1, None), ConnectionId(2), Way::Lan, NOW)
            .unwrap();
        assert!(events.is_empty());
        assert_eq!(t.live_grant(&id(1), NOW).map(|g| g.id), Some(old));
        assert_eq!(t.provisional_grant(&id(1), NOW).map(|g| g.id), Some(p));
        assert_eq!(t.binding(ConnectionId(1)), Some(old));
        assert_eq!(t.binding(ConnectionId(2)), Some(p));
        assert!(t.get(p).is_none());

        let events = t.commit(p, NOW).unwrap();
        assert_eq!(
            events,
            vec![GrantEvent::CloseChannels {
                grant: old,
                channels: vec![ConnectionId(1)],
                code: ErrorCode::GrantRevoked
            }]
        );
        let now = t.live_grant(&id(1), NOW).cloned().unwrap();
        assert_eq!(now.id, p);
        assert_eq!(now.role, role("viewer"));
        assert_eq!(now.enrolled_by, Some(InvitationId([3; 16])));
        assert!(now.direct);
        assert_eq!(t.binding(ConnectionId(2)), Some(p));
        assert!(t.provisional_grant(&id(1), NOW).is_none());
        // Committing again does nothing.
        assert_eq!(t.commit(p, NOW), Ok(Vec::new()));
    }

    /// Everything that can fail is checked before the table changes: an
    /// expired provisional grant neither commits nor touches the old grant
    /// and its connections, and one that would be born expired is refused.
    #[test]
    fn a_failed_commit_keeps_the_old_grant_and_its_connections() {
        let mut t = GrantTable::new();
        let (old, _) = t.add(new_grant(1, None), NOW).unwrap();
        t.bind(ConnectionId(1), old, Way::Lan, NOW).unwrap();
        assert_eq!(
            t.add_provisional(direct_grant(1, Some(NOW)), ConnectionId(1), Way::Lan, NOW)
                .err(),
            Some(GrantError::Expired)
        );
        assert_eq!(t.binding(ConnectionId(1)), Some(old));
        let (p, _) = t
            .add_provisional(
                direct_grant(1, Some(UnixTime(2_000))),
                ConnectionId(2),
                Way::Lan,
                NOW,
            )
            .unwrap();
        assert_eq!(t.commit(p, UnixTime(2_000)), Err(GrantError::Expired));
        assert_eq!(
            t.live_grant(&id(1), UnixTime(2_000)).map(|g| g.id),
            Some(old)
        );
        assert_eq!(t.binding(ConnectionId(1)), Some(old));
        assert!(t.is_provisional(p));
        t.deny(id(1), NOW);
        assert!(!t.is_provisional(p));
        assert_eq!(t.binding(ConnectionId(2)), None);
    }

    /// A second provisional grant for the identity, enrolled on a
    /// connection step 2 had bound to the first one, replaces the first
    /// without closing that connection.
    #[test]
    fn a_new_provisional_grant_keeps_its_own_connection() {
        let mut t = GrantTable::new();
        let (first, _) = t
            .add_provisional(direct_grant(1, None), ConnectionId(1), Way::Lan, NOW)
            .unwrap();
        t.bind(ConnectionId(2), first, Way::Lan, NOW).unwrap();
        let (second, events) = t
            .add_provisional(direct_grant(1, None), ConnectionId(2), Way::Lan, NOW)
            .unwrap();
        assert_eq!(
            events,
            vec![GrantEvent::CloseChannels {
                grant: first,
                channels: vec![ConnectionId(1)],
                code: ErrorCode::GrantRevoked
            }]
        );
        assert_eq!(t.binding(ConnectionId(2)), Some(second));
        assert_eq!(t.channels(second), vec![ConnectionId(2)]);
    }

    #[test]
    fn provisional_grants_are_restored_beside_the_grants() {
        let mut t = GrantTable::new();
        t.add(new_grant(1, None), NOW).unwrap();
        let (p, _) = t
            .add_provisional(direct_grant(1, None), ConnectionId(1), Way::Lan, NOW)
            .unwrap();
        let grants: Vec<Grant> = t.grants().cloned().collect();
        let provisional: Vec<Grant> = t.provisional_grants().cloned().collect();
        let mut back = GrantTable::restore(grants.clone(), Vec::new(), t.next_grant_id()).unwrap();
        back.restore_provisional(provisional.clone()).unwrap();
        assert_eq!(back.provisional(p), t.provisional(p));
        assert!(back.commit(p, NOW).is_ok());
        let mut twice = GrantTable::restore(grants, Vec::new(), t.next_grant_id()).unwrap();
        let mut doubled = provisional.clone();
        doubled.extend(provisional);
        assert_eq!(
            twice.restore_provisional(doubled),
            Err(GrantError::Inconsistent)
        );
    }

    #[test]
    fn roles_are_validated() {
        assert!(Role::new("owner").is_ok());
        assert!(Role::new("team-admin2").is_ok());
        assert!(Role::new("").is_err());
        assert!(Role::new("Owner").is_err());
        assert!(Role::new(&"a".repeat(33)).is_err());
    }
}

#[cfg(test)]
mod account_tests {
    use super::*;
    use crate::account::{ListMember, MemberStatement, Order, SignedMember};
    use crate::identity::SoftwareKey;

    const ACCOUNT: AccountId = AccountId([0xa1; 16]);
    const NOW: UnixTime = UnixTime(1_000);
    const NOT_AFTER: UnixTime = UnixTime(90_000);

    fn member(seed: u8, kind: AccountKind) -> SignedMember {
        let id = SoftwareKey::from_secret_bytes(&[seed; 32]).unwrap();
        let statement = MemberStatement {
            account: ACCOUNT,
            endpoint: EndpointId([seed; 16]),
            plus_key: id.public_key(),
            identity: id.public_key(),
            agreement: id.public_key(),
            kind,
            issued_at: NOW,
        };
        SignedMember::sign(statement, &id).unwrap()
    }

    fn me_of(m: &SignedMember) -> Me {
        let s = m.statement();
        Me {
            account: s.account,
            endpoint: s.endpoint,
            identity: s.identity,
            agreement: s.agreement,
            kind: s.kind,
        }
    }

    fn list(members: &[&SignedMember], sequence: u64) -> VerifiedList {
        VerifiedList {
            order: Order { epoch: 1, sequence },
            issued_at: NOW,
            not_after: NOT_AFTER,
            list_not_after: NOT_AFTER,
            members: members
                .iter()
                .map(|m| ListMember {
                    member: (*m).clone(),
                    platform: "Android".into(),
                })
                .collect(),
            members_digest: [sequence as u8; 32],
        }
    }

    struct World {
        me: SignedMember,
        phone: SignedMember,
        other_computer: SignedMember,
    }

    fn world() -> World {
        World {
            me: member(1, AccountKind::Computer),
            phone: member(2, AccountKind::ClientApp),
            other_computer: member(3, AccountKind::Computer),
        }
    }

    fn id(m: &SignedMember) -> IdentityPublicKey {
        m.statement().identity
    }

    /// A table where the owner already allowed `phone` here as `owner`
    /// (a stored choice, §15), for the tests of everything else.
    fn allowed_table(phone: &SignedMember) -> GrantTable {
        let s = phone.statement();
        let mut t = GrantTable::new();
        t.restore_account(vec![AccountChoice {
            identity: s.identity,
            account: s.account,
            endpoint: s.endpoint,
            role: Role::owner(),
            chosen_at: NOW,
            via: None,
            intent: None,
            grant: None,
        }])
        .unwrap();
        t
    }

    #[test]
    fn automatic_computer_grants_are_limited_to_the_current_binding() {
        let w = world();
        let me = me_of(&w.me);
        let other = id(&w.other_computer);
        let all = list(&[&w.me, &w.phone, &w.other_computer], 1);
        let mut t = GrantTable::new();
        t.sync_account_with_computers(&all, &me, NOW, true, true);
        let g = t.live_grant(&other, NOW).expect("automatic computer");
        let gid = g.id;
        assert_eq!(g.role.as_str(), "work");
        assert_eq!(g.expires_at, None);
        assert!(t.live_grant(&me.identity, NOW).is_none());
        assert!(t.live_grant(&id(&w.phone), NOW).is_none());
        assert!(t.is_account_pending(&id(&w.phone)));
        assert!(!t.is_account_pending(&other));
        t.set_role(gid, 1, Role::owner(), NOW).unwrap();
        t.sync_account_with_computers(&all, &me, NOW, true, true);
        assert_eq!(t.live_grant(&other, NOW).unwrap().role, Role::owner());
        assert_eq!(t.account_choices().count(), 0);
        t.bind(ConnectionId(7), gid, Way::Lan, NOW).unwrap();
        let revoked = t.sync_account_with_computers(&all, &me, NOW, false, true);
        assert_eq!(
            revoked,
            vec![GrantEvent::CloseChannels {
                grant: gid,
                channels: vec![ConnectionId(7)],
                code: ErrorCode::GrantRevoked
            }]
        );
        assert!(t.live_grant(&other, NOW).is_none());
        t.sync_account_with_computers(&all, &me, NOW, true, true);
        assert_eq!(t.live_grant(&other, NOW).unwrap().role.as_str(), "work");
        let current = t.live_grant(&other, NOW).unwrap().id;
        let mut rebound = me.clone();
        rebound.endpoint = EndpointId([42; 16]);
        t.sync_account_with_computers(&all, &rebound, NOW, true, true);
        assert_ne!(t.live_grant(&other, NOW).unwrap().id, current);
        t.sync_account_with_computers(&list(&[&w.me], 2), &me, NOW, true, true);
        assert!(t.live_grant(&other, NOW).is_none());
        t.deny(other, NOW);
        t.sync_account_with_computers(&all, &me, NOW, true, true);
        assert!(t.live_grant(&other, NOW).is_none());
    }

    #[test]
    fn without_automatic_access_the_account_only_grants_the_allowed_phone() {
        // Control `account-grants-computer` gives the other computer one.
        let w = world();
        let mut t = allowed_table(&w.phone);
        t.sync_account(
            &list(&[&w.me, &w.phone, &w.other_computer], 1),
            &me_of(&w.me),
            NOW,
        );
        let g = t.live_grant(&id(&w.phone), NOW).expect("phone grant");
        assert_eq!(g.role, Role::owner());
        assert_eq!(g.expires_at, None);
        assert_eq!(g.authorizing_owner, account_owner(&ACCOUNT));
        assert!(matches!(g.source, GrantSource::Account { .. }));
        assert!(t.live_grant(&id(&w.other_computer), NOW).is_none());
        assert!(t.live_grant(&id(&w.me), NOW).is_none());
    }

    #[test]
    fn a_refresh_keeps_the_grant_and_a_leaver_is_closed_at_once() {
        // Control `account-keep-removed` leaves the unlinked phone in.
        let w = world();
        let me = me_of(&w.me);
        let mut t = allowed_table(&w.phone);
        t.sync_account(&list(&[&w.me, &w.phone], 1), &me, NOW);
        let gid = t.live_grant(&id(&w.phone), NOW).unwrap().id;
        t.bind(ConnectionId(7), gid, Way::Lan, NOW).unwrap();
        assert!(t
            .sync_account(&list(&[&w.me, &w.phone], 1), &me, NOW)
            .is_empty());
        assert_eq!(t.live_grant(&id(&w.phone), NOW).unwrap().id, gid);
        let events = t.sync_account(&list(&[&w.me], 2), &me, NOW);
        assert_eq!(
            events,
            vec![GrantEvent::CloseChannels {
                grant: gid,
                channels: vec![ConnectionId(7)],
                code: ErrorCode::GrantRevoked,
            }]
        );
        assert!(t.live_grant(&id(&w.phone), NOW).is_none());
    }

    /// The list's time runs out: who it let in stays in, with its
    /// connections and its role; nobody else gets in, and nobody is asked
    /// about. Only a newer list ends a link, also one past its own time.
    #[test]
    fn a_list_past_its_time_cuts_nobody_off_and_lets_nobody_new_in() {
        // Controls `account-outage-cuts-off` and `account-late-admission`.
        let w = world();
        let me = me_of(&w.me);
        let (phone, other) = (id(&w.phone), id(&w.other_computer));
        let (new_phone, new_computer) = (
            member(4, AccountKind::ClientApp),
            member(5, AccountKind::Computer),
        );
        let mut t = allowed_table(&w.phone);
        let all = list(&[&w.me, &w.phone, &w.other_computer], 1);
        t.sync_account_with_computers(&all, &me, NOW, true, true);
        let (at_phone, at_other) = (
            t.live_grant(&phone, NOW).unwrap().id,
            t.live_grant(&other, NOW).unwrap().id,
        );
        assert_eq!(t.next_expiry(), None);
        t.set_role(at_other, 1, Role::new("client").unwrap(), NOW)
            .unwrap();
        t.bind(ConnectionId(7), at_phone, Way::Lan, NOW).unwrap();
        t.bind(ConnectionId(8), at_other, Way::Lan, NOW).unwrap();
        assert!(t.tick(NOT_AFTER).is_empty());
        // The same list again, and a newer one with two new devices, both
        // past their time.
        let grown = list(
            &[
                &w.me,
                &w.phone,
                &w.other_computer,
                &new_phone,
                &new_computer,
            ],
            2,
        );
        for l in [&all, &grown] {
            let events = t.sync_account_with_computers(l, &me, NOT_AFTER, true, true);
            assert!(events.is_empty(), "{events:?}");
            assert_eq!(t.live_grant(&phone, NOT_AFTER).unwrap().id, at_phone);
            let kept = t.live_grant(&other, NOT_AFTER).unwrap();
            assert_eq!((kept.id, kept.role.as_str()), (at_other, "client"));
        }
        for new in [&new_phone, &new_computer] {
            assert!(t.live_grant(&id(new), NOT_AFTER).is_none());
            assert!(!t.is_account_pending(&id(new)));
            assert!(!t.request_account(&id(new), NOT_AFTER));
        }
        // In time by the clock, but known to be old: the same.
        t.sync_account_with_computers(&grown, &me, NOW, true, false);
        assert!(t.live_grant(&id(&new_computer), NOW).is_none());
        assert!(t.live_grant(&other, NOW).is_some());
        // A newer list without them ends their links, whatever its age.
        let events = t.sync_account_with_computers(&list(&[&w.me], 3), &me, NOT_AFTER, true, false);
        assert_eq!(events.len(), 2);
        assert!(t.live_grant(&phone, NOT_AFTER).is_none());
        assert!(t.live_grant(&other, NOT_AFTER).is_none());
        assert_eq!(t.account_let_in().count(), 0);
    }

    /// A phone waiting for Allow when the list's time runs out waits no
    /// more, and an answer that comes late allows nothing.
    #[test]
    fn nobody_is_allowed_once_the_lists_time_is_over() {
        // Control `account-late-admission` takes the late Allow.
        let w = world();
        let (me, phone) = (me_of(&w.me), id(&w.phone));
        let endpoint = w.phone.statement().endpoint;
        let mut t = GrantTable::new();
        t.sync_account(&list(&[&w.me, &w.phone], 1), &me, NOW);
        assert!(t.is_account_pending(&phone));
        assert_eq!(
            t.allow_account(&phone, &endpoint, Role::owner(), NOT_AFTER),
            Err(GrantError::UnknownGrant)
        );
        assert!(t.close_account_admission());
        assert!(!t.close_account_admission());
        assert!(!t.is_account_pending(&phone));
        assert!(t
            .allow_account(&phone, &endpoint, Role::owner(), NOW)
            .is_err());
        // The next list asks again.
        t.sync_account(&list(&[&w.me, &w.phone], 2), &me, NOW);
        assert!(t.is_account_pending(&phone));
    }

    /// After a restart the kept list brings back exactly who was let in,
    /// with the role the owner left it, and not a computer that linked
    /// again as another endpoint.
    #[test]
    fn who_was_let_in_is_let_in_again_after_a_restart() {
        // Control `account-let-in-role-forgotten` gives `work` back.
        let w = world();
        let (me, other) = (me_of(&w.me), id(&w.other_computer));
        let all = list(&[&w.me, &w.other_computer], 1);
        let mut t = GrantTable::new();
        t.sync_account_with_computers(&all, &me, NOW, true, true);
        let grant = t.live_grant(&other, NOW).unwrap().id;
        t.set_role(grant, 1, Role::new("client").unwrap(), NOW)
            .unwrap();
        let let_in: Vec<LetIn> = t.account_let_in().cloned().collect();
        let restarted = |let_in: Vec<LetIn>| {
            let mut t = GrantTable::restore(Vec::new(), Vec::new(), 10).unwrap();
            t.restore_let_in(let_in).unwrap();
            t.sync_account_with_computers(&all, &me, NOT_AFTER, true, false);
            t.live_grant(&other, NOT_AFTER)
                .map(|g| g.role.as_str().to_owned())
        };
        assert_eq!(restarted(let_in.clone()).as_deref(), Some("client"));
        assert_eq!(restarted(Vec::new()), None);
        let mut before = let_in.clone();
        before[0].endpoint = EndpointId([77; 16]);
        assert_eq!(restarted(before), None);
        let mut elsewhere = let_in.clone();
        elsewhere[0].local = EndpointId([77; 16]);
        assert_eq!(restarted(elsewhere), None);
        let mut twice = GrantTable::new();
        assert_eq!(
            twice.restore_let_in(vec![let_in[0].clone(), let_in[0].clone()]),
            Err(GrantError::Inconsistent)
        );
    }

    fn local_phone(w: &World, ways: WaySet) -> NewGrant {
        NewGrant {
            identity: id(&w.phone),
            name: "my phone".into(),
            role: Role::owner(),
            ways,
            authorizing_owner: OwnerRef([9; 16]),
            expires_at: None,
            enrolled_by: None,
        }
    }

    #[test]
    fn a_pairing_wins_over_a_listed_phone_not_allowed_here() {
        // Control `account-replaces-paired` lets the account replace it.
        let w = world();
        let me = me_of(&w.me);
        let mut t = GrantTable::new();
        let (local, _) = t.add(local_phone(&w, WaySet::ALL), NOW).unwrap();
        t.sync_account(&list(&[&w.me, &w.phone], 1), &me, NOW);
        assert_eq!(t.live_grant(&id(&w.phone), NOW).unwrap().id, local);
        assert!(!t.is_account_pending(&id(&w.phone)));
        // Unlinked from the account: the pairing stays.
        t.sync_account(&list(&[&w.me], 2), &me, NOW);
        assert_eq!(t.live_grant(&id(&w.phone), NOW).unwrap().id, local);
        assert_eq!(t.drop_account(), Vec::new());
        assert!(t.live_grant(&id(&w.phone), NOW).is_some());
    }

    /// The connections `events` close, with their grants.
    fn closed(events: &[GrantEvent]) -> Vec<(GrantId, Vec<ConnectionId>)> {
        events
            .iter()
            .map(
                |GrantEvent::CloseChannels {
                     grant, channels, ..
                 }| (*grant, channels.clone()),
            )
            .collect()
    }

    /// A phone paired over the tunnel, then allowed on the account, holds
    /// both grants: the pairing's is untouched, the account's lets it in on
    /// the ways the pairing leaves out, and each ends alone, closing only
    /// its own connections.
    #[test]
    fn a_pairing_and_an_account_grant_stand_side_by_side() {
        // Control `account-replaces-paired` ends the pairing.
        let w = world();
        let (me, phone) = (me_of(&w.me), id(&w.phone));
        let both = list(&[&w.me, &w.phone], 1);
        let mut t = allowed_table(&w.phone);
        let (local, _) = t
            .add(local_phone(&w, WaySet::only(Way::Tunnel)), NOW)
            .unwrap();
        t.bind(ConnectionId(4), local, Way::Tunnel, NOW).unwrap();
        assert_eq!(t.sync_account(&both, &me, NOW), Vec::new());
        assert_eq!(t.live_grant(&phone, NOW).unwrap().id, local);
        assert_eq!(t.live_local(&phone, NOW).unwrap().id, local);
        let account = t.live_account(&phone, NOW).unwrap().clone();
        assert_ne!(account.id, local);
        t.bind(ConnectionId(5), account.id, Way::Lan, NOW).unwrap();
        // A new pairing replaces the pairing alone.
        let (again, events) = t
            .add(local_phone(&w, WaySet::only(Way::Tunnel)), NOW)
            .unwrap();
        assert_eq!(closed(&events), vec![(local, vec![ConnectionId(4)])]);
        assert_eq!(t.live_account(&phone, NOW), Some(&account));
        t.bind(ConnectionId(6), again, Way::Tunnel, NOW).unwrap();
        // A role edit of one is that one's alone, and closes nothing.
        let edit = t
            .set_role(again, 1, Role::new("client").unwrap(), NOW)
            .unwrap();
        assert!(edit.changed);
        assert_eq!(t.binding(ConnectionId(6)), Some(again));
        assert_eq!(t.live_account(&phone, NOW), Some(&account));
        // The phone leaves the account: only the account's connection
        // closes.
        let events = t.sync_account(&list(&[&w.me], 2), &me, NOW);
        assert_eq!(closed(&events), vec![(account.id, vec![ConnectionId(5)])]);
        assert_eq!(t.binding(ConnectionId(6)), Some(again));
        assert!(t.live_account(&phone, NOW).is_none());
        // Allowed again, then the pairing ends: the account's grant answers
        // for the device.
        t.restore_account(allowed_table(&w.phone).account_choices().cloned().collect())
            .unwrap();
        t.sync_account(&both, &me, NOW);
        let account = t.live_account(&phone, NOW).unwrap().id;
        t.bind(ConnectionId(8), account, Way::Lan, NOW).unwrap();
        let events = t.remove(again);
        assert_eq!(closed(&events), vec![(again, vec![ConnectionId(6)])]);
        assert_eq!(t.live_grant(&phone, NOW).unwrap().id, account);
        // A block ends both at once.
        let (last, _) = t.add(local_phone(&w, WaySet::ALL), NOW).unwrap();
        t.bind(ConnectionId(9), last, Way::Lan, NOW).unwrap();
        let mut ended = closed(&t.deny(phone, NOW));
        ended.sort();
        let mut want = vec![
            (account, vec![ConnectionId(8)]),
            (last, vec![ConnectionId(9)]),
        ];
        want.sort();
        assert_eq!(ended, want);
        assert_eq!(t.live_grants(&phone, NOW).count(), 0);
    }

    /// Step 2 lets a device in under the first of its grants whose ways
    /// include the one it came in on; when none does, its pairing's grant
    /// refuses.
    #[test]
    fn a_connection_is_let_in_under_the_grant_that_allows_its_way() {
        use crate::authz::{decide, Arrival, Step2};
        let w = world();
        let phone = id(&w.phone);
        let mut t = allowed_table(&w.phone);
        t.sync_account(&list(&[&w.me, &w.phone], 1), &me_of(&w.me), NOW);
        let (local, _) = t
            .add(local_phone(&w, WaySet::only(Way::Tunnel)), NOW)
            .unwrap();
        let account = t.live_account(&phone, NOW).unwrap().id;
        let on = |way| decide(&t, &phone, Arrival::on(way), NOW);
        assert!(matches!(on(Way::Tunnel), Step2::Live { grant, .. } if grant == local));
        assert!(matches!(on(Way::Lan), Step2::Live { grant, .. } if grant == account));
        // The owner's list is one for both grants.
        t.set_peer_ways(&phone, Some(WaySet::of(&[Way::Tunnel, Way::Lan])));
        assert_eq!(
            decide(&t, &phone, Arrival::on(Way::Ssh), NOW),
            Step2::RouteNotAllowed { grant: local }
        );
    }

    /// Every way the account can take its grant back leaves the pairing
    /// and its connections.
    #[test]
    fn no_account_change_touches_a_pairing() {
        // Control `account-replaces-paired` ends the pairing.
        let w = world();
        let (me, other) = (me_of(&w.me), id(&w.other_computer));
        let both = list(&[&w.me, &w.other_computer], 1);
        type End = fn(&mut GrantTable, &World, &Me) -> Vec<GrantEvent>;
        let ends: [(&str, End); 3] = [
            ("left the account", |t, w, me| {
                t.sync_account_with_computers(&list(&[&w.me], 2), me, NOW, true, true)
            }),
            ("access off", |t, _, _| t.drop_account()),
            ("signed out", |t, _, _| t.forget_account()),
        ];
        for (what, end) in ends {
            let mut t = GrantTable::new();
            let mut paired = local_phone(&w, WaySet::ALL);
            paired.identity = other;
            let (local, _) = t.add(paired, NOW).unwrap();
            t.bind(ConnectionId(1), local, Way::Relay, NOW).unwrap();
            assert_eq!(
                t.sync_account_with_computers(&both, &me, NOW, true, true),
                Vec::new(),
                "{what}"
            );
            let account = t.live_account(&other, NOW).unwrap().id;
            t.bind(ConnectionId(2), account, Way::Relay, NOW).unwrap();
            assert_eq!(
                closed(&end(&mut t, &w, &me)),
                vec![(account, vec![ConnectionId(2)])],
                "{what}"
            );
            assert_eq!(t.live_grant(&other, NOW).unwrap().id, local, "{what}");
            assert_eq!(t.binding(ConnectionId(1)), Some(local), "{what}");
        }
    }

    /// An account device starts with every way. Its own list is followed
    /// once there is one, through a refresh, a restart and a new agreement
    /// key.
    #[test]
    fn an_account_device_has_every_way_until_its_list_says_otherwise() {
        let w = world();
        let me = me_of(&w.me);
        let other = id(&w.other_computer);
        let mut t = allowed_table(&w.phone);
        let all = list(&[&w.me, &w.phone, &w.other_computer], 1);
        assert!(t.account_members().is_none());
        t.sync_account_with_computers(&all, &me, NOW, true, true);
        let phone = id(&w.phone);
        let ways = |t: &GrantTable, who: &IdentityPublicKey| t.live_grant(who, NOW).unwrap().ways;
        assert_eq!(ways(&t, &phone), WaySet::ALL);
        assert_eq!(ways(&t, &other), WaySet::ALL);
        assert_eq!(
            t.account_members().unwrap(),
            &BTreeSet::from([id(&w.phone), other])
        );
        let wanted = WaySet::of(&[Way::Lan, Way::Tunnel]);
        let grant = t.live_grant(&other, NOW).unwrap().id;
        t.set_peer_ways(&other, Some(wanted));
        t.sync_account_with_computers(&all, &me, NOW, true, true);
        assert_eq!(ways(&t, &other), wanted);
        assert_eq!(t.live_grant(&other, NOW).unwrap().id, grant);
        let mut restarted = GrantTable::restore(Vec::new(), Vec::new(), t.next_grant_id()).unwrap();
        restarted.set_peer_ways(&other, Some(wanted));
        restarted.sync_account_with_computers(&all, &me, NOW, true, true);
        assert_eq!(ways(&restarted, &other), wanted);
        // Who is in the account is known only from a valid list, or once
        // the account ended here.
        t.drop_account();
        assert!(t.account_members().is_none());
        t.forget_account();
        assert!(t.account_members().unwrap().is_empty());
    }

    #[test]
    fn a_local_denial_blocks_an_account_phone_and_undeny_restores_it() {
        let w = world();
        let me = me_of(&w.me);
        let mut t = allowed_table(&w.phone);
        t.sync_account(&list(&[&w.me, &w.phone], 1), &me, NOW);
        t.deny(id(&w.phone), NOW);
        assert!(t.live_grant(&id(&w.phone), NOW).is_none());
        t.sync_account(&list(&[&w.me, &w.phone], 1), &me, NOW);
        assert!(t.live_grant(&id(&w.phone), NOW).is_none());
        // Lifted, it asks again: the block ended its choice, and nothing
        // allows an account phone but an explicit Allow.
        t.undeny(&id(&w.phone), NOW);
        assert!(t.live_grant(&id(&w.phone), NOW).is_none());
        assert!(t.is_account_pending(&id(&w.phone)));
        t.sync_account(&list(&[&w.me, &w.phone], 1), &me, NOW);
        assert!(t.live_grant(&id(&w.phone), NOW).is_none());
    }

    #[test]
    fn drop_account_removes_account_grants_and_keeps_the_choice() {
        let w = world();
        let mut t = allowed_table(&w.phone);
        t.sync_account(&list(&[&w.me, &w.phone], 1), &me_of(&w.me), NOW);
        let gid = t.live_grant(&id(&w.phone), NOW).unwrap().id;
        t.bind(ConnectionId(3), gid, Way::Lan, NOW).unwrap();
        assert_eq!(t.drop_account().len(), 1);
        assert!(t.live_grant(&id(&w.phone), NOW).is_none());
        assert_eq!(t.account_choices().count(), 1);
    }

    /// The next list gives the phone its grant back under the same id, and
    /// the table still tells that it was gone in between.
    #[test]
    fn a_grant_back_under_its_old_id_counts_as_returned() {
        let w = world();
        let mut t = allowed_table(&w.phone);
        t.sync_account(&list(&[&w.me, &w.phone], 1), &me_of(&w.me), NOW);
        let gid = t.live_grant(&id(&w.phone), NOW).unwrap().id;
        let before = t.returns(gid);
        t.sync_account(&list(&[&w.me, &w.phone], 2), &me_of(&w.me), NOW);
        assert_eq!(t.returns(gid), before, "it was never gone");
        t.drop_account();
        t.sync_account(&list(&[&w.me, &w.phone], 3), &me_of(&w.me), NOW);
        assert_eq!(t.live_grant(&id(&w.phone), NOW).unwrap().id, gid);
        assert_eq!(t.returns(gid), before + 1);
    }

    fn client() -> Role {
        Role::new("client").unwrap()
    }

    /// Account approval (§15): a listed phone with no choice gets no grant
    /// and is refused with `AWAITING_APPROVAL`; Allow grants the chosen
    /// role at once, and later lists keep it with no new prompt.
    #[test]
    fn a_new_account_phone_waits_for_allow_with_the_chosen_role() {
        let w = world();
        let me = me_of(&w.me);
        let phone2 = member(4, AccountKind::ClientApp);
        let mut t = GrantTable::new();
        t.sync_account(&list(&[&w.me, &w.phone, &phone2], 1), &me, NOW);
        assert!(t.live_grant(&id(&w.phone), NOW).is_none());
        assert!(t.is_account_pending(&id(&w.phone)));
        assert_eq!(t.account_pending().count(), 2);
        // It waits like any device with no grant (it may pair), and a
        // connection that asks for anything else is told it awaits Allow.
        assert_eq!(
            crate::authz::decide(&t, &id(&w.phone), crate::authz::Arrival::on(Way::Lan), NOW),
            crate::authz::Step2::AwaitJoinProof
        );
        let mut gate = crate::authz::ConnectionGate::open(
            ConnectionId(1),
            id(&w.phone),
            crate::authz::Arrival::on(Way::Lan),
            &mut t,
            NOW,
            crate::time::Millis(0),
        );
        assert_eq!(
            gate.check(crate::authz::Traffic::Stream),
            crate::authz::Verdict::Close(ErrorCode::AwaitingApproval)
        );
        let mut gate = crate::authz::ConnectionGate::open(
            ConnectionId(2),
            id(&w.phone),
            crate::authz::Arrival::on(Way::Lan),
            &mut t,
            NOW,
            crate::time::Millis(0),
        );
        // A join proof goes through: a pending phone may still pair.
        assert_eq!(
            gate.check(crate::authz::Traffic::JoinProof),
            crate::authz::Verdict::Allow
        );
        let mut gate = crate::authz::ConnectionGate::open(
            ConnectionId(3),
            id(&w.phone),
            crate::authz::Arrival::on(Way::Lan),
            &mut t,
            NOW,
            crate::time::Millis(0),
        );
        assert_eq!(
            gate.on_timeout(crate::time::Millis(u64::MAX)),
            Some(ErrorCode::AwaitingApproval)
        );
        // Connections that opened while waiting, refused after the answer:
        // allowed meanwhile, the next connection will do (`CANCELLED`);
        // blocked meanwhile, `NOT_AUTHORIZED`.
        let waiting = |c: u64, t: &mut GrantTable, who: IdentityPublicKey| {
            crate::authz::ConnectionGate::open(
                ConnectionId(c),
                who,
                crate::authz::Arrival::on(Way::Lan),
                t,
                NOW,
                crate::time::Millis(0),
            )
        };
        let mut allowed_meanwhile = waiting(4, &mut t, id(&w.phone));
        let mut blocked_meanwhile = waiting(5, &mut t, id(&phone2));
        t.allow_account(
            &id(&w.phone),
            &w.phone.statement().endpoint,
            Role::owner(),
            NOW,
        )
        .unwrap();
        assert_eq!(t.live_grant(&id(&w.phone), NOW).unwrap().ways, WaySet::ALL);
        allowed_meanwhile.refresh_refusal(&t, NOW);
        assert_eq!(
            allowed_meanwhile.check(crate::authz::Traffic::Stream),
            crate::authz::Verdict::Close(ErrorCode::Cancelled)
        );
        let mut blocked_table = t.clone();
        blocked_table.deny(id(&phone2), NOW);
        blocked_meanwhile.refresh_refusal(&blocked_table, NOW);
        assert_eq!(
            blocked_meanwhile.on_timeout(crate::time::Millis(u64::MAX)),
            Some(ErrorCode::NotAuthorized)
        );
        t.allow_account(&id(&phone2), &phone2.statement().endpoint, client(), NOW)
            .unwrap();
        let g = t.live_grant(&id(&w.phone), NOW).unwrap();
        assert_eq!((g.role.clone(), g.expires_at), (Role::owner(), None));
        assert_eq!(t.live_grant(&id(&phone2), NOW).unwrap().role, client());
        assert_eq!(t.account_pending().count(), 0);
        assert!(matches!(
            crate::authz::decide(&t, &id(&phone2), crate::authz::Arrival::on(Way::Lan), NOW),
            crate::authz::Step2::Live { .. }
        ));
        // The next list: same grants, nothing pending, no prompt.
        let gid = t.live_grant(&id(&w.phone), NOW).unwrap().id;
        assert!(t
            .sync_account(&list(&[&w.me, &w.phone, &phone2], 2), &me, NOW)
            .is_empty());
        assert_eq!(t.live_grant(&id(&w.phone), NOW).unwrap().id, gid);
        assert_eq!(t.live_grant(&id(&phone2), NOW).unwrap().role, client());
        assert_eq!(t.account_pending().count(), 0);
        // Allowing again, or something not pending, is refused.
        assert_eq!(
            t.allow_account(&id(&w.phone), &w.phone.statement().endpoint, client(), NOW),
            Err(GrantError::UnknownGrant)
        );
        assert_eq!(
            t.allow_account(
                &id(&w.other_computer),
                &w.other_computer.statement().endpoint,
                client(),
                NOW
            ),
            Err(GrantError::UnknownGrant)
        );
    }

    /// "Not now" changes nothing: the phone stays pending, list after list.
    #[test]
    fn not_now_leaves_the_phone_pending() {
        let w = world();
        let me = me_of(&w.me);
        let mut t = GrantTable::new();
        t.sync_account(&list(&[&w.me, &w.phone], 1), &me, NOW);
        let since = t.account_pending().next().unwrap().since;
        t.sync_account(&list(&[&w.me, &w.phone], 2), &me, UnixTime(2_000));
        let p = t.account_pending().next().unwrap();
        assert_eq!((p.identity, p.since), (id(&w.phone), since));
        assert!(t.live_grant(&id(&w.phone), UnixTime(2_000)).is_none());
    }

    /// Block uses the denial: nothing pending, no grant; after an undeny
    /// the phone asks again (its choice went with the block).
    #[test]
    fn a_blocked_account_phone_asks_again_after_unblock() {
        let w = world();
        let me = me_of(&w.me);
        let mut t = GrantTable::new();
        t.sync_account(&list(&[&w.me, &w.phone], 1), &me, NOW);
        t.allow_account(&id(&w.phone), &w.phone.statement().endpoint, client(), NOW)
            .unwrap();
        t.deny(id(&w.phone), NOW);
        assert!(t.live_grant(&id(&w.phone), NOW).is_none());
        assert_eq!(t.account_choices().count(), 0);
        t.sync_account(&list(&[&w.me, &w.phone], 2), &me, NOW);
        assert!(!t.is_account_pending(&id(&w.phone)));
        assert_eq!(
            crate::authz::decide(&t, &id(&w.phone), crate::authz::Arrival::on(Way::Lan), NOW),
            crate::authz::Step2::Close(ErrorCode::NotAuthorized)
        );
        t.undeny(&id(&w.phone), NOW);
        // Asked again at once, not at the next list.
        assert!(t.is_account_pending(&id(&w.phone)));
        assert!(t.live_grant(&id(&w.phone), NOW).is_none());
        t.sync_account(&list(&[&w.me, &w.phone], 3), &me, NOW);
        assert!(t.is_account_pending(&id(&w.phone)));
        assert!(t.live_grant(&id(&w.phone), NOW).is_none());
    }

    /// A phone blocked from its card (pending, no grant) is pending again
    /// as soon as the block is lifted, also when it was blocked between
    /// lists; one not on the list, or a lift with no denial, makes nothing
    /// pending.
    #[test]
    fn a_lifted_block_asks_the_listed_phone_again_at_once() {
        let w = world();
        let me = me_of(&w.me);
        let mut t = GrantTable::new();
        t.sync_account(&list(&[&w.me, &w.phone], 1), &me, NOW);
        assert!(t.is_account_pending(&id(&w.phone)));
        // Blocked from its card, between lists.
        t.deny(id(&w.phone), NOW);
        assert!(!t.is_account_pending(&id(&w.phone)));
        let later = UnixTime(NOW.0 + 5);
        assert!(t.undeny(&id(&w.phone), later));
        let p = t.account_pending().next().unwrap();
        assert_eq!(p.identity, id(&w.phone));
        assert_eq!(p.since, later, "a new card, not the old one");
        assert_eq!(p.endpoint, w.phone.statement().endpoint);
        // No denial: nothing changes.
        assert!(!t.undeny(&id(&w.phone), later));
        assert_eq!(t.account_pending().count(), 1);
        // Blocked, then the list drops it: lifted, it is not asked.
        t.deny(id(&w.phone), NOW);
        t.sync_account(&list(&[&w.me], 2), &me, NOW);
        assert!(t.undeny(&id(&w.phone), later));
        assert!(!t.is_account_pending(&id(&w.phone)));
    }

    /// An approval from another computer (§16) allows only a pending
    /// phone: never past a block, a pairing or a choice made here; the
    /// choice records the approver.
    #[test]
    fn an_allow_via_another_computer_only_ever_allows_a_pending_phone() {
        let w = world();
        let me = me_of(&w.me);
        let via = Some(w.other_computer.statement().endpoint);
        let ep = w.phone.statement().endpoint;
        let all = || list(&[&w.me, &w.phone, &w.other_computer], 1);

        let mut t = GrantTable::new();
        assert!(t.account_accept_shared());
        t.sync_account(&all(), &me, NOW);
        t.allow_account_via(&id(&w.phone), &ep, client(), via, NOW)
            .unwrap();
        let c = t.account_choices().next().unwrap();
        assert_eq!((c.via, &c.role), (via, &client()));
        // A choice is stored: another approval changes nothing.
        assert_eq!(
            t.allow_account_via(&id(&w.phone), &ep, Role::owner(), via, NOW),
            Err(GrantError::UnknownGrant)
        );
        assert_eq!(t.live_grant(&id(&w.phone), NOW).unwrap().role, client());

        // Blocked here.
        let mut t = GrantTable::new();
        t.sync_account(&all(), &me, NOW);
        t.deny(id(&w.phone), NOW);
        assert_eq!(
            t.allow_account_via(&id(&w.phone), &ep, client(), via, NOW),
            Err(GrantError::Denied)
        );

        // Paired here.
        let mut t = GrantTable::new();
        t.add(
            NewGrant {
                identity: id(&w.phone),
                name: "my phone".into(),
                role: Role::owner(),
                ways: WaySet::ALL,
                authorizing_owner: OwnerRef([9; 16]),
                expires_at: None,
                enrolled_by: None,
            },
            NOW,
        )
        .unwrap();
        t.sync_account(&all(), &me, NOW);
        assert_eq!(
            t.allow_account_via(&id(&w.phone), &ep, client(), via, NOW),
            Err(GrantError::UnknownGrant)
        );
        assert_eq!(
            t.live_grant(&id(&w.phone), NOW).unwrap().role,
            Role::owner()
        );

        t.set_account_accept_shared(false);
        assert!(!t.account_accept_shared());
    }

    /// Leaving the account list ends access and the choice: a return asks
    /// again.
    #[test]
    fn a_phone_that_leaves_the_list_loses_access_and_its_choice() {
        let w = world();
        let me = me_of(&w.me);
        let mut t = GrantTable::new();
        t.sync_account(&list(&[&w.me, &w.phone], 1), &me, NOW);
        let gid = t
            .allow_account(
                &id(&w.phone),
                &w.phone.statement().endpoint,
                Role::owner(),
                NOW,
            )
            .unwrap();
        t.bind(ConnectionId(5), gid, Way::Lan, NOW).unwrap();
        let events = t.sync_account(&list(&[&w.me], 2), &me, NOW);
        assert_eq!(
            events,
            vec![GrantEvent::CloseChannels {
                grant: gid,
                channels: vec![ConnectionId(5)],
                code: ErrorCode::GrantRevoked,
            }]
        );
        assert_eq!(t.account_choices().count(), 0);
        t.sync_account(&list(&[&w.me, &w.phone], 3), &me, NOW);
        assert!(t.is_account_pending(&id(&w.phone)));
    }

    /// Choices are what the caller stores: restored, the phone is granted
    /// at the first list with no prompt, also one past its time.
    #[test]
    fn stored_choices_survive_a_restart() {
        let w = world();
        let me = me_of(&w.me);
        let mut t = GrantTable::new();
        t.sync_account(&list(&[&w.me, &w.phone], 1), &me, NOW);
        t.allow_account(&id(&w.phone), &w.phone.statement().endpoint, client(), NOW)
            .unwrap();
        let first = t.live_grant(&id(&w.phone), NOW).unwrap().id;
        let choices: Vec<AccountChoice> = t.account_choices().cloned().collect();
        assert_eq!(
            choices[0].grant,
            Some(first),
            "the choice keeps its grant id"
        );
        let mut back = GrantTable::restore(Vec::new(), Vec::new(), t.next_grant_id()).unwrap();
        back.restore_account(choices.clone()).unwrap();
        back.sync_account(&list(&[&w.me, &w.phone], 2), &me, NOW);
        assert_eq!(back.live_grant(&id(&w.phone), NOW).unwrap().role, client());
        assert_eq!(
            back.live_grant(&id(&w.phone), NOW).unwrap().id,
            first,
            "a restart grants the same Allow under the same id"
        );
        assert_eq!(back.account_pending().count(), 0);
        // Restarted past the list's time: the same.
        let mut late = GrantTable::restore(Vec::new(), Vec::new(), t.next_grant_id()).unwrap();
        late.restore_account(choices.clone()).unwrap();
        late.sync_account(&list(&[&w.me, &w.phone], 3), &me, NOT_AFTER);
        assert_eq!(late.live_grant(&id(&w.phone), NOT_AFTER).unwrap().id, first);
        assert_eq!(late.account_pending().count(), 0);
        // A kept id the stored high-water mark does not cover is dropped.
        let mut low = GrantTable::restore(Vec::new(), Vec::new(), first.0).unwrap();
        low.restore_account(choices.clone()).unwrap();
        assert_eq!(low.account_choices().next().unwrap().grant, None);
        // Twice the same identity is inconsistent.
        let mut bad = GrantTable::new();
        let twice = vec![choices[0].clone(), choices[0].clone()];
        assert_eq!(bad.restore_account(twice), Err(GrantError::Inconsistent));
    }

    /// No account phone is ever granted without an explicit Allow: a new
    /// one waits, and a new Allow after a block is a new grant id.
    #[test]
    fn every_account_phone_needs_one_explicit_allow() {
        let w = world();
        let me = me_of(&w.me);
        let ep = w.phone.statement().endpoint;
        let mut t = GrantTable::new();
        t.sync_account(&list(&[&w.me, &w.phone], 1), &me, NOW);
        assert!(t.live_grant(&id(&w.phone), NOW).is_none());
        assert!(t.is_account_pending(&id(&w.phone)));
        let first = t.allow_account(&id(&w.phone), &ep, client(), NOW).unwrap();
        t.deny(id(&w.phone), NOW);
        t.undeny(&id(&w.phone), NOW);
        assert!(t.is_account_pending(&id(&w.phone)));
        let again = t.allow_account(&id(&w.phone), &ep, client(), NOW).unwrap();
        assert_ne!(first, again, "a new Allow is a new incarnation");
    }

    /// A computer of the account is asked about only once it dials here
    /// ("Your devices" Connect); then the same Allow as a phone grants it.
    #[test]
    fn a_computer_is_pending_only_after_it_asks() {
        let w = world();
        let me = me_of(&w.me);
        let other = id(&w.other_computer);
        let ep = w.other_computer.statement().endpoint;
        let mut t = GrantTable::new();
        let l = list(&[&w.me, &w.other_computer], 1);
        t.sync_account(&l, &me, NOW);
        assert!(!t.is_account_pending(&other));
        assert!(!t.request_account(&id(&w.me), NOW), "never this computer");
        assert!(t.request_account(&other, NOW));
        assert!(!t.request_account(&other, NOW), "already waiting");
        // A refresh keeps the request.
        t.sync_account(&l, &me, NOW);
        assert!(t.is_account_pending(&other));
        let gid = t.allow_account(&other, &ep, Role::owner(), NOW).unwrap();
        t.sync_account(&list(&[&w.me, &w.other_computer], 2), &me, NOW);
        assert_eq!(t.live_grant(&other, NOW).unwrap().id, gid);
        // It leaves the list: grant and request go.
        t.sync_account(&list(&[&w.me], 3), &me, NOW);
        assert!(t.live_grant(&other, NOW).is_none());
        t.sync_account(&l, &me, NOW);
        assert!(!t.is_account_pending(&other));
    }

    /// A waiting phone's retries bump `asked_at` at most once per quiet
    /// period.
    #[test]
    fn a_waiting_phone_asks_again_at_most_once_per_quiet_period() {
        let w = world();
        let mut t = GrantTable::new();
        t.sync_account(&list(&[&w.me, &w.phone], 1), &me_of(&w.me), NOW);
        let phone = id(&w.phone);
        assert_eq!(t.note_account_ask(&phone, NOW), None, "just asked");
        let later = UnixTime(NOW.0 + ACCOUNT_ASK_QUIET_SECS);
        assert_eq!(t.note_account_ask(&phone, later).unwrap().asked_at, later);
        assert_eq!(t.note_account_ask(&phone, UnixTime(later.0 + 1)), None);
        assert_eq!(t.account_pending().next().unwrap().asked_at, later);
        assert_eq!(t.note_account_ask(&id(&w.me), later), None);
    }

    /// An account grant the owner chose here takes role edits, and the
    /// stored choice follows, so the next list keeps the new role.
    #[test]
    fn a_chosen_account_grant_takes_role_edits() {
        let w = world();
        let me = me_of(&w.me);
        let mut t = GrantTable::new();
        t.sync_account(&list(&[&w.me, &w.phone], 1), &me, NOW);
        let gid = t
            .allow_account(
                &id(&w.phone),
                &w.phone.statement().endpoint,
                Role::owner(),
                NOW,
            )
            .unwrap();
        let edit = t.set_role(gid, 1, client(), NOW).unwrap();
        assert!(edit.changed);
        assert_eq!(t.account_choices().next().unwrap().role, client());
        t.sync_account(&list(&[&w.me, &w.phone], 2), &me, NOW);
        let g = t.live_grant(&id(&w.phone), NOW).unwrap();
        assert_eq!((g.id, g.role.clone()), (gid, client()));
    }

    /// The same phone, linked again: a new endpoint, so a new membership.
    fn rejoined(seed: u8, endpoint: u8) -> SignedMember {
        let id = SoftwareKey::from_secret_bytes(&[seed; 32]).unwrap();
        let statement = MemberStatement {
            account: ACCOUNT,
            endpoint: EndpointId([endpoint; 16]),
            plus_key: id.public_key(),
            identity: id.public_key(),
            agreement: id.public_key(),
            kind: AccountKind::ClientApp,
            issued_at: NOW,
        };
        SignedMember::sign(statement, &id).unwrap()
    }

    /// A choice is for one membership: a phone that left and joined again
    /// (a new endpoint), even between two lists, asks again, and an
    /// answer to the old card is refused.
    #[test]
    fn a_phone_that_left_and_rejoined_asks_again() {
        let w = world();
        let me = me_of(&w.me);
        let mut t = GrantTable::new();
        t.sync_account(&list(&[&w.me, &w.phone], 1), &me, NOW);
        let old_ep = w.phone.statement().endpoint;
        t.allow_account(&id(&w.phone), &old_ep, client(), NOW)
            .unwrap();
        let again = rejoined(2, 0x22);
        t.sync_account(&list(&[&w.me, &again], 2), &me, NOW);
        assert!(t.live_grant(&id(&w.phone), NOW).is_none());
        assert!(t.is_account_pending(&id(&w.phone)));
        assert_eq!(t.account_choices().count(), 0);
        // The old card's answer: refused, nothing granted.
        assert_eq!(
            t.allow_account(&id(&w.phone), &old_ep, client(), NOW),
            Err(GrantError::RevisionConflict)
        );
        assert!(t.live_grant(&id(&w.phone), NOW).is_none());
        // The new card's answer counts.
        t.allow_account(&id(&w.phone), &again.statement().endpoint, client(), NOW)
            .unwrap();
        assert_eq!(t.live_grant(&id(&w.phone), NOW).unwrap().role, client());
    }

    /// A choice made for another account (or another membership) grants
    /// nothing: the phone waits for an Allow on this account.
    #[test]
    fn a_choice_for_another_account_counts_for_nothing() {
        let w = world();
        let me = me_of(&w.me);
        let mut t = GrantTable::new();
        let other = AccountChoice {
            identity: id(&w.phone),
            account: AccountId([0xb2; 16]),
            endpoint: w.phone.statement().endpoint,
            role: Role::owner(),
            chosen_at: NOW,
            via: None,
            intent: None,
            grant: None,
        };
        t.restore_account(vec![other]).unwrap();
        t.sync_account(&list(&[&w.me, &w.phone], 1), &me, NOW);
        assert!(t.live_grant(&id(&w.phone), NOW).is_none());
        assert!(t.is_account_pending(&id(&w.phone)));
    }

    /// Pairing a pending phone ends its wait; a sign-out forgets the
    /// choices, a list that ran out keeps them.
    #[test]
    fn pairing_ends_the_wait_and_sign_out_forgets_choices() {
        let w = world();
        let me = me_of(&w.me);
        let mut t = GrantTable::new();
        let phone2 = member(4, AccountKind::ClientApp);
        t.sync_account(&list(&[&w.me, &w.phone, &phone2], 1), &me, NOW);
        t.add(
            NewGrant {
                identity: id(&w.phone),
                name: "paired phone".into(),
                role: Role::owner(),
                ways: WaySet::ALL,
                authorizing_owner: OwnerRef([9; 16]),
                expires_at: None,
                enrolled_by: None,
            },
            NOW,
        )
        .unwrap();
        assert!(!t.is_account_pending(&id(&w.phone)));
        assert!(matches!(
            crate::authz::decide(&t, &id(&w.phone), crate::authz::Arrival::on(Way::Lan), NOW),
            crate::authz::Step2::Live { .. }
        ));
        t.allow_account(&id(&phone2), &phone2.statement().endpoint, client(), NOW)
            .unwrap();
        t.drop_account();
        assert_eq!(t.account_choices().count(), 1, "kept when the list ran out");
        t.forget_account();
        assert_eq!(t.account_choices().count(), 0, "forgotten at sign-out");
        // Access off: nothing account-made is left to clear.
        assert!(!t.clear_account().0, "nothing left to clear");
        assert!(
            t.live_grant(&id(&w.phone), NOW).is_some(),
            "the pairing stays"
        );
    }
}

#[cfg(test)]
mod account_key_change_tests {
    use super::*;
    use crate::account::{ListMember, MemberStatement, Order, SignedMember};
    use crate::identity::SoftwareKey;

    const NOW: UnixTime = UnixTime(1_000);

    fn member(seed: u8, agreement: u8, kind: AccountKind) -> SignedMember {
        let id = SoftwareKey::from_secret_bytes(&[seed; 32]).unwrap();
        let agreement = SoftwareKey::from_secret_bytes(&[agreement; 32]).unwrap();
        let statement = MemberStatement {
            account: AccountId([0xa1; 16]),
            endpoint: EndpointId([seed; 16]),
            plus_key: id.public_key(),
            identity: id.public_key(),
            agreement: agreement.public_key(),
            kind,
            issued_at: NOW,
        };
        SignedMember::sign(statement, &id).unwrap()
    }

    fn list(members: &[&SignedMember], sequence: u64) -> VerifiedList {
        VerifiedList {
            order: Order { epoch: 1, sequence },
            issued_at: NOW,
            not_after: UnixTime(90_000),
            list_not_after: UnixTime(90_000),
            members: members
                .iter()
                .map(|m| ListMember {
                    member: (*m).clone(),
                    platform: "Android".into(),
                })
                .collect(),
            members_digest: [sequence as u8; 32],
        }
    }

    #[test]
    fn a_new_agreement_key_replaces_the_grant_and_closes_its_sessions() {
        let me = member(1, 101, AccountKind::Computer);
        let s = me.statement();
        let me = Me {
            account: s.account,
            endpoint: s.endpoint,
            identity: s.identity,
            agreement: s.agreement,
            kind: s.kind,
        };
        let me_member = member(1, 101, AccountKind::Computer);
        let (old, new) = (
            member(2, 102, AccountKind::ClientApp),
            member(2, 103, AccountKind::ClientApp),
        );
        let phone = old.statement().identity;
        let mut t = GrantTable::new();
        t.sync_account(&list(&[&me_member, &old], 1), &me, NOW);
        let ep = old.statement().endpoint;
        t.allow_account(&phone, &ep, Role::owner(), NOW).unwrap();
        let gid = t.live_grant(&phone, NOW).unwrap().id;
        t.bind(ConnectionId(9), gid, Way::Lan, NOW).unwrap();
        let events = t.sync_account(&list(&[&me_member, &new], 2), &me, NOW);
        assert_eq!(
            events,
            vec![GrantEvent::CloseChannels {
                grant: gid,
                channels: vec![ConnectionId(9)],
                code: ErrorCode::GrantRevoked,
            }]
        );
        assert_ne!(t.live_grant(&phone, NOW).unwrap().id, gid);
    }
}
