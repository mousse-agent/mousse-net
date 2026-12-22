//! Account trust (`docs/account-trust-design.md`): a client app signed in to
//! a Mousse Plus account gets full access to the account's computers.
//!
//! - **Member statement** (`mousse-account-member-v1`, §4.1): a device's own
//!   consent to belong to an account, signed by its identity key and built
//!   only by [`IdentityRecord::account_member`].
//! - **Device list** (`mousse-plus-devices-v1`, §4.2): Plus's signed list of
//!   an account's members. [`verify_list`] is the one place it is checked
//!   (§5.1); everything else acts only on a [`VerifiedList`].
//! - **Account key chain** (`mousse-plus-account-key-v1`, §4.3): the key a
//!   device pins on first use ([`KeyPin::first_use`]) and follows through
//!   chained rotations ([`KeyPin::advance`]).
//! - **Approval** (`mousse-account-approval-v1`, §16): one computer's Allow
//!   of an account client app, for the account's other computers it names,
//!   signed by that computer's identity key and built only by
//!   [`IdentityRecord::account_approval`]. [`verify_approval`] checks it
//!   against a [`VerifiedList`].
//! - **Pair material** (§7.1): the pair secret a client app and a computer
//!   both derive by ECDH, and the client's caller key for that computer.
//!
//! This is the one place Plus is a trust anchor: a computer grants full
//! access to the client apps of a list that verifies here, names the
//! computer itself and is fresh. Nothing else Plus signs or serves adds
//! trust.

use std::fmt;

use hkdf::Hkdf;
use p256::elliptic_curve::point::AffineCoordinates;
use rand_core::CryptoRng;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::cbor::{self, FieldError, Fields, Value};
use crate::grants::Role;
use crate::identity::{
    IdentityPublicKey, IdentityRecord, IdentitySigner, KeyError, PublicKey, RawSignature,
    SignatureError, SignerError, SoftwareKey,
};
use crate::pairmail::PairSecret;
use crate::time::UnixTime;

/// Domain of a member statement (identity-signed).
pub const MEMBER_DOMAIN: &str = "mousse-account-member-v1";
/// Domain of an account device list (signed by the account key).
pub const DEVICES_DOMAIN: &str = "mousse-plus-devices-v1";
/// Domain of an account key chain link.
pub const ACCOUNT_KEY_DOMAIN: &str = "mousse-plus-account-key-v1";
/// Domain of an approval of a client app for other computers
/// (identity-signed, §16).
pub const APPROVAL_DOMAIN: &str = "mousse-account-approval-v1";
/// The most computers one approval may name: every other member of a full
/// list.
pub const APPROVAL_TARGETS_MAX: usize = ACCOUNT_MEMBERS_MAX - 1;

/// The longest a device list may be valid: `not after − issued at`. The
/// owner's offline limit: a computer that cannot reach Plus fails closed
/// after it (design §5.3).
pub const ACCOUNT_LIST_MAX_LIFETIME_SECS: u64 = 86_400;
/// The most members a device list may name.
pub const ACCOUNT_MEMBERS_MAX: usize = 64;
/// The most links an account key chain may hold.
pub const ACCOUNT_KEY_CHAIN_MAX: usize = 32;
/// The longest platform text, in bytes.
pub const PLATFORM_MAX: usize = 64;

const PAIR_INFO: &[u8] = b"mousse-account-pair-v1";
const CALLER_INFO: &[u8] = b"mousse-account-caller-v1";

/// Length of an account id and of an endpoint id.
pub const ID_LEN: usize = 16;
/// Length of a key id.
pub const KEY_ID_LEN: usize = 8;

/// A Plus account id (16 bytes, from `GET /v1/account` key 6).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AccountId(pub [u8; ID_LEN]);

/// A Plus endpoint id (16 bytes).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EndpointId(pub [u8; ID_LEN]);

impl fmt::Debug for AccountId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AccountId({:02x}{:02x}…)", self.0[0], self.0[1])
    }
}

impl fmt::Debug for EndpointId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EndpointId({:02x}{:02x}…)", self.0[0], self.0[1])
    }
}

/// A key id: the first 8 bytes of SHA-256 of the SEC1 public key.
pub type KeyId = [u8; KEY_ID_LEN];

/// The key id of `key`.
pub fn key_id(key: &PublicKey) -> KeyId {
    let digest = Sha256::digest(key.as_bytes());
    let mut id = [0u8; KEY_ID_LEN];
    id.copy_from_slice(&digest[..KEY_ID_LEN]);
    id
}

/// What a device is on its account (§3). Computer links use §17. Client
/// apps still need an explicit Allow (§15).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AccountKind {
    /// A phone or other client app (0).
    ClientApp,
    /// A computer running the helper (1).
    Computer,
}

impl AccountKind {
    /// The wire value.
    pub fn code(self) -> u64 {
        match self {
            AccountKind::ClientApp => 0,
            AccountKind::Computer => 1,
        }
    }

    /// Parse a wire value.
    pub fn from_code(code: u64) -> Option<Self> {
        match code {
            0 => Some(AccountKind::ClientApp),
            1 => Some(AccountKind::Computer),
            _ => None,
        }
    }
}

/// Why a record, envelope or chain was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccountError {
    /// Not the expected canonical CBOR, or a field out of range.
    Format(FieldError),
    /// Key 1 is not the expected domain.
    WrongDomain,
    /// A public key is not an uncompressed P-256 point.
    BadKey,
    /// A signature is not raw, or does not verify.
    BadSignature(SignatureError),
    /// The kind is neither 0 nor 1.
    BadKind,
    /// The platform text is empty, too long or not UTF-8.
    BadPlatform,
    /// An approval's role is not a valid role name.
    BadRole,
    /// An approval's targets are empty, too many, not strictly ascending,
    /// or include the approver.
    BadTargets,
}

impl fmt::Display for AccountError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AccountError::Format(e) => write!(f, "malformed account record: {e}"),
            AccountError::WrongDomain => f.write_str("wrong account record domain"),
            AccountError::BadKey => f.write_str("account record names an invalid key"),
            AccountError::BadSignature(e) => write!(f, "account record signature: {e}"),
            AccountError::BadKind => f.write_str("unknown account kind"),
            AccountError::BadPlatform => f.write_str("bad platform text"),
            AccountError::BadRole => f.write_str("approval names an invalid role"),
            AccountError::BadTargets => f.write_str("approval targets out of range"),
        }
    }
}

impl std::error::Error for AccountError {}

impl From<FieldError> for AccountError {
    fn from(e: FieldError) -> Self {
        AccountError::Format(e)
    }
}

fn key(bytes: &[u8]) -> Result<PublicKey, AccountError> {
    PublicKey::from_sec1(bytes).map_err(|_| AccountError::BadKey)
}

fn envelope(record: &[u8], signature: &RawSignature) -> Vec<u8> {
    cbor::encode(&Value::Map(vec![
        (1, Value::Bytes(record.to_vec())),
        (2, Value::Bytes(signature.as_bytes().to_vec())),
    ]))
}

fn open_envelope(bytes: &[u8]) -> Result<(Vec<u8>, RawSignature), AccountError> {
    let mut f = Fields::decode(bytes)?;
    let record = f.bytes(1)?;
    let signature = RawSignature::from_slice(&f.bytes(2)?).map_err(AccountError::BadSignature)?;
    f.finish()?;
    Ok((record, signature))
}

fn open_record(bytes: &[u8], domain: &str) -> Result<Fields, AccountError> {
    let mut f = Fields::decode(bytes)?;
    if f.text(1)? != domain {
        return Err(AccountError::WrongDomain);
    }
    Ok(f)
}

// ---------------------------------------------------------------------------
// Member statement (§4.1)
// ---------------------------------------------------------------------------

/// A member statement: the device's own consent to belong to an account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberStatement {
    /// The account (key 2).
    pub account: AccountId,
    /// This device's endpoint (key 3).
    pub endpoint: EndpointId,
    /// This endpoint's Plus key (key 4).
    pub plus_key: PublicKey,
    /// The identity key that signs the statement (key 5).
    pub identity: IdentityPublicKey,
    /// The agreement key peers derive the pair secret with (key 6).
    pub agreement: PublicKey,
    /// Client app or computer (key 7).
    pub kind: AccountKind,
    /// When the device made it (key 8).
    pub issued_at: UnixTime,
}

impl MemberStatement {
    /// The canonical CBOR of the record.
    pub fn to_cbor(&self) -> Vec<u8> {
        cbor::encode(&Value::Map(vec![
            (1, Value::Text(MEMBER_DOMAIN.to_owned())),
            (2, Value::Bytes(self.account.0.to_vec())),
            (3, Value::Bytes(self.endpoint.0.to_vec())),
            (4, Value::Bytes(self.plus_key.as_bytes().to_vec())),
            (5, Value::Bytes(self.identity.as_bytes().to_vec())),
            (6, Value::Bytes(self.agreement.as_bytes().to_vec())),
            (7, Value::Uint(self.kind.code())),
            (8, Value::Uint(self.issued_at.0)),
        ]))
    }

    /// Parse a record: exactly keys 1 to 8, canonical.
    pub fn decode(bytes: &[u8]) -> Result<Self, AccountError> {
        let mut f = open_record(bytes, MEMBER_DOMAIN)?;
        let account = AccountId(f.fixed::<ID_LEN>(2)?);
        let endpoint = EndpointId(f.fixed::<ID_LEN>(3)?);
        let plus_key = key(&f.bytes(4)?)?;
        let identity = key(&f.bytes(5)?)?;
        let agreement = key(&f.bytes(6)?)?;
        let kind = AccountKind::from_code(f.uint(7)?).ok_or(AccountError::BadKind)?;
        let issued_at = UnixTime(f.uint(8)?);
        f.finish()?;
        Ok(Self {
            account,
            endpoint,
            plus_key,
            identity,
            agreement,
            kind,
            issued_at,
        })
    }
}

impl IdentityRecord {
    /// The identity record for `statement`: the only way an identity key
    /// signs a member statement.
    pub fn account_member(statement: &MemberStatement) -> Self {
        IdentityRecord::new(MEMBER_DOMAIN, statement.to_cbor())
    }
}

/// Why [`SignedMember::sign`] failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MemberSignError {
    /// The key is not the statement's identity key.
    WrongSigner,
    /// The key store failed.
    Signer(SignerError),
}

/// A signed member statement: the envelope `{1: record, 2: signature}`,
/// with its signature checked under the statement's own identity key.
#[derive(Clone, PartialEq, Eq)]
pub struct SignedMember {
    statement: MemberStatement,
    envelope: Vec<u8>,
}

impl fmt::Debug for SignedMember {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SignedMember({:?})", self.statement.endpoint)
    }
}

impl SignedMember {
    /// Sign `statement` with the device's identity key.
    pub fn sign(
        statement: MemberStatement,
        signer: &dyn IdentitySigner,
    ) -> Result<Self, MemberSignError> {
        if signer.public_key() != statement.identity {
            return Err(MemberSignError::WrongSigner);
        }
        let record = IdentityRecord::account_member(&statement);
        let signature = signer.sign(&record).map_err(MemberSignError::Signer)?;
        Ok(Self {
            envelope: envelope(record.as_bytes(), &signature),
            statement,
        })
    }

    /// Parse an envelope and check its signature under key 5.
    pub fn decode(bytes: &[u8]) -> Result<Self, AccountError> {
        let (record, signature) = open_envelope(bytes)?;
        let statement = MemberStatement::decode(&record)?;
        if cfg!(mousse_control = "account-member-unsigned") {
            // Must-fail control (tests only): skip the signature check.
        } else {
            statement
                .identity
                .verify(&record, &signature)
                .map_err(AccountError::BadSignature)?;
        }
        Ok(Self {
            statement,
            envelope: envelope(&record, &signature),
        })
    }

    /// The statement.
    pub fn statement(&self) -> &MemberStatement {
        &self.statement
    }

    /// The envelope bytes, as posted to Plus and listed back.
    pub fn envelope(&self) -> &[u8] {
        &self.envelope
    }
}

// ---------------------------------------------------------------------------
// Account key chain (§4.3)
// ---------------------------------------------------------------------------

/// One link of the account key chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyLink {
    /// The id of the key that signs this link (key 2): its own for
    /// generation 1, generation − 1's after.
    pub signer: KeyId,
    /// The generation (key 3), from 1.
    pub generation: u64,
    /// The account signing key of this generation (key 4).
    pub key: PublicKey,
    /// When Plus made it (key 5).
    pub issued_at: UnixTime,
    /// Until when lists signed by the previous generation's key stay valid
    /// (key 6). For generation 1, equal to `issued_at`.
    pub previous_until: UnixTime,
}

impl KeyLink {
    /// The canonical CBOR of the record.
    pub fn to_cbor(&self) -> Vec<u8> {
        cbor::encode(&Value::Map(vec![
            (1, Value::Text(ACCOUNT_KEY_DOMAIN.to_owned())),
            (2, Value::Bytes(self.signer.to_vec())),
            (3, Value::Uint(self.generation)),
            (4, Value::Bytes(self.key.as_bytes().to_vec())),
            (5, Value::Uint(self.issued_at.0)),
            (6, Value::Uint(self.previous_until.0)),
        ]))
    }

    /// Parse a record: exactly keys 1 to 6, canonical.
    pub fn decode(bytes: &[u8]) -> Result<Self, AccountError> {
        let mut f = open_record(bytes, ACCOUNT_KEY_DOMAIN)?;
        let signer = f.fixed::<KEY_ID_LEN>(2)?;
        let generation = f.uint(3)?;
        let key = key(&f.bytes(4)?)?;
        let issued_at = UnixTime(f.uint(5)?);
        let previous_until = UnixTime(f.uint(6)?);
        f.finish()?;
        Ok(Self {
            signer,
            generation,
            key,
            issued_at,
            previous_until,
        })
    }

    /// Sign this link with `signer` (Plus's side, the double and vectors).
    pub fn sign(&self, signer: &SoftwareKey) -> Vec<u8> {
        let record = self.to_cbor();
        envelope(&record, &signer.sign_raw(&record))
    }
}

/// Why a key chain was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainError {
    /// No links.
    Empty,
    /// More than [`ACCOUNT_KEY_CHAIN_MAX`] links.
    TooLong,
    /// A link is malformed.
    Link(usize, AccountError),
    /// Link `i` is not generation `i + 1`.
    Generation(usize),
    /// Link `i` names a signer that is not the key before it (or, for the
    /// first, not its own key).
    Signer(usize),
    /// Link `i`'s `previous until` is before its `issued at` (or, for the
    /// first, differs from it).
    PreviousUntil(usize),
    /// The chain no longer holds the pinned key at the pinned generation:
    /// Plus started a new chain. Account access stops until the device
    /// signs in again (§4.3).
    KeyChanged,
}

impl fmt::Display for ChainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ChainError::Empty => f.write_str("empty account key chain"),
            ChainError::TooLong => f.write_str("account key chain too long"),
            ChainError::Link(i, e) => write!(f, "account key link {i}: {e}"),
            ChainError::Generation(i) => write!(f, "account key link {i}: wrong generation"),
            ChainError::Signer(i) => write!(f, "account key link {i}: wrong signer"),
            ChainError::PreviousUntil(i) => write!(f, "account key link {i}: bad previous until"),
            ChainError::KeyChanged => f.write_str("the account key changed; sign in again"),
        }
    }
}

impl std::error::Error for ChainError {}

/// Check a whole chain (generation 1 first) and return its links.
pub fn verify_chain(chain: &[Vec<u8>]) -> Result<Vec<KeyLink>, ChainError> {
    if chain.is_empty() {
        return Err(ChainError::Empty);
    }
    if chain.len() > ACCOUNT_KEY_CHAIN_MAX {
        return Err(ChainError::TooLong);
    }
    let mut links: Vec<KeyLink> = Vec::with_capacity(chain.len());
    for (i, bytes) in chain.iter().enumerate() {
        let (record, signature) = open_envelope(bytes).map_err(|e| ChainError::Link(i, e))?;
        let link = KeyLink::decode(&record).map_err(|e| ChainError::Link(i, e))?;
        if link.generation != i as u64 + 1 {
            return Err(ChainError::Generation(i));
        }
        let signer = match links.last() {
            None => {
                if link.previous_until != link.issued_at {
                    return Err(ChainError::PreviousUntil(i));
                }
                link.key
            }
            Some(prev) => {
                if link.previous_until < link.issued_at {
                    return Err(ChainError::PreviousUntil(i));
                }
                prev.key
            }
        };
        if link.signer != key_id(&signer) {
            return Err(ChainError::Signer(i));
        }
        if i > 0 && cfg!(mousse_control = "account-unchained-key") {
            // Must-fail control (tests only): a later link counts without
            // its predecessor's signature.
        } else {
            signer
                .verify(&record, &signature)
                .map_err(|e| ChainError::Link(i, AccountError::BadSignature(e)))?;
        }
        links.push(link);
    }
    Ok(links)
}

/// The account key a device has pinned: the newest link it accepted, and
/// the key before it while that one is still valid.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyPin {
    /// The pinned generation.
    pub generation: u64,
    /// The pinned key.
    pub key: PublicKey,
    /// The previous generation's key and until when lists it signed count.
    pub previous: Option<(PublicKey, UnixTime)>,
    /// The key ids of generations 1 to `generation`: a later chain must
    /// start with exactly these, or it is a new chain.
    pub history: Vec<KeyId>,
}

impl KeyPin {
    fn of(links: &[KeyLink]) -> Self {
        let last = links.last().expect("a verified chain is not empty");
        let previous = links
            .len()
            .checked_sub(2)
            .map(|i| (links[i].key, last.previous_until));
        Self {
            generation: last.generation,
            key: last.key,
            previous,
            history: links.iter().map(|l| key_id(&l.key)).collect(),
        }
    }

    /// First use: trust the chain fetched over HTTPS from the configured
    /// Plus origin, and pin its newest key.
    pub fn first_use(chain: &[Vec<u8>]) -> Result<Self, ChainError> {
        Ok(Self::of(&verify_chain(chain)?))
    }

    /// Follow a chained rotation. The chain must start with the pinned
    /// chain (every generation up to the shorter of the two); anything
    /// else is a new chain, [`ChainError::KeyChanged`]. A genuine prefix
    /// that ends at or below the pin changes nothing.
    pub fn advance(&self, chain: &[Vec<u8>]) -> Result<Self, ChainError> {
        let links = verify_chain(chain)?;
        let prefix_differs = links
            .iter()
            .zip(&self.history)
            .any(|(link, id)| key_id(&link.key) != *id);
        let at = (self.generation - 1) as usize;
        if prefix_differs || links.get(at).is_some_and(|l| l.key != self.key) {
            return Err(ChainError::KeyChanged);
        }
        if links.len() <= at + 1 {
            return Ok(self.clone());
        }
        Ok(Self::of(&links))
    }

    /// The key a list naming `id` must verify under at `now`, if any, and
    /// for the previous key the time its lists stop counting.
    pub fn key_for(&self, id: &KeyId, now: UnixTime) -> Option<(&PublicKey, Option<UnixTime>)> {
        if *id == key_id(&self.key) {
            return Some((&self.key, None));
        }
        match &self.previous {
            Some((key, until)) if now < *until && *id == key_id(key) => Some((key, Some(*until))),
            _ => None,
        }
    }

    /// The canonical CBOR, for storing the pin: `{1: generation, 2: key,
    /// 3: previous key (optional), 4: previous until (with 3), 5: the key
    /// ids of generations 1 to `generation`}`.
    pub fn to_cbor(&self) -> Vec<u8> {
        let mut map = vec![
            (1, Value::Uint(self.generation)),
            (2, Value::Bytes(self.key.as_bytes().to_vec())),
        ];
        if let Some((key, until)) = &self.previous {
            map.push((3, Value::Bytes(key.as_bytes().to_vec())));
            map.push((4, Value::Uint(until.0)));
        }
        map.push((
            5,
            Value::Array(
                self.history
                    .iter()
                    .map(|id| Value::Bytes(id.to_vec()))
                    .collect(),
            ),
        ));
        cbor::encode(&Value::Map(map))
    }

    /// Parse a stored pin.
    pub fn decode(bytes: &[u8]) -> Result<Self, AccountError> {
        let mut f = Fields::decode(bytes)?;
        let generation = f.uint(1)?;
        if generation == 0 {
            return Err(AccountError::Format(FieldError::Invalid(1)));
        }
        let pinned = key(&f.bytes(2)?)?;
        let previous = match f.optional(3) {
            Some(Value::Bytes(b)) => Some((key(&b)?, UnixTime(f.uint(4)?))),
            Some(_) => return Err(AccountError::Format(FieldError::WrongType(3))),
            None => None,
        };
        let history: Vec<KeyId> = f
            .array(5)?
            .into_iter()
            .map(|v| match v {
                Value::Bytes(b) => b.try_into().map_err(|_| FieldError::Invalid(5)),
                _ => Err(FieldError::WrongType(5)),
            })
            .collect::<Result<_, _>>()?;
        f.finish()?;
        if history.len() as u64 != generation || history.last() != Some(&key_id(&pinned)) {
            return Err(AccountError::Format(FieldError::Invalid(5)));
        }
        Ok(Self {
            generation,
            key: pinned,
            previous,
            history,
        })
    }
}

// ---------------------------------------------------------------------------
// Device list (§4.2) and its verification (§5.1)
// ---------------------------------------------------------------------------

/// A list's order: `(epoch, sequence)`, compared in that order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Order {
    /// Raised by every Plus restore.
    pub epoch: u64,
    /// Per account, +1 on every member change.
    pub sequence: u64,
}

/// One member as a list carries it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListMember {
    /// The member's own signed statement.
    pub member: SignedMember,
    /// Plus's platform text, unsigned, display only.
    pub platform: String,
}

/// An account device list (Plus's side, the double and vectors build it).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceList {
    /// The id of the signing key (key 2).
    pub key_id: KeyId,
    /// The account (key 3).
    pub account: AccountId,
    /// The order (keys 4 and 5).
    pub order: Order,
    /// When Plus signed it (key 6).
    pub issued_at: UnixTime,
    /// When it stops counting (key 7).
    pub not_after: UnixTime,
    /// The members, in endpoint-id order (key 8).
    pub members: Vec<ListMember>,
}

fn members_value(members: &[ListMember]) -> Value {
    Value::Array(
        members
            .iter()
            .map(|m| {
                Value::Map(vec![
                    (1, Value::Bytes(m.member.envelope().to_vec())),
                    (2, Value::Text(m.platform.clone())),
                ])
            })
            .collect(),
    )
}

impl DeviceList {
    /// The canonical CBOR of the record.
    pub fn to_cbor(&self) -> Vec<u8> {
        cbor::encode(&Value::Map(vec![
            (1, Value::Text(DEVICES_DOMAIN.to_owned())),
            (2, Value::Bytes(self.key_id.to_vec())),
            (3, Value::Bytes(self.account.0.to_vec())),
            (4, Value::Uint(self.order.epoch)),
            (5, Value::Uint(self.order.sequence)),
            (6, Value::Uint(self.issued_at.0)),
            (7, Value::Uint(self.not_after.0)),
            (8, members_value(&self.members)),
        ]))
    }

    /// Sign the list with `key`; sets nothing, so `key_id` must be `key`'s.
    pub fn sign(&self, key: &SoftwareKey) -> Vec<u8> {
        let record = self.to_cbor();
        envelope(&record, &key.sign_raw(&record))
    }
}

/// Who is verifying a list: the device's own stored account and keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Me {
    /// The account this device signed its statement for.
    pub account: AccountId,
    /// This device's endpoint.
    pub endpoint: EndpointId,
    /// This device's identity key.
    pub identity: IdentityPublicKey,
    /// This device's agreement key.
    pub agreement: PublicKey,
    /// This device's kind.
    pub kind: AccountKind,
}

/// What a device remembers of the newest list it authenticated (its
/// replay checkpoint), kept across drops and expiry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Last {
    /// Its order.
    pub order: Order,
    /// SHA-256 of its members (the canonical CBOR of key 8).
    pub members_digest: [u8; 32],
    /// Its own `not after`: a list at the same order may not move it back.
    pub not_after: UnixTime,
}

/// A list that passed every check of §5.1.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedList {
    /// Its order.
    pub order: Order,
    /// When Plus signed it.
    pub issued_at: UnixTime,
    /// When it stops letting anybody new in. For a list signed by the
    /// previous key, no later than that key's `previous until`. Devices let
    /// in before stay in (§5.3).
    pub not_after: UnixTime,
    /// The list's own `not after` (key 7).
    pub list_not_after: UnixTime,
    /// Every member, this device included.
    pub members: Vec<ListMember>,
    /// SHA-256 of key 8.
    pub members_digest: [u8; 32],
}

impl VerifiedList {
    /// What to remember for the next list's order check.
    pub fn last(&self) -> Last {
        Last {
            order: self.order,
            members_digest: self.members_digest,
            not_after: self.list_not_after,
        }
    }

    /// The members of `kind`, other than `me`.
    pub fn others<'a>(
        &'a self,
        me: &'a Me,
        kind: AccountKind,
    ) -> impl Iterator<Item = &'a MemberStatement> + 'a {
        self.members
            .iter()
            .map(|m| m.member.statement())
            .filter(move |s| s.kind == kind && s.identity != me.identity)
    }
}

/// Why a list was refused (§5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListError {
    /// Step 1: malformed list or envelope.
    Format(AccountError),
    /// Step 1: the key id is neither the pinned key's nor a still-valid
    /// previous key's.
    UnknownKey,
    /// Step 1: the signature does not verify.
    BadSignature,
    /// Step 2: `issued at` is ahead of this device's clock by more than the
    /// skew.
    NotYetValid,
    /// Step 2: `not after` has passed.
    Expired,
    /// Step 2: `not after` is not after `issued at`, or too far after it.
    Lifetime,
    /// Step 3: the list is for another account.
    OtherAccount,
    /// Step 4: the order is below the last accepted one, or the same with
    /// an earlier `not after`.
    Stale,
    /// Step 4: the order equals the last accepted one with other members.
    Inconsistent,
    /// Step 5: member `i` is malformed or its signature does not verify.
    Member(usize, AccountError),
    /// Step 5: member `i` names another account.
    MemberAccount(usize),
    /// Step 5: members out of endpoint-id order, or an endpoint id or
    /// identity key twice.
    Duplicate,
    /// Step 5: more than [`ACCOUNT_MEMBERS_MAX`] members.
    TooMany,
    /// Step 6: the list does not name this device as it is. It passed
    /// every other check, so its checkpoint replaces the last one: an
    /// older list that named this device never counts again.
    NotMember(Last),
}

impl ListError {
    /// Whether the stored list and every account grant must be dropped
    /// rather than this list merely ignored: only a newer signed list that
    /// does not name this device ends its links. A list for another
    /// account, or one that contradicts the last, is a fault of whoever
    /// served it.
    pub fn drops_access(self) -> bool {
        matches!(self, ListError::NotMember(_))
    }
}

impl fmt::Display for ListError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ListError::Format(e) => write!(f, "malformed device list: {e}"),
            ListError::UnknownKey => f.write_str("device list signed by an unpinned key"),
            ListError::BadSignature => f.write_str("device list signature does not verify"),
            ListError::NotYetValid => f.write_str("device list issued in the future"),
            ListError::Expired => f.write_str("device list expired"),
            ListError::Lifetime => f.write_str("device list lifetime out of range"),
            ListError::OtherAccount => f.write_str("device list for another account"),
            ListError::Stale => f.write_str("device list older than the last one"),
            ListError::Inconsistent => f.write_str("device list contradicts the last one"),
            ListError::Member(i, e) => write!(f, "device list member {i}: {e}"),
            ListError::MemberAccount(i) => write!(f, "device list member {i}: another account"),
            ListError::Duplicate => f.write_str("device list members repeat or are out of order"),
            ListError::TooMany => f.write_str("device list has too many members"),
            ListError::NotMember(_) => f.write_str("device list does not name this device"),
        }
    }
}

impl std::error::Error for ListError {}

/// Where a device list came from, which decides the clock its times are
/// checked by (design §5.1, §5.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ListFrom {
    /// Plus, now.
    Plus { now: UnixTime, skew_secs: u64 },
    /// Another computer of the account, now: it may be past its `not
    /// after` (it still says who left), but its signer may not.
    Peer { now: UnixTime, skew_secs: u64 },
    /// This device's own disk: checked by the time it was issued at.
    Kept,
}

/// Check a device list Plus served (design §5.1), in order; any failure
/// refuses it.
pub fn verify_list(
    bytes: &[u8],
    pin: &KeyPin,
    me: &Me,
    last: Option<&Last>,
    now: UnixTime,
    skew_secs: u64,
) -> Result<VerifiedList, ListError> {
    verify_list_from(bytes, pin, me, last, ListFrom::Plus { now, skew_secs })
}

/// Check a device list another computer of the account handed over (design
/// §5.3): as [`verify_list`], except that a list past its `not after` is
/// not refused, since a newer one still says who left. The caller lets
/// nobody new in on such a list ([`VerifiedList::not_after`]). The key that
/// signed it must count now: an account key past its end signs nothing.
pub fn verify_peer_list(
    bytes: &[u8],
    pin: &KeyPin,
    me: &Me,
    last: Option<&Last>,
    now: UnixTime,
    skew_secs: u64,
) -> Result<VerifiedList, ListError> {
    verify_list_from(bytes, pin, me, last, ListFrom::Peer { now, skew_secs })
}

/// Check the device list this device verified before and kept on its own
/// disk (design §5.3), against the pin it was verified under then. Its
/// times are read as when it was issued: how long ago that was says
/// nothing against the devices it let in.
pub fn verify_kept_list(bytes: &[u8], pin: &KeyPin, me: &Me) -> Result<VerifiedList, ListError> {
    verify_list_from(bytes, pin, me, None, ListFrom::Kept)
}

fn verify_list_from(
    bytes: &[u8],
    pin: &KeyPin,
    me: &Me,
    last: Option<&Last>,
    from: ListFrom,
) -> Result<VerifiedList, ListError> {
    // 1. Parse, domain, key, signature.
    let (record, signature) = open_envelope(bytes).map_err(ListError::Format)?;
    let mut f = open_record(&record, DEVICES_DOMAIN).map_err(ListError::Format)?;
    let field = |e: FieldError| ListError::Format(AccountError::Format(e));
    let kid = f.fixed::<KEY_ID_LEN>(2).map_err(field)?;
    let account = AccountId(f.fixed::<ID_LEN>(3).map_err(field)?);
    let order = Order {
        epoch: f.uint(4).map_err(field)?,
        sequence: f.uint(5).map_err(field)?,
    };
    if order.epoch == 0 {
        return Err(field(FieldError::Invalid(4)));
    }
    if order.sequence == 0 {
        return Err(field(FieldError::Invalid(5)));
    }
    let issued_at = UnixTime(f.uint(6).map_err(field)?);
    let not_after = UnixTime(f.uint(7).map_err(field)?);
    let raw_members = f.array(8).map_err(field)?;
    f.finish().map_err(field)?;
    if raw_members.len() > ACCOUNT_MEMBERS_MAX {
        return Err(ListError::TooMany);
    }
    let (now, skew_secs) = match from {
        ListFrom::Plus { now, skew_secs } | ListFrom::Peer { now, skew_secs } => (now, skew_secs),
        ListFrom::Kept => (issued_at, 0),
    };
    // Must-fail control (tests only): a peer's list counts whenever its
    // key counted at the time it names.
    let signed_at = match from {
        ListFrom::Peer { .. } if cfg!(mousse_control = "account-peer-list-old-key") => issued_at,
        _ => now,
    };
    let (signer, signer_until) = pin.key_for(&kid, signed_at).ok_or(ListError::UnknownKey)?;
    if cfg!(mousse_control = "account-any-signer") {
        // Must-fail control (tests only): skip the list signature.
    } else {
        signer
            .verify(&record, &signature)
            .map_err(|_| ListError::BadSignature)?;
    }

    // 2. Times.
    if issued_at.0 > now.0.saturating_add(skew_secs) {
        return Err(ListError::NotYetValid);
    }
    if not_after <= issued_at || not_after.0 - issued_at.0 > ACCOUNT_LIST_MAX_LIFETIME_SECS {
        return Err(ListError::Lifetime);
    }
    if now >= not_after && !matches!(from, ListFrom::Peer { .. }) {
        return Err(ListError::Expired);
    }

    // 3. The account.
    if account != me.account && !cfg!(mousse_control = "account-foreign-account") {
        return Err(ListError::OtherAccount);
    }

    // 4. The order.
    let members_digest: [u8; 32] =
        Sha256::digest(cbor::encode(&Value::Array(raw_members.clone()))).into();
    if let Some(last) = last {
        if cfg!(mousse_control = "account-old-order") {
            // Must-fail control (tests only): any order is accepted.
        } else if order < last.order {
            return Err(ListError::Stale);
        } else if order == last.order && members_digest != last.members_digest {
            return Err(ListError::Inconsistent);
        } else if order == last.order && not_after < last.not_after {
            return Err(ListError::Stale);
        }
    }

    // 5. Every member.
    let mut members: Vec<ListMember> = Vec::with_capacity(raw_members.len());
    for (i, raw) in raw_members.into_iter().enumerate() {
        let mut m =
            Fields::from_value(raw).map_err(|e| ListError::Member(i, AccountError::Format(e)))?;
        let env = m
            .bytes(1)
            .map_err(|e| ListError::Member(i, AccountError::Format(e)))?;
        let platform = m
            .text(2)
            .map_err(|e| ListError::Member(i, AccountError::Format(e)))?;
        m.finish()
            .map_err(|e| ListError::Member(i, AccountError::Format(e)))?;
        if platform.is_empty() || platform.len() > PLATFORM_MAX {
            return Err(ListError::Member(i, AccountError::BadPlatform));
        }
        let member = SignedMember::decode(&env).map_err(|e| ListError::Member(i, e))?;
        let s = member.statement();
        if s.account != account {
            return Err(ListError::MemberAccount(i));
        }
        if let Some(prev) = members.last() {
            if prev.member.statement().endpoint >= s.endpoint {
                return Err(ListError::Duplicate);
            }
        }
        if members
            .iter()
            .any(|m| m.member.statement().identity == s.identity)
        {
            return Err(ListError::Duplicate);
        }
        members.push(ListMember { member, platform });
    }

    // 6. This device, as it is.
    let named = members.iter().any(|m| {
        let s = m.member.statement();
        s.endpoint == me.endpoint
            && s.identity == me.identity
            && s.agreement == me.agreement
            && s.kind == me.kind
    });
    if !named && !cfg!(mousse_control = "account-skip-self") {
        return Err(ListError::NotMember(Last {
            order,
            members_digest,
            not_after,
        }));
    }

    Ok(VerifiedList {
        order,
        issued_at,
        not_after: signer_until.map_or(not_after, |until| until.min(not_after)),
        list_not_after: not_after,
        members,
        members_digest,
    })
}

// ---------------------------------------------------------------------------
// Approval (§16)
// ---------------------------------------------------------------------------

/// One computer's Allow of an account client app, for other computers of
/// the account (§16). Every field is checked by [`Approval::decode`]; the
/// signature and the members it names by [`verify_approval`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Approval {
    /// The account (key 2).
    pub account: AccountId,
    /// The approving computer's endpoint (key 3): its identity key signs.
    pub approver: EndpointId,
    /// The client app's membership (key 4).
    pub client: EndpointId,
    /// The client app's identity key (key 5).
    pub client_identity: IdentityPublicKey,
    /// The access level every target gives it (key 6).
    pub role: Role,
    /// The computers that should allow it (key 7): 1 to
    /// [`APPROVAL_TARGETS_MAX`], strictly ascending, never the approver.
    pub targets: Vec<EndpointId>,
    /// When the approver made it (key 8).
    pub issued_at: UnixTime,
}

impl Approval {
    /// The canonical CBOR of the record.
    pub fn to_cbor(&self) -> Vec<u8> {
        cbor::encode(&Value::Map(vec![
            (1, Value::Text(APPROVAL_DOMAIN.to_owned())),
            (2, Value::Bytes(self.account.0.to_vec())),
            (3, Value::Bytes(self.approver.0.to_vec())),
            (4, Value::Bytes(self.client.0.to_vec())),
            (5, Value::Bytes(self.client_identity.as_bytes().to_vec())),
            (6, Value::Text(self.role.as_str().to_owned())),
            (
                7,
                Value::Array(
                    self.targets
                        .iter()
                        .map(|t| Value::Bytes(t.0.to_vec()))
                        .collect(),
                ),
            ),
            (8, Value::Uint(self.issued_at.0)),
        ]))
    }

    /// Whether the targets are in range: 1 to [`APPROVAL_TARGETS_MAX`],
    /// strictly ascending, without the approver.
    pub fn check_targets(&self) -> Result<(), AccountError> {
        let ok = !self.targets.is_empty()
            && self.targets.len() <= APPROVAL_TARGETS_MAX
            && self.targets.windows(2).all(|w| w[0] < w[1])
            && !self.targets.contains(&self.approver);
        if ok {
            Ok(())
        } else {
            Err(AccountError::BadTargets)
        }
    }

    /// Parse a record: exactly keys 1 to 8, canonical, every value in range.
    pub fn decode(bytes: &[u8]) -> Result<Self, AccountError> {
        let mut f = open_record(bytes, APPROVAL_DOMAIN)?;
        let account = AccountId(f.fixed::<ID_LEN>(2)?);
        let approver = EndpointId(f.fixed::<ID_LEN>(3)?);
        let client = EndpointId(f.fixed::<ID_LEN>(4)?);
        let client_identity = key(&f.bytes(5)?)?;
        let role = Role::new(&f.text(6)?).map_err(|_| AccountError::BadRole)?;
        let mut targets = Vec::new();
        for raw in f.array(7)? {
            match raw {
                Value::Bytes(b) => {
                    let id = <[u8; ID_LEN]>::try_from(b.as_slice())
                        .map_err(|_| AccountError::Format(FieldError::Invalid(7)))?;
                    targets.push(EndpointId(id));
                }
                _ => return Err(AccountError::Format(FieldError::WrongType(7))),
            }
        }
        let issued_at = UnixTime(f.uint(8)?);
        f.finish()?;
        let approval = Self {
            account,
            approver,
            client,
            client_identity,
            role,
            targets,
            issued_at,
        };
        approval.check_targets()?;
        Ok(approval)
    }
}

impl IdentityRecord {
    /// The identity record for `approval`: the only way an identity key
    /// signs an approval.
    pub fn account_approval(approval: &Approval) -> Self {
        IdentityRecord::new(APPROVAL_DOMAIN, approval.to_cbor())
    }
}

/// Why [`SignedApproval::sign`] failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApprovalSignError {
    /// The approval is out of range ([`Approval::check_targets`]).
    Invalid(AccountError),
    /// The key store failed.
    Signer(SignerError),
}

impl fmt::Display for ApprovalSignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ApprovalSignError::Invalid(e) => write!(f, "approval: {e}"),
            ApprovalSignError::Signer(e) => write!(f, "approval: {e}"),
        }
    }
}

impl std::error::Error for ApprovalSignError {}

/// An approval signed by the approving computer's identity key: the
/// envelope `{1: record, 2: signature}`.
#[derive(Clone, PartialEq, Eq)]
pub struct SignedApproval {
    approval: Approval,
    envelope: Vec<u8>,
}

impl fmt::Debug for SignedApproval {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SignedApproval({:?} for {:?})",
            self.approval.approver, self.approval.client
        )
    }
}

impl SignedApproval {
    /// Sign `approval` with this computer's identity key. Refuses an
    /// approval that [`Approval::decode`] would refuse.
    pub fn sign(
        approval: Approval,
        signer: &dyn IdentitySigner,
    ) -> Result<Self, ApprovalSignError> {
        approval
            .check_targets()
            .map_err(ApprovalSignError::Invalid)?;
        let record = IdentityRecord::account_approval(&approval);
        let signature = signer.sign(&record).map_err(ApprovalSignError::Signer)?;
        Ok(Self {
            envelope: envelope(record.as_bytes(), &signature),
            approval,
        })
    }

    /// The approval.
    pub fn approval(&self) -> &Approval {
        &self.approval
    }

    /// The envelope bytes, as posted to Plus and handed to the targets.
    pub fn envelope(&self) -> &[u8] {
        &self.envelope
    }

    /// The approval inside an envelope this computer signed and kept
    /// itself (its outbox), parsed strictly but **not verified**: never use
    /// it for an approval that came from elsewhere ([`verify_approval`]).
    pub fn own_approval(bytes: &[u8]) -> Result<Approval, AccountError> {
        let (record, _) = open_envelope(bytes)?;
        Approval::decode(&record)
    }

    /// The approval inside an envelope this computer kept, checked to be
    /// its own: strict parse, `approver` names this computer's endpoint,
    /// and the signature verifies under its identity key `identity`. A
    /// kept envelope that fails (damaged or altered on disk) is never
    /// posted nor signed anew.
    pub fn own_approval_checked(
        bytes: &[u8],
        identity: &IdentityPublicKey,
        approver: EndpointId,
    ) -> Result<Approval, ApprovalError> {
        let (record, signature) = open_envelope(bytes).map_err(ApprovalError::Format)?;
        let approval = Approval::decode(&record).map_err(ApprovalError::Format)?;
        if approval.approver != approver {
            return Err(ApprovalError::UnknownApprover);
        }
        identity
            .verify(&record, &signature)
            .map_err(|_| ApprovalError::BadSignature)?;
        Ok(approval)
    }
}

/// Why an approval was not applied ([`verify_approval`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApprovalError {
    /// The envelope or record is malformed or out of range.
    Format(AccountError),
    /// It is for another account.
    OtherAccount,
    /// The approver is not a computer of the list, or is this device.
    UnknownApprover,
    /// The signature does not verify under the approver's identity key.
    BadSignature,
    /// It does not name this device among its targets.
    NotTargeted,
    /// The client app (key 4 and key 5) is not a client app of the list.
    UnknownClient,
    /// `issued at` is ahead of this device's clock by more than the skew.
    NotYetValid,
}

impl fmt::Display for ApprovalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ApprovalError::Format(e) => write!(f, "malformed approval: {e}"),
            ApprovalError::OtherAccount => f.write_str("approval for another account"),
            ApprovalError::UnknownApprover => {
                f.write_str("approval from a device that is not another computer of the list")
            }
            ApprovalError::BadSignature => f.write_str("approval signature does not verify"),
            ApprovalError::NotTargeted => f.write_str("approval does not name this computer"),
            ApprovalError::UnknownClient => {
                f.write_str("approval names a client app that is not on the list")
            }
            ApprovalError::NotYetValid => f.write_str("approval issued in the future"),
        }
    }
}

impl std::error::Error for ApprovalError {}

/// Check an approval for this computer (`me`) against the list it
/// installed (§16), in order; any failure refuses it:
///
/// 1. Strict parse of the envelope and the record.
/// 2. The account is `me`'s.
/// 3. The approver (key 3) is a computer member of `list`, not `me`, and
///    the signature verifies under that member's identity key.
/// 4. `me` is one of the targets (key 7).
/// 5. Key 4 and key 5 name a client app member of `list`.
/// 6. `issued at ≤ now + skew_secs`.
///
/// What the computer then does (only for a pending phone, only with
/// approvals from other computers accepted) is the helper's.
pub fn verify_approval(
    bytes: &[u8],
    list: &VerifiedList,
    me: &Me,
    now: UnixTime,
    skew_secs: u64,
) -> Result<Approval, ApprovalError> {
    let (record, signature) = open_envelope(bytes).map_err(ApprovalError::Format)?;
    let approval = Approval::decode(&record).map_err(ApprovalError::Format)?;
    if approval.account != me.account {
        return Err(ApprovalError::OtherAccount);
    }
    let approver = list
        .members
        .iter()
        .map(|m| m.member.statement())
        .find(|s| s.endpoint == approval.approver)
        .filter(|s| {
            s.kind == AccountKind::Computer
                && s.endpoint != me.endpoint
                && s.identity != me.identity
        })
        .ok_or(ApprovalError::UnknownApprover)?;
    if cfg!(mousse_control = "account-approval-unsigned") {
        // Must-fail control (tests only): skip the approver's signature.
    } else {
        approver
            .identity
            .verify(&record, &signature)
            .map_err(|_| ApprovalError::BadSignature)?;
    }
    if !approval.targets.contains(&me.endpoint) {
        return Err(ApprovalError::NotTargeted);
    }
    let client_listed = list.members.iter().any(|m| {
        let s = m.member.statement();
        s.kind == AccountKind::ClientApp
            && s.endpoint == approval.client
            && s.identity == approval.client_identity
    });
    if !client_listed {
        return Err(ApprovalError::UnknownClient);
    }
    if approval.issued_at.0 > now.0.saturating_add(skew_secs) {
        return Err(ApprovalError::NotYetValid);
    }
    Ok(approval)
}

// ---------------------------------------------------------------------------
// Pair material (§7.1)
// ---------------------------------------------------------------------------

/// A device's agreement key: a P-256 secret used only for ECDH with the
/// account's other devices. Zeroized on drop.
#[derive(Clone)]
pub struct AgreementKey {
    secret: Zeroizing<[u8; 32]>,
    public: PublicKey,
}

impl fmt::Debug for AgreementKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AgreementKey({:?})", self.public)
    }
}

impl AgreementKey {
    /// A fresh key.
    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> Self {
        let key = SoftwareKey::generate(rng);
        Self {
            secret: key.secret_bytes(),
            public: key.public_key(),
        }
    }

    /// Load from the 32-byte big-endian secret scalar.
    pub fn from_secret_bytes(bytes: &[u8; 32]) -> Result<Self, KeyError> {
        let key = SoftwareKey::from_secret_bytes(bytes)?;
        Ok(Self {
            secret: key.secret_bytes(),
            public: key.public_key(),
        })
    }

    /// The secret scalar, for storing.
    pub fn secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        self.secret.clone()
    }

    /// The public key, as the member statement carries it.
    pub fn public_key(&self) -> PublicKey {
        self.public
    }

    /// The x-coordinate of `secret × other`.
    fn shared(&self, other: &PublicKey) -> Zeroizing<[u8; 32]> {
        // Both are validated: the secret by `SoftwareKey`, the point by
        // `PublicKey::from_sec1`.
        let point = p256::PublicKey::from_sec1_bytes(other.as_bytes()).expect("validated point");
        let scalar = p256::NonZeroScalar::from_repr((*self.secret).into())
            .into_option()
            .expect("validated secret");
        let product = (point.to_projective() * *scalar).to_affine();
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&product.x());
        out
    }
}

/// Why pair material could not be derived.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PairError {
    /// `client` is not a client app or `computer` is not a computer.
    WrongKinds,
    /// The two statements are for different accounts.
    OtherAccount,
    /// The agreement key is neither statement's.
    NotOurs,
}

impl fmt::Display for PairError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            PairError::WrongKinds => "pair material needs a distinct caller and computer",
            PairError::OtherAccount => "the two members are on different accounts",
            PairError::NotOurs => "the agreement key is neither member's",
        })
    }
}

impl std::error::Error for PairError {}

/// The directional account pair secret of a caller and a computer (§7.1, §17). `own`
/// is either side's agreement key; both sides get the same secret.
pub fn pair_secret(
    own: &AgreementKey,
    client: &MemberStatement,
    computer: &MemberStatement,
) -> Result<PairSecret, PairError> {
    if computer.kind != AccountKind::Computer
        || client.identity == computer.identity
        || client.endpoint == computer.endpoint
    {
        return Err(PairError::WrongKinds);
    }
    if client.account != computer.account {
        return Err(PairError::OtherAccount);
    }
    let other = if own.public == client.agreement {
        &computer.agreement
    } else if own.public == computer.agreement {
        &client.agreement
    } else {
        return Err(PairError::NotOurs);
    };
    let shared = own.shared(other);
    let hk = Hkdf::<Sha256>::new(Some(&client.account.0), shared.as_slice());
    // The endpoint ids make a new link a new pair: a slot id Plus deleted
    // is never served again, so a re-linked phone needs a new one.
    let mut info = Vec::with_capacity(PAIR_INFO.len() + 4 * 65 + 2 * ID_LEN);
    info.extend_from_slice(PAIR_INFO);
    info.extend_from_slice(client.identity.as_bytes());
    info.extend_from_slice(computer.identity.as_bytes());
    info.extend_from_slice(client.agreement.as_bytes());
    info.extend_from_slice(computer.agreement.as_bytes());
    info.extend_from_slice(&client.endpoint.0);
    info.extend_from_slice(&computer.endpoint.0);
    let mut out = [0u8; 32];
    hk.expand(&info, &mut out)
        .expect("32 bytes is a valid HKDF output length");
    let secret = PairSecret::from_bytes(out);
    zeroize::Zeroize::zeroize(&mut out);
    Ok(secret)
}

/// The client app's caller key for one computer (§7.1). Both sides derive
/// it, so the computer lists its fingerprint before the client calls.
pub fn caller_key(pair: &PairSecret) -> SoftwareKey {
    for c in 0..=u8::MAX {
        let mut info = CALLER_INFO.to_vec();
        info.push(c);
        if let Ok(key) = SoftwareKey::from_secret_bytes(&pair.expand(&info)) {
            if cfg!(mousse_control = "account-shared-caller-key") {
                // Must-fail control (tests only): one key for every pair.
                return SoftwareKey::from_secret_bytes(&[0x42; 32]).expect("fixed key");
            }
            return key;
        }
    }
    // 256 misses in a row has probability about 2^-8192.
    unreachable!("no valid P-256 scalar in 256 HKDF outputs")
}

#[cfg(test)]
mod tests;
