//! Reclaiming a host's pairing directory slot after a new Plus link (i451,
//! Plus contract R1c).
//!
//! A host's pairing slot id comes from the pairing alone
//! ([`crate::pairmail::PairSecret::slot_id`]), so it does not change when
//! the host is linked to Plus again as a new endpoint. When the host signs
//! itself out, Plus keeps every slot that carries a reclaim key
//! *reserved* for its account instead of deleting it; the host's next link
//! takes it back with a proof signed by that key, and peers that missed the
//! host's new routes find them in the same slot.
//!
//! - **The key.** One P-256 key per slot, derived from the relay seed
//!   with the slot id as salt ([`reclaim_key`]): only the host has the
//!   seed, so neither the peer (which knows the pair secret) nor Plus can
//!   make it, and slots cannot be linked to each other or to the identity.
//!   The host sends its public key with every write of the slot.
//! - **The proof.** A canonical CBOR record ([`Reclaim`]) binding the slot,
//!   the account, the endpoint asking, the operation, the one-time nonce
//!   Plus issued for the reservation and, for a put, SHA-256 of the new
//!   ciphertext; signed raw like the account records, in an envelope
//!   `{1: record, 2: raw signature}`.
//!
//! Record keys: 1 `mousse-dir-reclaim-v1`, 2 slot id (32), 3 account id
//! (16), 4 endpoint id (16), 5 operation (`"put"` or `"delete"`), 6 nonce,
//! 7 SHA-256 of the new ciphertext (a put only).

use std::fmt;

use sha2::{Digest, Sha256};

use crate::cbor::{self, FieldError, Fields, Value};
use crate::identity::{KeyError, PublicKey, RawSignature, SignatureError, SoftwareKey};
use crate::relay_endpoint::derive_key;

/// HKDF info of a slot's reclaim key (from the relay seed).
pub const RECLAIM_KEY_INFO: &str = "mousse-dir-reclaim-key-v1";
/// Domain of a reclaim proof record (key 1).
pub const RECLAIM_DOMAIN: &str = "mousse-dir-reclaim-v1";
/// The longest nonce a proof carries.
pub const NONCE_MAX: usize = 64;

/// The reclaim key of the host pairing slot `slot`, from the relay seed.
pub fn reclaim_key(seed: &[u8; 32], slot: &[u8; 32]) -> Result<SoftwareKey, KeyError> {
    derive_key(seed, RECLAIM_KEY_INFO, slot)
}

/// SHA-256 of a slot's new ciphertext, as a put's proof binds it.
pub fn content_hash(ciphertext: &[u8]) -> [u8; 32] {
    Sha256::digest(ciphertext).into()
}

/// What a proof allows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReclaimOp {
    /// Take the reserved slot back with new contents (`dir/put` at v1).
    Put,
    /// Delete the reserved slot for good (`dir/delete`).
    Delete,
}

impl ReclaimOp {
    /// The wire text (key 5).
    pub fn as_str(self) -> &'static str {
        match self {
            ReclaimOp::Put => "put",
            ReclaimOp::Delete => "delete",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        match text {
            "put" => Some(ReclaimOp::Put),
            "delete" => Some(ReclaimOp::Delete),
            _ => None,
        }
    }
}

/// A reclaim proof record. `content` is there for a put and only then.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reclaim {
    pub slot: [u8; 32],
    pub account: [u8; 16],
    pub endpoint: [u8; 16],
    pub op: ReclaimOp,
    pub nonce: Vec<u8>,
    pub content: Option<[u8; 32]>,
}

/// Why a reclaim proof was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReclaimError {
    /// Not a well-formed envelope or record.
    Format(FieldError),
    /// Key 1 is not [`RECLAIM_DOMAIN`].
    Domain,
    /// An operation other than `put` or `delete`, a put without its
    /// content hash or a delete with one, or a nonce empty or too long.
    Shape,
    /// The signature does not verify under the slot's reclaim key.
    BadSignature(SignatureError),
    /// For another slot.
    Slot,
    /// For another account.
    Account,
    /// From another endpoint.
    Endpoint,
    /// For the other operation.
    Op,
    /// Not the nonce issued for the reservation.
    Nonce,
    /// For other contents.
    Content,
}

impl fmt::Display for ReclaimError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReclaimError::Format(e) => write!(f, "malformed reclaim proof: {e:?}"),
            ReclaimError::Domain => f.write_str("not a reclaim proof"),
            ReclaimError::Shape => f.write_str("reclaim proof fields do not fit its operation"),
            ReclaimError::BadSignature(_) => f.write_str("reclaim proof signature does not verify"),
            ReclaimError::Slot => f.write_str("reclaim proof is for another slot"),
            ReclaimError::Account => f.write_str("reclaim proof is for another account"),
            ReclaimError::Endpoint => f.write_str("reclaim proof is from another endpoint"),
            ReclaimError::Op => f.write_str("reclaim proof is for another operation"),
            ReclaimError::Nonce => f.write_str("reclaim proof has another nonce"),
            ReclaimError::Content => f.write_str("reclaim proof is for other contents"),
        }
    }
}

impl std::error::Error for ReclaimError {}

impl From<FieldError> for ReclaimError {
    fn from(e: FieldError) -> Self {
        ReclaimError::Format(e)
    }
}

/// What a verifier expects a proof to say.
#[derive(Clone, Copy, Debug)]
pub struct Expected<'a> {
    pub slot: &'a [u8; 32],
    pub account: &'a [u8; 16],
    pub endpoint: &'a [u8; 16],
    pub op: ReclaimOp,
    pub nonce: &'a [u8],
    /// The new ciphertext, for a put.
    pub ciphertext: Option<&'a [u8]>,
}

impl Reclaim {
    /// The canonical CBOR of the record.
    pub fn to_cbor(&self) -> Vec<u8> {
        let mut map = vec![
            (1, Value::Text(RECLAIM_DOMAIN.to_owned())),
            (2, Value::Bytes(self.slot.to_vec())),
            (3, Value::Bytes(self.account.to_vec())),
            (4, Value::Bytes(self.endpoint.to_vec())),
            (5, Value::Text(self.op.as_str().to_owned())),
            (6, Value::Bytes(self.nonce.clone())),
        ];
        if let Some(content) = self.content {
            map.push((7, Value::Bytes(content.to_vec())));
        }
        cbor::encode(&Value::Map(map))
    }

    /// The proof: the record signed with the slot's reclaim key, in its
    /// envelope.
    pub fn sign(&self, key: &SoftwareKey) -> Vec<u8> {
        let record = self.to_cbor();
        let signature = key.sign_raw(&record);
        cbor::encode(&Value::Map(vec![
            (1, Value::Bytes(record)),
            (2, Value::Bytes(signature.as_bytes().to_vec())),
        ]))
    }

    /// Parse a record: exactly keys 1 to 6, and 7 for a put.
    pub fn decode(bytes: &[u8]) -> Result<Self, ReclaimError> {
        let mut f = Fields::decode(bytes)?;
        if f.text(1)? != RECLAIM_DOMAIN {
            return Err(ReclaimError::Domain);
        }
        let slot = f.fixed::<32>(2)?;
        let account = f.fixed::<16>(3)?;
        let endpoint = f.fixed::<16>(4)?;
        let op = ReclaimOp::parse(&f.text(5)?).ok_or(ReclaimError::Shape)?;
        let nonce = f.bytes(6)?;
        let content = match f.optional(7) {
            None => None,
            Some(Value::Bytes(b)) => {
                Some(<[u8; 32]>::try_from(b.as_slice()).map_err(|_| FieldError::Invalid(7))?)
            }
            Some(_) => return Err(FieldError::WrongType(7).into()),
        };
        f.finish()?;
        if nonce.is_empty()
            || nonce.len() > NONCE_MAX
            || (op == ReclaimOp::Put) != content.is_some()
        {
            return Err(ReclaimError::Shape);
        }
        Ok(Self {
            slot,
            account,
            endpoint,
            op,
            nonce,
            content,
        })
    }

    /// Check the proof `envelope` under the slot's reclaim `key` and
    /// against what the verifier expects. Returns the record.
    pub fn verify(
        envelope: &[u8],
        key: &PublicKey,
        expected: &Expected<'_>,
    ) -> Result<Self, ReclaimError> {
        let mut f = Fields::decode(envelope)?;
        let record = f.bytes(1)?;
        let signature =
            RawSignature::from_slice(&f.bytes(2)?).map_err(ReclaimError::BadSignature)?;
        f.finish()?;
        let proof = Reclaim::decode(&record)?;
        if cfg!(mousse_control = "dir-reclaim-unsigned") {
            // Must-fail control (tests only): skip the signature check.
        } else {
            key.verify(&record, &signature)
                .map_err(ReclaimError::BadSignature)?;
        }
        if &proof.slot != expected.slot {
            return Err(ReclaimError::Slot);
        }
        if &proof.account != expected.account {
            return Err(ReclaimError::Account);
        }
        if &proof.endpoint != expected.endpoint {
            return Err(ReclaimError::Endpoint);
        }
        if proof.op != expected.op {
            return Err(ReclaimError::Op);
        }
        if proof.nonce != expected.nonce {
            return Err(ReclaimError::Nonce);
        }
        if proof.content != expected.ciphertext.map(content_hash) {
            return Err(ReclaimError::Content);
        }
        Ok(proof)
    }
}

#[cfg(test)]
mod tests;
