//! Proof of a fresh online check (`mousse-plus-fresh-v1`): Plus's account
//! key signs that it answered one caller's device-list request carrying a
//! one-time challenge, and which list it answered with.
//!
//! A standalone Groups server issues the challenge for a first Mousse ID
//! link (mousse-spaces `docs/groups-account-devices.md`). A list re-signed
//! recently can be replayed by whoever holds it; this record can only be
//! had by asking Plus, as a linked endpoint whose bearer Plus accepts, after
//! the server chose the challenge.
//!
//! Record keys: 1 domain, 2 key id, 3 challenge (32), 4 SHA-256 of the list
//! envelope, 5 issued at, 6 the caller's endpoint (16). Envelope
//! `{1: record, 2: raw signature}`, signed by the account key, as a list.
//! The challenge's expiry and single use are the server's to enforce.

use std::fmt;

use sha2::{Digest, Sha256};

use super::{
    envelope, open_envelope, open_record, AccountError, EndpointId, KeyId, KeyPin, ID_LEN,
    KEY_ID_LEN,
};
use crate::cbor::{self, Value};
use crate::identity::SoftwareKey;
use crate::time::UnixTime;

/// Domain of a fresh-check proof (signed by the account key).
pub const FRESH_DOMAIN: &str = "mousse-plus-fresh-v1";

/// Length of a challenge.
pub const CHALLENGE_LEN: usize = 32;

/// A fresh-check proof (Plus's side; the double and vectors build it).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fresh {
    /// The id of the signing key (key 2).
    pub key_id: KeyId,
    /// The server's challenge (key 3).
    pub challenge: [u8; CHALLENGE_LEN],
    /// SHA-256 of the list envelope Plus answered with (key 4).
    pub list_digest: [u8; 32],
    /// When Plus signed it (key 5).
    pub issued_at: UnixTime,
    /// The endpoint that asked (key 6).
    pub endpoint: EndpointId,
}

impl Fresh {
    /// The canonical CBOR of the record.
    pub fn to_cbor(&self) -> Vec<u8> {
        cbor::encode(&Value::Map(vec![
            (1, Value::Text(FRESH_DOMAIN.to_owned())),
            (2, Value::Bytes(self.key_id.to_vec())),
            (3, Value::Bytes(self.challenge.to_vec())),
            (4, Value::Bytes(self.list_digest.to_vec())),
            (5, Value::Uint(self.issued_at.0)),
            (6, Value::Bytes(self.endpoint.0.to_vec())),
        ]))
    }

    /// Sign with `key`; `key_id` must be `key`'s.
    pub fn sign(&self, key: &SoftwareKey) -> Vec<u8> {
        let record = self.to_cbor();
        envelope(&record, &key.sign_raw(&record))
    }
}

/// Why a fresh-check proof was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FreshError {
    /// Malformed envelope or record.
    Format(AccountError),
    /// The key id is neither the pinned key's nor a still-valid previous
    /// key's.
    UnknownKey,
    /// The signature does not verify.
    BadSignature,
    /// Not this challenge.
    Challenge,
    /// Not the list presented with it.
    List,
    /// Not for this endpoint.
    Endpoint,
    /// `issued at` is ahead of the verifier's clock by more than the skew.
    NotYetValid,
}

impl fmt::Display for FreshError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FreshError::Format(e) => write!(f, "malformed fresh proof: {e}"),
            FreshError::UnknownKey => f.write_str("fresh proof signed by an unpinned key"),
            FreshError::BadSignature => f.write_str("fresh proof signature does not verify"),
            FreshError::Challenge => f.write_str("fresh proof is for another challenge"),
            FreshError::List => f.write_str("fresh proof is for another list"),
            FreshError::Endpoint => f.write_str("fresh proof is for another endpoint"),
            FreshError::NotYetValid => f.write_str("fresh proof issued in the future"),
        }
    }
}

impl std::error::Error for FreshError {}

/// Check a fresh-check proof against the challenge the verifier issued, the
/// list envelope presented with it and the endpoint that list must name for
/// the caller. Returns when Plus signed it. The list itself is checked
/// separately ([`super::verify_list`] on a device; the server's own list
/// checks on a Groups server).
pub fn verify_fresh(
    proof: &[u8],
    list_envelope: &[u8],
    challenge: &[u8; CHALLENGE_LEN],
    pin: &KeyPin,
    endpoint: EndpointId,
    now: UnixTime,
    skew_secs: u64,
) -> Result<UnixTime, FreshError> {
    let (record, signature) = open_envelope(proof).map_err(FreshError::Format)?;
    let mut f = open_record(&record, FRESH_DOMAIN).map_err(FreshError::Format)?;
    let field = |e| FreshError::Format(AccountError::Format(e));
    let kid = f.fixed::<KEY_ID_LEN>(2).map_err(field)?;
    let got_challenge = f.fixed::<CHALLENGE_LEN>(3).map_err(field)?;
    let digest = f.fixed::<32>(4).map_err(field)?;
    let issued_at = UnixTime(f.uint(5).map_err(field)?);
    let got_endpoint = EndpointId(f.fixed::<ID_LEN>(6).map_err(field)?);
    f.finish().map_err(field)?;
    let (signer, _) = pin.key_for(&kid, now).ok_or(FreshError::UnknownKey)?;
    if cfg!(mousse_control = "account-fresh-unsigned") {
        // Must-fail control (tests only): skip the proof's signature.
    } else {
        signer
            .verify(&record, &signature)
            .map_err(|_| FreshError::BadSignature)?;
    }
    if &got_challenge != challenge {
        return Err(FreshError::Challenge);
    }
    let want: [u8; 32] = Sha256::digest(list_envelope).into();
    if digest != want {
        return Err(FreshError::List);
    }
    if got_endpoint != endpoint {
        return Err(FreshError::Endpoint);
    }
    if issued_at.0 > now.0.saturating_add(skew_secs) {
        return Err(FreshError::NotYetValid);
    }
    Ok(issued_at)
}

#[cfg(test)]
mod tests {
    #[cfg(target_arch = "wasm32")]
    use wasm_bindgen_test::wasm_bindgen_test as test;

    use super::super::{key_id, KeyLink};
    use super::*;

    const T: u64 = 1_790_000_000;

    fn soft(b: u8) -> SoftwareKey {
        SoftwareKey::from_secret_bytes(&[b; 32]).unwrap()
    }

    fn pin_of(key: &SoftwareKey) -> KeyPin {
        let link = KeyLink {
            signer: key_id(&key.public_key()),
            generation: 1,
            key: key.public_key(),
            issued_at: UnixTime(T - 86_400),
            previous_until: UnixTime(T - 86_400),
        };
        KeyPin::first_use(&[link.sign(key)]).unwrap()
    }

    const LIST: &[u8] = b"the list envelope Plus answered with";
    const ME: EndpointId = EndpointId([0x01; ID_LEN]);

    fn proof(key: &SoftwareKey) -> Fresh {
        Fresh {
            key_id: key_id(&key.public_key()),
            challenge: [0xc1; CHALLENGE_LEN],
            list_digest: Sha256::digest(LIST).into(),
            issued_at: UnixTime(T),
            endpoint: ME,
        }
    }

    fn check(bytes: &[u8], pin: &KeyPin) -> Result<UnixTime, FreshError> {
        verify_fresh(
            bytes,
            LIST,
            &[0xc1; CHALLENGE_LEN],
            pin,
            ME,
            UnixTime(T + 5),
            600,
        )
    }

    #[test]
    fn a_proof_for_this_challenge_list_and_endpoint_verifies() {
        let key = soft(0x50);
        assert_eq!(
            check(&proof(&key).sign(&key), &pin_of(&key)),
            Ok(UnixTime(T))
        );
    }

    #[test]
    fn a_proof_with_any_binding_changed_is_refused() {
        let key = soft(0x50);
        let pin = pin_of(&key);
        let mut p = proof(&key);
        p.challenge = [0xc2; CHALLENGE_LEN];
        assert_eq!(check(&p.sign(&key), &pin), Err(FreshError::Challenge));
        let mut p = proof(&key);
        p.list_digest = Sha256::digest(b"another list").into();
        assert_eq!(check(&p.sign(&key), &pin), Err(FreshError::List));
        let mut p = proof(&key);
        p.endpoint = EndpointId([0x02; ID_LEN]);
        assert_eq!(check(&p.sign(&key), &pin), Err(FreshError::Endpoint));
        let mut p = proof(&key);
        p.issued_at = UnixTime(T + 5 + 601);
        assert_eq!(check(&p.sign(&key), &pin), Err(FreshError::NotYetValid));
    }

    #[test]
    fn a_proof_not_signed_by_the_pinned_key_is_refused() {
        let key = soft(0x50);
        let pin = pin_of(&key);
        let other = soft(0x51);
        // Another key under its own id: not pinned.
        assert_eq!(
            check(&proof(&other).sign(&other), &pin),
            Err(FreshError::UnknownKey)
        );
        // The pinned key's id, another key's signature.
        assert_eq!(
            check(&proof(&key).sign(&other), &pin),
            Err(FreshError::BadSignature)
        );
    }

    #[test]
    fn a_device_list_never_parses_as_a_proof() {
        let key = soft(0x50);
        let link = KeyLink {
            signer: key_id(&key.public_key()),
            generation: 1,
            key: key.public_key(),
            issued_at: UnixTime(T),
            previous_until: UnixTime(T),
        };
        assert!(matches!(
            check(&link.sign(&key), &pin_of(&key)),
            Err(FreshError::Format(AccountError::WrongDomain))
        ));
    }
}
