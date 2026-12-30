//! The messages an endpoint, a relay node and Plus exchange over the Plus
//! HTTP API (`docs/phase34-design.md` Part A): canonical CBOR request
//! bodies, open answers, the endpoint's signed records and the Plus-signed
//! records it carries to a relay.
//!
//! The one definition of this wire in this repository: the helper and the
//! phone engine build requests and read answers with it, and
//! `spec/vectors/plus.json` (written by `vectors.rs` here) pins the bytes.
//! The `decode` functions read records strictly, but they are not the
//! server's: plus-server has its own decoders, and the node records here
//! check more than it does (endpoints must parse as `host:port`, keys must
//! be P-256 points) and leave the request size limit to the caller.
//!
//! Requests are strict: each body is built here with exactly its keys, and
//! the `decode` functions of request types reject unknown keys. Answers are
//! open: keys this build does not know are ignored.
//!
//! The Plus-signed records themselves (admission token, lease block, error
//! body) live in [`mousse_net_core::relay_hosted::records`]; this module
//! wraps them with the envelope the helper must keep ([`Signed`]) and does
//! not define a second copy.
//!
//! No I/O, no clock and no randomness: callers pass time and nonces in.

use std::fmt;
use std::ops::Deref;

use mousse_net_core::cbor::{self, FieldError, Fields, Value};
use mousse_net_core::identity::{PublicKey, RawSignature, SoftwareKey, PUBLIC_KEY_LEN};
use mousse_net_core::relay_endpoint::RelayEndpoint;
use mousse_net_core::relay_hosted::records::{
    self, AdmissionToken as AdmissionRecord, LeaseBlock, RecordError, SignedEnvelope,
};

pub use mousse_net_core::relay_hosted::records::{
    ErrorBody, ADMIT_DOMAIN, LEASE_DOMAIN, REQUEST_MAX,
};
pub use mousse_net_core::relay_hosted::Class;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

/// `mousse-plus-link-v1`, signed by the Plus key on every link poll.
pub const LINK_DOMAIN: &str = "mousse-plus-link-v1";
/// `mousse-plus-token-v1`, signed by the Plus key for an access token.
pub const TOKEN_DOMAIN: &str = "mousse-plus-token-v1";
/// `mousse-plus-handle-v1`, signed by a relay registration key.
pub const HANDLE_DOMAIN: &str = "mousse-plus-handle-v1";
/// `mousse-plus-node-enroll-v1`, signed by a node's report key on enrolment.
pub const NODE_ENROLL_DOMAIN: &str = "mousse-plus-node-enroll-v1";
/// `mousse-plus-node-sync-v1`, signed by a node's report key on every sync.
pub const NODE_SYNC_DOMAIN: &str = "mousse-plus-node-sync-v1";
/// The HTTP header that carries the API version.
pub const API_HEADER: &str = "Mousse-Plus-Api";
/// API minor 0: what every request asks for unless its route needs a later
/// minor, so a Plus that serves only minor 0 still links, leases and relays.
pub const API_VERSION: &str = "1.0";
/// API minor 1: account trust (`link/start` key 3, `/v1/account/*`) and
/// the relay node routes (`/v1/node/*`).
pub const API_VERSION_1_1: &str = "1.1";
/// Largest directory ciphertext (fixed, A.5).
pub const DIR_ENTRY_MAX: usize = 4096;
/// Largest mailbox envelope (fixed, A.6).
pub const MAIL_ENVELOPE_MAX: usize = 8192;
/// Most deposit tokens in an inbox (fixed, A.6).
pub const DEPOSIT_TOKENS_MAX: usize = 256;
/// Longest block lifetime (fixed, A.12).
pub const BLOCK_MAX_LIFETIME: u64 = records::BLOCK_MAX_LIFETIME_SECS;
/// The smallest block and rate cap (fixed, A.12).
pub const BLOCK_FLOOR: u64 = records::RATE_CAP_FLOOR;
/// Most `host:port` endpoints a node enrols with, and a fleet entry lists.
pub const NODE_ENDPOINTS_MAX: usize = 4;
/// Longest text field in a node record (code, region, name, build id,
/// endpoint, desired state).
pub const NODE_TEXT_MAX: usize = 128;

/// Why an answer could not be read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BadAnswer(pub String);

impl fmt::Display for BadAnswer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unexpected answer from Plus: {}", self.0)
    }
}

impl std::error::Error for BadAnswer {}

impl From<FieldError> for BadAnswer {
    fn from(e: FieldError) -> Self {
        BadAnswer(e.to_string())
    }
}

impl From<RecordError> for BadAnswer {
    fn from(e: RecordError) -> Self {
        BadAnswer(e.to_string())
    }
}

/// An open answer map: typed reads by key, unknown keys ignored.
#[derive(Clone, PartialEq, Eq)]
pub struct Answer {
    entries: Vec<(u64, Value)>,
}

/// Only the keys: an answer can hold an access token or other secrets.
impl fmt::Debug for Answer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Answer")
            .field(
                "keys",
                &self.entries.iter().map(|(k, _)| k).collect::<Vec<_>>(),
            )
            .finish_non_exhaustive()
    }
}

impl Answer {
    /// Decode a body that must be one canonical CBOR map. A `null` map
    /// value reads as an absent key (Plus writes "no value" so, as in the
    /// profile answer), and `false` / `true` as 0 / 1 (the username
    /// check); simple values anywhere else are refused.
    pub fn decode(bytes: &[u8]) -> Result<Self, BadAnswer> {
        Self::from_value(cbor::decode_open(bytes).map_err(|e| BadAnswer(e.to_string()))?)
    }

    /// Wrap an already decoded map.
    pub fn from_value(value: Value) -> Result<Self, BadAnswer> {
        match value {
            Value::Map(entries) => Ok(Self { entries }),
            _ => Err(BadAnswer("not a map".into())),
        }
    }

    fn get(&self, key: u64) -> Option<&Value> {
        self.entries.iter().find(|(k, _)| *k == key).map(|(_, v)| v)
    }

    /// An optional unsigned integer.
    pub fn opt_uint(&self, key: u64) -> Option<u64> {
        match self.get(key) {
            Some(Value::Uint(n)) => Some(*n),
            _ => None,
        }
    }

    /// A required unsigned integer.
    pub fn uint(&self, key: u64) -> Result<u64, BadAnswer> {
        self.opt_uint(key)
            .ok_or_else(|| BadAnswer(format!("key {key} is not a number")))
    }

    /// A required byte string.
    pub fn bytes(&self, key: u64) -> Result<Vec<u8>, BadAnswer> {
        match self.get(key) {
            Some(Value::Bytes(b)) => Ok(b.clone()),
            _ => Err(BadAnswer(format!("key {key} is not bytes"))),
        }
    }

    /// A required byte string of exactly `N` bytes.
    pub fn fixed<const N: usize>(&self, key: u64) -> Result<[u8; N], BadAnswer> {
        self.bytes(key)?
            .try_into()
            .map_err(|_| BadAnswer(format!("key {key} is not {N} bytes")))
    }

    /// An optional text string: absent is `None`, another type an error.
    pub fn opt_text(&self, key: u64) -> Result<Option<String>, BadAnswer> {
        match self.get(key) {
            None => Ok(None),
            Some(Value::Text(t)) => Ok(Some(t.clone())),
            Some(_) => Err(BadAnswer(format!("key {key} is not text"))),
        }
    }

    /// A required text string.
    pub fn text(&self, key: u64) -> Result<String, BadAnswer> {
        match self.get(key) {
            Some(Value::Text(t)) => Ok(t.clone()),
            _ => Err(BadAnswer(format!("key {key} is not text"))),
        }
    }

    /// A required array.
    pub fn array(&self, key: u64) -> Result<Vec<Value>, BadAnswer> {
        match self.get(key) {
            Some(Value::Array(a)) => Ok(a.clone()),
            _ => Err(BadAnswer(format!("key {key} is not an array"))),
        }
    }

    /// A required nested map.
    pub fn map(&self, key: u64) -> Result<Answer, BadAnswer> {
        match self.get(key) {
            Some(v @ Value::Map(_)) => Answer::from_value(v.clone()),
            _ => Err(BadAnswer(format!("key {key} is not a map"))),
        }
    }

    /// The items of an array of maps.
    pub fn maps(&self, key: u64) -> Result<Vec<Answer>, BadAnswer> {
        self.array(key)?
            .into_iter()
            .map(Answer::from_value)
            .collect()
    }
}

/// A Plus error answer: `{1: code, 2: retry after?}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlusError {
    /// The HTTP status.
    pub status: u16,
    /// The code (A.2), or empty when the body had none.
    pub code: String,
    /// Seconds to wait before retrying, when Plus said.
    pub retry_after: Option<u64>,
}

impl PlusError {
    /// Read an error body; a body without a code keeps only the status.
    pub fn from_body(status: u16, body: &[u8]) -> Self {
        let (code, retry_after) = match Answer::decode(body) {
            Ok(a) => (a.text(1).unwrap_or_default(), a.opt_uint(2)),
            Err(_) => (String::new(), None),
        };
        Self {
            status,
            code,
            retry_after,
        }
    }

    /// The canonical error body (the server side of [`Self::from_body`]).
    pub fn body(&self) -> Vec<u8> {
        ErrorBody {
            code: self.code.clone(),
            retry_after_secs: self.retry_after,
        }
        .encode()
    }

    /// Whether the same request may succeed later without any change: a
    /// timeout-like or server-side condition. A code this build does not
    /// know (or no code) is judged by the HTTP status alone (A.2).
    pub fn is_transient(&self) -> bool {
        match self.code.as_str() {
            "rate_limited" | "issuer_not_ready" | "fleet_paused" | "internal" | "unknown_boot" => {
                true
            }
            "invalid" | "version" | "unauthorized" | "forbidden" | "not_found" | "conflict"
            | "quota" | "too_large" | "not_plus" | "allowance_used" | "balance_empty"
            | "cap_reached" | "stale_generation" | "handle_taken" => false,
            _ => self.status >= 500 || self.status == 429,
        }
    }
}

impl fmt::Display for PlusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.code.is_empty() {
            write!(f, "Plus answered HTTP {}", self.status)
        } else {
            write!(f, "Plus answered {} ({})", self.code, self.status)
        }
    }
}

/// Canonical CBOR of a map.
pub fn map(entries: Vec<(u64, Value)>) -> Vec<u8> {
    cbor::encode(&Value::Map(entries))
}

fn bytes(b: &[u8]) -> Value {
    Value::Bytes(b.to_vec())
}

/// What signs as the Plus key: a software key in the helper, a key in the
/// platform keystore on a phone. Signatures are raw P-256 (A.12).
pub trait PlusSigner: Send + Sync {
    /// The Plus public key.
    fn public_key(&self) -> PublicKey;
    /// A raw signature over `message`.
    fn sign_raw(&self, message: &[u8]) -> Result<RawSignature, String>;
}

impl PlusSigner for SoftwareKey {
    fn public_key(&self) -> PublicKey {
        SoftwareKey::public_key(self)
    }
    fn sign_raw(&self, message: &[u8]) -> Result<RawSignature, String> {
        Ok(SoftwareKey::sign_raw(self, message))
    }
}

/// A signed envelope `{1: record bytes, 2: raw signature}` over `record`.
/// Fails only when a platform key cannot sign.
pub fn envelope<K: PlusSigner + ?Sized>(record: &[u8], key: &K) -> Result<Vec<u8>, String> {
    let signature = key.sign_raw(record)?;
    Ok(SignedEnvelope {
        record: record.to_vec(),
        signature,
    }
    .encode())
}

/// [`envelope`] with a software key, which cannot fail.
fn soft_envelope(record: &[u8], key: &SoftwareKey) -> Vec<u8> {
    SignedEnvelope::sign(record.to_vec(), key).encode()
}

/// Decode an envelope, check the signature under `key` and return the
/// record bytes.
fn open_envelope(envelope: &[u8], key: &PublicKey) -> Result<Vec<u8>, RecordError> {
    let env = SignedEnvelope::decode(envelope)?;
    env.verify(key)?;
    Ok(env.record)
}

fn open_domain(record: &[u8], domain: &str) -> Result<Fields, RecordError> {
    let mut f = Fields::decode(record)?;
    if f.text(1)? != domain {
        return Err(RecordError::Domain);
    }
    Ok(f)
}

/// The alphabet of link codes: the user code and the handoff code
/// (consonants with no look-alikes).
pub const LINK_CODE_ALPHABET: &[u8; 20] = b"BCDFGHJKLMNPQRSTVWXZ";

/// Characters in a link code.
pub const LINK_CODE_LEN: usize = 8;

/// Whether `code` is a link code as it travels: exactly
/// [`LINK_CODE_LEN`] characters from [`LINK_CODE_ALPHABET`].
pub fn is_link_code(code: &str) -> bool {
    code.len() == LINK_CODE_LEN && code.bytes().all(|c| LINK_CODE_ALPHABET.contains(&c))
}

/// The link poll record (`POST /v1/link/poll`), signed by the Plus key:
/// `{1: "mousse-plus-link-v1", 2: link id, 3: issued at, 4: handoff code?}`.
/// `Debug` hides the handoff code.
#[derive(Clone, PartialEq, Eq)]
pub struct LinkRecord {
    /// Key 2.
    pub link_id: [u8; 16],
    /// Key 3, Unix seconds.
    pub issued_at: u64,
    /// Key 4, only for a link whose start returned a browser URL: the
    /// handoff code the browser brought back ([`is_link_code`]).
    pub handoff: Option<String>,
}

impl fmt::Debug for LinkRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LinkRecord")
            .field("link_id", &self.link_id)
            .field("issued_at", &self.issued_at)
            .field("handoff", &self.handoff.as_ref().map(|_| "HandoffCode(..)"))
            .finish()
    }
}

impl LinkRecord {
    /// The record's canonical bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut fields = vec![
            (1, Value::Text(LINK_DOMAIN.into())),
            (2, bytes(&self.link_id)),
            (3, Value::Uint(self.issued_at)),
        ];
        if let Some(code) = &self.handoff {
            fields.push((4, Value::Text(code.clone())));
        }
        map(fields)
    }

    /// Decode the record bytes strictly.
    pub fn decode(record: &[u8]) -> Result<Self, RecordError> {
        let mut f = open_domain(record, LINK_DOMAIN)?;
        let r = Self {
            link_id: f.fixed(2)?,
            issued_at: f.uint(3)?,
            handoff: opt_text(&mut f, 4)?,
        };
        f.finish()?;
        if r.handoff.as_deref().is_some_and(|c| !is_link_code(c)) {
            return Err(FieldError::Invalid(4).into());
        }
        Ok(r)
    }

    /// The signed envelope. Fails only when a platform key cannot sign.
    pub fn sign<K: PlusSigner + ?Sized>(&self, key: &K) -> Result<Vec<u8>, String> {
        envelope(&self.encode(), key)
    }

    /// Decode an envelope and check it under the stored Plus key.
    pub fn open(envelope: &[u8], key: &PublicKey) -> Result<Self, RecordError> {
        Self::decode(&open_envelope(envelope, key)?)
    }
}

/// The token request record (`POST /v1/token`), signed by the Plus key:
/// `{1: "mousse-plus-token-v1", 2: endpoint id, 3: audience, 4: issued at,
/// 5: nonce}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenRecord {
    /// Key 2.
    pub endpoint_id: [u8; 16],
    /// Key 3, the Plus origin.
    pub audience: String,
    /// Key 4, Unix seconds.
    pub issued_at: u64,
    /// Key 5.
    pub nonce: [u8; 16],
}

impl TokenRecord {
    /// The record's canonical bytes.
    pub fn encode(&self) -> Vec<u8> {
        map(vec![
            (1, Value::Text(TOKEN_DOMAIN.into())),
            (2, bytes(&self.endpoint_id)),
            (3, Value::Text(self.audience.clone())),
            (4, Value::Uint(self.issued_at)),
            (5, bytes(&self.nonce)),
        ])
    }

    /// Decode the record bytes strictly.
    pub fn decode(record: &[u8]) -> Result<Self, RecordError> {
        let mut f = open_domain(record, TOKEN_DOMAIN)?;
        let r = Self {
            endpoint_id: f.fixed(2)?,
            audience: f.text(3)?,
            issued_at: f.uint(4)?,
            nonce: f.fixed(5)?,
        };
        f.finish()?;
        Ok(r)
    }

    /// The signed envelope. Fails only when a platform key cannot sign.
    pub fn sign<K: PlusSigner + ?Sized>(&self, key: &K) -> Result<Vec<u8>, String> {
        envelope(&self.encode(), key)
    }

    /// Decode an envelope and check it under the endpoint's Plus key.
    pub fn open(envelope: &[u8], key: &PublicKey) -> Result<Self, RecordError> {
        Self::decode(&open_envelope(envelope, key)?)
    }
}

/// The record a handle proof signs (`POST /v1/relay-admission` key 4):
/// `{1: "mousse-plus-handle-v1", 2: relay id, 3: endpoint id}`. The proof
/// is a raw signature by the registration key over these bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandleProof {
    /// Key 2.
    pub relay_id: [u8; 32],
    /// Key 3.
    pub endpoint_id: [u8; 16],
}

impl HandleProof {
    /// The record's canonical bytes.
    pub fn encode(&self) -> Vec<u8> {
        map(vec![
            (1, Value::Text(HANDLE_DOMAIN.into())),
            (2, bytes(&self.relay_id)),
            (3, bytes(&self.endpoint_id)),
        ])
    }

    /// The proof.
    pub fn sign(&self, registration: &SoftwareKey) -> RawSignature {
        registration.sign_raw(&self.encode())
    }

    /// Check a proof under the registration key.
    pub fn verify(
        &self,
        registration: &PublicKey,
        proof: &RawSignature,
    ) -> Result<(), RecordError> {
        registration.verify(&self.encode(), proof)?;
        Ok(())
    }
}

/// `link/start` key 3: the device kind (API 1.1 only, account trust): 0 a
/// client app, 1 a computer (docs/account-trust-design.md §3).
pub const LINK_START_KIND: u64 = 3;

/// `link/start` key 4: the return target of a link through the browser
/// (text, API 1.0 and 1.1).
pub const LINK_START_RETURN_TARGET: u64 = 4;

/// `link/start` key 5: SHA-256 of the verifier (32 bytes), required with
/// the return target.
pub const LINK_START_VERIFIER_HASH: u64 = 5;

/// `link/start` answer key 6, sent only when the request had key 4: the
/// browser URL (`<web origin>/link/r/<handle>`). The device opens it with
/// `#v=<verifier>` added.
pub const LINK_START_BROWSER_URL: u64 = 6;

/// The phone app's return target.
pub const APP_RETURN_TARGET: &str = "com.ryspa.mousse:/plus/return";

/// The return target of a loopback listener on `port`:
/// `http://127.0.0.1:<port>/plus/return`.
pub fn loopback_return_target(port: u16) -> String {
    format!("http://127.0.0.1:{port}/plus/return")
}

/// Whether Plus takes `target` as key 4: exactly
/// `http://127.0.0.1:<port>/plus/return` with a port from 1024 to 65535 in
/// plain decimal (no sign, no leading zero), or exactly
/// [`APP_RETURN_TARGET`].
pub fn return_target_ok(target: &str) -> bool {
    if target == APP_RETURN_TARGET {
        return true;
    }
    let Some(port) = target
        .strip_prefix("http://127.0.0.1:")
        .and_then(|r| r.strip_suffix("/plus/return"))
    else {
        return false;
    };
    !port.is_empty()
        && port.len() <= 5
        && !port.starts_with('0')
        && port.bytes().all(|b| b.is_ascii_digit())
        && port
            .parse::<u32>()
            .is_ok_and(|p| (1024..=65535).contains(&p))
}

/// The `link/start` body: `{1: Plus public key, 2: platform}`; key 3, the
/// device kind, only on a request at API 1.1; and for a link through the
/// browser `{4: return target, 5: SHA-256(verifier)}`.
pub fn link_start(
    plus_key: &PublicKey,
    platform: &str,
    kind: Option<u64>,
    returning: Option<(&str, &[u8; 32])>,
) -> Vec<u8> {
    let mut fields = vec![
        (1, bytes(plus_key.as_bytes())),
        (2, Value::Text(platform.into())),
    ];
    if let Some(kind) = kind {
        fields.push((LINK_START_KIND, Value::Uint(kind)));
    }
    if let Some((target, verifier_hash)) = returning {
        fields.push((LINK_START_RETURN_TARGET, Value::Text(target.into())));
        fields.push((LINK_START_VERIFIER_HASH, bytes(verifier_hash)));
    }
    map(fields)
}

/// `POST /v1/endpoint/unlink`: `{1: request id}`.
pub fn unlink_request(request_id: &[u8; 16]) -> Vec<u8> {
    map(vec![(1, bytes(request_id))])
}

/// `POST /v1/account/unlink` (API 1.1): `{1: endpoint id}`.
pub fn account_unlink_request(endpoint: &[u8; 16]) -> Vec<u8> {
    map(vec![(1, bytes(endpoint))])
}

/// `POST /v1/relay-admission`: `{1: request id, 2: relay id, 3:
/// registration key, 4: handle proof}` ([`handle_proof`]).
pub fn admission_request(
    request_id: &[u8; 16],
    relay_id: &[u8; 32],
    registration: &PublicKey,
    proof: &RawSignature,
) -> Vec<u8> {
    map(vec![
        (1, bytes(request_id)),
        (2, bytes(relay_id)),
        (3, bytes(registration.as_bytes())),
        (4, bytes(proof.as_bytes())),
    ])
}

/// `POST /v1/lease`: `{1: request id, 2: relay id, 3: boot id, 4: handle,
/// 5: class}`.
pub fn lease_request(
    request_id: &[u8; 16],
    relay_id: &[u8; 32],
    boot_id: &[u8; 16],
    handle: &[u8; 32],
    class: Class,
) -> Vec<u8> {
    map(vec![
        (1, bytes(request_id)),
        (2, bytes(relay_id)),
        (3, bytes(boot_id)),
        (4, bytes(handle)),
        (5, Value::Uint(class.code())),
    ])
}

/// `POST /v1/dir/put`: `{1: request id, 2: slot id, 3: version, 4: sealed
/// value}`, and for a host pairing slot at API minor 3 (i451 R1c) `5:
/// reclaim public key` (SEC1, 65 bytes) and, to take a reserved slot back,
/// `6: reclaim proof`. Without them it is the request every build sends.
pub fn dir_put_request(
    request_id: &[u8; 16],
    slot: &[u8; 32],
    version: u64,
    sealed: &[u8],
    reclaim_key: Option<&[u8; 65]>,
    proof: Option<&[u8]>,
) -> Vec<u8> {
    let mut fields = vec![
        (1, bytes(request_id)),
        (2, bytes(slot)),
        (3, Value::Uint(version)),
        (4, bytes(sealed)),
    ];
    if let Some(key) = reclaim_key {
        fields.push((5, bytes(key)));
    }
    if let Some(proof) = proof {
        fields.push((6, bytes(proof)));
    }
    map(fields)
}

/// `POST /v1/dir/delete`: `{1: slot id}`, and at API minor 3 `2: reclaim
/// proof` to delete a reserved slot for good.
pub fn dir_delete_request(slot: &[u8; 32], proof: Option<&[u8]>) -> Vec<u8> {
    let mut fields = vec![(1, bytes(slot))];
    if let Some(proof) = proof {
        fields.push((2, bytes(proof)));
    }
    map(fields)
}

/// `POST /v1/dir/reserve` (API minor 3): `{1: slot id}`.
pub fn dir_reserve_request(slot: &[u8; 32]) -> Vec<u8> {
    map(vec![(1, bytes(slot))])
}

/// A reserved slot's nonce, from `dir/reserve`'s answer `{1: nonce (16),
/// 2: reserved until (Unix ms)}`: fixed for the reservation's life, ended
/// by a valid proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reservation {
    pub nonce: Vec<u8>,
    pub reserved_until: u64,
}

impl Reservation {
    /// Read `dir/reserve`'s answer.
    pub fn from_answer(answer: &Answer) -> Result<Self, BadAnswer> {
        let nonce = answer.bytes(1)?;
        if nonce.len() != mousse_net_core::dir_reclaim::NONCE_LEN {
            return Err(BadAnswer("reservation nonce length".into()));
        }
        Ok(Self {
            nonce,
            reserved_until: answer.uint(2)?,
        })
    }
}

/// `POST /v1/account/member` (API 1.1): `{1: request id, 2: member
/// statement envelope}`.
pub fn member_request(request_id: &[u8; 16], statement: &[u8]) -> Vec<u8> {
    map(vec![(1, bytes(request_id)), (2, bytes(statement))])
}

/// `POST /v1/account/devices` (API 1.1): `{1: known epoch, 2: known
/// sequence, 3: wait seconds}`, each optional: the order only when known,
/// the wait only when not 0.
pub fn devices_request(known: Option<(u64, u64)>, wait_secs: u64) -> Vec<u8> {
    let mut fields = Vec::new();
    if let Some((epoch, sequence)) = known {
        fields.push((1, Value::Uint(epoch)));
        fields.push((2, Value::Uint(sequence)));
    }
    if wait_secs > 0 {
        fields.push((3, Value::Uint(wait_secs)));
    }
    map(fields)
}

/// The devices request key that carries a Groups server's 32-byte
/// challenge (Plus draft; the number is Plus's to fix). Sent only by
/// [`fresh_devices_request`].
pub const DEVICES_FRESH_KEY: u64 = 4;
/// The devices answer key of Plus's signed proof that it answered that
/// challenge (`mousse-plus-fresh-v1` envelope bytes; Plus draft).
pub const DEVICES_FRESH_ANSWER_KEY: u64 = 2;

/// `POST /v1/account/devices` bound to `challenge`: `{4: challenge}` and
/// nothing else. Plus refuses keys 1 to 3 (order, wait) beside it with
/// `400 invalid`, so they are never sent here.
pub fn fresh_devices_request(challenge: &[u8; 32]) -> Vec<u8> {
    map(vec![(DEVICES_FRESH_KEY, bytes(challenge))])
}

/// `POST /v1/account/approval` (API 1.1, §16): `{1: request id, 2:
/// approval envelope}`.
pub fn approval_request(request_id: &[u8; 16], approval: &[u8]) -> Vec<u8> {
    map(vec![(1, bytes(request_id)), (2, bytes(approval))])
}

/// `POST /v1/account/approvals` (API 1.1, §16): an empty map.
pub fn approvals_request() -> Vec<u8> {
    map(vec![])
}

/// `POST /v1/account/label` (API 1.1, §16): `{1: request id, 2: label}`.
pub fn label_request(request_id: &[u8; 16], label: &str) -> Vec<u8> {
    map(vec![
        (1, bytes(request_id)),
        (2, Value::Text(label.to_owned())),
    ])
}

/// The longest computer label, in bytes (§16).
pub const LABEL_MAX: usize = 64;

/// Whether `label` is a computer label Plus takes (§16): 1 to
/// [`LABEL_MAX`] bytes of UTF-8 with no control characters.
pub fn valid_label(label: &str) -> bool {
    !label.is_empty() && label.len() <= LABEL_MAX && !label.chars().any(char::is_control)
}

/// The link poll envelope, signed by the Plus key.
pub fn link_poll<K: PlusSigner + ?Sized>(
    key: &K,
    link_id: &[u8; 16],
    issued_at: u64,
    handoff: Option<&str>,
) -> Result<Vec<u8>, String> {
    LinkRecord {
        link_id: *link_id,
        issued_at,
        handoff: handoff.map(str::to_owned),
    }
    .sign(key)
}

/// The token request envelope, signed by the Plus key.
pub fn token_request<K: PlusSigner + ?Sized>(
    key: &K,
    endpoint_id: &[u8; 16],
    audience: &str,
    issued_at: u64,
    nonce: &[u8; 16],
) -> Result<Vec<u8>, String> {
    TokenRecord {
        endpoint_id: *endpoint_id,
        audience: audience.into(),
        issued_at,
        nonce: *nonce,
    }
    .sign(key)
}

/// The handle proof: a raw signature by the registration key over
/// [`HandleProof`].
pub fn handle_proof(
    registration: &SoftwareKey,
    relay_id: &[u8; 32],
    endpoint_id: &[u8; 16],
) -> RawSignature {
    HandleProof {
        relay_id: *relay_id,
        endpoint_id: *endpoint_id,
    }
    .sign(registration)
}

/// `H = SHA-256("mousse-relay-handle-v1" ‖ relay id ‖ registration key)`.
pub fn handle(relay_id: &[u8; 32], registration: &PublicKey) -> [u8; 32] {
    records::handle(relay_id, registration)
}

/// The wire value and stable name of a relay traffic [`Class`] (A.12).
pub trait ClassCode: Sized {
    /// The wire value.
    fn code(self) -> u64;
    /// From the wire value.
    fn from_code(code: u64) -> Option<Self>;
    /// Stable name.
    fn name(self) -> &'static str;
}

impl ClassCode for Class {
    fn code(self) -> u64 {
        records::class_to_u64(self)
    }

    fn from_code(code: u64) -> Option<Self> {
        records::class_from_u64(code)
    }

    fn name(self) -> &'static str {
        match self {
            Class::Interactive => "interactive",
            Class::Bulk => "bulk",
        }
    }
}

/// A Plus-signed record together with the envelope it came in. The helper
/// reads the fields (through `Deref`) and hands the envelope, byte for
/// byte, to the relay, which checks the issuer signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signed<T> {
    /// The signed envelope, as Plus sent it.
    pub envelope: Vec<u8>,
    /// The decoded record.
    pub record: T,
}

impl<T> Deref for Signed<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.record
    }
}

/// A lease block the helper keeps (A.12).
pub type Block = Signed<LeaseBlock>;

/// An admission token the helper keeps (A.12).
pub type AdmissionToken = Signed<AdmissionRecord>;

impl Signed<LeaseBlock> {
    /// Read a block envelope. Exactly the A.12 keys; a block that breaks
    /// the fixed floors or lifetime is refused, since a relay would refuse
    /// it too. The issuer signature is not checked here.
    pub fn parse(envelope: &[u8]) -> Result<Self, BadAnswer> {
        let env = SignedEnvelope::decode(envelope)?;
        let record = LeaseBlock::decode(&env.record)?;
        if record.rate_cap < BLOCK_FLOOR
            || record.bytes < BLOCK_FLOOR
            || record.expires_at <= record.not_before
            || record.expires_at > record.not_before.saturating_add(BLOCK_MAX_LIFETIME)
        {
            return Err(BadAnswer("block outside the fixed bounds".into()));
        }
        Ok(Self {
            envelope: envelope.to_vec(),
            record,
        })
    }
}

impl Signed<AdmissionRecord> {
    /// Read an admission token envelope. The issuer signature is not
    /// checked here.
    pub fn parse(envelope: &[u8]) -> Result<Self, BadAnswer> {
        let env = SignedEnvelope::decode(envelope)?;
        let record = AdmissionRecord::decode(&env.record)?;
        Ok(Self {
            envelope: envelope.to_vec(),
            record,
        })
    }
}

fn opt_text(f: &mut Fields, key: u64) -> Result<Option<String>, FieldError> {
    match f.optional(key) {
        None => Ok(None),
        Some(Value::Text(t)) => Ok(Some(t)),
        Some(_) => Err(FieldError::WrongType(key)),
    }
}

fn short_text(f: &mut Fields, key: u64) -> Result<String, FieldError> {
    let t = f.text(key)?;
    if t.is_empty() || t.len() > NODE_TEXT_MAX {
        return Err(FieldError::Invalid(key));
    }
    Ok(t)
}

fn key_field(f: &mut Fields, key: u64) -> Result<[u8; PUBLIC_KEY_LEN], FieldError> {
    let k: [u8; PUBLIC_KEY_LEN] = f.fixed(key)?;
    PublicKey::from_sec1(&k).map_err(|_| FieldError::Invalid(key))?;
    Ok(k)
}

/// `POST /v1/node/enroll` (API minor 1): the body is a
/// [`SignedEnvelope`] over this record, signed by the node's report key:
/// `{1: "mousse-plus-node-enroll-v1", 2: enrolment code, 3: identity
/// key[65], 4: report key[65], 5: ["host:port", ≤4], 6: build id, 7:
/// issued at, 8: region hint?, 9: name?}` → [`EnrollAnswer`].
///
/// The enrolment code is a one-time secret: `Debug` hides it, and it is
/// zeroized on drop together with the copies this codec makes of it.
#[derive(Clone, PartialEq, Eq)]
pub struct NodeEnroll {
    /// Key 2, the one-time enrolment code.
    pub code: String,
    /// Key 3, the relay's identity key (SEC1 uncompressed).
    pub identity_key: [u8; PUBLIC_KEY_LEN],
    /// Key 4, the relay's report key (SEC1 uncompressed); it signs this
    /// record.
    pub report_key: [u8; PUBLIC_KEY_LEN],
    /// Key 5, 1 to [`NODE_ENDPOINTS_MAX`] `host:port` strings.
    pub endpoints: Vec<String>,
    /// Key 6.
    pub build_id: String,
    /// Key 7, Unix seconds.
    pub issued_at: u64,
    /// Key 8.
    pub region: Option<String>,
    /// Key 9.
    pub name: Option<String>,
}

impl fmt::Debug for NodeEnroll {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NodeEnroll")
            .field("code", &"<redacted>")
            .field("identity_key", &self.identity_key)
            .field("report_key", &self.report_key)
            .field("endpoints", &self.endpoints)
            .field("build_id", &self.build_id)
            .field("issued_at", &self.issued_at)
            .field("region", &self.region)
            .field("name", &self.name)
            .finish()
    }
}

impl Drop for NodeEnroll {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.code);
    }
}

/// Owns a decoded tree that may hold a secret and wipes it when dropped.
struct Wiped(Value);

impl Drop for Wiped {
    fn drop(&mut self) {
        cbor::scrub(&mut self.0);
    }
}

fn valid_endpoint(text: &str) -> bool {
    !text.is_empty() && text.len() <= NODE_TEXT_MAX && RelayEndpoint::parse(text).is_some()
}

impl NodeEnroll {
    fn value(&self) -> Wiped {
        let mut m = vec![
            (1, Value::Text(NODE_ENROLL_DOMAIN.into())),
            (2, Value::Text(self.code.clone())),
            (3, bytes(&self.identity_key)),
            (4, bytes(&self.report_key)),
            (
                5,
                Value::Array(self.endpoints.iter().cloned().map(Value::Text).collect()),
            ),
            (6, Value::Text(self.build_id.clone())),
            (7, Value::Uint(self.issued_at)),
        ];
        if let Some(r) = &self.region {
            m.push((8, Value::Text(r.clone())));
        }
        if let Some(n) = &self.name {
            m.push((9, Value::Text(n.clone())));
        }
        Wiped(Value::Map(m))
    }

    /// The record's canonical bytes. They carry the enrolment code; the
    /// caller owns them.
    pub fn encode(&self) -> Vec<u8> {
        cbor::encode_secret(&self.value().0)
    }

    /// Decode the record bytes strictly. Endpoints must parse as
    /// `host:port` ([`RelayEndpoint::parse`]); they are kept as sent.
    pub fn decode(record: &[u8]) -> Result<Self, RecordError> {
        let mut tree = cbor::decode_secret(record).map_err(FieldError::Cbor)?;
        let Value::Map(entries) = &mut tree else {
            cbor::scrub(&mut tree);
            return Err(FieldError::NotAMap.into());
        };
        // Protect the code before checking the domain. Keep the usual field
        // error order without allocating a second string of the same length.
        let code = match entries.iter_mut().find(|(k, _)| *k == 2) {
            Some((_, Value::Text(t))) => Ok(zeroize::Zeroizing::new(std::mem::take(t))),
            Some((_, other)) => {
                cbor::scrub(other);
                Err(FieldError::WrongType(2))
            }
            None => Err(FieldError::Missing(2)),
        };
        let mut f = Fields::from_value(tree)?;
        if f.text(1)? != NODE_ENROLL_DOMAIN {
            return Err(RecordError::Domain);
        }
        let mut code = code?;
        f.required(2)?;
        if code.is_empty() || code.len() > NODE_TEXT_MAX {
            return Err(FieldError::Invalid(2).into());
        }
        let identity_key = key_field(&mut f, 3)?;
        let report_key = key_field(&mut f, 4)?;
        let raw = f.array(5)?;
        if raw.is_empty() || raw.len() > NODE_ENDPOINTS_MAX {
            return Err(FieldError::Invalid(5).into());
        }
        let endpoints = raw
            .into_iter()
            .map(|v| match v {
                Value::Text(t) if valid_endpoint(&t) => Ok(t),
                Value::Text(_) => Err(FieldError::Invalid(5)),
                _ => Err(FieldError::WrongType(5)),
            })
            .collect::<Result<Vec<_>, _>>()?;
        let build_id = short_text(&mut f, 6)?;
        let issued_at = f.uint(7)?;
        let region = opt_text(&mut f, 8)?;
        let name = opt_text(&mut f, 9)?;
        if region.as_ref().is_some_and(|t| t.len() > NODE_TEXT_MAX) {
            return Err(FieldError::Invalid(8).into());
        }
        if name.as_ref().is_some_and(|t| t.len() > NODE_TEXT_MAX) {
            return Err(FieldError::Invalid(9).into());
        }
        f.finish()?;
        Ok(Self {
            code: std::mem::take(&mut *code),
            identity_key,
            report_key,
            endpoints,
            build_id,
            issued_at,
            region,
            name,
        })
    }

    /// The request body: the record signed by the report key. The same
    /// bytes as `envelope(&self.encode(), report_key)`.
    pub fn sign(&self, report_key: &SoftwareKey) -> Vec<u8> {
        let record = zeroize::Zeroizing::new(self.encode());
        let sig = report_key.sign_raw(&record);
        let env = Wiped(Value::Map(vec![
            (1, bytes(&record)),
            (2, bytes(sig.as_bytes())),
        ]));
        cbor::encode_secret(&env.0)
    }

    /// Decode a request body and check it under the report key it names.
    /// The body is read as `{1: record, 2: raw signature}` like
    /// [`SignedEnvelope::decode`], without unwiped copies of the record.
    pub fn open(body: &[u8]) -> Result<Self, RecordError> {
        let tree = Wiped(cbor::decode_secret(body).map_err(FieldError::Cbor)?);
        let (record, signature) = match &tree.0 {
            Value::Map(entries) => {
                let field = |key: u64| match entries.iter().find(|(k, _)| *k == key) {
                    Some((_, Value::Bytes(b))) => Ok(b.as_slice()),
                    Some(_) => Err(FieldError::WrongType(key)),
                    None => Err(FieldError::Missing(key)),
                };
                let (record, sig) = (field(1)?, field(2)?);
                if let Some((k, _)) = entries.iter().find(|(k, _)| *k != 1 && *k != 2) {
                    return Err(FieldError::Unknown(*k).into());
                }
                (record, RawSignature::from_slice(sig)?)
            }
            _ => return Err(FieldError::NotAMap.into()),
        };
        let r = Self::decode(record)?;
        let key = PublicKey::from_sec1(&r.report_key)
            .map_err(|_| RecordError::Field(FieldError::Invalid(4)))?;
        key.verify(record, &signature)?;
        Ok(r)
    }
}

/// The answer to `POST /v1/node/enroll`: `{1: relay id[32], 2: Plus time
/// ms}`. Open.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnrollAnswer {
    /// Key 1.
    pub relay_id: [u8; 32],
    /// Key 2, Unix milliseconds.
    pub plus_time_ms: u64,
}

impl EnrollAnswer {
    /// The canonical bytes.
    pub fn encode(&self) -> Vec<u8> {
        map(vec![
            (1, bytes(&self.relay_id)),
            (2, Value::Uint(self.plus_time_ms)),
        ])
    }

    /// Decode, ignoring unknown keys.
    pub fn decode(body: &[u8]) -> Result<Self, BadAnswer> {
        let a = Answer::decode(body)?;
        Ok(Self {
            relay_id: a.fixed(1)?,
            plus_time_ms: a.uint(2)?,
        })
    }
}

/// A node's stats in a sync (`{1: conns_443, 2: udp_observe_on 0/1, 3:
/// nic_tx_bps?, 4: nic_rx_bps?, 5: cpu permille?, 6: memory used bytes, 7:
/// file descriptors used, 8: build sha}`). Keys 3-5 are rates over the
/// interval since the node's previous sample: a node that has not measured
/// one (no previous sample, or the counter could not be read) omits the
/// key, and Plus reads it as unknown, never as zero. Older nodes always
/// send all three.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NodeStats {
    /// Key 1, open connections on the TLS port.
    pub conns_443: u64,
    /// Key 2, whether the UDP observe port is on.
    pub udp_observe_on: bool,
    /// Key 3, bits per second; `None`: not measured (key omitted).
    pub nic_tx_bps: Option<u64>,
    /// Key 4, bits per second; `None`: not measured (key omitted).
    pub nic_rx_bps: Option<u64>,
    /// Key 5, CPU use in permille of all cores; `None`: not measured (key
    /// omitted).
    pub cpu_permille: Option<u64>,
    /// Key 6.
    pub mem_used_bytes: u64,
    /// Key 7.
    pub fd_used: u64,
    /// Key 8.
    pub build_sha: String,
}

/// An optional unsigned integer of a strict record: absent is `None`,
/// another type is an error.
fn opt_uint(f: &mut Fields, key: u64) -> Result<Option<u64>, FieldError> {
    match f.optional(key) {
        None => Ok(None),
        Some(Value::Uint(n)) => Ok(Some(n)),
        Some(_) => Err(FieldError::WrongType(key)),
    }
}

impl NodeStats {
    fn value(&self) -> Value {
        let mut m = vec![
            (1, Value::Uint(self.conns_443)),
            (2, Value::Uint(u64::from(self.udp_observe_on))),
        ];
        for (k, v) in [
            (3, self.nic_tx_bps),
            (4, self.nic_rx_bps),
            (5, self.cpu_permille),
        ] {
            if let Some(v) = v {
                m.push((k, Value::Uint(v)));
            }
        }
        m.extend([
            (6, Value::Uint(self.mem_used_bytes)),
            (7, Value::Uint(self.fd_used)),
            (8, Value::Text(self.build_sha.clone())),
        ]);
        Value::Map(m)
    }

    fn from_value(v: Value) -> Result<Self, FieldError> {
        let mut f = Fields::from_value(v).map_err(|_| FieldError::WrongType(4))?;
        let s = Self {
            conns_443: f.uint(1)?,
            udp_observe_on: match f.uint(2)? {
                0 => false,
                1 => true,
                _ => return Err(FieldError::Invalid(2)),
            },
            nic_tx_bps: opt_uint(&mut f, 3)?,
            nic_rx_bps: opt_uint(&mut f, 4)?,
            cpu_permille: opt_uint(&mut f, 5)?,
            mem_used_bytes: f.uint(6)?,
            fd_used: f.uint(7)?,
            build_sha: f.text(8)?,
        };
        if s.build_sha.len() > NODE_TEXT_MAX {
            return Err(FieldError::Invalid(8));
        }
        f.finish()?;
        Ok(s)
    }
}

/// `POST /v1/node/sync` (API minor 1): the body is a [`SignedEnvelope`]
/// over this record, signed by the node's report key: `{1:
/// "mousse-plus-node-sync-v1", 2: relay id[32], 3: issued at, 4: stats}` →
/// [`SyncAnswer`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeSync {
    /// Key 2.
    pub relay_id: [u8; 32],
    /// Key 3, Unix seconds.
    pub issued_at: u64,
    /// Key 4.
    pub stats: NodeStats,
}

impl NodeSync {
    /// The record's canonical bytes.
    pub fn encode(&self) -> Vec<u8> {
        map(vec![
            (1, Value::Text(NODE_SYNC_DOMAIN.into())),
            (2, bytes(&self.relay_id)),
            (3, Value::Uint(self.issued_at)),
            (4, self.stats.value()),
        ])
    }

    /// Decode the record bytes strictly.
    pub fn decode(record: &[u8]) -> Result<Self, RecordError> {
        let mut f = open_domain(record, NODE_SYNC_DOMAIN)?;
        let relay_id = f.fixed(2)?;
        let issued_at = f.uint(3)?;
        let stats = NodeStats::from_value(f.required(4)?)?;
        f.finish()?;
        Ok(Self {
            relay_id,
            issued_at,
            stats,
        })
    }

    /// The request body: the record signed by the report key.
    pub fn sign(&self, report_key: &SoftwareKey) -> Vec<u8> {
        soft_envelope(&self.encode(), report_key)
    }

    /// The relay id a body names, before its key is looked up. Nothing is
    /// verified.
    pub fn peek_relay_id(body: &[u8]) -> Option<[u8; 32]> {
        let env = SignedEnvelope::decode(body).ok()?;
        Self::decode(&env.record).ok().map(|s| s.relay_id)
    }

    /// Decode a request body and check it under the node's report key.
    pub fn open(body: &[u8], report_key: &PublicKey) -> Result<Self, RecordError> {
        Self::decode(&open_envelope(body, report_key)?)
    }
}

/// The answer to `POST /v1/node/sync`: `{1: [issuer key[65]], 2: desired
/// state ("active" or "draining"), 3: Plus time ms, 4: issuer ring
/// generation?}`. Open.
///
/// Key 4 numbers the issuer key set: Plus raises it on every change of its
/// issuer keys. A node keeps the highest generation it has written and
/// never replaces its issuer keys with a set of a lower one (or, once it
/// has seen one, with a set without one), so an answer from a lagging Plus
/// instance cannot bring back a revoked key. Older Plus builds omit it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncAnswer {
    /// Key 1, SEC1 uncompressed issuer keys.
    pub issuer_keys: Vec<[u8; PUBLIC_KEY_LEN]>,
    /// Key 2.
    pub desired_state: String,
    /// Key 3, Unix milliseconds.
    pub plus_time_ms: u64,
    /// Key 4, the issuer ring generation (omitted when `None`).
    pub issuer_generation: Option<u64>,
}

impl SyncAnswer {
    /// The canonical bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut entries = vec![
            (
                1,
                Value::Array(
                    self.issuer_keys
                        .iter()
                        .map(|k| Value::Bytes(k.to_vec()))
                        .collect(),
                ),
            ),
            (2, Value::Text(self.desired_state.clone())),
            (3, Value::Uint(self.plus_time_ms)),
        ];
        if let Some(g) = self.issuer_generation {
            entries.push((4, Value::Uint(g)));
        }
        map(entries)
    }

    /// Decode, ignoring unknown keys.
    pub fn decode(body: &[u8]) -> Result<Self, BadAnswer> {
        let a = Answer::decode(body)?;
        let issuer_keys = a
            .array(1)?
            .into_iter()
            .map(|v| match v {
                Value::Bytes(b) => {
                    let k = <[u8; PUBLIC_KEY_LEN]>::try_from(b.as_slice())
                        .map_err(|_| BadAnswer("issuer key is not 65 bytes".into()))?;
                    PublicKey::from_sec1(&k)
                        .map_err(|_| BadAnswer("issuer key is not a P-256 point".into()))?;
                    Ok(k)
                }
                _ => Err(BadAnswer("issuer key is not bytes".into())),
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            issuer_keys,
            desired_state: a.text(2)?,
            plus_time_ms: a.uint(3)?,
            issuer_generation: match a.get(4) {
                None => None,
                Some(Value::Uint(g)) => Some(*g),
                Some(_) => return Err(BadAnswer("key 4 is not a number".into())),
            },
        })
    }
}

/// One `GET /v1/relays` entry: `{1: identity key[65], 2: region, 3:
/// ["host:port"], 4: load_pct?}`. Pre-rewrite Plus omits key 4 for normal
/// relays and sends load level 1/2 (plus optional key 5 rehome hint);
/// rewritten Plus sends `load_pct` 0..=100. Missing or unrecognized key 4
/// reads as 0, and a bad entry is skipped without failing the fleet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FleetEntry {
    /// Key 1, SEC1 uncompressed.
    pub identity_key: [u8; PUBLIC_KEY_LEN],
    /// Key 2.
    pub region: String,
    /// Key 3.
    pub endpoints: Vec<String>,
    /// Key 4: how loaded the relay is, 0 to 100 (0 when absent or unrecognized).
    pub load_pct: u8,
}

impl FleetEntry {
    fn value(&self) -> Value {
        Value::Map(vec![
            (1, bytes(&self.identity_key)),
            (2, Value::Text(self.region.clone())),
            (
                3,
                Value::Array(self.endpoints.iter().cloned().map(Value::Text).collect()),
            ),
            (4, Value::Uint(u64::from(self.load_pct))),
        ])
    }

    fn read(a: &Answer) -> Option<Self> {
        let key = a.bytes(1).ok()?;
        let identity_key = <[u8; PUBLIC_KEY_LEN]>::try_from(key.as_slice()).ok()?;
        let endpoints = a
            .array(3)
            .ok()?
            .into_iter()
            .filter_map(|v| match v {
                Value::Text(t) => Some(t),
                _ => None,
            })
            .collect();
        let load_pct = a
            .opt_uint(4)
            .and_then(|p| u8::try_from(p).ok())
            .filter(|&p| p <= 100)
            .unwrap_or(0);
        Some(Self {
            identity_key,
            region: a.text(2).unwrap_or_default(),
            endpoints,
            load_pct,
        })
    }
}

/// The `GET /v1/relays` answer, `{1: [fleet entry]}`: every relay that
/// takes new homes, least loaded first.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FleetAnswer {
    /// Key 1.
    pub relays: Vec<FleetEntry>,
}

impl FleetAnswer {
    /// The answer body.
    pub fn encode(&self) -> Vec<u8> {
        map(vec![(
            1,
            Value::Array(self.relays.iter().map(FleetEntry::value).collect()),
        )])
    }

    /// Read an answer (open: unknown keys ignored; malformed entries or
    /// entries whose key is not 65 bytes are skipped).
    pub fn decode(body: &[u8]) -> Result<Self, BadAnswer> {
        Self::from_answer(&Answer::decode(body)?)
    }

    /// [`FleetAnswer::decode`] of an already decoded answer.
    pub fn from_answer(a: &Answer) -> Result<Self, BadAnswer> {
        let mut relays = Vec::new();
        for item in a.array(1)? {
            let Ok(r) = Answer::from_value(item) else {
                continue;
            };
            if let Some(e) = FleetEntry::read(&r) {
                relays.push(e);
            }
        }
        Ok(Self { relays })
    }
}

/// The relay id of a relay identity key (SHA-256 of the key), as in a
/// `GET /v1/relays` entry and every relay record.
pub fn relay_id(identity_key: &PublicKey) -> [u8; 32] {
    records::relay_id(identity_key)
}

// ----- Mousse ID profile ---------------------------------------------------

/// `GET /v1/account/profile` (bearer).
pub const PROFILE_PATH: &str = "/v1/account/profile";
/// `POST /v1/account/avatar` (bearer), the raw image.
pub const AVATAR_PATH: &str = "/v1/account/avatar";
/// `GET /v1/avatars/defaults`.
pub const AVATAR_DEFAULTS_PATH: &str = "/v1/avatars/defaults";
/// The largest avatar upload.
pub const AVATAR_MAX: usize = 5 * 1024 * 1024;
/// The shortest username.
pub const USERNAME_MIN: usize = 3;
/// The longest username.
pub const USERNAME_MAX: usize = 24;

/// Whether `name` is a username Plus takes: 3 to 24 characters of
/// lowercase `a-z`, `0-9`, `_`, `.` and `-`, starting with a letter.
/// (Plus may still refuse it as `taken` or `reserved`.)
pub fn username_ok(name: &str) -> bool {
    let b = name.as_bytes();
    (USERNAME_MIN..=USERNAME_MAX).contains(&b.len())
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"_.-".contains(c))
}

/// The `Content-Type` of an avatar upload, from its first bytes: PNG,
/// JPEG or WebP; `None` for anything else.
pub fn avatar_type(image: &[u8]) -> Option<&'static str> {
    if image.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if image.starts_with(&[0xff, 0xd8, 0xff]) {
        Some("image/jpeg")
    } else if image.len() >= 12 && &image[..4] == b"RIFF" && &image[8..12] == b"WEBP" {
        Some("image/webp")
    } else {
        None
    }
}

/// The `GET /v1/account/profile` answer, `{1: username | null, 2: avatar
/// url | null, 3: revision}`. An absent key reads as `null` too.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Profile {
    /// Key 1.
    pub username: Option<String>,
    /// Key 2.
    pub avatar_url: Option<String>,
    /// Key 3: changes whenever the profile does.
    pub revision: u64,
}

impl Profile {
    /// The answer body, a `null` written as an absent key (the server side
    /// of [`Profile::decode`]).
    pub fn encode(&self) -> Vec<u8> {
        let mut m = Vec::new();
        if let Some(u) = &self.username {
            m.push((1, Value::Text(u.clone())));
        }
        if let Some(a) = &self.avatar_url {
            m.push((2, Value::Text(a.clone())));
        }
        m.push((3, Value::Uint(self.revision)));
        map(m)
    }

    /// Read an answer (open: unknown keys ignored).
    pub fn decode(body: &[u8]) -> Result<Self, BadAnswer> {
        Self::from_answer(&Answer::decode(body)?)
    }

    /// [`Profile::decode`] of an already decoded answer.
    pub fn from_answer(a: &Answer) -> Result<Self, BadAnswer> {
        Ok(Self {
            username: a.opt_text(1)?,
            avatar_url: a.opt_text(2)?,
            revision: a.uint(3)?,
        })
    }
}

/// The `PUT /v1/account/profile` body, `{1?: username, 2?: default
/// avatar id}`: only what changes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProfileUpdate {
    /// Key 1.
    pub username: Option<String>,
    /// Key 2: one of [`AvatarDefaults`].
    pub default_avatar: Option<String>,
}

impl ProfileUpdate {
    /// The request body.
    pub fn encode(&self) -> Vec<u8> {
        let mut m = Vec::new();
        if let Some(u) = &self.username {
            m.push((1, Value::Text(u.clone())));
        }
        if let Some(d) = &self.default_avatar {
            m.push((2, Value::Text(d.clone())));
        }
        map(m)
    }

    /// Read a request strictly (unknown keys refused).
    pub fn decode(body: &[u8]) -> Result<Self, FieldError> {
        let mut f = Fields::decode(body)?;
        let text = |key: u64, v: Option<Value>| match v {
            None => Ok(None),
            Some(Value::Text(t)) => Ok(Some(t)),
            Some(_) => Err(FieldError::WrongType(key)),
        };
        let username = text(1, f.optional(1))?;
        let default_avatar = text(2, f.optional(2))?;
        f.finish()?;
        Ok(Self {
            username,
            default_avatar,
        })
    }
}

/// The `POST /v1/account/avatar` answer, `{1: url}`.
pub fn avatar_answer(url: &str) -> Vec<u8> {
    map(vec![(1, Value::Text(url.to_owned()))])
}

/// One default avatar, `{1: id, 2: url}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AvatarDefault {
    /// Key 1: what [`ProfileUpdate::default_avatar`] names.
    pub id: String,
    /// Key 2.
    pub url: String,
}

/// The `GET /v1/avatars/defaults` answer, `{1: [{1: id, 2: url}]}`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AvatarDefaults {
    /// Key 1.
    pub defaults: Vec<AvatarDefault>,
}

impl AvatarDefaults {
    /// The answer body.
    pub fn encode(&self) -> Vec<u8> {
        map(vec![(
            1,
            Value::Array(
                self.defaults
                    .iter()
                    .map(|d| {
                        Value::Map(vec![
                            (1, Value::Text(d.id.clone())),
                            (2, Value::Text(d.url.clone())),
                        ])
                    })
                    .collect(),
            ),
        )])
    }

    /// Read an answer (open: unknown keys ignored).
    pub fn decode(body: &[u8]) -> Result<Self, BadAnswer> {
        Self::from_answer(&Answer::decode(body)?)
    }

    /// [`AvatarDefaults::decode`] of an already decoded answer.
    pub fn from_answer(a: &Answer) -> Result<Self, BadAnswer> {
        let defaults = a
            .maps(1)?
            .iter()
            .map(|d| {
                Ok(AvatarDefault {
                    id: d.text(1)?,
                    url: d.text(2)?,
                })
            })
            .collect::<Result<_, BadAnswer>>()?;
        Ok(Self { defaults })
    }
}

/// `GET /v1/account/username?check=<name>` (bearer).
pub const USERNAME_CHECK_PATH: &str = "/v1/account/username";

/// The path of a username check. Only for a name [`username_ok`] takes,
/// whose characters need no escaping.
pub fn username_check_path(name: &str) -> String {
    format!("{USERNAME_CHECK_PATH}?check={name}")
}

/// The username check answer, `{1: available (bool), 2?: reason
/// ("taken", "invalid", "reserved"), 3?: suggestion}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UsernameCheck {
    /// Free to take.
    Available,
    /// Not free: why (Plus's word), and a name Plus suggests instead.
    Unavailable {
        /// Key 2 (empty when Plus gave none).
        reason: String,
        /// Key 3.
        suggestion: Option<String>,
    },
}

impl UsernameCheck {
    /// The answer body, `available` as a CBOR boolean (the server side of
    /// [`UsernameCheck::decode`]).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Self::Available => {
                out.extend([0xa1, 0x01, 0xf5]);
            }
            Self::Unavailable { reason, suggestion } => {
                out.push(if suggestion.is_some() { 0xa3 } else { 0xa2 });
                out.extend([0x01, 0xf4, 0x02]);
                out.extend(cbor::encode(&Value::Text(reason.clone())));
                if let Some(s) = suggestion {
                    out.push(0x03);
                    out.extend(cbor::encode(&Value::Text(s.clone())));
                }
            }
        }
        out
    }

    /// Read an answer (open: unknown keys ignored; `available` as a
    /// boolean or 0 / 1).
    pub fn decode(body: &[u8]) -> Result<Self, BadAnswer> {
        Self::from_answer(&Answer::decode(body)?)
    }

    /// [`UsernameCheck::decode`] of an already decoded answer.
    pub fn from_answer(a: &Answer) -> Result<Self, BadAnswer> {
        Ok(match a.uint(1)? {
            0 => Self::Unavailable {
                reason: a.opt_text(2)?.unwrap_or_default(),
                suggestion: a.opt_text(3)?,
            },
            _ => Self::Available,
        })
    }
}
