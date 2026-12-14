//! The messages an endpoint, a relay node and Plus exchange over the Plus
//! HTTP API (`docs/phase34-design.md` Part A): canonical CBOR request
//! bodies, open answers, the endpoint's signed records and the Plus-signed
//! records it carries to a relay.
//!
//! One implementation for both sides: the helper builds requests and reads
//! answers with it, and a Plus server decodes the same requests and
//! encodes the same answers, so neither side hand-writes CBOR.
//!
//! Requests are strict: each body is built here with exactly its keys, and
//! the `decode` functions of request types reject unknown keys. Answers are
//! open: keys this build does not know are ignored.
//!
//! The Plus-signed records themselves (admission token, lease block, boot
//! record, report part, error body) live in [`crate::relay_hosted::records`];
//! this module wraps them with the envelope the helper must keep
//! ([`Signed`]) and does not define a second copy.
//!
//! ## Maps with text keys
//!
//! [`crate::cbor`] encodes only maps with unsigned integer keys. Where the
//! API sketch has a text-keyed map (the failure causes of a path report,
//! `{cause: count}`), the wire form is an array of `{1: text, 2: uint}`
//! entries in ascending text order with no repeated text, which keeps the
//! body canonical.
//!
//! No I/O, no clock and no randomness: callers pass time and nonces in.

use std::fmt;
use std::ops::Deref;

use crate::cbor::{self, FieldError, Fields, Value};
use crate::identity::{PublicKey, RawSignature, SoftwareKey, PUBLIC_KEY_LEN};
use crate::relay_endpoint::RelayEndpoint;
use crate::relay_hosted::records::{
    self, AdmissionToken as AdmissionRecord, LeaseBlock, RecordError, SignedEnvelope,
};

pub use crate::relay_hosted::records::{ErrorBody, ADMIT_DOMAIN, LEASE_DOMAIN, REQUEST_MAX};
pub use crate::relay_hosted::Class;

#[cfg(test)]
mod tests;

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
/// The newest API version this build speaks (what a server built with it
/// serves and advertises).
pub const API_VERSION: &str = "1.1";
/// API minor 0: what every client request asks for unless its route came
/// with a later minor, so a Plus that serves only minor 0 still links,
/// leases and relays.
pub const API_VERSION_BASE: &str = "1.0";

/// The API version a client request to `path` asks for: minor 1 only for
/// the routes minor 1 added (`/v1/paths/report`, `/v1/node/*`).
pub fn request_version(path: &str) -> &'static str {
    if path == "/v1/paths/report" || path.starts_with("/v1/node/") {
        API_VERSION
    } else {
        API_VERSION_BASE
    }
}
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
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    entries: Vec<(u64, Value)>,
}

impl Answer {
    /// Decode a body that must be one canonical CBOR map.
    pub fn decode(bytes: &[u8]) -> Result<Self, BadAnswer> {
        Self::from_value(cbor::decode(bytes).map_err(|e| BadAnswer(e.to_string()))?)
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

/// A signed envelope `{1: record bytes, 2: raw signature}` over `record`.
pub fn envelope(record: &[u8], key: &SoftwareKey) -> Vec<u8> {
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
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkRecord {
    /// Key 2.
    pub link_id: [u8; 16],
    /// Key 3, Unix seconds.
    pub issued_at: u64,
    /// Key 4, only for a link whose start returned a browser URL: the
    /// handoff code the browser brought back ([`is_link_code`]).
    pub handoff: Option<String>,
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

    /// The signed envelope.
    pub fn sign(&self, key: &SoftwareKey) -> Vec<u8> {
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

    /// The signed envelope.
    pub fn sign(&self, key: &SoftwareKey) -> Vec<u8> {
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

/// `link/start` key 3: the device kind (API 1.1 only, account trust).
/// Reserved here; this crate does not send it.
pub const LINK_START_KIND: u64 = 3;

/// `link/start` key 4: the return target of a link through the browser
/// (text, API 1.0 and 1.1).
pub const LINK_START_RETURN_TARGET: u64 = 4;

/// `link/start` key 5: SHA-256 of the verifier (32 bytes), required with
/// the return target.
pub const LINK_START_VERIFIER_HASH: u64 = 5;

/// The `link/start` body: `{1: Plus public key, 2: platform}`, and for a
/// link through the browser `{4: return target, 5: SHA-256(verifier)}`.
pub fn link_start(
    plus_key: &PublicKey,
    platform: &str,
    returning: Option<(&str, &[u8; 32])>,
) -> Vec<u8> {
    let mut fields = vec![
        (1, bytes(plus_key.as_bytes())),
        (2, Value::Text(platform.into())),
    ];
    if let Some((target, verifier_hash)) = returning {
        fields.push((LINK_START_RETURN_TARGET, Value::Text(target.into())));
        fields.push((LINK_START_VERIFIER_HASH, bytes(verifier_hash)));
    }
    map(fields)
}

/// The link poll envelope, signed by the Plus key.
pub fn link_poll(
    key: &SoftwareKey,
    link_id: &[u8; 16],
    issued_at: u64,
    handoff: Option<&str>,
) -> Vec<u8> {
    LinkRecord {
        link_id: *link_id,
        issued_at,
        handoff: handoff.map(str::to_owned),
    }
    .sign(key)
}

/// The token request envelope, signed by the Plus key.
pub fn token_request(
    key: &SoftwareKey,
    endpoint_id: &[u8; 16],
    audience: &str,
    issued_at: u64,
    nonce: &[u8; 16],
) -> Vec<u8> {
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

impl Class {
    /// The wire value.
    pub const fn code(self) -> u64 {
        records::class_to_u64(self)
    }

    /// From the wire value.
    pub const fn from_code(code: u64) -> Option<Self> {
        records::class_from_u64(code)
    }

    /// Stable name.
    pub const fn name(self) -> &'static str {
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

fn map_items(items: Vec<Value>, key: u64) -> Result<Vec<Fields>, FieldError> {
    items
        .into_iter()
        .map(|v| Fields::from_value(v).map_err(|_| FieldError::WrongType(key)))
        .collect()
}

/// A path kind in a path report (`POST /v1/paths/report`, API minor 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PathKind {
    /// Same LAN.
    Lan,
    /// Over a tailnet.
    Tailnet,
    /// A route the user added.
    UserRoute,
    /// The user's own relay.
    OwnRelay,
    /// A Plus-hosted relay.
    HostedRelay,
    /// Direct QUIC after a punch.
    DirectQuic,
}

impl PathKind {
    /// Every kind, in wire order.
    pub const ALL: [PathKind; 6] = [
        PathKind::Lan,
        PathKind::Tailnet,
        PathKind::UserRoute,
        PathKind::OwnRelay,
        PathKind::HostedRelay,
        PathKind::DirectQuic,
    ];

    /// The wire text.
    pub const fn name(self) -> &'static str {
        match self {
            PathKind::Lan => "lan",
            PathKind::Tailnet => "tailnet",
            PathKind::UserRoute => "user_route",
            PathKind::OwnRelay => "own_relay",
            PathKind::HostedRelay => "hosted_relay",
            PathKind::DirectQuic => "direct_quic",
        }
    }

    /// From the wire text.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.name() == name)
    }
}

/// Most path entries in one report.
pub const PATH_REPORT_PATHS_MAX: usize = 16;
/// Most failure causes per path entry.
pub const PATH_REPORT_CAUSES_MAX: usize = 32;
/// Most relay RTT entries in one report (the N4 candidates).
pub const PATH_REPORT_RELAYS_MAX: usize = 8;
/// Longest path kind or cause text.
pub const PATH_REPORT_TEXT_MAX: usize = 64;

/// One path kind's counters for the day.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PathStat {
    /// Key 1, a [`PathKind`] name. Kept as text so a server can accept
    /// kinds newer than itself.
    pub kind: String,
    /// Key 2, sessions that used this path.
    pub sessions: u64,
    /// Key 3.
    pub bytes_up: u64,
    /// Key 4.
    pub bytes_down: u64,
    /// Key 5, failure causes and their counts, ascending by cause, no
    /// repeats. Wire form `[{1: cause, 2: count}]` (see module docs).
    pub causes: Vec<(String, u64)>,
    /// Key 6.
    pub connect_p50_ms: u64,
    /// Key 7.
    pub connect_p95_ms: u64,
}

/// One relay's measured TCP connect RTT.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayRtt {
    /// Key 1.
    pub relay_id: [u8; 32],
    /// Key 2, the median of the samples, milliseconds.
    pub rtt_ms_median: u64,
    /// Key 3, how many connects succeeded.
    pub samples: u64,
}

/// `POST /v1/paths/report` (API minor 1): `{1: request id[32], 2: day
/// "YYYYMMDD", 3: [path stat], 4: [relay rtt]}` → `{}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathReport {
    /// Key 1.
    pub request_id: [u8; 32],
    /// Key 2, the UTC day, eight ASCII digits.
    pub day: String,
    /// Key 3.
    pub paths: Vec<PathStat>,
    /// Key 4.
    pub relays: Vec<RelayRtt>,
}

/// A real calendar day written `YYYYMMDD` (Gregorian leap years).
fn valid_day(day: &str) -> bool {
    if day.len() != 8 || !day.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let n = |r: std::ops::Range<usize>| day[r].parse::<u32>().unwrap_or(0);
    let (y, m, d) = (n(0..4), n(4..6), n(6..8));
    let leap = (y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400);
    let days = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    y != 0 && (1..=days).contains(&d)
}

impl PathReport {
    /// The canonical request body. Causes are sorted here.
    pub fn encode(&self) -> Vec<u8> {
        let paths = self
            .paths
            .iter()
            .map(|p| {
                let mut causes = p.causes.clone();
                causes.sort();
                Value::Map(vec![
                    (1, Value::Text(p.kind.clone())),
                    (2, Value::Uint(p.sessions)),
                    (3, Value::Uint(p.bytes_up)),
                    (4, Value::Uint(p.bytes_down)),
                    (
                        5,
                        Value::Array(
                            causes
                                .into_iter()
                                .map(|(c, n)| {
                                    Value::Map(vec![(1, Value::Text(c)), (2, Value::Uint(n))])
                                })
                                .collect(),
                        ),
                    ),
                    (6, Value::Uint(p.connect_p50_ms)),
                    (7, Value::Uint(p.connect_p95_ms)),
                ])
            })
            .collect();
        let relays = self
            .relays
            .iter()
            .map(|r| {
                Value::Map(vec![
                    (1, bytes(&r.relay_id)),
                    (2, Value::Uint(r.rtt_ms_median)),
                    (3, Value::Uint(r.samples)),
                ])
            })
            .collect();
        map(vec![
            (1, bytes(&self.request_id)),
            (2, Value::Text(self.day.clone())),
            (3, Value::Array(paths)),
            (4, Value::Array(relays)),
        ])
    }

    /// Decode a request body strictly (the server side). A body over
    /// [`REQUEST_MAX`] is refused before it is decoded.
    pub fn decode(body: &[u8]) -> Result<Self, FieldError> {
        if body.len() > REQUEST_MAX {
            return Err(FieldError::Invalid(0));
        }
        let mut f = Fields::decode(body)?;
        let request_id = f.fixed(1)?;
        let day = f.text(2)?;
        if !valid_day(&day) {
            return Err(FieldError::Invalid(2));
        }
        let raw_paths = f.array(3)?;
        if raw_paths.len() > PATH_REPORT_PATHS_MAX {
            return Err(FieldError::Invalid(3));
        }
        let mut paths = Vec::with_capacity(raw_paths.len());
        for mut p in map_items(raw_paths, 3)? {
            let kind = p.text(1)?;
            if kind.is_empty() || kind.len() > PATH_REPORT_TEXT_MAX {
                return Err(FieldError::Invalid(3));
            }
            let sessions = p.uint(2)?;
            let bytes_up = p.uint(3)?;
            let bytes_down = p.uint(4)?;
            let raw_causes = p.array(5)?;
            if raw_causes.len() > PATH_REPORT_CAUSES_MAX {
                return Err(FieldError::Invalid(3));
            }
            let mut causes: Vec<(String, u64)> = Vec::with_capacity(raw_causes.len());
            for mut c in map_items(raw_causes, 3)? {
                let cause = c.text(1)?;
                let n = c.uint(2)?;
                c.finish()?;
                if cause.is_empty()
                    || cause.len() > PATH_REPORT_TEXT_MAX
                    || causes.last().is_some_and(|(prev, _)| *prev >= cause)
                {
                    return Err(FieldError::Invalid(3));
                }
                causes.push((cause, n));
            }
            let connect_p50_ms = p.uint(6)?;
            let connect_p95_ms = p.uint(7)?;
            p.finish()?;
            paths.push(PathStat {
                kind,
                sessions,
                bytes_up,
                bytes_down,
                causes,
                connect_p50_ms,
                connect_p95_ms,
            });
        }
        let raw_relays = f.array(4)?;
        if raw_relays.len() > PATH_REPORT_RELAYS_MAX {
            return Err(FieldError::Invalid(4));
        }
        let mut relays = Vec::with_capacity(raw_relays.len());
        for mut r in map_items(raw_relays, 4)? {
            let relay_id = r.fixed(1)?;
            let rtt_ms_median = r.uint(2)?;
            let samples = r.uint(3)?;
            r.finish()?;
            relays.push(RelayRtt {
                relay_id,
                rtt_ms_median,
                samples,
            });
        }
        f.finish()?;
        Ok(Self {
            request_id,
            day,
            paths,
            relays,
        })
    }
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
        envelope(&self.encode(), report_key)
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

/// How loaded Plus sees a fleet node (`GET /v1/relays` entry key 4).
/// Optional on the wire: a Plus that does not send it, and a value this
/// build does not know, read as [`FleetLoad::Normal`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FleetLoad {
    /// Headroom left (the key is omitted).
    #[default]
    Normal,
    /// Above the high-water mark: a new home avoids it when another
    /// candidate is about as near.
    Busy,
    /// Above the hard mark: takes no new homes. Still listed, so a host
    /// homed there does not read it as drained.
    Full,
}

impl FleetLoad {
    /// The wire value (0 is never sent).
    pub fn code(self) -> u64 {
        match self {
            Self::Normal => 0,
            Self::Busy => 1,
            Self::Full => 2,
        }
    }

    /// From the wire; unknown values are [`FleetLoad::Normal`].
    pub fn from_code(code: u64) -> Self {
        match code {
            1 => Self::Busy,
            2 => Self::Full,
            _ => Self::Normal,
        }
    }
}

/// One `GET /v1/relays` entry: `{1: identity key[65], 2: region, 3:
/// ["host:port"], 4: load?, 5: 1?}`. Keys 4 and 5 are optional and new
/// (load-aware homes): an older helper ignores them, and an older Plus
/// sends neither.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FleetEntry {
    /// Key 1, SEC1 uncompressed.
    pub identity_key: [u8; PUBLIC_KEY_LEN],
    /// Key 2.
    pub region: String,
    /// Key 3.
    pub endpoints: Vec<String>,
    /// Key 4, omitted when [`FleetLoad::Normal`].
    pub load: FleetLoad,
    /// Key 5 (`1`, omitted when false): this caller, if homed on this
    /// node, should move off it. Plus sets it for a share of the node's
    /// hosts only (enough to bring it back under its mark), never on a
    /// [`FleetLoad::Normal`] node.
    pub rehome: bool,
}

impl FleetEntry {
    fn value(&self) -> Value {
        let mut m = vec![
            (1, bytes(&self.identity_key)),
            (2, Value::Text(self.region.clone())),
            (
                3,
                Value::Array(self.endpoints.iter().cloned().map(Value::Text).collect()),
            ),
        ];
        if self.load != FleetLoad::Normal {
            m.push((4, Value::Uint(self.load.code())));
        }
        if self.rehome && self.load != FleetLoad::Normal {
            m.push((5, Value::Uint(1)));
        }
        Value::Map(m)
    }

    fn read(a: &Answer) -> Result<Option<Self>, BadAnswer> {
        let key = a.bytes(1)?;
        let Ok(identity_key) = <[u8; PUBLIC_KEY_LEN]>::try_from(key.as_slice()) else {
            return Ok(None);
        };
        let endpoints = a
            .array(3)?
            .into_iter()
            .filter_map(|v| match v {
                Value::Text(t) => Some(t),
                _ => None,
            })
            .collect();
        let load = FleetLoad::from_code(a.opt_uint(4).unwrap_or(0));
        Ok(Some(Self {
            identity_key,
            region: a.text(2).unwrap_or_default(),
            endpoints,
            load,
            rehome: load != FleetLoad::Normal && a.opt_uint(5) == Some(1),
        }))
    }
}

/// The `GET /v1/relays` answer, `{1: [fleet entry]}`: the whole active
/// fleet, the candidates for a new home first in Plus's order.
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

    /// Read an answer (open: unknown keys ignored; an entry whose key is
    /// not 65 bytes is skipped).
    pub fn decode(body: &[u8]) -> Result<Self, BadAnswer> {
        Self::from_answer(&Answer::decode(body)?)
    }

    /// [`FleetAnswer::decode`] of an already decoded answer.
    pub fn from_answer(a: &Answer) -> Result<Self, BadAnswer> {
        let mut relays = Vec::new();
        for r in a.maps(1)? {
            if let Some(e) = FleetEntry::read(&r)? {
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
