//! A test stand-in for Plus, built only from the public contract
//! (docs/phase34-design.md, Part A). It is a fixture for the helper's tests
//! and will be replaced by the Plus team's double; it holds no ledger,
//! billing or account model beyond what the contract messages need.
//!
//! Plain HTTP/1.1 on 127.0.0.1, one request per connection, served on its
//! own thread with its own runtime, so synchronous tests can drive it. The
//! plain methods on [`PlusStandIn`] are test hooks: they approve links, set
//! balances, inject failures and play a hostile Plus.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mousse_net_core::account::fresh::Fresh;
use mousse_net_core::account::{
    key_id, AccountId, AccountKind, Approval, DeviceList, EndpointId, KeyLink, ListMember,
    MemberStatement, Order, SignedMember,
};
use mousse_net_core::cbor::{decode, encode, FieldError, Fields, Value};
use mousse_net_core::dir_reclaim::{Expected, Reclaim, ReclaimOp};
use mousse_net_core::identity::{PublicKey, RawSignature, SoftwareKey};
use mousse_net_core::time::UnixTime;
use mousse_net_io::rng::{os_rng, random_bytes};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const REQUEST_MAX: usize = 16_384;
const DIR_ENTRY_MAX: usize = 4096;
const MAIL_ENVELOPE_MAX: usize = 8192;
const DEPOSIT_TOKENS_MAX: usize = 256;
const BLOCK_MAX_LIFETIME: u64 = 172_800;
const BLOCK_MIN: u64 = 65_536;
const SKEW: u64 = 600;
const TOKEN_SECS: u64 = 3600;
const LINK_SECS: u64 = 600;
const BLOCK_SECS: u64 = 86_400;
const RATE_CAP: u64 = 8 << 20;
const PERIOD_SECS: u64 = 30 * 86_400;
const AVATAR_MAX: usize = 5 * 1024 * 1024;
const PROFILE_PATH: &str = "/v1/account/profile";
const AVATAR_PATH: &str = "/v1/account/avatar";
const AVATAR_DEFAULTS_PATH: &str = "/v1/avatars/defaults";
const USERNAME_CHECK_PATH: &str = "/v1/account/username";
/// The default pictures, by id.
pub const STANDIN_AVATARS: [&str; 2] = ["fox", "owl"];
/// Usernames Plus keeps for itself.
const RESERVED_USERNAMES: [&str; 3] = ["admin", "mousse", "support"];

const LINK_DOMAIN: &str = "mousse-plus-link-v1";
const TOKEN_DOMAIN: &str = "mousse-plus-token-v1";
const HANDLE_DOMAIN: &str = "mousse-plus-handle-v1";
const ADMIT_DOMAIN: &str = "mousse-relay-admit-v1";
const LEASE_DOMAIN: &str = "mousse-lease-v1";
const CODE_ALPHABET: &[u8] = b"BCDFGHJKLMNPQRSTVWXZ";
/// Internal: a held request, never sent.
const HOLD: &str = "__hold";

// ---------------------------------------------------------------------------
// Public helpers

/// A signed envelope `{1: record, 2: raw signature}` (A.12).
pub fn signed_envelope(record: &[u8], key: &SoftwareKey) -> Vec<u8> {
    let sig = key.sign_raw(record);
    map(vec![(1, bytes(record)), (2, bytes(sig.as_bytes()))])
}

/// Base64url without padding, as deposit tokens travel.
pub fn base64url(input: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let mut n = 0u32;
        for (i, b) in chunk.iter().enumerate() {
            n |= u32::from(*b) << (16 - 8 * i);
        }
        for i in 0..=chunk.len() {
            out.push(char::from(A[((n >> (18 - 6 * i)) & 0x3f) as usize]));
        }
    }
    out
}

pub fn base64url_decode(text: &str) -> Option<Vec<u8>> {
    let mut bits = 0u32;
    let mut held = 0;
    let mut out = Vec::new();
    for c in text.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        bits = (bits << 6) | u32::from(v);
        held += 6;
        if held >= 8 {
            held -= 8;
            out.push((bits >> held) as u8);
            bits &= (1 << held) - 1;
        }
    }
    (held < 6 && bits == 0).then_some(out)
}

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn map(entries: Vec<(u64, Value)>) -> Vec<u8> {
    encode(&Value::Map(entries))
}

fn bytes(b: &[u8]) -> Value {
    Value::Bytes(b.to_vec())
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

// ---------------------------------------------------------------------------
// Errors (A.2 table)

#[derive(Clone, Debug)]
struct Fail {
    code: String,
    status: u16,
    retry: Option<u64>,
    retry_header: Option<u64>,
}

/// The API minor at which the directory takes reclaim (i451 R1c).
const DIR_RECLAIM_MINOR: u64 = 3;

/// An optional reclaim public key field (SEC1, 65 bytes).
fn reclaim_key_field(v: Option<Value>) -> Result<Option<[u8; 65]>, Fail> {
    match v {
        None => Ok(None),
        Some(Value::Bytes(b)) => b
            .as_slice()
            .try_into()
            .map(Some)
            .map_err(|_| fail("invalid")),
        Some(_) => Err(fail("invalid")),
    }
}

/// An optional byte string field.
fn bytes_field(v: Option<Value>) -> Result<Option<Vec<u8>>, Fail> {
    match v {
        None => Ok(None),
        Some(Value::Bytes(b)) => Ok(Some(b)),
        Some(_) => Err(fail("invalid")),
    }
}

fn fail(code: &str) -> Fail {
    let status = match code {
        "invalid" | "version" | "clock_skew" | "wrong_audience" => 400,
        "unauthorized" | "unlinked" => 401,
        "not_plus" | "allowance_used" | "balance_empty" => 402,
        "forbidden" => 403,
        "not_found" => 404,
        "conflict" | "replay" | "quota" | "cap_reached" | "unknown_boot" | "stale_generation"
        | "handle_taken" => 409,
        "too_large" => 413,
        "rate_limited" => 429,
        "fleet_paused" | "issuer_not_ready" => 503,
        _ => 500,
    };
    Fail {
        code: code.into(),
        status,
        retry: None,
        retry_header: None,
    }
}

impl From<FieldError> for Fail {
    fn from(_: FieldError) -> Self {
        fail("invalid")
    }
}

type Answer = Result<Vec<u8>, Fail>;

// ---------------------------------------------------------------------------
// State

struct Link {
    kind: Option<u64>,
    key: [u8; 65],
    code: String,
    expires_at: u64,
    state: u64,
    endpoint: Option<[u8; 16]>,
    last_poll: Option<Instant>,
    /// Key 4 of its start, when it is a return link (key 6 answered).
    target: Option<String>,
    /// A return link's handle (in key 6) and verifier hash (start key 5).
    handle: Option<String>,
    verifier_hash: Option<[u8; 32]>,
    /// A return link approved and waiting for the handoff code: that code
    /// and the endpoint id the right poll gets (made only then).
    handoff: Option<(String, [u8; 16])>,
    /// Polls with a wrong handoff code.
    wrong_codes: u32,
    /// Approvals with a wrong (well-formed) verifier.
    wrong_verifiers: u32,
}

/// How the stand-in takes a return target (key 4 of `link/start`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReturnLinks {
    /// As the browser-return design says: key 6, handoff code in the poll.
    Served,
    /// Key 4 is read but no key 6 comes back: the typed flow.
    NoBrowserUrl,
    /// An older Plus: keys 4 and 5 are unknown, `invalid`.
    Refused,
    /// Hostile: key 6 is not a web URL.
    BadBrowserUrl,
}

/// Wrong handoff codes that deny a return link.
const WRONG_CODES_MAX: u32 = 5;

/// Wrong verifiers that deny a return link.
const WRONG_VERIFIERS_MAX: u32 = 5;

struct Endpoint {
    key: [u8; 65],
    linked: bool,
    /// The kind its link declared (1.1), if any.
    kind: Option<u64>,
    account: [u8; 16],
    /// Its member statement (account trust), with the platform.
    member: Option<(Vec<u8>, String)>,
    /// The name a computer set with `account/label` (§16).
    label: Option<String>,
    /// When it linked, in link order (i451 R1c: a reservation's nonce goes
    /// only to an endpoint linked after it).
    linked_seq: u64,
}

/// A stored approval (§16): issued at, envelope, targets.
type StoredApproval = (u64, Vec<u8>, Vec<[u8; 16]>);

/// At most this many approvals per approver (§16).
const APPROVALS_PER_APPROVER: usize = 64;

/// The account every endpoint is linked into unless a test says otherwise.
pub const STANDIN_ACCOUNT: [u8; 16] = [0xac; 16];

struct Handle {
    endpoint: [u8; 16],
    relay: [u8; 32],
}

struct Lease {
    endpoint: [u8; 16],
    relay: [u8; 32],
    boot: [u8; 16],
    handle: [u8; 32],
    class: u64,
    done: bool,
}

struct Slot {
    owner: [u8; 16],
    version: u64,
    ciphertext: Vec<u8>,
    /// Earlier (version, ciphertext) pairs, for a restore that loses a write.
    history: Vec<(u64, Vec<u8>)>,
    /// The reclaim key the owner enrolled with its writes (i451 R1c).
    reclaim: Option<[u8; 65]>,
    /// Taken back by a reclaim and not written since: another write at
    /// version 1 (a new request id) answers `not_found`.
    reclaimed: bool,
}

/// A host pairing slot kept for its account after the owner signed itself
/// out (i451 R1c): taken back by a same-account endpoint with a proof
/// signed by the enrolled key, deleted for good with one, tombstoned by an
/// owner removal, an account close or its expiry.
#[derive(Clone)]
struct Reserved {
    account: [u8; 16],
    /// The endpoint that signed out.
    from: [u8; 16],
    key: [u8; 65],
    /// Unix milliseconds.
    until: u64,
    nonce: Vec<u8>,
    /// The link count when it was reserved: only endpoints linked later
    /// get its nonce.
    seq: u64,
}

/// How long a self unlink keeps an enrolled slot reserved (ms).
const RESERVED_MS: u64 = 30 * 86_400_000;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

struct Message {
    id: [u8; 16],
    seq: u64,
    tag: [u8; 16],
    received_at: u64,
    envelope: Vec<u8>,
}

struct Inbox {
    owner: [u8; 16],
    seq: u64,
    /// (tag, token hash).
    tokens: Vec<([u8; 16], [u8; 32])>,
    next_seq: u64,
    messages: Vec<Message>,
}

struct MessageState {
    inbox: [u8; 32],
    token_hash: [u8; 32],
    state: u64,
}

#[derive(Default)]
struct Pool {
    balance: u64,
    reserved: u64,
}

impl Pool {
    fn available(&self) -> u64 {
        self.balance.saturating_sub(self.reserved)
    }
}

/// (scope, path, request id) → (first body, first answer).
type IdemKey = (Vec<u8>, String, [u8; 16]);

/// One account's Mousse ID profile.
#[derive(Clone, Debug, Default)]
struct Profile {
    username: Option<String>,
    avatar_url: Option<String>,
    revision: u64,
}

struct State {
    origin: String,
    issuer: SoftwareKey,
    issuer_kid: [u8; 8],
    period_start: u64,

    // Settings.
    plan: u64,
    bulk: Pool,
    interactive: Pool,
    block_bytes: u64,
    admission_secs: u64,
    link_poll_ms: u64,
    return_links: ReturnLinks,
    /// Approving a return link sends the browser back to its target.
    browser_returns: bool,
    /// The account email the approved poll of a return link names.
    account_email: String,
    /// Leave key 3 out of that answer (the account was closed meanwhile).
    omit_account: bool,
    tag_quota: usize,
    inbox_quota: usize,
    page: usize,
    slot_quota: usize,
    /// Hostile: every fetch answers from the oldest message, whatever
    /// `after` says, and acknowledgements delete nothing.
    fetch_repeats: bool,
    relays: Vec<([u8; 65], String, Vec<String>, u8)>,

    links: HashMap<[u8; 16], Link>,
    endpoints: HashMap<[u8; 16], Endpoint>,
    tokens: HashMap<String, ([u8; 16], u64)>,
    nonces: HashSet<([u8; 16], [u8; 16])>,
    idem: HashMap<IdemKey, (Vec<u8>, Vec<u8>)>,
    handles: HashMap<[u8; 32], Handle>,
    /// (endpoint, relay) → the newest handle presented.
    newest: HashMap<([u8; 16], [u8; 32]), [u8; 32]>,
    boots: HashSet<([u8; 32], [u8; 16])>,
    leases: HashMap<[u8; 16], Lease>,
    block_seq: HashMap<([u8; 32], u64, [u8; 16]), u64>,
    rate_groups: HashMap<[u8; 32], [u8; 16]>,
    slots: HashMap<[u8; 32], Slot>,
    deleted_slots: HashSet<[u8; 32]>,
    /// Reserved host pairing slots, by slot id (i451 R1c).
    reserved: HashMap<[u8; 32], Reserved>,
    /// Whether the directory takes reclaim at API minor 3 (on unless a test
    /// plays an older Plus), whatever `serve_minor` says for the rest.
    dir_reclaim: bool,
    /// Successful reclaims, for tests.
    reclaims: usize,
    /// Links made so far (each endpoint's `linked_seq`).
    link_seq: u64,
    inboxes: HashMap<[u8; 32], Inbox>,
    message_states: HashMap<[u8; 16], MessageState>,
    /// Mousse ID profiles by account.
    profiles: HashMap<[u8; 16], Profile>,
    /// The last avatar uploaded: (content type, bytes).
    last_avatar: Option<(String, Vec<u8>)>,

    // Hooks.
    fail_next: HashMap<String, Fail>,
    lose_next: HashSet<String>,
    /// Paths whose next answers (this many) are lost after the request is
    /// carried out.
    lose_count: HashMap<String, usize>,
    /// Lose the next link poll answer that says approved.
    lose_next_approved: bool,
    counts: HashMap<String, usize>,
    /// The API minor each request on a path was sent at (0: none), in
    /// order, refused ones included.
    minors: HashMap<String, Vec<u64>>,
    /// Paths that refuse requests below this minor with `version` (an
    /// upgraded Plus refusing 1.1 for an account above 64 members).
    refuse_below: HashMap<String, u64>,
    /// When each request came, by path.
    request_times: HashMap<String, Vec<Instant>>,
    /// When each `fail_next` failure went out, by path.
    failed_at: HashMap<String, Vec<Instant>>,
    /// The state (key 1) of every link poll answer, in order.
    poll_states: Vec<u64>,
    /// The handoff code (key 4) of every link poll read, in order.
    poll_codes: Vec<Option<String>>,
    /// Leave key 1 out of the answer to the next link poll with a code.
    omit_next_poll_state: bool,
    /// Refuse the next link poll with a code with this error.
    fail_next_coded_poll: Option<Fail>,
    /// Lose the answers to this many next link polls with a code.
    lose_coded_polls: u32,
    lease_ids: Vec<[u8; 16]>,
    /// The highest API minor served (1: account trust).
    serve_minor: u64,
    /// Account trust: the restore epoch, sequences per account, the key
    /// chain and the list lifetime.
    account_epoch: u64,
    account_seq: HashMap<[u8; 16], u64>,
    account_keys: Vec<SoftwareKey>,
    account_chain: Vec<Vec<u8>>,
    account_list_secs: u64,
    /// The newest signed list per account: (epoch, sequence, issued at,
    /// bytes). Re-signed only on an order change, at half-life, or after a
    /// key rotation (which clears it).
    account_cache: HashMap<[u8; 16], (u64, u64, u64, Vec<u8>)>,
    /// Approvals for other computers (§16), by (approver, client): issued
    /// at, envelope, targets.
    approvals: HashMap<([u8; 16], [u8; 16]), StoredApproval>,
    /// Approvals served as they are to their targets (a hostile Plus):
    /// envelope, targets.
    forced_approvals: Vec<(Vec<u8>, Vec<[u8; 16]>)>,
    /// How far an approval's `issued at` may be from now (600 s, as Plus).
    approval_skew: u64,
    /// Answer held device list requests at once, with the cached list.
    release_held: bool,
    /// Answer every request with this error code (Plus down).
    refuse_all: Option<String>,
    /// Answer requests on these paths with these error codes.
    refuse_paths: HashMap<String, String>,
    /// Paths refused for one endpoint's bearer requests only.
    refuse_for: HashMap<([u8; 16], String), String>,
    /// Slots whose deletion fails.
    refuse_deletes: HashSet<[u8; 32]>,
    /// Hold every `dir/put` this long before handling it (slow directory
    /// I/O), outside the state lock.
    dir_put_delay_ms: u64,
    /// Answers to these paths are held this long once made (an answer in
    /// flight while the client moves on).
    answer_delay_ms: HashMap<String, u64>,
    /// A device list served instead of the account's own (an old one
    /// served again).
    served_list: Option<Vec<u8>>,
    /// The proof answered to a devices request that carries a challenge.
    fresh_proof: FreshProof,
    /// Requests to `/v1/spaces/*` that reached a route, in order.
    spaces_seen: Vec<SpacesSeen>,
}

/// The proof the stand-in answers to a fresh devices request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FreshProof {
    /// Signed by the account key, for this challenge, list and endpoint.
    Valid,
    /// The account key's id, but signed by another key.
    ForeignSignature,
    /// Signed by a key off the chain, under its own id.
    UnpinnedKey,
    /// Validly signed, for another challenge.
    OtherChallenge,
    /// Validly signed, for another endpoint.
    OtherEndpoint,
}

/// A request to a hosted-Group route (`/v1/spaces/*`) as the stand-in saw
/// it. The stand-in answers each with its own body.
#[derive(Clone, Debug)]
pub struct SpacesSeen {
    pub path: String,
    pub api: String,
    pub content_type: String,
    pub endpoint: [u8; 16],
    pub body: Vec<u8>,
}

struct Request {
    method: String,
    /// The path without its query.
    path: String,
    /// The query, after `?` (empty when none).
    query: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    /// A held `account/devices` request: when its wait ends.
    deadline: Option<Instant>,
}

impl Request {
    /// A query value (no escapes are decoded).
    fn query(&self, key: &str) -> Option<&str> {
        self.query
            .split('&')
            .filter_map(|kv| kv.split_once('='))
            .find(|(k, _)| *k == key)
            .map(|(_, v)| v)
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// A fresh code from the code alphabet.
fn mint_code() -> String {
    random_bytes::<8>()
        .iter()
        .map(|b| char::from(CODE_ALPHABET[usize::from(*b) % CODE_ALPHABET.len()]))
        .collect()
}

impl State {
    /// The endpoint a link of this Plus key gets: the one already linked,
    /// or a new id.
    fn endpoint_for(&self, key: [u8; 65]) -> [u8; 16] {
        self.endpoints
            .iter()
            .find(|(_, e)| e.linked && e.key == key)
            .map(|(id, _)| *id)
            .unwrap_or_else(random_bytes)
    }

    /// Make endpoint `ep` of a link that declared `kind`, unless it exists
    /// (a Plus key already linked keeps its endpoint).
    fn link_endpoint(&mut self, ep: [u8; 16], key: [u8; 65], kind: Option<u64>) {
        if self.endpoints.contains_key(&ep) {
            return;
        }
        self.link_seq += 1;
        self.endpoints.insert(
            ep,
            Endpoint {
                key,
                linked: true,
                kind,
                account: STANDIN_ACCOUNT,
                member: None,
                label: None,
                linked_seq: self.link_seq,
            },
        );
    }

    fn new(origin: String) -> Self {
        let issuer = SoftwareKey::generate(&mut os_rng());
        let kid = sha256(&[issuer.public_key().as_bytes()]);
        Self {
            origin,
            issuer,
            issuer_kid: kid[..8].try_into().unwrap(),
            period_start: now(),
            plan: 1,
            bulk: Pool {
                balance: 1 << 30,
                reserved: 0,
            },
            interactive: Pool {
                balance: 1 << 30,
                reserved: 0,
            },
            block_bytes: 8 << 20,
            admission_secs: 3600,
            link_poll_ms: 50,
            return_links: ReturnLinks::Served,
            browser_returns: true,
            account_email: "ana@example.com".into(),
            omit_account: false,
            tag_quota: 8,
            inbox_quota: 64,
            page: 32,
            slot_quota: 64,
            fetch_repeats: false,
            relays: Vec::new(),
            links: HashMap::new(),
            endpoints: HashMap::new(),
            tokens: HashMap::new(),
            nonces: HashSet::new(),
            idem: HashMap::new(),
            handles: HashMap::new(),
            newest: HashMap::new(),
            boots: HashSet::new(),
            leases: HashMap::new(),
            block_seq: HashMap::new(),
            rate_groups: HashMap::new(),
            slots: HashMap::new(),
            deleted_slots: HashSet::new(),
            reserved: HashMap::new(),
            dir_reclaim: true,
            reclaims: 0,
            link_seq: 0,
            inboxes: HashMap::new(),
            message_states: HashMap::new(),
            fail_next: HashMap::new(),
            lose_next: HashSet::new(),
            lose_count: HashMap::new(),
            lose_next_approved: false,
            counts: HashMap::new(),
            minors: HashMap::new(),
            refuse_below: HashMap::new(),
            request_times: HashMap::new(),
            failed_at: HashMap::new(),
            poll_states: Vec::new(),
            poll_codes: Vec::new(),
            omit_next_poll_state: false,
            fail_next_coded_poll: None,
            lose_coded_polls: 0,
            lease_ids: Vec::new(),
            serve_minor: 1,
            account_epoch: 1,
            account_seq: HashMap::new(),
            account_keys: Vec::new(),
            account_chain: Vec::new(),
            account_list_secs: 86_400,
            account_cache: HashMap::new(),
            approvals: HashMap::new(),
            forced_approvals: Vec::new(),
            approval_skew: SKEW,
            release_held: false,
            refuse_all: None,
            refuse_paths: HashMap::new(),
            refuse_for: HashMap::new(),
            refuse_deletes: HashSet::new(),
            dir_put_delay_ms: 0,
            answer_delay_ms: HashMap::new(),
            served_list: None,
            fresh_proof: FreshProof::Valid,
            spaces_seen: Vec::new(),
            profiles: HashMap::new(),
            last_avatar: None,
        }
        .with_account_key(0)
    }

    /// Start a new account key chain, or add a link to it.
    fn with_account_key(mut self, previous_secs: u64) -> Self {
        self.rotate_account_key(previous_secs);
        self
    }

    fn rotate_account_key(&mut self, previous_secs: u64) {
        let key = SoftwareKey::generate(&mut os_rng());
        let t = now();
        let (signer, envelope) = match self.account_keys.last() {
            None => {
                let link = KeyLink {
                    signer: key_id(&key.public_key()),
                    generation: 1,
                    key: key.public_key(),
                    issued_at: UnixTime(t),
                    previous_until: UnixTime(t),
                };
                (key.clone(), link)
            }
            Some(prev) => {
                let link = KeyLink {
                    signer: key_id(&prev.public_key()),
                    generation: self.account_chain.len() as u64 + 1,
                    key: key.public_key(),
                    issued_at: UnixTime(t),
                    previous_until: UnixTime(t + previous_secs),
                };
                (prev.clone(), link)
            }
        };
        self.account_chain.push(envelope.sign(&signer));
        self.account_keys.push(key);
        // Lists signed by the old key are not served again; held requests
        // wake to a list under the new key (§4.3).
        self.account_cache.clear();
    }

    fn bump(&mut self, account: [u8; 16]) {
        *self.account_seq.entry(account).or_insert(0) += 1;
    }

    /// Unlink `ep`: tokens, slots and inbox go, and its account's list
    /// changes. Only an endpoint that signs itself out (`reserve`) keeps
    /// its slots that carry a reclaim key, reserved for its account; any
    /// other unlink tombstones them, and its earlier reservations too.
    fn unlink_now(&mut self, ep: [u8; 16], reserve: bool) {
        let mut account = None;
        if let Some(e) = self.endpoints.get_mut(&ep) {
            if e.linked {
                account = Some(e.account);
            }
            e.linked = false;
            e.member = None;
            e.label = None;
        }
        self.approvals
            .retain(|(approver, client), _| *approver != ep && *client != ep);
        if let Some(a) = account {
            self.bump(a);
        }
        self.tokens.retain(|_, (owner, _)| *owner != ep);
        let owned: Vec<[u8; 32]> = self
            .slots
            .iter()
            .filter(|(_, slot)| slot.owner == ep)
            .map(|(id, _)| *id)
            .collect();
        let account = self.endpoints.get(&ep).map(|e| e.account);
        for id in owned {
            let slot = self.slots.remove(&id).expect("owned");
            match (reserve, slot.reclaim, account) {
                (true, Some(key), Some(account)) => {
                    self.reserved.insert(
                        id,
                        Reserved {
                            account,
                            from: ep,
                            key,
                            until: now_ms() + RESERVED_MS,
                            nonce: random_bytes::<16>().to_vec(),
                            seq: self.link_seq,
                        },
                    );
                }
                _ => {
                    self.deleted_slots.insert(id);
                }
            }
        }
        if !reserve {
            let gone: Vec<[u8; 32]> = self
                .reserved
                .iter()
                .filter(|(_, r)| r.from == ep)
                .map(|(id, _)| *id)
                .collect();
            for id in gone {
                self.reserved.remove(&id);
                self.deleted_slots.insert(id);
            }
        }
        self.inboxes.retain(|_, inbox| inbox.owner != ep);
    }

    /// The reservation of `slot`, once an expired one is tombstoned.
    fn live_reservation(&mut self, slot: &[u8; 32]) -> Option<Reserved> {
        let r = self.reserved.get(slot)?.clone();
        if now_ms() >= r.until {
            self.reserved.remove(slot);
            self.deleted_slots.insert(*slot);
            return None;
        }
        Some(r)
    }

    /// One request → its answer, and whether the answer is to be lost.
    fn handle(&mut self, req: &Request) -> (Answer, bool) {
        // A held request is handled again at every wake (every 25 ms): it
        // is still one request, counted when it first came.
        if req.deadline.is_none() {
            *self.counts.entry(req.path.clone()).or_default() += 1;
            self.request_times
                .entry(req.path.clone())
                .or_default()
                .push(Instant::now());
        }
        if req.path == "/v1/lease" {
            if let Ok(Value::Map(m)) = decode(&req.body) {
                if let Some((_, Value::Bytes(id))) = m.iter().find(|(k, _)| *k == 1) {
                    if let Ok(id) = <[u8; 16]>::try_from(id.as_slice()) {
                        self.lease_ids.push(id);
                    }
                }
            }
        }
        if let Some(code) = self
            .refuse_all
            .as_ref()
            .or(self.refuse_paths.get(&req.path))
        {
            return (Err(fail(code)), false);
        }
        if let Some(code) = self
            .bearer(req)
            .ok()
            .and_then(|ep| self.refuse_for.get(&(ep, req.path.clone())))
        {
            return (Err(fail(code)), false);
        }
        if let Some(f) = self.fail_next.remove(&req.path) {
            if req.path == "/v1/token" && f.code == "replay" {
                // Reserve this nonce so retried bytes get another replay refusal.
                let _ = self.token(&req.body);
            }
            self.failed_at
                .entry(req.path.clone())
                .or_default()
                .push(Instant::now());
            return (Err(f), false);
        }
        let mut lose = self.lose_next.remove(&req.path);
        if let Some(n) = self.lose_count.get_mut(&req.path).filter(|n| **n > 0) {
            *n -= 1;
            lose = true;
        }
        let mut answer = self.route(req);
        if req.path == "/v1/link/poll" {
            let state = answer.as_ref().ok().and_then(|b| match decode(b) {
                Ok(Value::Map(m)) => m.into_iter().find_map(|(k, v)| match (k, v) {
                    (1, Value::Uint(state)) => Some(state),
                    _ => None,
                }),
                _ => None,
            });
            if let Some(state) = state {
                self.poll_states.push(state);
                if state == 1 && self.lose_next_approved {
                    self.lose_next_approved = false;
                    lose = true;
                }
                let coded = self.poll_codes.last().is_some_and(Option::is_some);
                if coded && self.lose_coded_polls > 0 {
                    self.lose_coded_polls -= 1;
                    lose = true;
                }
                if coded && std::mem::take(&mut self.omit_next_poll_state) {
                    if let Ok(Value::Map(m)) = decode(answer.as_ref().unwrap()) {
                        answer = Ok(map(m.into_iter().filter(|(k, _)| *k != 1).collect()));
                    }
                }
            }
        }
        (answer, lose)
    }

    fn route(&mut self, req: &Request) -> Answer {
        let version = req.header("mousse-plus-api").unwrap_or("");
        let minor = match version.split_once('.') {
            Some(("1", minor)) => minor.parse::<u64>().ok(),
            _ => None,
        };
        // Once per request: a held request comes back here at every wake.
        if req.deadline.is_none() {
            self.minors
                .entry(req.path.clone())
                .or_default()
                .push(minor.unwrap_or(0));
        }
        if let (Some(m), Some(least)) = (minor, self.refuse_below.get(&req.path)) {
            if m < *least {
                return Err(fail("version"));
            }
        }
        // Minor 3 is served on the reclaim routes only.
        let dir_reclaim = |m: u64| {
            self.dir_reclaim
                && m == DIR_RECLAIM_MINOR
                && matches!(
                    req.path.as_str(),
                    "/v1/dir/put" | "/v1/dir/delete" | "/v1/dir/reserve"
                )
        };
        let Some(minor) = minor.filter(|m| *m <= self.serve_minor || dir_reclaim(*m)) else {
            return Err(fail("version"));
        };
        let body_max = if req.path == AVATAR_PATH {
            AVATAR_MAX
        } else {
            REQUEST_MAX
        };
        if req.body.len() > body_max {
            return Err(fail("too_large"));
        }
        let body = req.body.as_slice();
        match (req.method.as_str(), req.path.as_str()) {
            ("POST", "/v1/link/start") => self.link_start(body, minor),
            ("GET", "/v1/account/keys") if minor >= 1 => Ok(self.account_keys_answer()),
            ("POST", "/v1/link/poll") => self.link_poll(body),
            ("POST", "/v1/token") => self.token(body),
            ("POST", "/v1/dir/get") => self.dir_get(body),
            ("POST", "/v1/inbox/deposit") => self.deposit(req),
            ("POST", "/v1/message/state") => self.message_state(req),
            ("GET", "/v1/account") => {
                let ep = self.bearer(req)?;
                self.account(ep, minor)
            }
            ("GET", "/v1/usage") => {
                self.bearer(req)?;
                Ok(self.usage())
            }
            ("GET", "/v1/relays") => {
                self.bearer(req)?;
                Ok(self.relays())
            }
            ("GET", PROFILE_PATH) => {
                let ep = self.bearer(req)?;
                Ok(self.profile_answer(ep))
            }
            ("PUT", PROFILE_PATH) => {
                let ep = self.bearer(req)?;
                self.profile_put(ep, body)
            }
            ("POST", AVATAR_PATH) => {
                let ep = self.bearer(req)?;
                self.avatar_upload(ep, req)
            }
            ("GET", AVATAR_DEFAULTS_PATH) => Ok(self.avatar_defaults()),
            ("GET", USERNAME_CHECK_PATH) => {
                let ep = self.bearer(req)?;
                self.username_check(ep, req.query("check").unwrap_or(""))
            }
            ("POST", path) if path.starts_with("/v1/spaces/") && minor >= 2 => {
                let endpoint = self.bearer(req)?;
                match path {
                    "/v1/spaces/group" | "/v1/spaces/status" | "/v1/spaces/list"
                    | "/v1/spaces/reserve" | "/v1/spaces/resolve" | "/v1/spaces/issuers" => {
                        self.spaces_seen.push(SpacesSeen {
                            path: path.to_owned(),
                            api: req.header("mousse-plus-api").unwrap_or("").to_owned(),
                            content_type: req.header("content-type").unwrap_or("").to_owned(),
                            endpoint,
                            body: body.to_vec(),
                        });
                        Ok(body.to_vec())
                    }
                    _ => Err(fail("not_found")),
                }
            }
            ("POST", path) => {
                let ep = self.bearer(req)?;
                match path {
                    "/v1/endpoint/unlink" => self.unlink(ep, body),
                    "/v1/relay-admission" => self.relay_admission(ep, body),
                    "/v1/lease" => self.lease(ep, body),
                    "/v1/dir/put" => self.dir_put(ep, body, minor),
                    "/v1/dir/delete" => self.dir_delete(ep, body, minor),
                    "/v1/dir/reserve" if minor >= DIR_RECLAIM_MINOR => self.dir_reserve(ep, body),
                    "/v1/dir/list" => self.dir_list(ep, body),
                    "/v1/inbox/put" => self.inbox_put(ep, body),
                    "/v1/inbox/fetch" => self.inbox_fetch(ep, body),
                    "/v1/inbox/ack" => self.inbox_ack(ep, body),
                    "/v1/account/member" if minor >= 1 => self.account_member(ep, body),
                    "/v1/account/devices" if minor >= 1 => {
                        self.account_devices(ep, body, req.deadline)
                    }
                    "/v1/account/approval" if minor >= 1 => self.account_approval(ep, body),
                    "/v1/account/approvals" if minor >= 1 => self.account_approvals(ep, body),
                    "/v1/account/label" if minor >= 1 => self.account_label(ep, body),
                    "/v1/account/unlink" if minor >= 1 => self.account_unlink(ep, body),
                    _ => Err(fail("not_found")),
                }
            }
            _ => Err(fail("not_found")),
        }
    }

    /// Idempotency (A.2): the same request id on the same path from the
    /// same credential returns the first answer for the same body and is
    /// `conflict` for another. Only answers that succeeded are kept, so a
    /// retry after an error is served afresh.
    fn once(
        &mut self,
        scope: &[u8],
        path: &str,
        id: [u8; 16],
        body: &[u8],
        work: impl FnOnce(&mut Self) -> Answer,
    ) -> Answer {
        let key = (scope.to_vec(), path.to_string(), id);
        if let Some((first_body, first_answer)) = self.idem.get(&key) {
            return if first_body == body {
                Ok(first_answer.clone())
            } else {
                Err(fail("conflict"))
            };
        }
        let answer = work(self)?;
        self.idem.insert(key, (body.to_vec(), answer.clone()));
        Ok(answer)
    }

    fn bearer(&self, req: &Request) -> Result<[u8; 16], Fail> {
        let token = req
            .header("authorization")
            .and_then(|v| v.strip_prefix("Bearer "))
            .ok_or_else(|| fail("unauthorized"))?;
        match self.tokens.get(token) {
            Some((ep, expires)) if *expires > now() && self.is_linked(ep) => Ok(*ep),
            _ => Err(fail("unauthorized")),
        }
    }

    fn deposit_hash(req: &Request) -> Result<[u8; 32], Fail> {
        req.header("authorization")
            .and_then(|v| v.strip_prefix("Deposit "))
            .and_then(base64url_decode)
            .filter(|t| t.len() == 32)
            .map(|t| sha256(&[&t]))
            .ok_or_else(|| fail("unauthorized"))
    }

    fn is_linked(&self, ep: &[u8; 16]) -> bool {
        self.endpoints.get(ep).is_some_and(|e| e.linked)
    }

    fn sign(&self, record: &[u8]) -> Vec<u8> {
        signed_envelope(record, &self.issuer)
    }

    // --- A.3 link and tokens ------------------------------------------------

    fn link_start(&mut self, body: &[u8], minor: u64) -> Answer {
        let mut f = Fields::decode(body)?;
        let key: [u8; 65] = f.fixed(1)?;
        let platform = f.text(2)?;
        let kind = if minor >= 1 {
            match f.optional(3) {
                Some(Value::Uint(k)) if k <= 1 => Some(k),
                Some(_) => return Err(fail("invalid")),
                None => None,
            }
        } else {
            None
        };
        let (target, verifier_hash) = match self.return_links {
            ReturnLinks::Refused => (None, None),
            _ => match (f.optional(4), f.optional(5)) {
                (None, None) => (None, None),
                // The verifier hash goes with the return target, always.
                (Some(Value::Text(t)), Some(Value::Bytes(h))) if return_target_ok(&t) => {
                    let h: [u8; 32] = h.try_into().map_err(|_| fail("invalid"))?;
                    (Some(t), Some(h))
                }
                _ => return Err(fail("invalid")),
            },
        };
        f.finish()?;
        let target = target.filter(|_| {
            matches!(
                self.return_links,
                ReturnLinks::Served | ReturnLinks::BadBrowserUrl
            )
        });
        PublicKey::from_sec1(&key).map_err(|_| fail("invalid"))?;
        if platform.is_empty() || platform.len() > 64 {
            return Err(fail("invalid"));
        }
        let id: [u8; 16] = random_bytes();
        let code: String = random_bytes::<8>()
            .iter()
            .map(|b| char::from(CODE_ALPHABET[usize::from(*b) % CODE_ALPHABET.len()]))
            .collect();
        let expires_at = now() + LINK_SECS;
        self.links.insert(
            id,
            Link {
                kind,
                key,
                code: code.clone(),
                expires_at,
                state: 0,
                endpoint: None,
                last_poll: None,
                target: target.clone(),
                handle: None,
                verifier_hash,
                handoff: None,
                wrong_codes: 0,
                wrong_verifiers: 0,
            },
        );
        let mut answer = vec![
            (1, bytes(&id)),
            (2, Value::Text(code)),
            (3, Value::Text(format!("{}/link", self.origin))),
            (4, Value::Uint(expires_at)),
            (5, Value::Uint(self.link_poll_ms)),
        ];
        if target.is_some() {
            let handle = base64url(&random_bytes::<16>());
            self.links.get_mut(&id).unwrap().handle = Some(handle.clone());
            let url = match self.return_links {
                ReturnLinks::BadBrowserUrl => format!("javascript:alert('{handle}')"),
                _ => format!("{}/link/r/{handle}", self.origin),
            };
            answer.push((6, Value::Text(url)));
        }
        Ok(map(answer))
    }

    fn link_poll(&mut self, body: &[u8]) -> Answer {
        let (record, sig, mut f) = open_envelope(body, LINK_DOMAIN)?;
        let id: [u8; 16] = f.fixed(2)?;
        let issued_at = f.uint(3)?;
        let code = match f.optional(4) {
            None => None,
            Some(Value::Text(c)) if is_code(&c) => Some(c),
            Some(_) => return Err(fail("invalid")),
        };
        f.finish()?;
        self.poll_codes.push(code.clone());
        if code.is_some() {
            if let Some(f) = self.fail_next_coded_poll.take() {
                return Err(f);
            }
        }
        let interval = Duration::from_millis(self.link_poll_ms);
        let link = self.links.get_mut(&id).ok_or_else(|| fail("not_found"))?;
        verify(&link.key, &record, &sig)?;
        if issued_at.abs_diff(now()) > SKEW {
            return Err(fail("unauthorized"));
        }
        if link.last_poll.is_some_and(|t| t.elapsed() < interval) {
            let mut f = fail("rate_limited");
            f.retry = Some(interval.as_secs().max(1));
            return Err(f);
        }
        link.last_poll = Some(Instant::now());
        if link.state == 0 && now() >= link.expires_at {
            link.state = 3;
            link.handoff = None;
        }
        // A return link: only the right handoff code finishes it, and makes
        // the endpoint then; wrong codes count toward a denial.
        let mut made = None;
        if link.target.is_some() && link.state != 2 && link.state != 3 {
            if let Some(code) = &code {
                let right = link.handoff.as_ref().is_some_and(|(c, _)| c == code);
                if right && link.state == 0 {
                    made = link.handoff.as_ref().map(|(_, ep)| *ep);
                } else if !right && link.state == 0 && link.handoff.is_some() {
                    link.wrong_codes += 1;
                    if link.wrong_codes >= WRONG_CODES_MAX {
                        link.state = 2;
                        link.handoff = None;
                    }
                }
            }
            let right = code.is_some() && link.handoff.as_ref().map(|(c, _)| c) == code.as_ref();
            if !right && link.state == 1 {
                // Approved, but this poll does not show the code.
                return Ok(map(vec![(1, Value::Uint(0))]));
            }
        }
        if let Some(ep) = made {
            let (key, kind) = (link.key, link.kind);
            link.state = 1;
            link.endpoint = Some(ep);
            link.expires_at = now() + 86_400;
            self.link_endpoint(ep, key, kind);
        }
        let link = self.links.get(&id).ok_or_else(|| fail("not_found"))?;
        let mut answer = vec![(1, Value::Uint(link.state))];
        if let Some(ep) = link.endpoint {
            answer.push((2, bytes(&ep)));
        }
        if link.state == 1 && link.target.is_some() && !self.omit_account {
            answer.push((3, Value::Text(self.account_email.clone())));
        }
        Ok(map(answer))
    }

    fn token(&mut self, body: &[u8]) -> Answer {
        let (record, sig, mut f) = open_envelope(body, TOKEN_DOMAIN)?;
        let ep: [u8; 16] = f.fixed(2)?;
        let audience = f.text(3)?;
        let issued_at = f.uint(4)?;
        let nonce: [u8; 16] = f.fixed(5)?;
        f.finish()?;
        if audience != self.origin {
            return Err(fail("wrong_audience"));
        }
        if issued_at.abs_diff(now()) > SKEW {
            return Err(fail("clock_skew"));
        }
        let endpoint = self
            .endpoints
            .get(&ep)
            .ok_or_else(|| fail("unauthorized"))?;
        verify(&endpoint.key, &record, &sig)?;
        if !endpoint.linked {
            return Err(fail("unlinked"));
        }
        if !self.nonces.insert((ep, nonce)) {
            return Err(fail("replay"));
        }
        let token = base64url(&random_bytes::<32>());
        let expires_at = now() + TOKEN_SECS;
        self.tokens.insert(token.clone(), (ep, expires_at));
        Ok(map(vec![
            (1, Value::Text(token)),
            (2, Value::Uint(expires_at)),
        ]))
    }

    // --- A.4 account ------------------------------------------------------

    fn account(&self, ep: [u8; 16], minor: u64) -> Answer {
        let linked = self.endpoints.values().filter(|e| e.linked).count() as u64;
        let mut m = vec![
            (1, Value::Uint(self.plan)),
            (2, Value::Text("standin".into())),
            (3, Value::Uint(self.period_start + PERIOD_SECS)),
            (4, bytes(&ep)),
            (5, Value::Uint(linked)),
        ];
        if minor >= 1 {
            m.push((6, bytes(&self.endpoints[&ep].account)));
        }
        Ok(map(m))
    }

    // --- Account trust (docs/account-trust-design.md §4) -------------------

    fn account_keys_answer(&self) -> Vec<u8> {
        map(vec![(
            1,
            Value::Array(self.account_chain.iter().map(|e| bytes(e)).collect()),
        )])
    }

    fn account_member(&mut self, ep: [u8; 16], body: &[u8]) -> Answer {
        let mut f = Fields::decode(body)?;
        let id: [u8; 16] = f.fixed(1)?;
        let envelope = f.bytes(2)?;
        f.finish()?;
        self.once(&ep, "/v1/account/member", id, body, |s| {
            let member = SignedMember::decode(&envelope).map_err(|_| fail("invalid"))?;
            let st = member.statement();
            let e = &s.endpoints[&ep];
            if st.endpoint.0 != ep || st.plus_key.as_bytes() != &e.key || st.account.0 != e.account
            {
                return Err(fail("forbidden"));
            }
            let allowed = match e.kind {
                Some(k) => k == st.kind.code(),
                None => st.kind == AccountKind::Computer,
            };
            if !allowed {
                return Err(fail("forbidden"));
            }
            if st.issued_at.0.abs_diff(now()) > SKEW {
                return Err(fail("invalid"));
            }
            if let Some((stored, _)) = &e.member {
                if *stored == envelope {
                    return Ok(map(vec![]));
                }
                let old = SignedMember::decode(stored).map_err(|_| fail("internal"))?;
                if st.issued_at <= old.statement().issued_at {
                    return Err(fail("conflict"));
                }
            }
            let taken = s.endpoints.iter().any(|(other, o)| {
                *other != ep
                    && o.linked
                    && o.member.as_ref().is_some_and(|(env, _)| {
                        SignedMember::decode(env)
                            .is_ok_and(|m| m.statement().identity == st.identity)
                    })
            });
            if taken {
                return Err(fail("conflict"));
            }
            let account = e.account;
            let platform = "standin".to_owned();
            s.endpoints.get_mut(&ep).unwrap().member = Some((envelope.clone(), platform));
            s.bump(account);
            Ok(map(vec![]))
        })
    }

    fn account_devices(&mut self, ep: [u8; 16], body: &[u8], deadline: Option<Instant>) -> Answer {
        let mut f = Fields::decode(body)?;
        let epoch = f.optional(1);
        let sequence = f.optional(2);
        let wait_key = f.optional(3);
        let challenge = f.optional(4);
        f.finish()?;
        if let Some(challenge) = challenge {
            // A fresh request (key 4): the challenge alone, answered at
            // once with the list and the proof (key 2).
            if epoch.is_some() || sequence.is_some() || wait_key.is_some() {
                return Err(fail("invalid"));
            }
            let Value::Bytes(challenge) = challenge else {
                return Err(fail("invalid"));
            };
            let challenge: [u8; 32] = challenge.try_into().map_err(|_| fail("invalid"))?;
            let account = self.endpoints[&ep].account;
            let list = match &self.served_list {
                Some(list) => list.clone(),
                None => self.device_list(account),
            };
            let proof = self.fresh_proof_for(ep, &challenge, &list);
            return Ok(map(vec![(1, bytes(&list)), (2, bytes(&proof))]));
        }
        let wait = match wait_key {
            Some(Value::Uint(w)) if w <= 50 => w,
            Some(_) => return Err(fail("invalid")),
            None => 0,
        };
        let known = match (epoch, sequence) {
            (Some(Value::Uint(e)), Some(Value::Uint(q))) => Some((e, q)),
            (None, None) => None,
            _ => return Err(fail("invalid")),
        };
        let account = self.endpoints[&ep].account;
        let order = self.account_order(account);
        // As Plus does: staleness is judged when the request arrives; a
        // held request wakes only for a new order, a rotation (which drops
        // the cache) or the end of its wait, not for a refresh at the same
        // order meanwhile.
        let cached = self.account_cache.get(&account);
        let fresh =
            cached.is_some_and(|c| (c.0, c.1) == order && now() < c.2 + self.account_list_secs / 2);
        let changed = known != Some(order)
            || if deadline.is_none() {
                !fresh
            } else {
                cached.is_none()
            };
        let waiting = deadline.is_none_or(|d| Instant::now() < d);
        if !changed && wait > 0 && waiting && !self.release_held {
            // Held: the server answers when the order changes, a rotation
            // drops the cached list, or the wait ends (§4.5).
            return Err(Fail {
                code: HOLD.into(),
                status: 0,
                retry: Some(wait),
                retry_header: None,
            });
        }
        if let Some(list) = &self.served_list {
            return Ok(map(vec![(1, bytes(list))]));
        }
        Ok(map(vec![(1, bytes(&self.device_list(account)))]))
    }

    /// The `mousse-plus-fresh-v1` proof for `ep`'s request with
    /// `challenge`, answered with `list`, as [`FreshProof`] says.
    fn fresh_proof_for(&self, ep: [u8; 16], challenge: &[u8; 32], list: &[u8]) -> Vec<u8> {
        let key = self.account_keys.last().expect("a chain");
        let other = SoftwareKey::generate(&mut os_rng());
        let mut fresh = Fresh {
            key_id: key_id(&key.public_key()),
            challenge: *challenge,
            list_digest: Sha256::digest(list).into(),
            issued_at: UnixTime(now()),
            endpoint: EndpointId(ep),
        };
        match self.fresh_proof {
            FreshProof::Valid => fresh.sign(key),
            FreshProof::ForeignSignature => fresh.sign(&other),
            FreshProof::UnpinnedKey => {
                fresh.key_id = key_id(&other.public_key());
                fresh.sign(&other)
            }
            FreshProof::OtherChallenge => {
                fresh.challenge[0] ^= 1;
                fresh.sign(key)
            }
            FreshProof::OtherEndpoint => {
                fresh.endpoint = EndpointId([0xee; 16]);
                fresh.sign(key)
            }
        }
    }

    /// The member statement of a linked endpoint, if it posted one.
    fn statement_of(&self, ep: &[u8; 16]) -> Option<MemberStatement> {
        let e = self.endpoints.get(ep).filter(|e| e.linked)?;
        let (env, _) = e.member.as_ref()?;
        SignedMember::decode(env)
            .ok()
            .map(|m| m.statement().clone())
    }

    /// Wake the account's held `account/devices` requests: they answer
    /// the current list at once (§16).
    fn wake_devices(&mut self, account: [u8; 16]) {
        self.account_cache.remove(&account);
    }

    fn account_approval(&mut self, ep: [u8; 16], body: &[u8]) -> Answer {
        let mut f = Fields::decode(body)?;
        let id: [u8; 16] = f.fixed(1)?;
        let envelope = f.bytes(2)?;
        f.finish()?;
        self.once(&ep, "/v1/account/approval", id, body, |s| {
            let mut e = Fields::decode(&envelope)?;
            let record = e.bytes(1)?;
            let signature = RawSignature::from_slice(&e.bytes(2)?).map_err(|_| fail("invalid"))?;
            e.finish()?;
            let approval = Approval::decode(&record).map_err(|_| fail("invalid"))?;
            let me = s
                .statement_of(&ep)
                .filter(|st| st.kind == AccountKind::Computer)
                .ok_or_else(|| fail("forbidden"))?;
            me.identity
                .verify(&record, &signature)
                .map_err(|_| fail("invalid"))?;
            let account = s.endpoints[&ep].account;
            if approval.account.0 != account || approval.approver.0 != ep {
                return Err(fail("forbidden"));
            }
            let client = s
                .statement_of(&approval.client.0)
                .filter(|st| {
                    st.kind == AccountKind::ClientApp
                        && st.account.0 == account
                        && st.identity == approval.client_identity
                })
                .filter(|_| s.endpoints[&approval.client.0].account == account);
            if client.is_none() {
                return Err(fail("forbidden"));
            }
            let targets_ok = approval.targets.iter().all(|t| {
                s.statement_of(&t.0).is_some_and(|st| {
                    st.kind == AccountKind::Computer && s.endpoints[&t.0].account == account
                })
            });
            if !targets_ok {
                return Err(fail("forbidden"));
            }
            if approval.issued_at.0.abs_diff(now()) > s.approval_skew {
                return Err(fail("invalid"));
            }
            let key = (ep, approval.client.0);
            if let Some((issued, stored, _)) = s.approvals.get(&key) {
                if *stored == envelope {
                    return Ok(map(vec![]));
                }
                if approval.issued_at.0 <= *issued {
                    return Err(fail("conflict"));
                }
            } else if s.approvals.keys().filter(|(a, _)| *a == ep).count() >= APPROVALS_PER_APPROVER
            {
                return Err(fail("quota"));
            }
            let targets = approval.targets.iter().map(|t| t.0).collect();
            s.approvals
                .insert(key, (approval.issued_at.0, envelope.clone(), targets));
            s.wake_devices(account);
            Ok(map(vec![]))
        })
    }

    fn account_approvals(&mut self, ep: [u8; 16], body: &[u8]) -> Answer {
        Fields::decode(body)?.finish()?;
        let account = self.endpoints[&ep].account;
        let mut found: Vec<&StoredApproval> = self
            .approvals
            .iter()
            .filter(|((approver, client), (_, _, targets))| {
                targets.contains(&ep) && self.is_linked(approver) && self.is_linked(client)
            })
            .map(|(_, row)| row)
            .collect();
        found.sort_by(|a, b| a.1.cmp(&b.1));
        let forced = self
            .forced_approvals
            .iter()
            .filter(|(_, targets)| targets.contains(&ep))
            .map(|(env, _)| bytes(env));
        let envelopes = found
            .into_iter()
            .map(|(_, env, _)| bytes(env))
            .chain(forced)
            .collect();
        let mut labels: Vec<([u8; 16], String)> = self
            .endpoints
            .iter()
            .filter(|(id, e)| {
                e.linked
                    && e.account == account
                    && self
                        .statement_of(id)
                        .is_some_and(|st| st.kind == AccountKind::Computer)
            })
            .filter_map(|(id, e)| Some((*id, e.label.clone()?)))
            .collect();
        labels.sort();
        let labels = labels
            .into_iter()
            .map(|(id, label)| Value::Map(vec![(1, bytes(&id)), (2, Value::Text(label))]))
            .collect();
        Ok(map(vec![
            (1, Value::Array(envelopes)),
            (2, Value::Array(labels)),
        ]))
    }

    /// Another device of the caller's account is taken off it. One that is
    /// off already answers the same.
    fn account_unlink(&mut self, ep: [u8; 16], body: &[u8]) -> Answer {
        let mut f = Fields::decode(body)?;
        let target: [u8; 16] = f.fixed(1)?;
        f.finish()?;
        if target == ep {
            return Err(fail("invalid"));
        }
        let computer = self
            .statement_of(&ep)
            .is_some_and(|st| st.kind == AccountKind::Computer);
        if !computer {
            return Err(fail("forbidden"));
        }
        let account = self.endpoints[&ep].account;
        if self.endpoints.get(&target).map(|e| e.account) != Some(account) {
            return Err(fail("not_found"));
        }
        self.unlink_now(target, false);
        Ok(map(vec![]))
    }

    fn account_label(&mut self, ep: [u8; 16], body: &[u8]) -> Answer {
        let mut f = Fields::decode(body)?;
        let id: [u8; 16] = f.fixed(1)?;
        let label = f.text(2)?;
        f.finish()?;
        self.once(&ep, "/v1/account/label", id, body, |s| {
            let computer = s
                .statement_of(&ep)
                .is_some_and(|st| st.kind == AccountKind::Computer)
                || s.endpoints[&ep].kind == Some(1);
            if !computer {
                return Err(fail("forbidden"));
            }
            if label.is_empty() || label.len() > 64 || label.chars().any(char::is_control) {
                return Err(fail("invalid"));
            }
            s.endpoints.get_mut(&ep).unwrap().label = Some(label.clone());
            Ok(map(vec![]))
        })
    }

    fn account_order(&self, account: [u8; 16]) -> (u64, u64) {
        // Sequences start at 1: 0 is malformed (§4.2).
        (
            self.account_epoch,
            1 + self.account_seq.get(&account).copied().unwrap_or(0),
        )
    }

    /// The account's signed list: the cached one while its order holds and
    /// it is under half its lifetime.
    fn device_list(&mut self, account: [u8; 16]) -> Vec<u8> {
        let order = self.account_order(account);
        let t = now();
        if let Some(c) = self.account_cache.get(&account) {
            if (c.0, c.1) == order && t < c.2 + self.account_list_secs / 2 {
                return c.3.clone();
            }
        }
        let key = self.account_keys.last().expect("a chain");
        let mut members: Vec<ListMember> = self
            .endpoints
            .values()
            .filter(|e| e.linked && e.account == account)
            .filter_map(|e| e.member.as_ref())
            .filter_map(|(env, platform)| {
                Some(ListMember {
                    member: SignedMember::decode(env).ok()?,
                    platform: platform.clone(),
                })
            })
            .collect();
        members.sort_by_key(|m| m.member.statement().endpoint);
        let signed = DeviceList {
            key_id: key_id(&key.public_key()),
            account: AccountId(account),
            order: Order {
                epoch: order.0,
                sequence: order.1,
            },
            issued_at: UnixTime(t),
            not_after: UnixTime(t + self.account_list_secs),
            members,
        }
        .sign(key);
        self.account_cache
            .insert(account, (order.0, order.1, t, signed.clone()));
        signed
    }

    fn usage(&self) -> Vec<u8> {
        let pool = |p: &Pool, debt: bool| {
            let mut m = vec![
                (1, Value::Uint(p.balance)),
                (2, Value::Uint(0)),
                (3, Value::Uint(p.reserved)),
                (4, Value::Uint(p.available())),
            ];
            if debt {
                m.push((5, Value::Uint(0)));
            }
            Value::Map(m)
        };
        map(vec![
            (1, Value::Uint(self.period_start)),
            (2, Value::Uint(self.period_start + PERIOD_SECS)),
            (3, pool(&self.bulk, false)),
            (4, pool(&self.interactive, true)),
            (
                5,
                Value::Map(vec![(1, Value::Uint(0)), (2, Value::Uint(0))]),
            ),
        ])
    }

    fn unlink(&mut self, ep: [u8; 16], body: &[u8]) -> Answer {
        let mut f = Fields::decode(body)?;
        let id: [u8; 16] = f.fixed(1)?;
        f.finish()?;
        self.once(&ep, "/v1/endpoint/unlink", id, body, |s| {
            s.unlink_now(ep, true);
            Ok(map(vec![]))
        })
    }

    // --- A.7 admission and fleet -------------------------------------------

    fn relays(&self) -> Vec<u8> {
        let list = self
            .relays
            .iter()
            .map(|(key, region, endpoints, load_pct)| {
                Value::Map(vec![
                    (1, bytes(key)),
                    (2, Value::Text(region.clone())),
                    (
                        3,
                        Value::Array(endpoints.iter().cloned().map(Value::Text).collect()),
                    ),
                    (4, Value::Uint(u64::from(*load_pct))),
                ])
            })
            .collect();
        map(vec![(1, Value::Array(list))])
    }

    fn relay_admission(&mut self, ep: [u8; 16], body: &[u8]) -> Answer {
        let mut f = Fields::decode(body)?;
        let id: [u8; 16] = f.fixed(1)?;
        let relay: [u8; 32] = f.fixed(2)?;
        let registration: [u8; 65] = f.fixed(3)?;
        let proof = f.bytes(4)?;
        f.finish()?;
        PublicKey::from_sec1(&registration).map_err(|_| fail("invalid"))?;
        let proof = RawSignature::from_slice(&proof).map_err(|_| fail("invalid"))?;
        self.once(&ep, "/v1/relay-admission", id, body, |s| {
            let record = map(vec![
                (1, Value::Text(HANDLE_DOMAIN.into())),
                (2, bytes(&relay)),
                (3, bytes(&ep)),
            ]);
            verify(&registration, &record, &proof).map_err(|_| fail("forbidden"))?;
            let handle = sha256(&[b"mousse-relay-handle-v1", &relay, &registration]);
            if s.handles.get(&handle).is_some_and(|h| h.endpoint != ep) {
                return Err(fail("handle_taken"));
            }
            if s.plan != 1 {
                return Err(fail("not_plus"));
            }
            if let Entry::Vacant(e) = s.handles.entry(handle) {
                e.insert(Handle {
                    endpoint: ep,
                    relay,
                });
                s.newest.insert((ep, relay), handle);
            }
            let not_before = now();
            let record = map(vec![
                (1, Value::Text(ADMIT_DOMAIN.into())),
                (2, bytes(&s.issuer_kid)),
                (3, bytes(&relay)),
                (4, bytes(&handle)),
                (5, Value::Uint(not_before)),
                (6, Value::Uint(not_before + s.admission_secs)),
            ]);
            Ok(map(vec![(1, bytes(&s.sign(&record)))]))
        })
    }

    // --- A.8 leases ---------------------------------------------------------

    fn lease(&mut self, ep: [u8; 16], body: &[u8]) -> Answer {
        let mut f = Fields::decode(body)?;
        let id: [u8; 16] = f.fixed(1)?;
        let relay: [u8; 32] = f.fixed(2)?;
        let boot: [u8; 16] = f.fixed(3)?;
        let handle: [u8; 32] = f.fixed(4)?;
        let class = f.uint(5)?;
        f.finish()?;
        if class > 1 {
            return Err(fail("invalid"));
        }
        self.once(&ep, "/v1/lease", id, body, |s| {
            s.reserve(ep, relay, boot, handle, class)
        })
    }

    fn reserve(
        &mut self,
        ep: [u8; 16],
        relay: [u8; 32],
        boot: [u8; 16],
        handle: [u8; 32],
        class: u64,
    ) -> Answer {
        if !self
            .handles
            .get(&handle)
            .is_some_and(|h| h.endpoint == ep && h.relay == relay)
        {
            return Err(fail("forbidden"));
        }
        if self.plan != 1 {
            return Err(fail("not_plus"));
        }
        if !self.boots.contains(&(relay, boot)) {
            return Err(fail("unknown_boot"));
        }
        let open = self
            .leases
            .values()
            .filter(|l| !l.done && l.handle == handle && l.class == class && l.boot == boot)
            .count();
        // At most two relays per endpoint hold unfinished blocks: a primary
        // and a backup.
        let relays: HashSet<[u8; 32]> = self
            .leases
            .values()
            .filter(|l| !l.done && l.endpoint == ep)
            .map(|l| l.relay)
            .collect();
        let third = !relays.contains(&relay) && relays.len() >= 2;
        let newest = self.newest.get(&(ep, relay)) == Some(&handle);
        if open >= 2 || third || !newest {
            return Err(fail("cap_reached"));
        }
        let block_bytes = self.block_bytes;
        let pool = if class == 1 {
            &mut self.bulk
        } else {
            &mut self.interactive
        };
        let available = pool.available();
        if available < BLOCK_MIN {
            return Err(fail(if class == 1 {
                "allowance_used"
            } else {
                "balance_empty"
            }));
        }
        let size = block_bytes.min(available);
        pool.reserved += size;

        let seq = self.block_seq.entry((handle, class, boot)).or_insert(0);
        *seq += 1;
        let seq = *seq;
        let group = *self
            .rate_groups
            .entry(handle)
            .or_insert_with(random_bytes::<16>);
        let lease_id: [u8; 16] = random_bytes();
        let not_before = now();
        let record = map(vec![
            (1, Value::Text(LEASE_DOMAIN.into())),
            (2, bytes(&self.issuer_kid)),
            (3, bytes(&lease_id)),
            (4, bytes(&relay)),
            (5, bytes(&boot)),
            (6, bytes(&handle)),
            (7, Value::Uint(class)),
            (8, Value::Uint(seq)),
            (9, Value::Uint(RATE_CAP)),
            (10, Value::Uint(size)),
            (11, Value::Uint(not_before)),
            (
                12,
                Value::Uint(not_before + BLOCK_SECS.min(BLOCK_MAX_LIFETIME)),
            ),
            (13, bytes(&group)),
        ]);
        self.leases.insert(
            lease_id,
            Lease {
                endpoint: ep,
                relay,
                boot,
                handle,
                class,
                done: false,
            },
        );
        Ok(map(vec![(1, bytes(&self.sign(&record)))]))
    }

    // --- A.5 directory ------------------------------------------------------

    fn dir_put(&mut self, ep: [u8; 16], body: &[u8], minor: u64) -> Answer {
        let mut f = Fields::decode(body)?;
        let id: [u8; 16] = f.fixed(1)?;
        let slot_id: [u8; 32] = f.fixed(2)?;
        let version = f.uint(3)?;
        let ciphertext = f.bytes(4)?;
        // The reclaim keys exist at minor 3 only; below it they are unknown
        // keys, refused as before.
        let (enroll, proof) = if minor >= DIR_RECLAIM_MINOR {
            (
                reclaim_key_field(f.optional(5))?,
                bytes_field(f.optional(6))?,
            )
        } else {
            (None, None)
        };
        f.finish()?;
        if ciphertext.len() > DIR_ENTRY_MAX {
            return Err(fail("too_large"));
        }
        self.once(&ep, "/v1/dir/put", id, body, |s| {
            if let Some(r) = s.live_reservation(&slot_id) {
                let account = s.endpoints[&ep].account;
                // Another account, or a write with no proof, sees no slot.
                let (true, Some(proof)) = (r.account == account, proof.as_deref()) else {
                    return Err(fail("not_found"));
                };
                // A reclaim is at version 1 and enrolls the key again.
                let Some(enroll) = enroll.filter(|_| version == 1) else {
                    return Err(fail("invalid"));
                };
                let key = PublicKey::from_sec1(&r.key).map_err(|_| fail("internal"))?;
                let expected = Expected {
                    slot: &slot_id,
                    account: &account,
                    endpoint: &ep,
                    op: ReclaimOp::Put,
                    nonce: &r.nonce,
                    ciphertext: Some(ciphertext.as_slice()),
                };
                Reclaim::verify(proof, &key, &expected).map_err(|_| fail("forbidden"))?;
                s.reserved.remove(&slot_id);
                s.reclaims += 1;
                s.slots.insert(
                    slot_id,
                    Slot {
                        owner: ep,
                        version: 1,
                        ciphertext,
                        history: Vec::new(),
                        reclaim: Some(enroll),
                        reclaimed: true,
                    },
                );
                return Ok(map(vec![]));
            }
            if s.deleted_slots.contains(&slot_id) || proof.is_some() {
                return Err(fail("not_found"));
            }
            match s.slots.get_mut(&slot_id) {
                Some(slot) if slot.owner != ep => return Err(fail("not_found")),
                // A second write at version 1 after a reclaim (its answer
                // lost, a new request id): as Plus answers it.
                Some(slot) if slot.reclaimed && version == 1 => {
                    return Err(fail("not_found"));
                }
                Some(slot) => {
                    if version != slot.version + 1 {
                        return Err(fail("conflict"));
                    }
                    let old = std::mem::replace(&mut slot.ciphertext, ciphertext);
                    slot.history.push((slot.version, old));
                    slot.version = version;
                    slot.reclaimed = false;
                    if enroll.is_some() {
                        slot.reclaim = enroll;
                    }
                }
                None => {
                    if version != 1 {
                        return Err(fail("conflict"));
                    }
                    let owned = s.slots.values().filter(|x| x.owner == ep).count();
                    if owned >= s.slot_quota {
                        return Err(fail("quota"));
                    }
                    s.slots.insert(
                        slot_id,
                        Slot {
                            owner: ep,
                            version,
                            ciphertext,
                            history: Vec::new(),
                            reclaim: enroll,
                            reclaimed: false,
                        },
                    );
                }
            }
            Ok(map(vec![]))
        })
    }

    /// `dir/reserve` (minor 3): the nonce of a slot reserved for the
    /// caller's account, to an endpoint linked after the reservation (not
    /// the one that signed out); `not_found` for anything else.
    fn dir_reserve(&mut self, ep: [u8; 16], body: &[u8]) -> Answer {
        let mut f = Fields::decode(body)?;
        let slot_id: [u8; 32] = f.fixed(1)?;
        f.finish()?;
        let account = self.endpoints[&ep].account;
        let linked_seq = self.endpoints[&ep].linked_seq;
        match self.live_reservation(&slot_id) {
            Some(r) if r.account == account && r.from != ep && linked_seq > r.seq => {
                Ok(map(vec![(1, bytes(&r.nonce)), (2, Value::Uint(r.until))]))
            }
            _ => Err(fail("not_found")),
        }
    }

    fn dir_get(&mut self, body: &[u8]) -> Answer {
        let mut f = Fields::decode(body)?;
        let slot_id: [u8; 32] = f.fixed(1)?;
        f.finish()?;
        let slot = self.slots.get(&slot_id).ok_or_else(|| fail("not_found"))?;
        Ok(map(vec![
            (1, Value::Uint(slot.version)),
            (2, bytes(&slot.ciphertext)),
        ]))
    }

    fn dir_delete(&mut self, ep: [u8; 16], body: &[u8], minor: u64) -> Answer {
        let mut f = Fields::decode(body)?;
        let slot_id: [u8; 32] = f.fixed(1)?;
        let proof = if minor >= DIR_RECLAIM_MINOR {
            bytes_field(f.optional(2))?
        } else {
            None
        };
        f.finish()?;
        if self.refuse_deletes.contains(&slot_id) {
            return Err(fail("internal"));
        }
        if let Some(r) = self.live_reservation(&slot_id) {
            let account = self.endpoints[&ep].account;
            if r.account != account {
                return Err(fail("not_found"));
            }
            // Without a proof nothing changes; a wrong one is refused.
            let Some(proof) = proof else {
                return Ok(map(vec![]));
            };
            let key = PublicKey::from_sec1(&r.key).map_err(|_| fail("internal"))?;
            let expected = Expected {
                slot: &slot_id,
                account: &account,
                endpoint: &ep,
                op: ReclaimOp::Delete,
                nonce: &r.nonce,
                ciphertext: None,
            };
            Reclaim::verify(&proof, &key, &expected).map_err(|_| fail("forbidden"))?;
            self.reserved.remove(&slot_id);
            self.deleted_slots.insert(slot_id);
            return Ok(map(vec![]));
        }
        match self.slots.get(&slot_id) {
            Some(slot) if slot.owner != ep => Err(fail("not_found")),
            Some(_) => {
                self.slots.remove(&slot_id);
                self.deleted_slots.insert(slot_id);
                Ok(map(vec![]))
            }
            None => Ok(map(vec![])),
        }
    }

    fn dir_list(&mut self, ep: [u8; 16], body: &[u8]) -> Answer {
        Fields::decode(body)?.finish()?;
        let mut mine: Vec<(&[u8; 32], u64)> = self
            .slots
            .iter()
            .filter(|(_, s)| s.owner == ep)
            .map(|(id, s)| (id, s.version))
            .collect();
        mine.sort();
        let list = mine
            .into_iter()
            .map(|(id, v)| Value::Map(vec![(1, bytes(id)), (2, Value::Uint(v))]))
            .collect();
        Ok(map(vec![(1, Value::Array(list))]))
    }

    // --- A.6 mailbox --------------------------------------------------------

    fn inbox_put(&mut self, ep: [u8; 16], body: &[u8]) -> Answer {
        let mut f = Fields::decode(body)?;
        let id: [u8; 16] = f.fixed(1)?;
        let inbox_id: [u8; 32] = f.fixed(2)?;
        let seq = f.uint(3)?;
        let entries = f.array(4)?;
        f.finish()?;
        if entries.len() > DEPOSIT_TOKENS_MAX {
            return Err(fail("too_large"));
        }
        let mut tokens = Vec::with_capacity(entries.len());
        for entry in entries {
            let mut e = Fields::from_value(entry)?;
            let tag: [u8; 16] = e.fixed(1)?;
            let hash: [u8; 32] = e.fixed(2)?;
            e.finish()?;
            tokens.push((tag, hash));
        }
        self.once(&ep, "/v1/inbox/put", id, body, |s| {
            match s.inboxes.get_mut(&inbox_id) {
                Some(inbox) if inbox.owner != ep => return Err(fail("not_found")),
                Some(inbox) => {
                    if seq <= inbox.seq {
                        return Err(fail("conflict"));
                    }
                    inbox.seq = seq;
                    inbox.tokens = tokens;
                    let kept: HashSet<[u8; 16]> = inbox.tokens.iter().map(|(t, _)| *t).collect();
                    inbox.messages.retain(|m| kept.contains(&m.tag));
                }
                None => {
                    if s.inboxes.values().any(|i| i.owner == ep) {
                        return Err(fail("quota"));
                    }
                    s.inboxes.insert(
                        inbox_id,
                        Inbox {
                            owner: ep,
                            seq,
                            tokens,
                            next_seq: 1,
                            messages: Vec::new(),
                        },
                    );
                }
            }
            Ok(map(vec![]))
        })
    }

    fn deposit(&mut self, req: &Request) -> Answer {
        let hash = Self::deposit_hash(req)?;
        let body = req.body.as_slice();
        let mut f = Fields::decode(body)?;
        let id: [u8; 16] = f.fixed(1)?;
        let inbox_id: [u8; 32] = f.fixed(2)?;
        let envelope = f.bytes(3)?;
        f.finish()?;
        if envelope.len() > MAIL_ENVELOPE_MAX {
            return Err(fail("too_large"));
        }
        let tag = self
            .inboxes
            .get(&inbox_id)
            .and_then(|i| i.tokens.iter().find(|(_, h)| *h == hash))
            .map(|(t, _)| *t)
            .ok_or_else(|| fail("unauthorized"))?;
        self.once(&hash, "/v1/inbox/deposit", id, body, |s| {
            let (tag_quota, inbox_quota) = (s.tag_quota, s.inbox_quota);
            let inbox = s.inboxes.get_mut(&inbox_id).expect("checked above");
            // Must-fail control (tests only): no per-tag quota, so one
            // pairing can fill the whole inbox.
            let under_tag = if cfg!(mousse_control = "no-tag-quota") {
                0
            } else {
                inbox.messages.iter().filter(|m| m.tag == tag).count()
            };
            if under_tag >= tag_quota || inbox.messages.len() >= inbox_quota {
                return Err(fail("quota"));
            }
            let message_id = insert_message(inbox, tag, envelope);
            s.message_states.insert(
                message_id,
                MessageState {
                    inbox: inbox_id,
                    token_hash: hash,
                    state: 0,
                },
            );
            Ok(map(vec![(1, bytes(&message_id))]))
        })
    }

    fn inbox_fetch(&mut self, ep: [u8; 16], body: &[u8]) -> Answer {
        let mut f = Fields::decode(body)?;
        let inbox_id: [u8; 32] = f.fixed(1)?;
        let after = match f.optional(2) {
            None => None,
            Some(Value::Uint(n)) => Some(n),
            Some(_) => return Err(fail("invalid")),
        };
        f.finish()?;
        let inbox = self.owned_inbox(ep, &inbox_id)?;
        let mut waiting: Vec<&Message> = inbox
            .messages
            .iter()
            .filter(|m| self.fetch_repeats || after.is_none_or(|a| m.seq > a))
            .collect();
        waiting.sort_by_key(|m| m.seq);
        let list = waiting
            .into_iter()
            .take(self.page)
            .map(|m| {
                Value::Map(vec![
                    (1, bytes(&m.id)),
                    (2, Value::Uint(m.seq)),
                    (3, bytes(&m.tag)),
                    (4, Value::Uint(m.received_at)),
                    (5, bytes(&m.envelope)),
                ])
            })
            .collect();
        Ok(map(vec![(1, Value::Array(list))]))
    }

    fn inbox_ack(&mut self, ep: [u8; 16], body: &[u8]) -> Answer {
        let mut f = Fields::decode(body)?;
        let inbox_id: [u8; 32] = f.fixed(1)?;
        let mut ids = HashSet::new();
        for v in f.array(2)? {
            match v {
                Value::Bytes(b) if b.len() == 16 => {
                    ids.insert(<[u8; 16]>::try_from(b.as_slice()).unwrap());
                }
                _ => return Err(fail("invalid")),
            }
        }
        f.finish()?;
        self.owned_inbox(ep, &inbox_id)?;
        let repeats = self.fetch_repeats;
        let inbox = self.inboxes.get_mut(&inbox_id).unwrap();
        if !repeats {
            inbox.messages.retain(|m| !ids.contains(&m.id));
        }
        for id in ids {
            if let Some(st) = self.message_states.get_mut(&id) {
                if st.inbox == inbox_id {
                    st.state = 1;
                }
            }
        }
        Ok(map(vec![]))
    }

    fn message_state(&mut self, req: &Request) -> Answer {
        let hash = Self::deposit_hash(req)?;
        let mut f = Fields::decode(&req.body)?;
        let id: [u8; 16] = f.fixed(1)?;
        f.finish()?;
        let st = self
            .message_states
            .get(&id)
            .filter(|st| st.token_hash == hash)
            .ok_or_else(|| fail("not_found"))?;
        let still_valid = self
            .inboxes
            .get(&st.inbox)
            .is_some_and(|i| i.tokens.iter().any(|(_, h)| *h == hash));
        if !still_valid {
            return Err(fail("unauthorized"));
        }
        Ok(map(vec![(1, Value::Uint(st.state))]))
    }

    // --- Mousse ID profile -------------------------------------------------

    fn account_of(&self, ep: [u8; 16]) -> [u8; 16] {
        self.endpoints
            .get(&ep)
            .map_or(STANDIN_ACCOUNT, |e| e.account)
    }

    fn profile_mut(&mut self, account: [u8; 16]) -> &mut Profile {
        self.profiles.entry(account).or_insert_with(|| Profile {
            revision: 1,
            ..Profile::default()
        })
    }

    /// `{1: username | null, 2: avatar url | null, 3: revision}`, with an
    /// explicit `null` for each value not set, as the server writes it.
    fn profile_answer(&mut self, ep: [u8; 16]) -> Vec<u8> {
        let p = self.profile_mut(self.account_of(ep)).clone();
        let mut out = vec![0xa3, 0x01];
        let text = |out: &mut Vec<u8>, t: &Option<String>| match t {
            Some(t) => out.extend(encode(&Value::Text(t.clone()))),
            None => out.push(0xf6),
        };
        text(&mut out, &p.username);
        out.push(0x02);
        text(&mut out, &p.avatar_url);
        out.push(0x03);
        out.extend(encode(&Value::Uint(p.revision)));
        out
    }

    /// `PUT /v1/account/profile {1?: username, 2?: default avatar id}`.
    /// Answers `{}` (the client reads the profile again).
    fn profile_put(&mut self, ep: [u8; 16], body: &[u8]) -> Answer {
        let mut f = Fields::decode(body)?;
        let text = |v: Option<Value>| match v {
            None => Ok(None),
            Some(Value::Text(t)) => Ok(Some(t)),
            Some(_) => Err(fail("invalid")),
        };
        let username = text(f.optional(1))?;
        let avatar = text(f.optional(2))?;
        f.finish()?;
        if username.is_none() && avatar.is_none() {
            return Err(fail("invalid"));
        }
        let account = self.account_of(ep);
        if let Some(name) = &username {
            if !standin_username_ok(name) {
                return Err(fail("invalid"));
            }
            if RESERVED_USERNAMES.contains(&name.as_str()) {
                return Err(fail("reserved"));
            }
            let taken = self
                .profiles
                .iter()
                .any(|(a, p)| *a != account && p.username.as_deref() == Some(name.as_str()));
            if taken {
                return Err(fail("taken"));
            }
        }
        if avatar
            .as_deref()
            .is_some_and(|a| !STANDIN_AVATARS.contains(&a))
        {
            return Err(fail("invalid"));
        }
        let origin = self.origin.clone();
        let p = self.profile_mut(account);
        if let Some(name) = username {
            p.username = Some(name);
        }
        if let Some(id) = avatar {
            p.avatar_url = Some(format!("{origin}/avatars/default/{id}.png"));
        }
        p.revision += 1;
        Ok(map(vec![]))
    }

    /// `POST /v1/account/avatar`, the raw image: `{1: url}`.
    fn avatar_upload(&mut self, ep: [u8; 16], req: &Request) -> Answer {
        let content_type = req.header("content-type").unwrap_or("").to_owned();
        let ext = match content_type.as_str() {
            "image/png" => "png",
            "image/jpeg" => "jpg",
            "image/webp" => "webp",
            _ => return Err(fail("invalid")),
        };
        if req.body.is_empty() {
            return Err(fail("invalid"));
        }
        let url = format!(
            "{}/avatars/{}.{ext}",
            self.origin,
            hex_of(&sha256(&[&req.body])[..8])
        );
        self.last_avatar = Some((content_type, req.body.clone()));
        let p = self.profile_mut(self.account_of(ep));
        p.avatar_url = Some(url.clone());
        p.revision += 1;
        Ok(map(vec![(1, Value::Text(url))]))
    }

    /// `GET /v1/account/username?check=<name>`: `{1: available (a CBOR
    /// boolean), 2?: reason, 3?: suggestion}`. A name the account holds
    /// is available to it.
    fn username_check(&mut self, ep: [u8; 16], name: &str) -> Answer {
        let account = self.account_of(ep);
        let held = |s: &Self, n: &str| {
            s.profiles
                .iter()
                .any(|(a, p)| *a != account && p.username.as_deref() == Some(n))
        };
        let (reason, suggestion) = if !standin_username_ok(name) {
            ("invalid", None)
        } else if RESERVED_USERNAMES.contains(&name) {
            ("reserved", None)
        } else if held(self, name) {
            let free = (1..)
                .map(|i| format!("{name}{i}"))
                .find(|n| !held(self, n) && standin_username_ok(n));
            ("taken", free)
        } else {
            return Ok(vec![0xa1, 0x01, 0xf5]);
        };
        let mut out = vec![
            if suggestion.is_some() { 0xa3 } else { 0xa2 },
            0x01,
            0xf4,
            0x02,
        ];
        out.extend(encode(&Value::Text(reason.into())));
        if let Some(s) = suggestion {
            out.push(0x03);
            out.extend(encode(&Value::Text(s)));
        }
        Ok(out)
    }

    /// `GET /v1/avatars/defaults`: `{1: [{1: id, 2: url}]}`.
    fn avatar_defaults(&self) -> Vec<u8> {
        let list = STANDIN_AVATARS
            .iter()
            .map(|id| {
                Value::Map(vec![
                    (1, Value::Text((*id).to_owned())),
                    (
                        2,
                        Value::Text(format!("{}/avatars/default/{id}.png", self.origin)),
                    ),
                ])
            })
            .collect();
        map(vec![(1, Value::Array(list))])
    }

    fn owned_inbox(&self, ep: [u8; 16], inbox_id: &[u8; 32]) -> Result<&Inbox, Fail> {
        self.inboxes
            .get(inbox_id)
            .filter(|i| i.owner == ep)
            .ok_or_else(|| fail("not_found"))
    }
}

/// The username rule (the contract): 3 to 24 of lowercase `a-z 0-9 _ . -`,
/// starting with a letter.
fn standin_username_ok(name: &str) -> bool {
    let b = name.as_bytes();
    (3..=24).contains(&b.len())
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"_.-".contains(c))
}

fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn insert_message(inbox: &mut Inbox, tag: [u8; 16], envelope: Vec<u8>) -> [u8; 16] {
    let id: [u8; 16] = random_bytes();
    inbox.messages.push(Message {
        id,
        seq: inbox.next_seq,
        tag,
        received_at: now(),
        envelope,
    });
    inbox.next_seq += 1;
    id
}

/// Split a signed envelope and check its record's domain. The caller
/// takes the record's other keys and verifies the signature.
fn open_envelope(body: &[u8], domain: &str) -> Result<(Vec<u8>, RawSignature, Fields), Fail> {
    let mut env = Fields::decode(body)?;
    let record = env.bytes(1)?;
    let sig = env.bytes(2)?;
    env.finish()?;
    let sig = RawSignature::from_slice(&sig).map_err(|_| fail("invalid"))?;
    let mut fields = Fields::decode(&record)?;
    if fields.text(1)? != domain {
        return Err(fail("invalid"));
    }
    Ok((record, sig, fields))
}

/// A return target as the design allows it: the helper's loopback
/// listener or the phone app's link.
fn return_target_ok(t: &str) -> bool {
    if t == "com.ryspa.mousse:/plus/return" {
        return true;
    }
    t.strip_prefix("http://127.0.0.1:")
        .and_then(|rest| rest.strip_suffix("/plus/return"))
        .filter(|port| !port.starts_with('0'))
        .and_then(|port| port.parse::<u16>().ok())
        .is_some_and(|port| port >= 1024)
}

/// 8 characters from the code alphabet.
fn is_code(c: &str) -> bool {
    c.len() == 8 && c.bytes().all(|b| CODE_ALPHABET.contains(&b))
}

fn verify(key: &[u8; 65], record: &[u8], sig: &RawSignature) -> Result<(), Fail> {
    PublicKey::from_sec1(key)
        .ok()
        .and_then(|k| k.verify(record, sig).ok())
        .ok_or_else(|| fail("unauthorized"))
}

// ---------------------------------------------------------------------------
// HTTP

/// The browser following Plus's redirect to a loopback return target with
/// `?code=`, on a thread of its own (the caller may be on the runtime the
/// listener runs on). Other targets (the phone app) go nowhere here.
fn browser_return(target: &str, code: &str, referer: &str) {
    let Some(rest) = target.strip_prefix("http://") else {
        return;
    };
    let Some((authority, path)) = rest.split_once('/') else {
        return;
    };
    let request = format!(
        "GET /{path}?code={code} HTTP/1.1\r\nHost: {authority}\r\nReferer: {referer}\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-Dest: document\r\nUser-Agent: plus-standin\r\n\r\n"
    );
    let authority = authority.to_owned();
    std::thread::spawn(move || {
        use std::io::{Read, Write};
        if let Ok(mut sock) = std::net::TcpStream::connect(&authority) {
            let _ = sock.set_read_timeout(Some(Duration::from_secs(10)));
            let _ = sock.write_all(request.as_bytes());
            let mut answer = Vec::new();
            let _ = sock.read_to_end(&mut answer);
        }
    });
}

async fn serve(mut sock: TcpStream, state: Arc<Mutex<State>>) {
    let request = read_request(&mut sock).await;
    let (answer, lose) = match request {
        Ok(Some(mut req)) => loop {
            if req.path == "/v1/dir/put" && req.deadline.is_none() {
                let delay = lock(&state).dir_put_delay_ms;
                if delay > 0 {
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                }
            }
            // Every wake runs the request again from the top, so a token
            // revoked meanwhile is refused (fresh authorization).
            let (answer, lose) = lock(&state).handle(&req);
            match &answer {
                Err(f) if f.code == HOLD => {
                    if req.deadline.is_none() {
                        req.deadline =
                            Some(Instant::now() + Duration::from_secs(f.retry.unwrap_or(0)));
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                _ => {
                    let lag = lock(&state).answer_delay_ms.get(&req.path).copied();
                    if let Some(ms) = lag {
                        tokio::time::sleep(Duration::from_millis(ms)).await;
                    }
                    break (answer, lose);
                }
            }
        },
        Ok(None) => return,
        Err(f) => (Err(f), false),
    };
    if lose {
        return;
    }
    let (status, body, retry) = match answer {
        Ok(body) => (200, body, None),
        Err(f) => {
            let mut m = vec![(1, Value::Text(f.code.clone()))];
            if let Some(r) = f.retry {
                m.push((2, Value::Uint(r)));
            }
            if f.code == "clock_skew" {
                m.push((3, Value::Uint(now())));
            }
            (f.status, map(m), f.retry_header)
        }
    };
    let mut head = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: application/cbor\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n",
        if status == 200 { "OK" } else { "Error" },
        body.len()
    );
    if let Some(r) = retry {
        head.push_str(&format!("Retry-After: {r}\r\n"));
    }
    head.push_str("\r\n");
    let mut out = head.into_bytes();
    out.extend_from_slice(&body);
    let _ = sock.write_all(&out).await;
    let _ = sock.shutdown().await;
}

/// Read one request. `Ok(None)` when the peer went away.
async fn read_request(sock: &mut TcpStream) -> Result<Option<Request>, Fail> {
    const HEAD_MAX: usize = 16_384;
    const READ_MAX: usize = AVATAR_MAX + (1 << 20);
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let head_end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i;
        }
        if buf.len() > HEAD_MAX {
            return Err(fail("too_large"));
        }
        match sock.read(&mut chunk).await {
            Ok(0) | Err(_) => return Ok(None),
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    };
    let head = std::str::from_utf8(&buf[..head_end]).map_err(|_| fail("invalid"))?;
    let mut lines = head.split("\r\n");
    let mut first = lines.next().unwrap_or("").split(' ');
    let method = first.next().unwrap_or("").to_string();
    let target = first.next().unwrap_or("");
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let (path, query) = (path.to_string(), query.to_string());
    let mut headers = Vec::new();
    for line in lines {
        let (k, v) = line.split_once(':').ok_or_else(|| fail("invalid"))?;
        headers.push((k.trim().to_string(), v.trim().to_string()));
    }
    let length = match headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
    {
        Some((_, v)) => v.parse::<usize>().map_err(|_| fail("invalid"))?,
        None => 0,
    };
    if length > READ_MAX {
        return Err(fail("too_large"));
    }
    let mut body = buf.split_off(head_end + 4);
    while body.len() < length {
        match sock.read(&mut chunk).await {
            Ok(0) | Err(_) => return Ok(None),
            Ok(n) => body.extend_from_slice(&chunk[..n]),
        }
    }
    body.truncate(length);
    Ok(Some(Request {
        deadline: None,
        method,
        path,
        query,
        headers,
        body,
    }))
}

fn lock(state: &Mutex<State>) -> MutexGuard<'_, State> {
    state.lock().unwrap_or_else(|e| e.into_inner())
}

// ---------------------------------------------------------------------------
// The stand-in and its test hooks

/// A block the stand-in issued: `(lease id, relay id, handle, class,
/// done)`.
pub type IssuedLease = ([u8; 16], [u8; 32], [u8; 32], u64, bool);

/// A Plus stand-in on loopback. Stops when dropped.
pub struct PlusStandIn {
    addr: SocketAddr,
    state: Arc<Mutex<State>>,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl PlusStandIn {
    /// Listen on 127.0.0.1 on a free port and serve on a new thread.
    pub fn start() -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(Mutex::new(State::new(format!("http://{addr}"))));
        let (stop, mut stopped) = tokio::sync::oneshot::channel::<()>();
        let shared = state.clone();
        let thread = std::thread::Builder::new()
            .name("plus-standin".into())
            .spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                rt.block_on(async move {
                    let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                    loop {
                        tokio::select! {
                            _ = &mut stopped => break,
                            accepted = listener.accept() => {
                                if let Ok((sock, _)) = accepted {
                                    tokio::spawn(serve(sock, shared.clone()));
                                }
                            }
                        }
                    }
                });
            })
            .unwrap();
        Self {
            addr,
            state,
            stop: Some(stop),
            thread: Some(thread),
        }
    }

    fn s(&self) -> MutexGuard<'_, State> {
        lock(&self.state)
    }

    /// The origin, `http://127.0.0.1:<port>`; also the token audience.
    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// The issuer key that signs admission tokens and blocks (SEC1).
    pub fn issuer_public_key(&self) -> [u8; 65] {
        *self.s().issuer.public_key().as_bytes()
    }

    /// Approve a pending link, as the website does: a typed link by its
    /// user code (with or without the dash), a return link by its browser
    /// URL (key 6 with `#v=<verifier>`; the user code doesn't find it, and
    /// without the right verifier nothing is approved). A Plus key that is
    /// already linked gets its existing endpoint id.
    pub fn approve(&self, user_code_or_url: &str) -> Option<[u8; 16]> {
        if user_code_or_url.contains("/link/r/") {
            return self.approve_return(user_code_or_url);
        }
        let code: String = user_code_or_url.chars().filter(|c| *c != '-').collect();
        let mut s = self.s();
        let t = now();
        let link_id = *s
            .links
            .iter()
            .find(|(_, l)| {
                l.code == code && l.target.is_none() && l.state == 0 && t < l.expires_at
            })?
            .0;
        let (key, kind) = (s.links[&link_id].key, s.links[&link_id].kind);
        let ep = s.endpoint_for(key);
        s.link_endpoint(ep, key, kind);
        let link = s.links.get_mut(&link_id).unwrap();
        link.state = 1;
        link.endpoint = Some(ep);
        link.expires_at = t + 86_400;
        Some(ep)
    }

    /// Account trust hooks (docs/account-trust-design.md §4).
    ///
    /// Serve API minors up to `minor` (0: a server without account trust).
    pub fn serve_minor(&self, minor: u64) {
        self.s().serve_minor = minor;
    }

    /// Put an endpoint into another account (before it posts a statement).
    pub fn set_account(&self, ep: [u8; 16], account: [u8; 16]) {
        if let Some(e) = self.s().endpoints.get_mut(&ep) {
            e.account = account;
        }
    }

    /// Play a Plus without directory reclaim: minor 3 on `/v1/dir/*` is
    /// refused with `version` like any minor above `serve_minor`.
    pub fn set_dir_reclaim(&self, on: bool) {
        self.s().dir_reclaim = on;
    }

    /// The slot ids reserved now (i451 R1c).
    pub fn reserved_slots(&self) -> Vec<[u8; 32]> {
        let mut ids: Vec<[u8; 32]> = self.s().reserved.keys().copied().collect();
        ids.sort();
        ids
    }

    /// Whether `slot` is tombstoned: never served or taken again.
    pub fn slot_tombstoned(&self, slot: [u8; 32]) -> bool {
        self.s().deleted_slots.contains(&slot)
    }

    /// The live slots that carry an enrolled reclaim key.
    pub fn enrolled_slots(&self) -> Vec<[u8; 32]> {
        let mut ids: Vec<[u8; 32]> = self
            .s()
            .slots
            .iter()
            .filter(|(_, x)| x.reclaim.is_some())
            .map(|(id, _)| *id)
            .collect();
        ids.sort();
        ids
    }

    /// The reclaim key enrolled on a live slot.
    pub fn slot_reclaim_key(&self, slot: [u8; 32]) -> Option<[u8; 65]> {
        self.s().slots.get(&slot).and_then(|x| x.reclaim)
    }

    /// Successful reclaims so far.
    pub fn reclaims(&self) -> usize {
        self.s().reclaims
    }

    /// Let every reservation run out now: each becomes a tombstone.
    pub fn expire_reservations(&self) {
        let mut s = self.s();
        let ids: Vec<[u8; 32]> = s.reserved.keys().copied().collect();
        for id in ids {
            s.reserved.remove(&id);
            s.deleted_slots.insert(id);
        }
    }

    /// The account's owner removes `ep` (another device's Remove): its
    /// slots and its reservations are tombstoned.
    pub fn remove_endpoint(&self, ep: [u8; 16]) {
        self.s().unlink_now(ep, false);
    }

    /// Unlink an endpoint from the website (dashboard Devices → Unlink).
    pub fn unlink_endpoint(&self, ep: [u8; 16]) {
        self.s().unlink_now(ep, false);
    }

    /// Delete an account: every endpoint of it is unlinked.
    pub fn delete_account(&self, account: [u8; 16]) {
        let mut s = self.s();
        let eps: Vec<[u8; 16]> = s
            .endpoints
            .iter()
            .filter(|(_, e)| e.account == account)
            .map(|(id, _)| *id)
            .collect();
        for ep in eps {
            s.unlink_now(ep, false);
        }
        // Closing the account tombstones what it had reserved.
        let gone: Vec<[u8; 32]> = s
            .reserved
            .iter()
            .filter(|(_, r)| r.account == account)
            .map(|(id, _)| *id)
            .collect();
        for id in gone {
            s.reserved.remove(&id);
            s.deleted_slots.insert(id);
        }
    }

    /// Rotate the account key; lists signed by the old one count for
    /// `previous_secs` more.
    pub fn rotate_account_key(&self, previous_secs: u64) {
        self.s().rotate_account_key(previous_secs);
    }

    /// Start a new account key chain (a lost key): devices see
    /// `key_changed` until they sign in again.
    pub fn new_account_chain(&self) {
        let mut s = self.s();
        s.account_keys.clear();
        s.account_chain.clear();
        s.rotate_account_key(0);
    }

    /// A Plus restore: the epoch rises and statements posted since the
    /// "backup" (all of them, here) are lost.
    pub fn restore_account_lists(&self) {
        let mut s = self.s();
        s.account_epoch += 1;
        s.account_seq.clear();
        for e in s.endpoints.values_mut() {
            e.member = None;
        }
    }

    /// The member statement envelopes on `account`.
    pub fn account_statements(&self, account: [u8; 16]) -> Vec<Vec<u8>> {
        self.s()
            .endpoints
            .values()
            .filter(|e| e.linked && e.account == account)
            .filter_map(|e| e.member.as_ref().map(|(env, _)| env.clone()))
            .collect()
    }

    /// A directory slot's ciphertext, as an anonymous read would get it.
    pub fn slot_ciphertext(&self, slot: [u8; 32]) -> Option<Vec<u8>> {
        self.s().slots.get(&slot).map(|s| s.ciphertext.clone())
    }

    /// The stand-in account's profile: (username, avatar url, revision).
    pub fn profile(&self) -> (Option<String>, Option<String>, u64) {
        let mut s = self.s();
        let p = s.profile_mut(STANDIN_ACCOUNT).clone();
        (p.username, p.avatar_url, p.revision)
    }

    /// The profile changed on the website: the stand-in account's
    /// username is now `name`, a new revision.
    pub fn rename_on_site(&self, name: &str) {
        let mut s = self.s();
        let p = s.profile_mut(STANDIN_ACCOUNT);
        p.username = Some(name.to_owned());
        p.revision += 1;
    }

    /// Plus replaced the image of the stand-in account's picture (a
    /// default redrawn): its URL is now `url`, at the same revision.
    pub fn replace_picture_on_site(&self, url: &str) {
        self.s().profile_mut(STANDIN_ACCOUNT).avatar_url = Some(url.to_owned());
    }

    /// Another account holds `name`.
    pub fn take_username(&self, name: &str) {
        let mut s = self.s();
        s.profile_mut([0xbe; 16]).username = Some(name.to_owned());
    }

    /// The last avatar uploaded: (content type, bytes).
    pub fn last_avatar(&self) -> Option<(String, Vec<u8>)> {
        self.s().last_avatar.clone()
    }

    /// The endpoints that own an inbox.
    pub fn inbox_owners(&self) -> Vec<[u8; 16]> {
        self.s().inboxes.values().map(|i| i.owner).collect()
    }

    /// The endpoints linked now.
    pub fn linked_endpoints(&self) -> Vec<[u8; 16]> {
        self.s()
            .endpoints
            .iter()
            .filter(|(_, e)| e.linked)
            .map(|(id, _)| *id)
            .collect()
    }

    /// Every deposit tag registered in any inbox.
    pub fn inbox_tags(&self) -> Vec<[u8; 16]> {
        self.s()
            .inboxes
            .values()
            .flat_map(|i| i.tokens.iter().map(|(tag, _)| *tag))
            .collect()
    }

    /// The device list lifetime Plus signs (seconds).
    pub fn set_account_list_secs(&self, secs: u64) {
        self.s().account_list_secs = secs;
    }

    /// The account device list as Plus would serve it now.
    pub fn account_list(&self, account: [u8; 16]) -> Vec<u8> {
        self.s().device_list(account)
    }

    /// The requests to `/v1/spaces/*` that reached a route, in order.
    pub fn spaces_seen(&self) -> Vec<SpacesSeen> {
        self.s().spaces_seen.clone()
    }

    /// Answer requests on `path` with `code` (`None`: serve them again).
    pub fn refuse_path(&self, path: &str, code: Option<&str>) {
        let mut s = self.s();
        match code {
            Some(c) => s.refuse_paths.insert(path.to_owned(), c.to_owned()),
            None => s.refuse_paths.remove(path),
        };
    }

    /// Refuse `path` with `code` for `ep`'s bearer requests only (`None`:
    /// answer it again).
    pub fn refuse_path_for(&self, ep: [u8; 16], path: &str, code: Option<&str>) {
        let mut s = self.s();
        match code {
            Some(c) => s.refuse_for.insert((ep, path.to_owned()), c.to_owned()),
            None => s.refuse_for.remove(&(ep, path.to_owned())),
        };
    }

    /// Make the deletion of `slot` fail until further notice.
    pub fn refuse_slot_delete(&self, slot: [u8; 32]) {
        self.s().refuse_deletes.insert(slot);
    }

    /// Answer every request with `code` (`None`: serve again).
    pub fn refuse_all(&self, code: Option<&str>) {
        self.s().refuse_all = code.map(str::to_owned);
    }

    /// Make every `dir/put` wait `ms` before it is handled.
    /// Serve `list` as every account's device list (`None`: their own).
    pub fn serve_account_list(&self, list: Option<Vec<u8>>) {
        self.s().served_list = list;
    }

    /// What a fresh devices request (one with a challenge) gets as proof.
    pub fn set_fresh_proof(&self, proof: FreshProof) {
        self.s().fresh_proof = proof;
    }

    pub fn set_answer_delay_ms(&self, path: &str, ms: u64) {
        self.s().answer_delay_ms.insert(path.to_owned(), ms);
    }

    pub fn set_dir_put_delay_ms(&self, ms: u64) {
        self.s().dir_put_delay_ms = ms;
    }

    /// Answer every device list request at once from now on, with the
    /// cached (byte-identical) list while it is fresh.
    pub fn release_held_requests(&self) {
        self.s().release_held = true;
    }

    /// Serve an approval to `targets` as is, with no checks (a hostile Plus
    /// or a stolen account), and wake the account's held list requests.
    /// Take approvals only this close (seconds) to their `issued at`: a
    /// short window stands for a long outage.
    pub fn set_approval_skew_secs(&self, secs: u64) {
        self.s().approval_skew = secs;
    }

    pub fn force_approval(&self, envelope: Vec<u8>, targets: Vec<[u8; 16]>) {
        let mut s = self.s();
        s.forced_approvals.push((envelope, targets));
        s.wake_devices(STANDIN_ACCOUNT);
    }

    /// The approval envelopes stored, in no order.
    pub fn stored_approvals(&self) -> Vec<Vec<u8>> {
        self.s()
            .approvals
            .values()
            .map(|(_, env, _)| env.clone())
            .collect()
    }

    /// The label a computer set, if any.
    pub fn label_of(&self, ep: [u8; 16]) -> Option<String> {
        self.s().endpoints.get(&ep).and_then(|e| e.label.clone())
    }

    /// Drop the cached signed lists, as a half-life would.
    pub fn expire_account_cache(&self) {
        self.s().account_cache.clear();
    }

    /// The identity keys with a statement on `account`, with their kinds.
    pub fn account_members(&self, account: [u8; 16]) -> Vec<([u8; 65], u64)> {
        self.s()
            .endpoints
            .values()
            .filter(|e| e.linked && e.account == account)
            .filter_map(|e| e.member.as_ref())
            .filter_map(|(env, _)| SignedMember::decode(env).ok())
            .map(|m| {
                (
                    *m.statement().identity.as_bytes(),
                    m.statement().kind.code(),
                )
            })
            .collect()
    }

    /// A return link approved through its page: the verifier in the URL's
    /// fragment must hash to the one the start sent. It mints the handoff
    /// code and sends the browser back; the endpoint is made only by the
    /// poll that shows the code.
    fn approve_return(&self, url: &str) -> Option<[u8; 16]> {
        let (page, fragment) = url.split_once('#')?;
        let handle = page.rsplit_once("/link/r/")?.1;
        // A missing or malformed verifier is refused and not counted.
        let verifier = base64url_decode(fragment.strip_prefix("v=")?)?;
        if verifier.len() != 32 {
            return None;
        }
        let mut s = self.s();
        let t = now();
        let link_id = *s
            .links
            .iter()
            .find(|(_, l)| {
                l.handle.as_deref() == Some(handle)
                    && l.state == 0
                    && l.handoff.is_none()
                    && t < l.expires_at
            })?
            .0;
        // A wrong one counts, and the fifth denies the link.
        if s.links[&link_id].verifier_hash != Some(sha256(&[&verifier])) {
            let link = s.links.get_mut(&link_id).unwrap();
            link.wrong_verifiers += 1;
            if link.wrong_verifiers >= WRONG_VERIFIERS_MAX {
                link.state = 2;
            }
            return None;
        }
        let ep = s.endpoint_for(s.links[&link_id].key);
        let target = s.links[&link_id].target.clone()?;
        let code = mint_code();
        s.links.get_mut(&link_id).unwrap().handoff = Some((code.clone(), ep));
        if s.browser_returns {
            let referer = format!("{}/", s.origin);
            drop(s);
            browser_return(&target, &code, &referer);
        }
        Some(ep)
    }

    /// The approving account comes back to the page of a return link that
    /// waits for its code (**Open Mousse** or **Show code**): a new code
    /// replaces the old, and the browser goes back again unless off.
    pub fn reissue_code(&self, user_code: &str) -> Option<String> {
        let mut s = self.s();
        let origin = s.origin.clone();
        let returns = s.browser_returns;
        let link = s
            .links
            .values_mut()
            .find(|l| l.code == user_code && l.state == 0 && l.handoff.is_some())?;
        let code = mint_code();
        let ep = link.handoff.as_ref()?.1;
        link.handoff = Some((code.clone(), ep));
        let target = link.target.clone()?;
        drop(s);
        if returns {
            browser_return(&target, &code, &format!("{origin}/"));
        }
        Some(code)
    }

    /// The email the approved poll of a return link names.
    pub fn set_account_email(&self, email: &str) {
        self.s().account_email = email.into();
    }

    /// Whether the approved poll of a return link leaves out the account
    /// (key 3), as when the approving account was closed meanwhile.
    pub fn set_omit_account(&self, omit: bool) {
        self.s().omit_account = omit;
    }

    /// The verifier hash the return link with this user code was started
    /// with (start key 5).
    pub fn verifier_hash(&self, user_code: &str) -> Option<[u8; 32]> {
        self.s()
            .links
            .values()
            .find(|l| l.code == user_code)
            .and_then(|l| l.verifier_hash)
    }

    /// How `link/start` takes a return target (default: served).
    pub fn set_return_links(&self, mode: ReturnLinks) {
        self.s().return_links = mode;
    }

    /// Whether approving a return link sends the browser back to its
    /// target (default: yes). Off: the person reads the code from
    /// **Show code** ([`PlusStandIn::handoff_code`]).
    pub fn set_browser_returns(&self, on: bool) {
        self.s().browser_returns = on;
    }

    /// The return target the link with this user code was started with.
    pub fn return_target(&self, user_code: &str) -> Option<String> {
        self.s()
            .links
            .values()
            .find(|l| l.code == user_code)
            .and_then(|l| l.target.clone())
    }

    /// The handoff code minted when the return link with this user code
    /// was approved (what **Show code** reveals).
    pub fn handoff_code(&self, user_code: &str) -> Option<String> {
        self.s()
            .links
            .values()
            .find(|l| l.code == user_code)
            .and_then(|l| l.handoff.as_ref().map(|(c, _)| c.clone()))
    }

    /// The state the link with this user code is in (0 pending, 1
    /// approved, 2 denied, 3 expired) and its wrong handoff codes.
    pub fn link_state(&self, user_code: &str) -> Option<(u64, u32)> {
        self.s()
            .links
            .values()
            .find(|l| l.code == user_code)
            .map(|l| (l.state, l.wrong_codes))
    }

    /// Deny a pending link by its user code.
    pub fn deny(&self, user_code: &str) {
        let code: String = user_code.chars().filter(|c| *c != '-').collect();
        for link in self.s().links.values_mut() {
            if link.code == code && link.state == 0 {
                link.state = 2;
                link.handoff = None;
            }
        }
    }

    /// Expire a pending link by its user code, as if its time ran out.
    pub fn expire(&self, user_code: &str) {
        let code: String = user_code.chars().filter(|c| *c != '-').collect();
        for link in self.s().links.values_mut() {
            if link.code == code && link.state == 0 {
                link.expires_at = 0;
            }
        }
    }

    /// User codes of links still waiting for approval.
    pub fn pending_codes(&self) -> Vec<String> {
        let t = now();
        self.s()
            .links
            .values()
            .filter(|l| l.state == 0 && l.handoff.is_none() && t < l.expires_at)
            .map(|l| l.code.clone())
            .collect()
    }

    /// Plan state: 0 none, 1 active, 2 past due, 3 cancelled.
    pub fn set_plan(&self, state: u64) {
        self.s().plan = state;
    }

    /// Bytes available for new blocks, per class. Clears reservations.
    pub fn set_balance(&self, bulk: u64, interactive: u64) {
        let mut s = self.s();
        s.bulk = Pool {
            balance: bulk,
            reserved: 0,
        };
        s.interactive = Pool {
            balance: interactive,
            reserved: 0,
        };
    }

    /// The default block size (never below 65 536).
    pub fn set_block_bytes(&self, n: u64) {
        self.s().block_bytes = n.max(BLOCK_MIN);
    }

    /// Admission token lifetime in seconds.
    pub fn set_admission_secs(&self, n: u64) {
        self.s().admission_secs = n;
    }

    /// The link poll interval handed out by `link/start`, in ms.
    pub fn set_link_poll_ms(&self, n: u64) {
        self.s().link_poll_ms = n;
    }

    /// Plus heard a boot record for this relay boot.
    pub fn register_boot(&self, relay_id: [u8; 32], boot_id: [u8; 16]) {
        self.s().boots.insert((relay_id, boot_id));
    }

    /// Plus has finished with this lease.
    pub fn finalize_lease(&self, lease_id: [u8; 16]) {
        if let Some(l) = self.s().leases.get_mut(&lease_id) {
            l.done = true;
        }
    }

    /// Plus has finished with every lease on this relay.
    pub fn finalize_relay(&self, relay_id: [u8; 32]) {
        for l in self.s().leases.values_mut() {
            if l.relay == relay_id {
                l.done = true;
            }
        }
    }

    /// The fleet `GET /v1/relays` lists: (identity key, region, endpoints,
    /// load percent).
    pub fn set_relays(&self, relays: Vec<([u8; 65], String, Vec<String>, u8)>) {
        self.s().relays = relays;
    }

    /// The next request to `path` gets this error instead of an answer.
    pub fn fail_next(&self, path: &str, code: &str, status: u16, retry_after: Option<u64>) {
        let f = Fail {
            code: code.into(),
            status,
            retry: retry_after,
            retry_header: retry_after,
        };
        self.s().fail_next.insert(path.into(), f);
    }

    /// Rate-limit the next request with independent header and body delays.
    pub fn rate_limit_next(&self, path: &str, header: Option<u64>, body: u64) {
        self.s().fail_next.insert(
            path.into(),
            Fail {
                code: "rate_limited".into(),
                status: 429,
                retry: Some(body),
                retry_header: header,
            },
        );
    }

    /// Carry out the next `n` requests to `path` fully, then close each
    /// connection without answering.
    pub fn lose_next_answers(&self, path: &str, n: usize) {
        self.s().lose_count.insert(path.into(), n);
    }

    /// A live slot's owner, version and ciphertext.
    pub fn slot_row(&self, slot: [u8; 32]) -> Option<([u8; 16], u64, Vec<u8>)> {
        self.s()
            .slots
            .get(&slot)
            .map(|x| (x.owner, x.version, x.ciphertext.clone()))
    }

    /// Process the next request to `path` fully, then close the connection
    /// without answering.
    pub fn lose_next_answer(&self, path: &str) {
        self.s().lose_next.insert(path.into());
    }

    /// Process the next link poll that is answered approved fully, then
    /// close the connection without answering (pending answers before it
    /// go out as usual).
    pub fn lose_next_approved_poll(&self) {
        self.s().lose_next_approved = true;
    }

    /// When each request to `path` came, failed ones included.
    pub fn request_times(&self, path: &str) -> Vec<Instant> {
        self.s()
            .request_times
            .get(path)
            .cloned()
            .unwrap_or_default()
    }

    /// When each failure set with [`PlusStandIn::fail_next`] on `path` went
    /// out.
    pub fn failed_at(&self, path: &str) -> Vec<Instant> {
        self.s().failed_at.get(path).cloned().unwrap_or_default()
    }

    /// Leave the state (key 1) out of the answer to the next link poll
    /// that carries a handoff code.
    pub fn omit_next_poll_state(&self) {
        self.s().omit_next_poll_state = true;
    }

    /// Process the next `n` link polls that carry a handoff code fully, and
    /// lose their answers.
    pub fn lose_coded_poll_answers(&self, n: u32) {
        self.s().lose_coded_polls = n;
    }

    /// Refuse the next link poll that carries a handoff code with this
    /// error (polls without one are answered as usual).
    pub fn fail_next_coded_poll(&self, code: &str, status: u16) {
        self.s().fail_next_coded_poll = Some(Fail {
            code: code.into(),
            status,
            retry: None,
            retry_header: None,
        });
    }

    /// The handoff code of every well-formed link poll so far, in order.
    pub fn poll_codes(&self) -> Vec<Option<String>> {
        self.s().poll_codes.clone()
    }

    /// The state of every link poll answer so far (lost ones included).
    pub fn poll_states(&self) -> Vec<u64> {
        self.s().poll_states.clone()
    }

    /// Refuse requests on `path` below API minor `minor` with `version`.
    pub fn refuse_minors_below(&self, path: &str, minor: u64) {
        self.s().refuse_below.insert(path.to_owned(), minor);
    }

    /// The API minor of each request on `path` that reached routing, in
    /// order (0: no valid version), refused ones included.
    pub fn request_minors(&self, path: &str) -> Vec<u64> {
        self.s().minors.get(path).cloned().unwrap_or_default()
    }

    /// Requests seen on `path`, failed ones included.
    pub fn request_count(&self, path: &str) -> usize {
        self.s().counts.get(path).copied().unwrap_or(0)
    }

    /// Lease request ids seen, in order, repeats included.
    pub fn lease_request_ids(&self) -> Vec<[u8; 16]> {
        self.s().lease_ids.clone()
    }

    /// Waiting messages: (message id, tag, envelope), by sequence.
    pub fn inbox_messages(&self, inbox_id: [u8; 32]) -> Vec<([u8; 16], [u8; 16], Vec<u8>)> {
        let s = self.s();
        let Some(inbox) = s.inboxes.get(&inbox_id) else {
            return Vec::new();
        };
        let mut list: Vec<&Message> = inbox.messages.iter().collect();
        list.sort_by_key(|m| m.seq);
        list.into_iter()
            .map(|m| (m.id, m.tag, m.envelope.clone()))
            .collect()
    }

    /// Most messages waiting under one tag.
    pub fn set_tag_quota(&self, n: usize) {
        self.s().tag_quota = n;
    }

    /// Most messages waiting in one inbox.
    pub fn set_inbox_quota(&self, n: usize) {
        self.s().inbox_quota = n;
    }

    /// Most messages in one fetch answer.
    pub fn set_page(&self, n: usize) {
        self.s().page = n;
    }

    /// Most directory slots per endpoint.
    pub fn set_slot_quota(&self, n: usize) {
        self.s().slot_quota = n;
    }

    /// Every block issued: `(lease id, relay id, handle, class, done)`.
    pub fn leases(&self) -> Vec<IssuedLease> {
        self.s()
            .leases
            .iter()
            .map(|(id, l)| (*id, l.relay, l.handle, l.class, l.done))
            .collect()
    }

    /// Every handle given an admission token, with the endpoint it was
    /// admitted for: `(handle, endpoint)`.
    pub fn handle_owners(&self) -> Vec<([u8; 32], [u8; 16])> {
        self.s()
            .handles
            .iter()
            .map(|(h, x)| (*h, x.endpoint))
            .collect()
    }

    /// Every handle given an admission token: `(handle, relay id)`.
    pub fn admitted(&self) -> Vec<([u8; 32], [u8; 32])> {
        self.s()
            .handles
            .iter()
            .map(|(h, x)| (*h, x.relay))
            .collect()
    }

    /// Hostile: answer every inbox fetch from the oldest message, ignoring
    /// `after`, and keep acknowledged messages, so a client that pages
    /// until an empty page never stops.
    pub fn set_fetch_repeats(&self, on: bool) {
        self.s().fetch_repeats = on;
    }

    // --- Hostile Plus ----------------------------------------------------

    /// Plus itself inserts a message, without a token, under the inbox's
    /// first tag (or a zero tag when it has none).
    pub fn plus_deposits(&self, inbox_id: [u8; 32], envelope: Vec<u8>) -> Option<[u8; 16]> {
        let tag = {
            let s = self.s();
            let inbox = s.inboxes.get(&inbox_id)?;
            inbox.tokens.first().map(|(t, _)| *t).unwrap_or([0; 16])
        };
        self.plus_deposits_as(inbox_id, tag, envelope)
    }

    /// Plus itself inserts a message under a tag of its choosing.
    pub fn plus_deposits_as(
        &self,
        inbox_id: [u8; 32],
        tag: [u8; 16],
        envelope: Vec<u8>,
    ) -> Option<[u8; 16]> {
        let mut s = self.s();
        let inbox = s.inboxes.get_mut(&inbox_id)?;
        Some(insert_message(inbox, tag, envelope))
    }

    /// Serve slot `a`'s version and ciphertext under `b` and the other way.
    pub fn swap_slots(&self, a: [u8; 32], b: [u8; 32]) {
        let mut s = self.s();
        let (Some(mut x), Some(mut y)) = (s.slots.remove(&a), s.slots.remove(&b)) else {
            return;
        };
        std::mem::swap(&mut x.version, &mut y.version);
        std::mem::swap(&mut x.ciphertext, &mut y.ciphertext);
        s.slots.insert(a, x);
        s.slots.insert(b, y);
    }

    /// Store any version and ciphertext in a slot, bypassing every check.
    pub fn overwrite_slot(&self, slot: [u8; 32], version: u64, ciphertext: Vec<u8>) {
        let mut s = self.s();
        let entry = s.slots.entry(slot).or_insert(Slot {
            owner: [0; 16],
            version: 0,
            ciphertext: Vec::new(),
            history: Vec::new(),
            reclaim: None,
            reclaimed: false,
        });
        entry.version = version;
        entry.ciphertext = ciphertext;
    }

    /// Roll a slot back one version, as a restore that lost a write. A slot
    /// at its first version disappears (not as a deletion: it may be
    /// created again).
    pub fn restore_lose_slot_write(&self, slot: [u8; 32]) {
        let mut s = self.s();
        let Some(entry) = s.slots.get_mut(&slot) else {
            return;
        };
        match entry.history.pop() {
            Some((version, ciphertext)) => {
                entry.version = version;
                entry.ciphertext = ciphertext;
            }
            None => {
                s.slots.remove(&slot);
            }
        }
    }

    /// Inbox sequences restart, as after a restore: waiting messages are
    /// numbered again from 1 and new ones follow.
    pub fn restart_sequences(&self) {
        for inbox in self.s().inboxes.values_mut() {
            inbox.messages.sort_by_key(|m| m.seq);
            for (i, m) in inbox.messages.iter_mut().enumerate() {
                m.seq = i as u64 + 1;
            }
            inbox.next_seq = inbox.messages.len() as u64 + 1;
        }
    }

    /// Stop serving and join the server thread.
    pub fn stop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for PlusStandIn {
    fn drop(&mut self) {
        self.stop();
    }
}
