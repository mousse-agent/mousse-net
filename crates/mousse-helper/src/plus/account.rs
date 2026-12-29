//! Account trust on a computer (`docs/account-trust-design.md` §5, §15):
//! the client apps on this computer's Mousse Plus account reach it with no
//! pairing, once the owner allows each one here.
//!
//! One background task, when Plus is set up (on by default; opt out with
//! `MOUSSE_NET_ACCOUNT_ACCESS=0`): it learns the account, posts this computer's member statement, pins
//! the account key on first use, asks for the device list (held by Plus
//! until it changes), checks it with `mousse_net_core::account::verify_list`
//! and hands it to the host's grant table. Everything Plus serves is
//! checked there; nothing else here adds trust.
//!
//! - **One copy of the state.** `account.json` is read once; the copy in
//!   memory is the only one anything reads, and every change is one
//!   read-modify-write under its lock ([`Account::update`]).
//! - **Revocations first.** A phone that left, a new pin or a sign-out
//!   takes effect in memory at once; new grants wait until the state that
//!   backs them is saved, and while a revocation is not saved, account
//!   access stays closed.
//! - **Time.** Grants end at the list's `not after` on the wall clock and at
//!   a deadline on the monotonic clock that never moves later for the same
//!   list, enforced by the host at its gate.
//! - **Online first after every start.** The installed list lives in memory
//!   only: after a restart nothing is granted until a fresh list from Plus
//!   verifies (§5.3). Only the replay checkpoint, the pin and the slot
//!   bookkeeping are kept on disk.
//! - **Lost state fails closed.** Only a first link starts with no state.
//!   Every field of `account.json` (format 2) is always written, required
//!   at every depth with unknown fields refused, and has one meaning for
//!   its `Pin` state (first use, pinned, lost); an older format is damage
//!   by its version. A file that is
//!   missing once linked, unreadable, malformed, missing a field, or whose
//!   values disagree (say no pin once a statement was posted) is damaged:
//!   it is kept aside first (if that fails, nothing is replaced and access
//!   stays closed), then the state of the Plus link held when the damage
//!   was found is marked lost. That link gets no account access; a new link
//!   starts over, even when the old one is already gone at Plus. Nothing
//!   is pinned as a first use on an established link.
//!
//! The agreement key is kept like the Plus key (`IdentityStore::account_key`).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use mousse_net_core::account::fresh::{verify_fresh, CHALLENGE_LEN};
use mousse_net_core::account::{
    caller_key, pair_secret, verify_approval, verify_list, AccountId, AccountKind, AgreementKey,
    Approval, ChainError, EndpointId, KeyPin, Last, ListError, Me, MemberStatement, Order,
    SignedApproval, SignedMember, VerifiedList,
};
use mousse_net_core::cbor::Value;
use mousse_net_core::identity::IdentityPublicKey;
use mousse_net_core::pairmail::{self, PairSecret};
use mousse_net_core::time::UnixTime;
use mousse_net_core::Millis;
use mousse_net_io::host::AllowError;
use mousse_net_io::keystore::{IdentityStore, KeyStorage};
use mousse_net_io::rng::random_bytes;
use mousse_net_io::store::{hex, unhex, write_atomic};
use mousse_plus_client::Backoff;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as Json};
use sha2::{Digest, Sha256};

use super::proto::Answer;
use super::{Failure, Plus};
use crate::applog;
use crate::engine::Engine;
use mousse_plus_client::http::Gate;
use mousse_plus_client::Replay;

/// The account state file, in the endpoint's folder.
pub const ACCOUNT_FILE: &str = "account.json";

/// 2: every field required at every depth, unknown fields refused.
const FILE_VERSION: u32 = 2;
/// How long Plus may hold a device list request (§4.4).
const WAIT_SECS: u64 = 50;

/// The saved state. Every field is always written, and every value has
/// one meaning on an established link: a file with a field missing, a
/// field the build does not know, or values that disagree is damaged, never
/// read as a fresh start (see [`validate`]).
#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct StateFile {
    version: u32,
    /// The endpoint this state belongs to; a new link starts over. Set on
    /// every state but a lost one.
    #[serde(deserialize_with = "present")]
    endpoint: Option<String>,
    #[serde(deserialize_with = "present")]
    account: Option<String>,
    /// What is known of the account key (§4.3).
    pin: Pin,
    /// The member statement posted for this endpoint and its request id
    /// (both or neither; only once pinned), and whether Plus took it.
    #[serde(deserialize_with = "present")]
    statement: Option<String>,
    #[serde(deserialize_with = "present")]
    request: Option<String>,
    posted: bool,
    /// The replay checkpoint: the newest authenticated list's order,
    /// members digest and own not after; `null` before the first list.
    /// Kept across drops, expiry, restarts and a new link to the same
    /// account (§5.1).
    #[serde(deserialize_with = "present")]
    checkpoint: Option<Checkpoint>,
    /// The pinned key is gone from Plus's chain; only a new link clears it.
    key_changed: bool,
    /// The directory slots this computer wrote for its client apps, by
    /// slot id (empty before the pin).
    slots: Vec<SlotRecord>,
}

/// What a link's state knows of the account key.
#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
enum Pin {
    /// A new link: nothing pinned or posted yet; the key Plus serves next
    /// is pinned on first use. The only state that pins without a signed
    /// rotation.
    #[default]
    FirstUse,
    /// The pinned account key (`KeyPin` CBOR, hex).
    Pinned { key: String },
    /// The state of the link to `endpoint` (hex; `null` if there was no
    /// link) was lost: that link gets no account access, and a new link
    /// starts over.
    Lost {
        #[serde(deserialize_with = "present")]
        endpoint: Option<String>,
    },
}

/// An `Option` field that must be there: `null` is a value, a missing
/// field is an error (serde would otherwise read it as `None`).
fn present<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(d)
}

/// One directory slot written for an account client app (§7.2).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct SlotRecord {
    /// The slot id (hex): the bookkeeping key, so a new incarnation's slot
    /// never hides the old one's.
    slot: String,
    /// The client app it is for (identity, hex).
    identity: String,
    /// The version Plus holds.
    version: u64,
    /// SHA-256 of the manifest it carries (hex).
    manifest: String,
    /// Its client left: to delete, kept until Plus has answered.
    deleting: bool,
    /// A write of `version` was sent (or is about to be) and Plus has not
    /// answered it yet: recorded first, so a lost answer never leaves a
    /// slot nobody knows about.
    pending: bool,
}

/// Slot work's standing: the link generation and the confirmation
/// revision it started under. Work holds only while neither has moved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Ticket {
    gen: u64,
    rev: u64,
}

/// One confirmed client app's pair material (§7.1), derived from the
/// verified list in memory (never saved).
#[derive(Clone)]
struct ClientPair {
    identity: IdentityPublicKey,
    secret: PairSecret,
    // Opposite direction, for a computer calling its peer (§17).
    outbound: Option<PairSecret>,
    caller: [u8; 32],
}

/// What `account.status` says while the state of this link is lost.
const LOST: &str = "account state lost: link Plus again";

/// The saved state, from what reading `account.json` gave (`None`: no
/// such file). Only a first link starts empty: a missing file once the
/// account key exists, or one that cannot be read, parsed or
/// [validated](validate), is an error, never an empty state (which would
/// drop the checkpoint and pin the next root Plus serves as if on first
/// use).
fn read_state(
    read: Option<std::io::Result<Vec<u8>>>,
    linked_before: bool,
) -> Result<StateFile, String> {
    let bytes = match read {
        None if linked_before => return Err("missing, but the account key is there".into()),
        None => {
            return Ok(StateFile {
                version: FILE_VERSION,
                ..StateFile::default()
            })
        }
        Some(Err(e)) => return Err(format!("unreadable: {e}")),
        Some(Ok(b)) => b,
    };
    let raw: Json = serde_json::from_slice(&bytes).map_err(|e| format!("malformed: {e}"))?;
    // The version first: an older format is refused as such, before its
    // fields are read.
    match raw.get("version").and_then(Json::as_u64) {
        Some(v) if v == u64::from(FILE_VERSION) => {}
        Some(v) => return Err(format!("version {v}")),
        None => return Err("no version".into()),
    }
    // Every field required (`present`), unknown ones refused, at every
    // depth; and, mechanically, the file must be exactly what this state
    // writes back, so nothing it holds is dropped or defaulted.
    let file: StateFile =
        serde_json::from_value(raw.clone()).map_err(|e| format!("malformed: {e}"))?;
    if serde_json::to_value(&file).ok().as_ref() != Some(&raw) {
        return Err("holds fields this format does not".into());
    }
    validate(&file)?;
    Ok(file)
}

/// Whether the values of a saved state agree: each field has one meaning
/// for the state's [`Pin`], and nothing reads as a first use once
/// enrolment has gone past it.
fn validate(f: &StateFile) -> Result<(), String> {
    if f.version != FILE_VERSION {
        return Err(format!("version {}", f.version));
    }
    let ids = || -> Result<(), String> {
        fixed::<16>(&f.endpoint).ok_or("endpoint is not an id")?;
        fixed::<16>(&f.account).ok_or("account is not an id")?;
        Ok(())
    };
    match &f.pin {
        Pin::Lost { endpoint } => {
            if endpoint.is_some() && fixed::<16>(endpoint).is_none() {
                return Err("lost endpoint is not an id".into());
            }
            let only = StateFile {
                version: FILE_VERSION,
                pin: f.pin.clone(),
                ..StateFile::default()
            };
            if *f != only {
                return Err("a lost state carries other fields".into());
            }
        }
        Pin::FirstUse => {
            ids()?;
            if f.statement.is_some()
                || f.request.is_some()
                || f.posted
                || f.key_changed
                || !f.slots.is_empty()
            {
                return Err("enrolment went past first use, but no key is pinned".into());
            }
        }
        Pin::Pinned { key } => {
            ids()?;
            pin_key(key)?;
            match (&f.statement, &f.request) {
                (None, None) if !f.posted => {}
                (Some(statement), Some(_)) => {
                    fixed::<16>(&f.request).ok_or("request is not an id")?;
                    bytes(&Some(statement.clone()))
                        .and_then(|b| SignedMember::decode(&b).ok())
                        .ok_or("statement does not decode")?;
                }
                _ => return Err("statement, request and posted disagree".into()),
            }
            for (i, r) in f.slots.iter().enumerate() {
                fixed::<32>(&Some(r.slot.clone())).ok_or("slot id is not an id")?;
                fixed::<32>(&Some(r.manifest.clone())).ok_or("slot manifest is not a digest")?;
                unhex(&r.identity)
                    .ok()
                    .and_then(|b| IdentityPublicKey::from_sec1(&b).ok())
                    .ok_or("slot identity is not a public key")?;
                if r.version == 0 {
                    return Err("slot version 0".into());
                }
                if f.slots[..i].iter().any(|o| o.slot == r.slot) {
                    return Err("the same slot twice".into());
                }
            }
        }
    }
    Ok(())
}

/// A pinned key, decoded.
fn pin_key(key: &str) -> Result<KeyPin, String> {
    unhex(key)
        .map_err(|_| "pin is not hex".to_owned())
        .and_then(|b| KeyPin::decode(&b).map_err(|e| format!("pin: {e}")))
}

/// Why the saved state cannot be used, and the Plus link (endpoint id) it
/// belonged to, read locally when the damage was found.
#[derive(Clone, Debug)]
struct Damage {
    why: String,
    link: Option<[u8; 16]>,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Checkpoint {
    epoch: u64,
    sequence: u64,
    digest: [u8; 32],
    not_after: u64,
}

impl Checkpoint {
    fn of(l: &Last) -> Self {
        Self {
            epoch: l.order.epoch,
            sequence: l.order.sequence,
            digest: l.members_digest,
            not_after: l.not_after.0,
        }
    }

    fn last(&self) -> Last {
        Last {
            order: Order {
                epoch: self.epoch,
                sequence: self.sequence,
            },
            members_digest: self.digest,
            not_after: UnixTime(self.not_after),
        }
    }
}

/// The monotonic deadline (ms) for a list that ends at `not_after` and was
/// issued at `issued_at`, accepted when the wall clock read `now` and the
/// monotonic clock `mono`. The time left is counted from the later of `now`
/// and `issued_at`, so a clock set back cannot add to it; for the same
/// signed expiry the deadline only ever moves earlier.
fn next_deadline(
    existing: Option<(u64, u64)>,
    not_after: u64,
    issued_at: u64,
    now: u64,
    mono: u64,
) -> (u64, u64) {
    let left = not_after.saturating_sub(now.max(issued_at));
    let candidate = mono.saturating_add(left.saturating_mul(1000));
    match existing {
        Some((na, d)) if not_after <= na => (not_after, d.min(candidate)),
        _ => (not_after, candidate),
    }
}

/// When an accepted list reaches half its lifetime, on the monotonic clock
/// (ms): from the wall and monotonic times sampled together when it was
/// checked, counting from the later of that wall time and its issue.
fn half_life_at(not_after: u64, issued_at: u64, now: u64, mono: u64) -> u64 {
    let half = issued_at + not_after.saturating_sub(issued_at) / 2;
    let left = half.saturating_sub(now.max(issued_at));
    mono.saturating_add(left.saturating_mul(1000))
}

/// The half-life to keep for a list that ends at `not_after`: for the same
/// signed expiry the earliest one seen, so a repeat checked after the wall
/// clock was set back never pushes the poll cutoff later.
fn next_half_life(
    existing: Option<(u64, u64)>,
    not_after: u64,
    issued_at: u64,
    now: u64,
    mono: u64,
) -> (u64, u64) {
    let candidate = half_life_at(not_after, issued_at, now, mono);
    match existing {
        Some((na, h)) if not_after <= na => (not_after, h.min(candidate)),
        _ => (not_after, candidate),
    }
}

/// What to ask Plus for (§4.8): the known order and a wait while a list
/// the host accepted is under half its lifetime on the monotonic clock,
/// and never longer than the time to that half-life; otherwise no order,
/// so Plus answers at once with what it has (a list refreshed at the same
/// order included).
fn devices_request(
    half_life: Option<u64>,
    known: Option<(u64, u64)>,
    mono: u64,
) -> (Option<(u64, u64)>, u64) {
    match half_life {
        // At least a whole second left; otherwise ask without the order.
        Some(half) if half.saturating_sub(mono) >= 1000 => {
            let secs = (half - mono) / 1000;
            (known, secs.min(WAIT_SECS))
        }
        _ => (None, 0),
    }
}

/// The wait before asking for the list again: none after a change, a short
/// pause when Plus answered the same order at once (no long-poll).
fn pause_after(changed: bool, elapsed: Duration, poll: Duration) -> Duration {
    if changed || elapsed >= Duration::from_secs(2) {
        Duration::ZERO
    } else {
        poll
    }
}

/// What `account.status` shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum State {
    /// Account access is off on this computer, or Plus is not set up.
    Off,
    /// Not signed in to Plus.
    SignedOut,
    /// This Plus does not serve account trust.
    Unsupported,
    /// Working: the list is current.
    Active,
    /// Plus started a new account key chain: sign in again.
    KeyChanged,
    /// The last round failed; the installed list counts until its expiry.
    Error(String),
}

impl State {
    fn word(&self) -> &'static str {
        match self {
            State::Off => "off",
            State::SignedOut => "signed_out",
            State::Unsupported => "unsupported",
            State::Active => "active",
            State::KeyChanged => "key_changed",
            State::Error(_) => "error",
        }
    }
}

/// The account task's state, for the app channel.
pub struct Account {
    dir: PathBuf,
    storage: KeyStorage,
    endpoint_id: String,
    status: Mutex<Status>,
    /// The state, in memory: the only copy read; changed only through
    /// [`Account::update`].
    state: Mutex<StateFile>,
    /// The installed list's timing, for one account binding.
    timing: Mutex<Timing>,
    /// A revocation in effect in memory whose save failed: no account grant
    /// is given until a save succeeds.
    unsaved_revocation: AtomicBool,
    /// Damage found in the saved state, until the damaged file is kept
    /// aside and the state of the link it belonged to is marked lost.
    damaged: Mutex<Option<Damage>>,
    /// The confirmed client apps' pair material, from the last verified
    /// list in this run (in memory only).
    pairs: Mutex<Vec<ClientPair>>,
    /// Computers a list named that the one before it did not, for the
    /// keeper ([`Account::take_newly_listed`]).
    newly_listed: Mutex<Vec<IdentityPublicKey>>,
    /// Wakes the provisioning worker: the confirmed clients changed.
    provision: tokio::sync::Notify,
    /// The link (endpoint id) whose client list a fresh verified list
    /// confirmed in this run: until then, provisioning does nothing, and
    /// above all deletes nothing (§7.2).
    confirmed: Mutex<Option<[u8; 16]>>,
    /// Raised on every new link and sign-out: slot work started under an
    /// older generation sends and commits nothing more.
    link_gen: std::sync::atomic::AtomicU64,
    /// Raised whenever the confirmation is cleared or its clients change:
    /// a batch started under an older revision sends and commits nothing
    /// more.
    confirm_rev: std::sync::atomic::AtomicU64,
    /// Account phones announced as waiting for Allow, by request id; `true`
    /// once the owner answered "Not now" (not raised again in this run).
    asked: Mutex<std::collections::BTreeMap<String, bool>>,
    /// One Allow for chosen computers (§16): the outbox, the label, and
    /// what Plus last said of the others.
    pub shared: Arc<super::shared_allow::Shared>,
    /// The list installed last, for checking approvals (§16): its binding
    /// (host epoch), the list, who checked it, and whether it changed since
    /// approvals were last fetched. Gone with the grants.
    view: Mutex<Option<(u64, VerifiedList, Me, bool)>>,
    /// Wakes the approvals fetcher: a list was installed.
    fetch: tokio::sync::Notify,
    /// The devices (endpoint ids) taken off the account here in this run
    /// ([`Account::remove_device`]): a list Plus signed before that, and
    /// answered after it, names them for nothing. A device that signs in
    /// again has a new id.
    taken_off: Mutex<std::collections::BTreeSet<EndpointId>>,
    /// The list verified online from Plus in this run, for Groups
    /// (`account.groups.list`): memory only, never restored after a
    /// restart; gone with the grants, a new link or a new key chain.
    online: Mutex<Option<OnlineList>>,
    /// The account key chain for `account.groups.list`, as Plus served it
    /// and checked against the pin, for one link generation.
    chain: Mutex<Option<(u64, Vec<Vec<u8>>)>>,
    /// The timer of the online list's `expiring` and `expired` events: the
    /// `not after` it is set to.
    list_timer: Mutex<Option<(u64, tokio::task::AbortHandle)>>,
    /// Groups slots (`groups.slots.*`), kept per link.
    pub groups: super::groups_slots::Slots,
    /// The fresh fetches in flight, one per challenge, shared with the
    /// requests for the same challenge ([`Account::coalesced`]).
    fresh: Mutex<std::collections::HashMap<[u8; CHALLENGE_LEN], FreshCell>>,
    /// Raised whenever the online list's members change or it goes, for
    /// Groups slot reading.
    list_changed: tokio::sync::watch::Sender<u64>,
}

/// One fresh fetch, awaited by every request for its challenge.
type FreshCell = Arc<tokio::sync::Mutex<Option<Result<FreshList, Failure>>>>;

/// A device list fetched from Plus and verified just now, for
/// `account.groups.list {fresh: true}`. Never kept as the online list.
#[derive(Clone)]
pub(crate) struct FreshList {
    account: AccountId,
    list: VerifiedList,
    bytes: Vec<u8>,
    chain: Vec<Vec<u8>>,
    verified_at: u64,
    /// Plus's `mousse-plus-fresh-v1` proof, and when it signed it.
    proof: Vec<u8>,
    proved_at: u64,
}

/// A device list this helper verified online from Plus in this run.
#[derive(Clone)]
pub(crate) struct OnlineList {
    /// The link (endpoint) and link generation it was verified under.
    pub link: [u8; 16],
    gen: u64,
    pub list: VerifiedList,
    pub me: Me,
    /// The signed list as Plus served it.
    pub bytes: Vec<u8>,
    /// When it verified (wall clock, seconds).
    pub verified_at: u64,
    /// It ran out on the monotonic clock.
    pub expired: bool,
}

/// How long before a list's `not after` `account.groups.list` says
/// `expiring`.
const EXPIRING_LEAD_SECS: u64 = 15 * 60;

/// The timing of the installed list, all of it scoped to one account
/// binding (the host's account epoch): a new binding starts with none, and
/// a write for another epoch changes nothing.
#[derive(Default)]
struct Timing {
    epoch: u64,
    /// The installed list's signed `not after` and its monotonic deadline
    /// (ms).
    deadline: Option<(u64, u64)>,
    /// The list the host accepted, in memory only: its envelope, and when
    /// it reaches half its lifetime on the monotonic clock (ms).
    installed: Option<(Vec<u8>, u64)>,
    /// The earliest half-life seen for the latest signed expiry:
    /// `(not after, monotonic ms)`.
    half_life: Option<(u64, u64)>,
}

#[derive(Clone, Debug)]
struct Status {
    state: State,
    account: Option<[u8; 16]>,
    order: Option<Order>,
    not_after: Option<u64>,
    members: Vec<Json>,
}

impl Account {
    /// The account state of the endpoint in `dir`, whose keys are kept as
    /// `storage` says; `link` is the Plus link (endpoint id) the helper
    /// holds now, which damaged state is taken to belong to.
    pub fn new(
        dir: &Path,
        storage: KeyStorage,
        endpoint_id: &str,
        link: Option<[u8; 16]>,
    ) -> Arc<Self> {
        let read = match std::fs::read(dir.join(ACCOUNT_FILE)) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            r => Some(r),
        };
        let (state, damaged) = match read_state(read, IdentityStore::account_key(dir).exists()) {
            Ok(state) => (state, None),
            // Must-fail control (tests only): damaged state reads as a
            // first link.
            Err(_) if cfg!(mousse_control = "account-damaged-as-new") => (
                StateFile {
                    version: FILE_VERSION,
                    ..StateFile::default()
                },
                None,
            ),
            Err(why) => {
                applog::line(format!("account trust: {ACCOUNT_FILE} {why}"));
                let fresh = StateFile {
                    version: FILE_VERSION,
                    ..StateFile::default()
                };
                (fresh, Some(Damage { why, link }))
            }
        };
        Arc::new(Self {
            dir: dir.to_path_buf(),
            storage,
            endpoint_id: endpoint_id.to_owned(),
            status: Mutex::new(Status {
                state: State::Off,
                account: None,
                order: None,
                not_after: None,
                members: Vec::new(),
            }),
            state: Mutex::new(state),
            timing: Mutex::new(Timing::default()),
            unsaved_revocation: AtomicBool::new(false),
            damaged: Mutex::new(damaged),
            pairs: Mutex::new(Vec::new()),
            newly_listed: Mutex::new(Vec::new()),
            provision: tokio::sync::Notify::new(),
            confirmed: Mutex::new(None),
            link_gen: std::sync::atomic::AtomicU64::new(0),
            confirm_rev: std::sync::atomic::AtomicU64::new(0),
            asked: Mutex::new(std::collections::BTreeMap::new()),
            shared: Arc::new(super::shared_allow::Shared::load(dir)),
            view: Mutex::new(None),
            fetch: tokio::sync::Notify::new(),
            taken_off: Mutex::new(std::collections::BTreeSet::new()),
            online: Mutex::new(None),
            chain: Mutex::new(None),
            list_timer: Mutex::new(None),
            groups: super::groups_slots::Slots::in_dir(dir),
            fresh: Mutex::new(std::collections::HashMap::new()),
            list_changed: tokio::sync::watch::channel(0).0,
        })
    }

    /// Take `identity`, another device of this computer's account, off that
    /// account (`POST /v1/account/unlink`). Plus answers first; then the
    /// device's account access here ends at once, not with the next list.
    /// `Ok(false)`: the account does not name that device, nothing to do.
    /// On an error nothing changed here. A stop after Plus answered leaves
    /// no access either: account grants are only ever given from a list
    /// Plus answers in the same run.
    pub async fn remove_device(
        &self,
        engine: &Engine,
        plus: &Plus,
        identity: &IdentityPublicKey,
    ) -> Result<bool, Failure> {
        if *identity == engine.signer.public_key() {
            return Err(Failure::local(
                "own_device",
                "this computer signs out, it is not removed",
            ));
        }
        let own = fixed::<16>(&self.snapshot().endpoint);
        let (Some(endpoint), true) = (own, plus.is_linked()) else {
            return Ok(false);
        };
        let bound = Bound::new(plus, self, endpoint, engine.host.account_epoch());
        let who = hex(identity.as_bytes());
        let target = {
            let s = self.status.lock().unwrap_or_else(|e| e.into_inner());
            if s.order.is_none() {
                return Err(Failure::local(
                    "no_list",
                    "the account's device list is not read yet",
                ));
            }
            s.members
                .iter()
                .find(|m| m["identity"] == who.as_str())
                .and_then(|m| m["endpoint"].as_str())
                .and_then(|e| fixed::<16>(&Some(e.to_owned())))
        };
        let Some(target) = target else {
            return Ok(false);
        };
        let still = || bound.holds();
        let answer = plus.account_unlink_for(endpoint, &still, &target).await;
        bound.settle(answer)?;
        self.taken_off
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(EndpointId(target));
        // Its grant and its card are ended in memory whether the save works
        // or not, and the next list ends them again.
        if let Err(e) = engine.host.revoke_account_device(identity) {
            applog::line(format!("account trust: grant table not saved: {e}"));
        }
        self.announce(engine);
        self.pairs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|p| p.identity != *identity);
        self.status
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .members
            .retain(|m| m["identity"] != who.as_str());
        engine.event(json!({ "ev": "account" }));
        Ok(true)
    }

    /// [`verify_list`], without the devices taken off the account here.
    fn check_list(
        &self,
        bytes: &[u8],
        pin: &KeyPin,
        me: &Me,
        last: Option<&Last>,
        now: UnixTime,
    ) -> Result<VerifiedList, ListError> {
        let mut list = verify_list(bytes, pin, me, last, now, skew())?;
        let gone = self.taken_off.lock().unwrap_or_else(|e| e.into_inner());
        list.members
            .retain(|m| !gone.contains(&m.member.statement().endpoint));
        Ok(list)
    }

    // ----- Groups (mousse-spaces docs/groups-account-devices.md §4 F3, §6) --

    /// A list verified online in this run: kept for Groups, and its timer
    /// set to its `not after`. The same `not after` again keeps the timer,
    /// so no event is raised twice for one expiry. No polling: one sleep to
    /// `expiring`, one to `expired`.
    fn set_online(&self, engine: &Engine, online: OnlineList, link: Option<u64>) {
        let not_after = online.list.not_after.0;
        let left = not_after.saturating_sub(engine.clock.now().0);
        let account = super::groups_slots::account_tag(&online.me.account);
        let digest = online.list.members_digest;
        let old = self
            .online
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .replace(online);
        if old.is_none_or(|o| o.list.members_digest != digest) {
            self.list_changed.send_modify(|n| *n += 1);
        }
        let mut timer = self.list_timer.lock().unwrap_or_else(|e| e.into_inner());
        if timer.as_ref().is_some_and(|(n, _)| *n == not_after) {
            return;
        }
        let events = engine.events();
        let handle = tokio::spawn(async move {
            let soon = left.saturating_sub(EXPIRING_LEAD_SECS);
            tokio::time::sleep(Duration::from_secs(soon)).await;
            let _ = events.send(json!({
                "ev": "account.groups.list",
                "state": "expiring",
                "not_after": not_after,
                "account": account,
                "link": link,
            }));
            // `ok` lasts while now <= not after: expired a second past it.
            tokio::time::sleep(Duration::from_secs(left - soon + 1)).await;
            let _ = events.send(json!({
                "ev": "account.groups.list",
                "state": "expired",
                "account": account,
                "link": link,
            }));
        })
        .abort_handle();
        if let Some((_, old)) = timer.replace((not_after, handle)) {
            old.abort();
        }
    }

    /// The online list, its chain, the last fresh fetch and the timer go.
    fn drop_online(&self) {
        self.fresh.lock().unwrap_or_else(|e| e.into_inner()).clear();
        if self
            .online
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            .is_some()
        {
            self.list_changed.send_modify(|n| *n += 1);
        }
        *self.chain.lock().unwrap_or_else(|e| e.into_inner()) = None;
        if let Some((_, t)) = self
            .list_timer
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            t.abort();
        }
    }

    /// Wakes when the online list's members change or it goes.
    pub(crate) fn list_changes(&self) -> tokio::sync::watch::Receiver<u64> {
        self.list_changed.subscribe()
    }

    /// The list verified online from Plus in this run, if any.
    pub(crate) fn online(&self) -> Option<OnlineList> {
        self.online
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// This computer's account and endpoint, once it is signed in.
    pub(crate) fn ids(&self) -> Option<(AccountId, EndpointId)> {
        let file = self.snapshot();
        Some((
            AccountId(fixed::<16>(&file.account)?),
            EndpointId(fixed::<16>(&file.endpoint)?),
        ))
    }

    /// `account.groups.list`: `ok` only for a list verified online from
    /// Plus in this run, while `now <= not after`; never a saved list, no
    /// grace. `none` before that (after every start), `expired` past it,
    /// `key_changed` once Plus started a new key chain. `link` is the Plus
    /// link generation the answer is for.
    pub async fn groups_list(&self, engine: &Engine, plus: &Plus) -> Result<Json, Failure> {
        let link = plus.link_generation();
        let tag = super::groups_slots::account_tag;
        let known = self.ids().map(|(a, _)| tag(&a));
        let key_changed =
            self.status.lock().unwrap_or_else(|e| e.into_inner()).state == State::KeyChanged;
        if key_changed {
            return Ok(json!({"state": "key_changed", "account": known, "link": link}));
        }
        let Some(o) = self.online() else {
            return Ok(json!({"state": "none", "account": known, "link": link}));
        };
        let account = tag(&o.me.account);
        if o.expired || engine.clock.now().0 > o.list.not_after.0 {
            return Ok(json!({"state": "expired", "account": account, "link": link}));
        }
        let chain = self.groups_chain(plus, &o).await?;
        Ok(ok_list(
            &o.list,
            &o.bytes,
            &chain,
            o.verified_at,
            account,
            link,
        ))
    }

    /// `account.groups.list {fresh: challenge}`: the list Plus serves now
    /// for a Groups server's one-time `challenge`, checked as the account
    /// task checks one (pin and chain, order, this computer named), with
    /// Plus's proof that it answered that challenge for this endpoint and
    /// that list ([`verify_fresh`]). A missing or mismatched proof is a
    /// failure (`unavailable`), never the list in memory. Concurrent
    /// requests for the same challenge share one fetch; nothing is retried.
    pub async fn groups_list_fresh(
        &self,
        engine: &Engine,
        plus: &Plus,
        challenge: [u8; CHALLENGE_LEN],
    ) -> Result<Json, Failure> {
        let link = plus.link_generation();
        let known = self.ids();
        let tag = known.map(|(a, _)| super::groups_slots::account_tag(&a));
        let (Some((account, endpoint)), true) = (known, plus.is_linked()) else {
            return Ok(json!({"state": "none", "account": tag, "link": link}));
        };
        let gen = self.link_gen.load(Ordering::SeqCst);
        let still = || plus.endpoint_id() == Some(endpoint.0) && plus.link_generation() == link;
        let fetched = self
            .coalesced(challenge, || async {
                let (bytes, proof) = plus
                    .account_devices_fresh_for(endpoint.0, &still, &challenge)
                    .await?;
                let chain = plus.account_keys().await?;
                let now = engine.clock.now();
                let me = Me {
                    account,
                    endpoint,
                    identity: engine.signer.public_key(),
                    agreement: self.agreement()?.public_key(),
                    kind: AccountKind::Computer,
                };
                let Pin::Pinned { key } = self.snapshot().pin else {
                    return Err(Failure::local("account_state", "no account key is pinned"));
                };
                let pin = pin_key(&key)
                    .map_err(|why| Failure::local("account_state", why))?
                    .advance(&chain)
                    .map_err(|e| match e {
                        ChainError::KeyChanged => Failure::local("key_changed", e.to_string()),
                        e => Failure::Bad(e.to_string()),
                    })?;
                let last = last_of(&self.snapshot());
                let list = self
                    .check_list(&bytes, &pin, &me, last.as_ref(), now)
                    .map_err(|e| match e {
                        ListError::Expired => Failure::local("expired", e.to_string()),
                        e => Failure::Bad(format!("device list refused: {e}")),
                    })?;
                let proof = proof.ok_or_else(|| Failure::Bad("Plus sent no fresh proof".into()))?;
                let proved_at =
                    verify_fresh(&proof, &bytes, &challenge, &pin, endpoint, now, skew())
                        .map_err(|e| Failure::Bad(e.to_string()))?;
                if !still() || self.link_gen.load(Ordering::SeqCst) != gen {
                    return Err(Failure::NotLinked);
                }
                Ok(FreshList {
                    account,
                    list,
                    bytes,
                    chain,
                    verified_at: now.0,
                    proof,
                    proved_at: proved_at.0,
                })
            })
            .await;
        fresh_answer(fetched, tag, link)
    }

    /// Run `fetch` for `challenge`, unless one for the same challenge is in
    /// flight: then its answer. Fetches for other challenges never wait for
    /// this one. A finished fetch leaves nothing behind, and
    /// [`Account::drop_online`] forgets every one in flight.
    async fn coalesced<F, Fut>(
        &self,
        challenge: [u8; CHALLENGE_LEN],
        fetch: F,
    ) -> Result<FreshList, Failure>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<FreshList, Failure>>,
    {
        let cell = self
            .fresh
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(challenge)
            .or_default()
            .clone();
        let mut slot = cell.lock().await;
        if let Some(answer) = slot.as_ref() {
            return answer.clone();
        }
        let answer = fetch().await;
        *slot = Some(answer.clone());
        let mut fresh = self.fresh.lock().unwrap_or_else(|e| e.into_inner());
        if fresh.get(&challenge).is_some_and(|c| Arc::ptr_eq(c, &cell)) {
            fresh.remove(&challenge);
        }
        answer
    }

    /// The account key chain as Plus serves it, checked to follow the
    /// pinned key; asked once per link generation.
    async fn groups_chain(&self, plus: &Plus, o: &OnlineList) -> Result<Vec<Vec<u8>>, Failure> {
        if let Some((gen, chain)) = self
            .chain
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            if *gen == o.gen {
                return Ok(chain.clone());
            }
        }
        let chain = plus.account_keys().await?;
        let Pin::Pinned { key } = self.snapshot().pin else {
            return Err(Failure::local("account_state", "no account key is pinned"));
        };
        let pin = pin_key(&key).map_err(|why| Failure::local("account_state", why))?;
        pin.advance(&chain)
            .map_err(|e| Failure::Bad(e.to_string()))?;
        if self.link_gen.load(Ordering::SeqCst) != o.gen {
            return Err(moved());
        }
        *self.chain.lock().unwrap_or_else(|e| e.into_inner()) = Some((o.gen, chain.clone()));
        Ok(chain)
    }

    // ----- Approval of account phones (docs/account-trust-design.md §15) --

    /// The approval request id of the account phone `identity` in its
    /// membership `endpoint`: a phone that left and joined again gets a
    /// new card, and an answer to the old one is `stale`.
    pub fn request_of(identity: &IdentityPublicKey, endpoint: &EndpointId) -> String {
        format!(
            "{ACCOUNT_REQUEST_PREFIX}{}-{}",
            hex(identity.as_bytes()),
            hex(&endpoint.0)
        )
    }

    /// The phone and membership a request id names.
    fn parse_request(request: &str) -> Option<(IdentityPublicKey, EndpointId)> {
        let rest = request.strip_prefix(ACCOUNT_REQUEST_PREFIX)?;
        let (identity, endpoint) = rest.rsplit_once('-')?;
        let identity = mousse_net_io::store::identity_from_hex(identity).ok()?;
        let endpoint: [u8; 16] = unhex(endpoint).ok()?.try_into().ok()?;
        Some((identity, EndpointId(endpoint)))
    }

    /// The `approval` event (without `ev`) for a pending account phone.
    /// `name` follows the grant name's rule; `platform` is the list's text
    /// cut to a device name's length.
    fn approval_of(p: &mousse_net_core::grants::PendingAccount) -> Json {
        let mut platform = p.platform.clone();
        let mut cut = platform.len().min(mousse_net_core::grants::MAX_NAME_LEN);
        while !platform.is_char_boundary(cut) {
            cut -= 1;
        }
        platform.truncate(cut);
        json!({
            "kind": "account",
            "request": Self::request_of(&p.identity, &p.endpoint),
            "identity": hex(p.identity.as_bytes()),
            "device": mousse_net_io::store::short_id(&p.identity),
            "name": mousse_net_core::grants::account_name(&p.platform),
            "platform": platform,
            "endpoint": hex(&p.endpoint.0),
            "since": p.since.secs(),
        })
    }

    /// Raise `approval` for every account phone newly waiting here, and
    /// `approval.ended` for every announced one that no longer is:
    /// `denied` when it is blocked here (by any op), else `left` (it left
    /// the list, the list ended, or it was paired).
    pub fn announce(&self, engine: &Engine) {
        let mut events = Vec::new();
        {
            // The cards' lock first, then the host's state: an answer
            // changes both under this lock, so what is read here is never
            // from before an answer whose card is already gone.
            let mut asked = self.asked.lock().unwrap_or_else(|e| e.into_inner());
            let pending = engine.host.account_pending();
            let denied: std::collections::BTreeSet<IdentityPublicKey> = engine
                .host
                .denials()
                .into_iter()
                .map(|d| d.identity)
                .collect();
            let live: std::collections::BTreeSet<String> = pending
                .iter()
                .map(|p| Self::request_of(&p.identity, &p.endpoint))
                .collect();
            let gone: Vec<String> = asked
                .keys()
                .filter(|r| !live.contains(*r))
                .cloned()
                .collect();
            for request in gone {
                asked.remove(&request);
                let blocked =
                    Self::parse_request(&request).is_some_and(|(id, _)| denied.contains(&id));
                events.push(json!({
                    "ev": "approval.ended",
                    "kind": "account",
                    "request": request,
                    "reason": if blocked { "denied" } else { "left" },
                }));
            }
            for p in &pending {
                let request = Self::request_of(&p.identity, &p.endpoint);
                if let std::collections::btree_map::Entry::Vacant(slot) = asked.entry(request) {
                    slot.insert(false);
                    let mut ev = Self::approval_of(p);
                    ev["ev"] = json!("approval");
                    events.push(ev);
                }
            }
        }
        for ev in events {
            engine.event(ev);
        }
    }

    /// `account.pending`: the account phones waiting for Allow here, "Not
    /// now" ones included, as their `approval` events would show them.
    pub fn pending(&self, engine: &Engine) -> Json {
        let list: Vec<Json> = engine
            .host
            .account_pending()
            .iter()
            .map(Self::approval_of)
            .collect();
        json!({ "pending": list })
    }

    /// The owner's answer to an account phone's approval (§15): `yes`
    /// allows it with `role` (required), `deny` blocks it with the denial,
    /// neither is "Not now" (it stays pending). The card goes with
    /// `approval.ended`. With `computers` (§16), an Allow also signs an
    /// approval naming them and queues it for Plus; the answer is how many
    /// computers it names (0 without). `Err((code, text))`: `bad_request`
    /// (Allow without a role, or a computer that is not another computer
    /// of the installed list), `unsupported` (this Plus does not share
    /// approvals), `no_request` (not a waiting account phone), `stale` (a
    /// card of an earlier membership), `store_failed` (done, but not
    /// saved). Nothing is done on any error but `store_failed`.
    pub fn answer(
        &self,
        engine: &Engine,
        request: &str,
        yes: bool,
        deny: bool,
        role: Option<mousse_net_core::grants::Role>,
        computers: &[[u8; 16]],
    ) -> Result<usize, (&'static str, String)> {
        let no_request = || {
            (
                "no_request",
                "no such approval request is waiting".to_owned(),
            )
        };
        let (identity, endpoint) = Self::parse_request(request).ok_or_else(no_request)?;
        if yes && role.is_none() {
            return Err((
                "bad_request",
                "Allow for an account phone needs a role".into(),
            ));
        }
        if !yes && !computers.is_empty() {
            return Err(("bad_request", "computers go with yes only".into()));
        }
        // Checked before anything changes: an answer that cannot share
        // changes nothing.
        let sharing = if computers.is_empty() {
            None
        } else {
            if self.shared.supported() == Some(false) {
                return Err((
                    "unsupported",
                    "this Plus does not share approvals between computers".into(),
                ));
            }
            Some(self.share_targets(computers)?)
        };
        let waiting = engine
            .host
            .account_pending()
            .into_iter()
            .find(|p| p.identity == identity)
            .ok_or_else(no_request)?;
        if waiting.endpoint != endpoint {
            return Err((
                "stale",
                "that card is for an earlier sign-in of the phone".into(),
            ));
        }
        if !yes && !deny {
            // Not now: it stays waiting, its card goes.
            self.asked
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(request.to_owned(), true);
            engine.event(json!({
                "ev": "approval.ended",
                "kind": "account",
                "request": request,
                "reason": "not_now",
            }));
            return Ok(0);
        }
        // §16: the approval is signed and kept before the Allow here, so a
        // crash between the two never loses it. The poster sends it only
        // once this Allow is on record (an entry a crash left before it is
        // dropped), and a refused Allow takes it back. If it cannot be
        // kept, the Allow still happens and shares nothing (`shared: 0`
        // and `account.shared` failed `local`).
        // Must-fail control (tests only): kept after the Allow instead.
        let late = cfg!(mousse_control = "account-shared-outbox-after-allow");
        let share = sharing.filter(|_| yes).zip(role.clone());
        // The intent of a shared Allow: kept with its approval and saved in
        // this computer's choice together with the grant, so the poster
        // sends the approval only for this very Allow.
        let intent = share.as_ref().map(|_| random_bytes::<16>());
        let who = (identity, endpoint, intent.unwrap_or_default());
        let mut kept: Option<Result<(String, usize), String>> = None;
        if !late {
            kept = share
                .clone()
                .map(|(s, role)| self.keep_approval(engine, request, who, role, s));
        }
        let abandon = |kept: &Option<Result<(String, usize), String>>| {
            if let Some(Ok((id, _))) = kept {
                self.shared.abandon(id);
            }
        };
        // The card is taken, and the grant table changed, under the cards'
        // lock: the change wakes `announce`, which must neither end it as
        // `left` first nor raise it again meanwhile.
        let mut asked = self.asked.lock().unwrap_or_else(|e| e.into_inner());
        let held = asked.remove(request);
        let put_back = |asked: &mut std::collections::BTreeMap<String, bool>| {
            if let Some(dismissed) = held {
                asked.entry(request.to_owned()).or_insert(dismissed);
            }
        };
        let (reason, failed) = match role.clone().filter(|_| yes) {
            Some(role) => match engine
                .host
                .allow_account_intent(&identity, &endpoint, role, intent)
            {
                Ok(()) => ("allowed", None),
                Err(AllowError::Stale) => {
                    put_back(&mut asked);
                    drop(asked);
                    abandon(&kept);
                    return Err(("stale", AllowError::Stale.to_string()));
                }
                Err(e @ AllowError::NotWaiting(_)) => {
                    put_back(&mut asked);
                    drop(asked);
                    abandon(&kept);
                    return Err(("no_request", e.to_string()));
                }
                Err(e @ AllowError::NotSaved(_)) => ("allowed", Some(e.to_string())),
            },
            None => match engine.host.deny(identity) {
                Ok(()) => ("denied", None),
                Err(e) => ("denied", Some(e.to_string())),
            },
        };
        drop(asked);
        super::shared_allow::crash_for_tests("MOUSSE_HELPER_TEST_ACCOUNT_SHARED_CRASH_AFTER_ALLOW");
        if late {
            kept = share.map(|(s, role)| self.keep_approval(engine, request, who, role, s));
        }
        let mut ended = json!({
            "ev": "approval.ended",
            "kind": "account",
            "request": request,
            "reason": reason,
        });
        let mut shared = 0;
        if let Some(role) = role.filter(|_| reason == "allowed") {
            ended["role"] = json!(role.as_str());
        }
        match &kept {
            Some(Ok((id, n))) => {
                shared = *n;
                self.shared.commit(id);
            }
            Some(Err(e)) => {
                applog::line(format!("account sharing: approval not kept: {e}"));
                engine.event(json!({
                    "ev": "account.shared",
                    "request": request,
                    "state": "failed",
                    "error": "local",
                }));
            }
            None => {}
        }
        engine.event(ended);
        engine.event(json!({ "ev": "account" }));
        match failed {
            None => Ok(shared),
            Some(e) => Err(("store_failed", e)),
        }
    }

    /// Sign the approval sharing this Allow (§16) and keep it in the
    /// outbox, not posted until [`super::shared_allow::Shared::commit`]:
    /// its id and how many computers it names.
    fn keep_approval(
        &self,
        engine: &Engine,
        request: &str,
        (identity, endpoint, intent): (IdentityPublicKey, EndpointId, [u8; 16]),
        role: mousse_net_core::grants::Role,
        (account, link, targets): (AccountId, [u8; 16], Vec<EndpointId>),
    ) -> Result<(String, usize), String> {
        let approval = Approval {
            account,
            approver: EndpointId(link),
            client: endpoint,
            client_identity: identity,
            role,
            targets,
            issued_at: engine.clock.now(),
        };
        let n = approval.targets.len();
        let signed = SignedApproval::sign(approval, &*engine.signer).map_err(|e| e.to_string())?;
        let id = self
            .shared
            .prepare(request, link, signed.envelope(), intent)?;
        Ok((id, n))
    }

    /// The list installed now, with its binding (host epoch) and who
    /// checked it, if any.
    pub(crate) fn current_view(&self) -> Option<(u64, VerifiedList, Me)> {
        self.view
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|(epoch, list, me, _)| (*epoch, list.clone(), me.clone()))
    }

    /// The account, link and targets for sharing with `computers`: each
    /// must be another computer of the installed list.
    #[allow(clippy::type_complexity)]
    fn share_targets(
        &self,
        computers: &[[u8; 16]],
    ) -> Result<(AccountId, [u8; 16], Vec<EndpointId>), (&'static str, String)> {
        let file = self.snapshot();
        let (Some(account), Some(link)) = (fixed::<16>(&file.account), fixed::<16>(&file.endpoint))
        else {
            return Err(("bad_request", "no device list is installed here".into()));
        };
        let listed: std::collections::BTreeSet<String> = {
            let s = self.status.lock().unwrap_or_else(|e| e.into_inner());
            s.members
                .iter()
                .filter(|m| m["kind"] == "computer")
                .filter_map(|m| m["endpoint"].as_str().map(str::to_owned))
                .collect()
        };
        let mut targets: Vec<[u8; 16]> = computers.to_vec();
        targets.sort_unstable();
        targets.dedup();
        if let Some(unknown) = targets
            .iter()
            .find(|t| **t == link || !listed.contains(&hex(*t)))
        {
            return Err((
                "bad_request",
                format!("{} is not another computer of this account", hex(unknown)),
            ));
        }
        if targets.len() > mousse_net_core::account::APPROVAL_TARGETS_MAX {
            return Err(("bad_request", "too many computers".into()));
        }
        Ok((
            AccountId(account),
            link,
            targets.into_iter().map(EndpointId).collect(),
        ))
    }

    /// A new link, or a sign-out: slot work under the old one stops, and
    /// nothing is confirmed for the new one yet.
    /// The Plus link is about to change: the account binding ends now.
    /// Work bound to the old link stops, and in one step under the host's
    /// install lock its epoch is raised and every account grant goes (one a
    /// racing install just made included).
    pub fn end_binding(&self, host: &mousse_net_io::host::Host) {
        self.new_link_generation();
        if cfg!(mousse_control = "account-keep-on-signout")
            || cfg!(mousse_control = "account-binding-outlives-link")
        {
            // Must-fail controls (tests only): account grants outlive the
            // account, or the link they were checked under.
            return;
        }
        if let Err(e) = host.end_account_binding() {
            applog::line(format!(
                "account trust: dropping account grants not saved: {e}"
            ));
        }
        // All timing starts afresh with the new epoch.
        self.reset_timing(host.account_epoch());
    }

    fn timing(&self) -> std::sync::MutexGuard<'_, Timing> {
        self.timing.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A new binding of `epoch`: no timing carries over.
    fn reset_timing(&self, epoch: u64) {
        *self.timing() = Timing {
            epoch,
            ..Timing::default()
        };
    }

    /// The deadline for a list checked under binding `epoch` (wall and
    /// monotonic times sampled together): never later than one already
    /// noted for the same expiry in this binding. `None` for another
    /// binding.
    fn note_deadline(
        &self,
        epoch: u64,
        not_after: u64,
        issued_at: u64,
        (now, mono): (u64, u64),
    ) -> Option<u64> {
        let mut t = self.timing();
        if t.epoch != epoch {
            return None;
        }
        let next = next_deadline(t.deadline, not_after, issued_at, now, mono);
        t.deadline = Some(next);
        Some(next.1)
    }

    /// A list the host installed under binding `epoch`: kept with its
    /// half-life (the earliest for the same expiry in this binding), which
    /// is returned. `None`, and nothing changed, for another binding.
    fn note_installed(
        &self,
        epoch: u64,
        bytes: &[u8],
        not_after: u64,
        issued_at: u64,
        (now, mono): (u64, u64),
    ) -> Option<u64> {
        let mut t = self.timing();
        if t.epoch != epoch {
            return None;
        }
        let next = next_half_life(t.half_life, not_after, issued_at, now, mono);
        t.half_life = Some(next);
        t.installed = Some((bytes.to_vec(), next.1));
        Some(next.1)
    }

    fn new_link_generation(&self) -> u64 {
        self.unconfirm();
        self.drop_online();
        self.groups.forget();
        self.link_gen.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// A fresh verified list confirmed `link`'s client apps as `pairs`. A
    /// first confirmation or a changed set raises the revision.
    fn confirm(&self, link: [u8; 16], pairs: Vec<ClientPair>) {
        let mut confirmed = self.confirmed.lock().unwrap_or_else(|e| e.into_inner());
        let mut current = self.pairs.lock().unwrap_or_else(|e| e.into_inner());
        let same = |a: &[ClientPair], b: &[ClientPair]| {
            a.len() == b.len()
                && a.iter()
                    .zip(b)
                    .all(|(x, y)| x.identity == y.identity && x.caller == y.caller)
        };
        if *confirmed != Some(link) || !same(&current, &pairs) {
            self.confirm_rev.fetch_add(1, Ordering::SeqCst);
        }
        *current = pairs;
        *confirmed = Some(link);
    }

    /// Nothing is confirmed any more (a new key chain, a list that cannot
    /// count, a new link): slot work in flight stops; the slots stay.
    fn unconfirm(&self) {
        let mut confirmed = self.confirmed.lock().unwrap_or_else(|e| e.into_inner());
        *confirmed = None;
        self.confirm_rev.fetch_add(1, Ordering::SeqCst);
    }

    /// The standing for slot work on `link`: only while a fresh verified
    /// list has confirmed its clients in this run (§7.2).
    fn ticket(&self, link: [u8; 16]) -> Option<Ticket> {
        let confirmed = self.confirmed.lock().unwrap_or_else(|e| e.into_inner());
        if *confirmed != Some(link) && !cfg!(mousse_control = "account-slots-unconfirmed") {
            return None;
        }
        Some(Ticket {
            gen: self.link_gen.load(Ordering::SeqCst),
            rev: self.confirm_rev.load(Ordering::SeqCst),
        })
    }

    /// Whether slot work under `t` may still send or commit.
    fn holds(&self, t: Ticket) -> bool {
        cfg!(mousse_control = "account-slot-unfenced")
            || (self.link_gen.load(Ordering::SeqCst) == t.gen
                && self.confirm_rev.load(Ordering::SeqCst) == t.rev)
    }

    /// The caller key fingerprint the relay allow-set lists for a confirmed
    /// account client app (§7.1).
    pub fn caller_fingerprint(&self, identity: &IdentityPublicKey) -> Option<[u8; 32]> {
        if cfg!(mousse_control = "account-no-relay-entry") {
            // Must-fail control (tests only): account phones get no relay
            // entry, so away from home they can never call in.
            return None;
        }
        self.pairs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .find(|p| p.identity == *identity)
            .map(|p| p.caller)
    }

    /// A hosted registration can finish after the first verified list.
    /// Publish its manifest without waiting for another list to arrive.
    pub fn manifest_changed(&self) {
        self.provision.notify_one();
    }

    /// In-memory caller material. A live matching automatic grant is
    /// required separately on each use.
    pub fn outgoing(&self, identity: &IdentityPublicKey) -> Option<PairSecret> {
        self.pairs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .find(|p| p.identity == *identity)?
            .outbound
            .clone()
    }

    /// [`Account::outgoing`] for a computer the list in force names,
    /// whatever this computer lets it do here.
    pub fn listed_outgoing(&self, identity: &IdentityPublicKey) -> Option<PairSecret> {
        let key = hex(identity.as_bytes());
        let listed = {
            let status = self.status.lock().unwrap_or_else(|e| e.into_inner());
            status.members.iter().any(|m| m["identity"] == key)
        };
        listed.then(|| self.outgoing(identity)).flatten()
    }

    /// The computers a list named since the last call that the one before
    /// it, if any was in force, did not.
    pub fn take_newly_listed(&self) -> Vec<IdentityPublicKey> {
        std::mem::take(&mut *self.newly_listed.lock().unwrap_or_else(|e| e.into_inner()))
    }

    /// The pair material of `clients`, as the verified list named them.
    fn pairs_for(&self, me: &Me, clients: &[MemberStatement]) -> Result<Vec<ClientPair>, Failure> {
        let agreement = self.agreement()?;
        let computer = MemberStatement {
            account: me.account,
            endpoint: me.endpoint,
            // Not part of the derivation.
            plus_key: me.identity,
            identity: me.identity,
            agreement: me.agreement,
            kind: AccountKind::Computer,
            issued_at: UnixTime(0),
        };
        Ok(clients
            .iter()
            .filter_map(|c| {
                let secret = pair_secret(&agreement, c, &computer).ok()?;
                let caller = caller_key(&secret).public_key().fingerprint();
                Some(ClientPair {
                    identity: c.identity,
                    outbound: if c.kind == AccountKind::Computer {
                        Some(pair_secret(&agreement, &computer, c).ok()?)
                    } else {
                        None
                    },
                    secret,
                    caller,
                })
            })
            .collect())
    }

    /// `account.status`.
    pub fn status(&self) -> Json {
        let s = self
            .status
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let mut v = json!({
            "state": s.state.word(),
            "account": s.account.map(|a| hex(&a)),
            "epoch": s.order.map(|o| o.epoch),
            "sequence": s.order.map(|o| o.sequence),
            "notAfter": s.not_after,
        });
        // `why`, not `error`: an `error` key marks a failed request.
        if let State::Error(why) = &s.state {
            v["why"] = json!(why);
        }
        v["sharedIgnored"] = json!(self.shared.ignored());
        v["sharedAllow"] = json!(self.shared.support_word());
        v
    }

    /// `account.devices`: the account's other members, as the last list
    /// named them, each with `blocked`: whether it is denied here, and a
    /// computer with `label`: the name it set, or `null` (§16).
    pub fn devices(&self, engine: &Engine) -> Json {
        let denied: std::collections::BTreeSet<String> = engine
            .host
            .denials()
            .into_iter()
            .map(|d| hex(d.identity.as_bytes()))
            .collect();
        let s = self.status.lock().unwrap_or_else(|e| e.into_inner());
        let members: Vec<Json> = s
            .members
            .iter()
            .map(|m| {
                let mut m = m.clone();
                let blocked = m["identity"].as_str().is_some_and(|i| denied.contains(i));
                m["blocked"] = json!(blocked);
                if m["kind"] == "computer" {
                    let label = m["endpoint"]
                        .as_str()
                        .and_then(|e| unhex(e).ok())
                        .and_then(|e| <[u8; 16]>::try_from(e.as_slice()).ok())
                        .and_then(|e| self.shared.label_of(&e));
                    m["label"] = json!(label);
                }
                m
            })
            .collect();
        json!({ "members": members })
    }

    fn set_state(&self, state: State) {
        self.status.lock().unwrap_or_else(|e| e.into_inner()).state = state;
    }

    fn snapshot(&self) -> StateFile {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Change the state and save it, as one step under its lock: nothing
    /// else reads or writes it meanwhile. On a failed save the state in
    /// memory stays as it was.
    fn update(&self, change: impl FnOnce(&mut StateFile)) -> Result<(), Failure> {
        let current = self.state.lock().unwrap_or_else(|e| e.into_inner());
        Self::commit(&self.dir, current, change)
    }

    /// [`Account::update`], only while `t` still holds (checked under the
    /// state lock): `Ok(false)` and no change when a new link, a sign-out
    /// or a cleared confirmation came in between.
    fn update_if(&self, t: Ticket, change: impl FnOnce(&mut StateFile)) -> Result<bool, Failure> {
        let current = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !self.holds(t) {
            return Ok(false);
        }
        Self::commit(&self.dir, current, change).map(|()| true)
    }

    fn commit(
        dir: &Path,
        mut current: std::sync::MutexGuard<'_, StateFile>,
        change: impl FnOnce(&mut StateFile),
    ) -> Result<(), Failure> {
        let mut next = current.clone();
        change(&mut next);
        if next == *current {
            return Ok(());
        }
        if save_fails_for_tests() {
            return Err(Failure::local(
                "state_file",
                "account state not saved (test)",
            ));
        }
        let bytes = serde_json::to_vec_pretty(&next)
            .map_err(|e| Failure::local("state_file", e.to_string()))?;
        write_atomic(&dir.join(ACCOUNT_FILE), &bytes)
            .map_err(|e| Failure::local("state_file", e.to_string()))?;
        *current = next;
        Ok(())
    }

    /// Damage found in the saved state: keep the damaged file aside, then
    /// mark the state of the link it belonged to lost. If it cannot be kept
    /// aside, nothing is replaced and the damage stays (no account access).
    fn settle_damage(&self) -> Result<(), Failure> {
        let backup = format!("{ACCOUNT_FILE}.damaged-{}", hex(&random_bytes::<4>()));
        self.settle_damage_to(&self.dir.join(backup))
    }

    fn settle_damage_to(&self, backup: &Path) -> Result<(), Failure> {
        let mut damaged = self.damaged.lock().unwrap_or_else(|e| e.into_inner());
        let Some(damage) = damaged.clone() else {
            return Ok(());
        };
        let path = self.dir.join(ACCOUNT_FILE);
        let kept = match std::fs::read(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.to_string()),
            Ok(original) => write_atomic(backup, &original).map_err(|e| e.to_string()),
        };
        if let Err(e) = kept {
            return Err(Failure::local(
                "state_file",
                format!(
                    "{ACCOUNT_FILE} ({}) could not be kept aside: {e}",
                    damage.why
                ),
            ));
        }
        let lost = StateFile {
            version: FILE_VERSION,
            pin: Pin::Lost {
                endpoint: damage.link.map(|l| hex(&l)),
            },
            ..StateFile::default()
        };
        self.update(|f| *f = lost)?;
        applog::line(format!(
            "account trust: {ACCOUNT_FILE} {}; kept aside as {}; this link gets no account access until a new link",
            damage.why,
            backup.display()
        ));
        *damaged = None;
        Ok(())
    }

    /// This endpoint's agreement key, made on first use.
    pub(crate) fn agreement(&self) -> Result<AgreementKey, Failure> {
        let store = IdentityStore::account_key(&self.dir);
        let stored = if store.exists() {
            store.load(self.storage == KeyStorage::InsecureFile)
        } else {
            store.create(self.storage, &self.endpoint_id)
        }
        .map_err(|e| Failure::local("account_key", format!("account key: {e}")))?;
        AgreementKey::from_secret_bytes(&stored.software_key().secret_bytes())
            .map_err(|e| Failure::local("account_key", format!("account key: {e}")))
    }

    /// A revocation that is in memory but not saved: access stays closed.
    fn revocation_unsaved(&self, engine: &Engine, e: &Failure) {
        applog::line(format!(
            "account trust: a revocation is in effect but not saved ({e}); account access stays closed"
        ));
        self.unsaved_revocation.store(true, Ordering::SeqCst);
        drop_grants(engine, self, false);
    }
}

/// Debug builds: the watchdog pauses between reading an expired deadline
/// and acting on it while the file named by
/// `MOUSSE_HELPER_TEST_ACCOUNT_EXPIRY_PAUSE` exists (at most 20 s).
async fn expiry_pause_for_tests() {
    #[cfg(debug_assertions)]
    if let Some(marker) = std::env::var_os("MOUSSE_HELPER_TEST_ACCOUNT_EXPIRY_PAUSE") {
        let until = Instant::now() + Duration::from_secs(20);
        while Path::new(&marker).exists() && Instant::now() < until {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

/// An `ok` answer of `account.groups.list`. `fresh` is always true: there
/// is an `ok` only for a list verified online in this run (or, for a
/// fresh request, just now); `issued_at` is when Plus signed it.
fn ok_list(
    list: &VerifiedList,
    bytes: &[u8],
    chain: &[Vec<u8>],
    verified_at: u64,
    account: String,
    link: Option<u64>,
) -> Json {
    json!({
        "state": "ok",
        "list": super::client::base64url(bytes),
        "chain": chain.iter().map(|k| super::client::base64url(k)).collect::<Vec<_>>(),
        "not_after": list.not_after.0,
        "issued_at": list.issued_at.0,
        "order": {"epoch": list.order.epoch, "sequence": list.order.sequence},
        "fresh": true,
        "verified_online_at": verified_at,
        "account": account,
        "link": link,
    })
}

/// The answer to a fresh fetch: `ok`, `none` once the link it was for is
/// gone (with that link, so the answer reads as stale), `key_changed`,
/// `expired`, or the failure (`unavailable` to the app).
fn fresh_answer(
    fetched: Result<FreshList, Failure>,
    known: Option<String>,
    link: Option<u64>,
) -> Result<Json, Failure> {
    match fetched {
        Ok(f) => {
            let account = super::groups_slots::account_tag(&f.account);
            let mut v = ok_list(&f.list, &f.bytes, &f.chain, f.verified_at, account, link);
            // When Plus answered the challenge; the list's own issue time
            // stays alongside.
            v["list_issued_at"] = v["issued_at"].take();
            v["issued_at"] = json!(f.proved_at);
            v["fresh_envelope"] = json!(super::client::base64url(&f.proof));
            Ok(v)
        }
        Err(Failure::NotLinked) => Ok(json!({"state": "none", "account": known, "link": link})),
        // Plus refused the request itself (`400 invalid`): unavailable,
        // and only the code is logged.
        Err(Failure::Plus(e)) if e.status == 400 => {
            applog::line(format!(
                "account.groups.list fresh: Plus answered {}",
                e.code
            ));
            Err(Failure::local(
                "unavailable",
                format!("Plus answered {}", e.code),
            ))
        }
        Err(e) => match e.local_code() {
            Some(state @ ("key_changed" | "expired")) => {
                Ok(json!({"state": state, "account": known, "link": link}))
            }
            _ => Err(e),
        },
    }
}

/// Debug builds: a pause between the last binding check and the grant
/// install (under the host's lock) while the file named by
/// `MOUSSE_HELPER_TEST_ACCOUNT_INSTALL_PAUSE` exists.
fn install_pause_for_tests() {
    #[cfg(debug_assertions)]
    if let Some(marker) = std::env::var_os("MOUSSE_HELPER_TEST_ACCOUNT_INSTALL_PAUSE") {
        if Path::new(&marker).exists() {
            std::thread::sleep(Duration::from_secs(3));
        }
    }
}

/// Debug builds: the approvals fetcher pauses between Plus's answer and
/// applying it while the file named by
/// `MOUSSE_HELPER_TEST_ACCOUNT_SHARED_PAUSE` exists (at most 20 s), and
/// says so by creating `<that file>.reached`.
async fn shared_pause_for_tests() {
    #[cfg(debug_assertions)]
    if let Some(marker) = std::env::var_os("MOUSSE_HELPER_TEST_ACCOUNT_SHARED_PAUSE") {
        let marker = PathBuf::from(marker);
        if marker.exists() {
            let mut reached = marker.clone().into_os_string();
            reached.push(".reached");
            let _ = std::fs::write(&reached, b"");
        }
        let until = Instant::now() + Duration::from_secs(20);
        while marker.exists() && Instant::now() < until {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

/// Debug builds: saving the account state fails while the file named by
/// `MOUSSE_HELPER_TEST_ACCOUNT_SAVE_FAILS` exists (a full or broken disk).
fn save_fails_for_tests() -> bool {
    #[cfg(debug_assertions)]
    if let Some(marker) = std::env::var_os("MOUSSE_HELPER_TEST_ACCOUNT_SAVE_FAILS") {
        return Path::new(&marker).exists();
    }
    false
}

fn fixed<const N: usize>(text: &Option<String>) -> Option<[u8; N]> {
    text.as_deref()
        .and_then(|t| unhex(t).ok())
        .and_then(|b| b.try_into().ok())
}

fn bytes(text: &Option<String>) -> Option<Vec<u8>> {
    text.as_deref().and_then(|t| unhex(t).ok())
}

fn last_of(file: &StateFile) -> Option<Last> {
    file.checkpoint.map(|c| c.last())
}

fn skew() -> u64 {
    crate::limits::get().net.core().clock_skew_secs()
}

/// What one round asks the loop to do next.
enum Next {
    /// Ask again: `true` if the order changed (at once), `false` if Plus
    /// answered the same order (a pause if it answered at once).
    Again(bool),
    /// Wait this long first.
    Wait(Duration),
}

/// The task: runs while the helper runs.
pub async fn run(engine: Arc<Engine>, plus: Arc<Plus>, account: Arc<Account>) {
    let limits = crate::limits::helper();
    let poll = Duration::from_secs(limits.plus_account_poll_secs());
    let unsupported = Duration::from_secs(limits.plus_account_unsupported_secs());
    let mut backoff = Backoff::new(&super::settings());
    if cfg!(mousse_control = "account-restore-offline") {
        // Must-fail control (tests only): the last list grants again at
        // start, before Plus has answered.
        restore_for_control(&engine, &account);
    }
    tokio::spawn(watchdog(engine.clone(), account.clone()));
    tokio::spawn(provision(engine.clone(), plus.clone(), account.clone()));
    tokio::spawn(super::shared_allow::run(
        engine.clone(),
        plus.clone(),
        account.clone(),
    ));
    tokio::spawn(fetch_shared(engine.clone(), plus.clone(), account.clone()));
    // Any change of the grant table (a block or a pairing through any op)
    // ends the cards it settles at once.
    {
        let (engine, account) = (engine.clone(), account.clone());
        let mut changes = engine.host.grants_changed();
        tokio::spawn(async move {
            while changes.changed().await.is_ok() {
                account.announce(&engine);
            }
        });
    }
    loop {
        plus.while_unlinked(|| sign_out(&engine, &account));
        if !plus.wait_linked().await {
            return;
        }
        let Some(gen) = plus.link_generation() else {
            continue;
        };
        let started = Instant::now();
        let answer = round(&engine, &plus, &account).await;
        if plus.link_generation() != Some(gen) {
            continue;
        }
        let next = match answer {
            Ok(next) => {
                backoff.reset();
                next
            }
            // The link moved on while the round waited: start again under
            // the link held now.
            Err(e) if is_moved(&e) => Next::Again(true),
            Err(e) if e.is_unsupported() => {
                account.set_state(State::Unsupported);
                Next::Wait(unsupported)
            }
            Err(e) => {
                applog::line(format!("account trust: {e}"));
                account.set_state(State::Error(e.word()));
                Next::Wait(e.retry_after().unwrap_or_else(|| backoff.next()))
            }
        };
        let wait = match next {
            Next::Again(changed) => pause_after(changed, started.elapsed(), poll),
            Next::Wait(d) => d,
        };
        tokio::select! {
            () = tokio::time::sleep(wait) => {}
            () = plus.link_ended(gen) => {}
        }
    }
}

/// Signed out for good (unlinked, account closed): the grants go now. The
/// checkpoint stays.
fn sign_out(engine: &Engine, account: &Account) {
    leave(engine, account, State::SignedOut);
    // Unlinking deleted this endpoint's slots at Plus (A.3): their records
    // and the clients behind them go too, and slot work under this link
    // stops.
    account.new_link_generation();
    account
        .pairs
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
    if let Err(e) = account.update(|f| f.slots.clear()) {
        account.revocation_unsaved(engine, &e);
    }
}

/// Ends the account grants at their monotonic deadline (the host checks it
/// too, at its gate).
async fn watchdog(engine: Arc<Engine>, account: Arc<Account>) {
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    loop {
        tick.tick().await;
        // What is seen here, outside the host's lock: the binding and the
        // deadline that passed. Acted on only if both still hold there.
        let seen = {
            let t = account.timing();
            t.deadline
                .filter(|(_, d)| engine.clock.mono().0 >= *d)
                .map(|deadline| (t.epoch, deadline))
        };
        if let Some((epoch, deadline)) = seen {
            if cfg!(mousse_control = "account-wall-clock-only") {
                continue;
            }
            expiry_pause_for_tests().await;
            expire(&engine, &account, epoch, deadline);
        }
    }
}

/// Must-fail control only: what an offline restore would do, from the
/// list the control build also keeps on disk.
fn restore_for_control(engine: &Engine, account: &Account) {
    let file = account.snapshot();
    let (Some(me), Some(pin), Ok(list)) = (
        me_of(engine, account, &file),
        match &file.pin {
            Pin::Pinned { key } => pin_key(key).ok(),
            _ => None,
        },
        std::fs::read(account.dir.join("account-list.control")),
    ) else {
        return;
    };
    let (now, mono) = (engine.clock.now(), engine.clock.mono());
    if let Ok(v) = verify_list(&list, &pin, &me, None, now, skew()) {
        let epoch = engine.host.account_epoch();
        apply(
            engine,
            account,
            &v,
            &me,
            &list,
            (now.0, mono.0),
            (epoch, &|| true),
        );
    }
}

fn me_of(engine: &Engine, account: &Account, file: &StateFile) -> Option<Me> {
    let agreement = account.agreement().ok()?;
    Some(Me {
        account: AccountId(fixed::<16>(&file.account)?),
        endpoint: EndpointId(fixed::<16>(&file.endpoint)?),
        identity: engine.signer.public_key(),
        agreement: agreement.public_key(),
        kind: AccountKind::Computer,
    })
}

/// The prefix of an account phone's approval request id.
pub const ACCOUNT_REQUEST_PREFIX: &str = "account-";

/// Every account grant goes, in memory, now. With `forget` (the binding
/// ended: signed out, unlinked, the account closed, access off), the
/// owner's account choices go too; a later sign-in asks again.
fn drop_grants(engine: &Engine, account: &Account, forget: bool) {
    *account.view.lock().unwrap_or_else(|e| e.into_inner()) = None;
    account.drop_online();
    {
        let mut t = account.timing();
        t.installed = None;
        t.deadline = None;
    }
    engine.host.set_account_deadline(None);
    if cfg!(mousse_control = "account-keep-on-signout") {
        // Must-fail control (tests only): account grants outlive the
        // account.
    } else if let Err(e) = engine.host.drop_account(forget) {
        applog::line(format!(
            "account trust: dropping account grants not saved: {e}"
        ));
    }
    account.announce(engine);
}

/// The installed list of binding `epoch` ran out on the monotonic clock at
/// `deadline` (`(not after, ms)`): its grants go, checked in the host's
/// install lock against the binding and deadline in force (a newer binding
/// or list keeps its grants), and its deadline stays, so the same signed
/// list, answered again, grants nothing (only a later `not after` can).
fn expire(engine: &Engine, account: &Account, epoch: u64, deadline: (u64, u64)) {
    let ended = cfg!(mousse_control = "account-expiry-unchecked")
        || engine.host.expire_account_if(epoch, Millis(deadline.1));
    if cfg!(mousse_control = "account-expiry-unchecked") {
        // Must-fail control (tests only): the old unconditional drop.
        let _ = engine.host.drop_account(false);
    }
    if !ended {
        return;
    }
    status_pause_for_tests();
    let mut timing = account.timing();
    if timing.epoch != epoch || timing.deadline != Some(deadline) {
        return;
    }
    timing.installed = None;
    *account.view.lock().unwrap_or_else(|e| e.into_inner()) = None;
    if let Some(o) = account
        .online
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_mut()
    {
        o.expired = true;
    }
    applog::line("account trust: the device list ran out on the monotonic clock");
    let mut s = account.status.lock().unwrap_or_else(|e| e.into_inner());
    s.state = State::Error("expired".into());
    s.members.clear();
    s.order = None;
    s.not_after = None;
}

// Pause after the host expires the grants and before publishing the status.
fn status_pause_for_tests() {
    #[cfg(debug_assertions)]
    if let Some(marker) = std::env::var_os("MOUSSE_HELPER_TEST_ACCOUNT_STATUS_PAUSE") {
        let marker = PathBuf::from(marker);
        if marker.exists() {
            let _ = std::fs::write(marker.with_extension("reached"), b"");
        }
        let until = Instant::now() + Duration::from_secs(20);
        while marker.exists() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

/// This computer's account grants end (signed out, unlinked, account
/// closed, a new key chain): every account grant goes now.
fn leave(engine: &Engine, account: &Account, state: State) {
    drop_grants(engine, account, true);
    let mut s = account.status.lock().unwrap_or_else(|e| e.into_inner());
    if matches!(state, State::SignedOut) {
        s.account = None;
    }
    s.state = state;
    s.members.clear();
    s.order = None;
    s.not_after = None;
}

/// What a round's work is bound to: the Plus link (endpoint) it learned
/// and the link generation then. Every answer that changes state is
/// checked against it once it arrives ([`Bound::settle`]), and the grant
/// install checks it under the host's lock.
struct Bound<'a> {
    plus: &'a Plus,
    account: &'a Account,
    endpoint: [u8; 16],
    gen: u64,
    /// The host's account epoch when the round began: grants install only
    /// under it, checked under the host's install lock.
    epoch: u64,
}

/// Why a round stopped: the link it was bound to moved on.
const MOVED: &str = "the Plus link moved on";

fn moved() -> Failure {
    Failure::local("link_moved", MOVED)
}

fn is_moved(e: &Failure) -> bool {
    matches!(e, Failure::Local(_, m) if m == MOVED)
}

impl<'a> Bound<'a> {
    fn new(plus: &'a Plus, account: &'a Account, endpoint: [u8; 16], epoch: u64) -> Self {
        Self {
            plus,
            account,
            endpoint,
            gen: account.link_gen.load(Ordering::SeqCst),
            epoch,
        }
    }

    /// Whether the link and its generation are still the ones bound.
    fn holds(&self) -> bool {
        // Must-fail control (tests only): answers count whatever the link
        // did meanwhile.
        cfg!(mousse_control = "account-unbound-answers")
            || (self.plus.endpoint_id() == Some(self.endpoint)
                && self.account.link_gen.load(Ordering::SeqCst) == self.gen)
    }

    /// An answer that arrived, success or error: the binding is checked
    /// first, and a stale answer of either kind is the old binding's:
    /// `moved` while still linked (start again), `NotLinked` once not.
    fn settle<T>(&self, answer: Result<T, Failure>) -> Result<T, Failure> {
        if !self.holds() {
            return Err(if self.plus.is_linked() {
                moved()
            } else {
                Failure::NotLinked
            });
        }
        answer
    }

    /// Resolves once the binding no longer holds (a held request is then
    /// given up at once).
    async fn moved_on(&self) {
        while self.holds() {
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }
}

/// The account key chain, for a link that still holds once it arrives.
async fn keys(bound: &Bound<'_>) -> Result<Vec<Vec<u8>>, Failure> {
    let chain = bound.plus.account_keys().await;
    bound.settle(chain)
}

/// Whether `file` says the state of `link` was lost.
fn lost_for(file: &StateFile, link: Option<[u8; 16]>) -> bool {
    matches!(&file.pin, Pin::Lost { endpoint } if fixed::<16>(endpoint) == link && link.is_some())
}

/// The link whose state was lost gets no account access; the next round
/// looks again (a new link starts over).
fn lost_wait(engine: &Engine, account: &Account) -> Next {
    leave(engine, account, State::Error(LOST.into()));
    Next::Wait(Duration::from_secs(
        crate::limits::helper().plus_account_poll_secs(),
    ))
}

async fn round(engine: &Engine, plus: &Plus, account: &Account) -> Result<Next, Failure> {
    if !plus.is_linked() {
        return Err(Failure::NotLinked);
    }
    // Damage first, and with no network: until the damaged file is kept
    // aside and its link marked lost, nothing else happens.
    if let Err(e) = account.settle_damage() {
        leave(engine, account, State::Error(LOST.into()));
        return Err(e);
    }
    if lost_for(&account.snapshot(), plus.endpoint_id()) {
        return Ok(lost_wait(engine, account));
    }
    // The link held now is not the one the state belongs to (linked again
    // here): the old binding's grants and slot work end at once, before
    // Plus is asked anything.
    let held = plus.endpoint_id();
    if fixed::<16>(&account.snapshot().endpoint).is_some_and(|e| Some(e) != held) {
        account.new_link_generation();
        leave(engine, account, State::Off);
    }
    let gen = account.link_gen.load(Ordering::SeqCst);
    // Before anything is asked: a binding that ends after this point
    // installs nothing from this round.
    let epoch = engine.host.account_epoch();
    let ids = plus.account_ids().await;
    let (account_id, endpoint) = ids?;
    // The answer counts only for the link that asked, still held.
    if plus.endpoint_id() != held || account.link_gen.load(Ordering::SeqCst) != gen {
        return Err(moved());
    }
    let file = account.snapshot();
    if lost_for(&file, Some(endpoint)) {
        return Ok(lost_wait(engine, account));
    }
    if fixed::<16>(&file.endpoint) != Some(endpoint)
        || fixed::<16>(&file.account) != Some(account_id)
    {
        // A new link (or a first one, or one after a lost state): start
        // over, pin included.
        // Slot work under the old link stops.
        account.new_link_generation();
        if file.endpoint.is_some() {
            leave(engine, account, State::Off);
        }
        let same_account = fixed::<16>(&file.account) == Some(account_id);
        account.update(|f| {
            *f = StateFile {
                version: FILE_VERSION,
                endpoint: Some(hex(&endpoint)),
                account: Some(hex(&account_id)),
                checkpoint: f.checkpoint.filter(|_| same_account),
                ..StateFile::default()
            };
        })?;
        account.unsaved_revocation.store(false, Ordering::SeqCst);
    }
    // Every account request of this round goes out as this link's, with
    // its bearer bound to it, and only while the binding holds: checked
    // again with the connection up, right before it is written, and every
    // answer once it arrives.
    let bound = Bound::new(plus, account, endpoint, epoch);
    let still = || bound.holds();
    let file = account.snapshot();
    if file.key_changed {
        leave(engine, account, State::KeyChanged);
        return Ok(Next::Wait(Duration::from_secs(
            crate::limits::helper().plus_account_unsupported_secs(),
        )));
    }
    let agreement = account.agreement()?;
    let me = Me {
        account: AccountId(account_id),
        endpoint: EndpointId(endpoint),
        identity: engine.signer.public_key(),
        agreement: agreement.public_key(),
        kind: AccountKind::Computer,
    };
    account
        .status
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .account = Some(account_id);

    // The account key, pinned on first use (§4.3).
    let mut pin = match &file.pin {
        Pin::FirstUse => first_use(&bound).await?,
        Pin::Pinned { key } => match pin_key(key) {
            Ok(pin) => pin,
            Err(why) => {
                // Never a first use: a new root needs a signed rotation, or
                // a new link. (Checked at load too; this is the copy in
                // memory.)
                *account.damaged.lock().unwrap_or_else(|e| e.into_inner()) = Some(Damage {
                    why: why.clone(),
                    link: Some(endpoint),
                });
                leave(engine, account, State::Error(LOST.into()));
                return Err(Failure::local("account_state", why));
            }
        },
        Pin::Lost { .. } => return Ok(lost_wait(engine, account)),
    };

    post_statement(engine, &bound, &me, &still).await?;

    // The list, held by Plus until it changes.
    let last = last_of(&account.snapshot());
    let half_life = {
        let t = account.timing();
        t.installed
            .as_ref()
            .filter(|_| t.epoch == bound.epoch)
            .map(|(_, half)| *half)
    };
    let (known, wait) = devices_request(
        half_life,
        last.map(|l| (l.order.epoch, l.order.sequence)),
        engine.clock.mono().0,
    );
    // Given up at once if the link moves while Plus holds the request.
    let list = tokio::select! {
        answer = plus.account_devices_for(endpoint, &still, known, wait) => bound.settle(answer)?,
        () = bound.moved_on() => return Err(moved()),
    };
    // The wall and monotonic clocks, sampled together before the list is
    // checked: its deadline and half-life are counted from this sample.
    let (now, mono) = (engine.clock.now(), engine.clock.mono());
    let mut checked = account.check_list(&list, &pin, &me, last.as_ref(), now);
    if checked == Err(ListError::UnknownKey) {
        // A rotation: follow the chain from the pinned key (§4.3).
        match pin.advance(&keys(&bound).await?) {
            Ok(next) => {
                pin = next;
                checked = account.check_list(&list, &pin, &me, last.as_ref(), now);
                if checked.is_err() {
                    // The installed list again, under the new pin, in
                    // memory first: grants it no longer supports go now.
                    let installed_list = {
                        let t = account.timing();
                        t.installed
                            .as_ref()
                            .filter(|_| t.epoch == bound.epoch)
                            .map(|(l, _)| l.clone())
                    };
                    let installed = installed_list.as_ref().and_then(|l| {
                        account
                            .check_list(l, &pin, &me, None, now)
                            .ok()
                            .map(|v| (v, l.clone()))
                    });
                    match installed {
                        Some((v, l)) => {
                            if let Err(e) = engine.host.revoke_account_missing(&v, &me) {
                                applog::line(format!("account trust: grant table not saved: {e}"));
                            }
                            apply(
                                engine,
                                account,
                                &v,
                                &me,
                                &l,
                                (now.0, mono.0),
                                (bound.epoch, &still),
                            );
                        }
                        None => leave(engine, account, State::Error("rotated".into())),
                    }
                }
                let key = hex(&pin.to_cbor());
                if let Err(e) = account.update(|f| f.pin = Pin::Pinned { key }) {
                    account.revocation_unsaved(engine, &e);
                    return Err(e);
                }
            }
            Err(ChainError::KeyChanged) => {
                // Nothing confirmed any more: slots stay as they are, and
                // slot work in flight stops.
                account.unconfirm();
                leave(engine, account, State::KeyChanged);
                if let Err(e) = account.update(|f| f.key_changed = true) {
                    account.revocation_unsaved(engine, &e);
                    return Err(e);
                }
                return Ok(Next::Again(true));
            }
            Err(e) => return Err(Failure::Bad(e.to_string())),
        }
    }
    match checked {
        Ok(v) => {
            let changed = last.map(|l| l.order) != Some(v.order);
            // Phones that left, or changed, lose their grants now; new and
            // extended grants wait for the save below.
            if let Err(e) = engine.host.revoke_account_missing(&v, &me) {
                applog::line(format!("account trust: grant table not saved: {e}"));
            }
            let checkpoint = Checkpoint::of(&v.last());
            // A list that names this computer confirms who its client apps
            // are (in memory: their pair material is derived from it).
            let clients: Vec<MemberStatement> = v
                .members
                .iter()
                .map(|m| m.member.statement())
                .filter(|s| s.identity != me.identity)
                .cloned()
                .collect();
            if let Err(e) = account.update(|f| f.checkpoint = Some(checkpoint)) {
                account.revocation_unsaved(engine, &e);
                return Err(e);
            }
            if cfg!(mousse_control = "account-restore-offline") {
                let _ = write_atomic(&account.dir.join("account-list.control"), &list);
            }
            account.unsaved_revocation.store(false, Ordering::SeqCst);
            match account.pairs_for(&me, &clients) {
                Ok(pairs) => account.confirm(endpoint, pairs),
                Err(e) => {
                    applog::line(format!("account trust: client pair material: {e}"));
                    account.unconfirm();
                }
            }
            let installed = apply(
                engine,
                account,
                &v,
                &me,
                &list,
                (now.0, mono.0),
                (bound.epoch, &still),
            );
            // Slots follow on their own worker: directory I/O never holds
            // up the next list (and so the next revocation).
            account.provision.notify_one();
            if installed {
                let timing = account.timing();
                if timing.epoch != bound.epoch || timing.installed.is_none() {
                    return Err(moved());
                }
                // Approvals are fetched on their own worker: never in the
                // way of the next list (and so the next revocation).
                let mut view = account.view.lock().unwrap_or_else(|e| e.into_inner());
                let was_changed = view
                    .as_ref()
                    .is_some_and(|(e, _, _, c)| *e == bound.epoch && *c);
                *view = Some((bound.epoch, v.clone(), me.clone(), changed || was_changed));
                drop(view);
                account.set_online(
                    engine,
                    OnlineList {
                        link: endpoint,
                        gen: bound.gen,
                        list: v.clone(),
                        me: me.clone(),
                        bytes: list.clone(),
                        verified_at: now.0,
                        expired: false,
                    },
                    plus.link_generation(),
                );
                account.fetch.notify_one();
            }
            Ok(Next::Again(changed))
        }
        Err(e) if e.drops_access() => {
            leave(engine, account, State::Error(format!("{e}")));
            // Not a member, or a list that cannot count: no slot changes,
            // and slot work in flight stops.
            account.unconfirm();
            let saved = account.update(|f| {
                if let ListError::NotMember(checkpoint) = e {
                    // An authenticated list without this device: it is the
                    // newest, so no older list counts again (§5.1). Plus
                    // lost our statement (a restore) or never had it: post
                    // a new one next round.
                    f.checkpoint = Some(Checkpoint::of(&checkpoint));
                    f.posted = false;
                    f.statement = None;
                    f.request = None;
                }
            });
            if let Err(e) = saved {
                account.revocation_unsaved(engine, &e);
                return Err(e);
            }
            Ok(Next::Again(true))
        }
        Err(e) => {
            applog::line(format!("account trust: device list refused: {e}"));
            account.set_state(State::Error(format!("{e}")));
            Ok(Next::Wait(Duration::from_secs(
                crate::limits::helper().plus_account_poll_secs(),
            )))
        }
    }
}

/// Pin the account key Plus serves now (first use, §4.3) and save it,
/// only for a link that still holds once the chain arrives.
async fn first_use(bound: &Bound<'_>) -> Result<KeyPin, Failure> {
    let pin = KeyPin::first_use(&keys(bound).await?).map_err(|e| Failure::Bad(e.to_string()))?;
    let key = hex(&pin.to_cbor());
    bound.account.update(|f| f.pin = Pin::Pinned { key })?;
    Ok(pin)
}

/// The provisioning worker: brings the slots in line with the committed
/// client list whenever it changes, and retries on its own schedule, apart
/// from the list polling.
async fn provision(engine: Arc<Engine>, plus: Arc<Plus>, account: Arc<Account>) {
    let mut backoff = Backoff::new(&super::settings());
    while plus.wait_linked().await {
        let Some(gen) = plus.link_generation() else {
            continue;
        };
        let wait = match sync_slots(&engine, &plus, &account).await {
            Ok(()) => {
                backoff.reset();
                // A manifest change (a relay rotation) needs new slots.
                Duration::from_secs(30)
            }
            Err(e) => {
                applog::line(format!("account trust: directory slots: {e}"));
                e.retry_after().unwrap_or_else(|| backoff.next())
            }
        };
        tokio::select! {
            () = account.provision.notified() => {}
            () = tokio::time::sleep(wait) => {}
            () = plus.link_ended(gen) => {}
        }
    }
}

/// Bring the confirmed client apps' directory slots in line (§7.2): write
/// each one's slot (again when the manifest changed), and delete the slots
/// of clients a confirmed list dropped, keeping each deletion until Plus
/// has answered it. Slots carry a zero inbox id: account phones get no
/// mailbox.
async fn sync_slots(engine: &Engine, plus: &Plus, account: &Account) -> Result<(), Failure> {
    let Some(link) = fixed::<16>(&account.snapshot().endpoint) else {
        return Ok(());
    };
    // Nothing, and above all no deletion, until a fresh verified list has
    // confirmed this link's client apps in this run (§7.2).
    let Some(ticket) = account.ticket(link) else {
        return Ok(());
    };
    let fence = Fence {
        plus,
        account,
        ticket,
        link,
    };
    let pairs = account
        .pairs
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let wanted: Vec<([u8; 32], &ClientPair)> =
        pairs.iter().map(|p| (p.secret.slot_id(), p)).collect();
    // Each record on its own: one that fails is retried later and never
    // holds up the others.
    let mut failed = None;
    for rec in account.snapshot().slots {
        let Some(slot) = fixed::<32>(&Some(rec.slot.clone())) else {
            continue;
        };
        if wanted.iter().any(|(s, _)| *s == slot) {
            continue;
        }
        if let Err(e) = delete_slot(&fence, &rec, slot).await {
            applog::line(format!("account trust: deleting a slot: {e}"));
            failed.get_or_insert(e);
        }
    }
    // Deletions need no manifest; writes do.
    if let Some(manifest) = engine.manifest() {
        let digest = hex(&Sha256::digest(&manifest));
        for (slot, pair) in wanted {
            // Retain a disabled computer's slot without publishing updates.
            // Deleting it would permanently retire this binding's slot id.
            if pair.outbound.is_some()
                && !engine.host.live_grant(&pair.identity).is_some_and(|g| {
                    matches!(
                        g.source,
                        mousse_net_core::grants::GrantSource::Account {
                            automatic: Some(_),
                            ..
                        }
                    )
                })
            {
                continue;
            }
            if let Err(e) = write_slot(&fence, slot, pair, &manifest, &digest).await {
                applog::line(format!("account trust: writing a slot: {e}"));
                failed.get_or_insert(e);
            }
        }
    }
    failed.map_or(Ok(()), Err)
}

/// Slot work under one ticket: every request goes out as `link`'s, with
/// its bearer and any renewal bound to that link, and only while the
/// ticket holds; every record is committed only while it holds.
struct Fence<'a> {
    plus: &'a Plus,
    account: &'a Account,
    ticket: Ticket,
    link: [u8; 16],
}

impl Fence<'_> {
    /// The ticket holds and the link held now is still this one.
    fn holds(&self) -> bool {
        self.account.holds(self.ticket) && self.plus.endpoint_id() == Some(self.link)
    }

    /// A bearer request for this link, while the ticket holds: `None`, and
    /// nothing sent, once it no longer does.
    async fn post(
        &self,
        path: &str,
        body: &[u8],
        replay: Replay,
    ) -> Result<Option<Answer>, Failure> {
        let still = || self.holds();
        match self
            .plus
            .post_bearer_for(self.link, path, body, replay, &still)
            .await
        {
            Err(Failure::NotLinked)
                if !self.holds() || self.plus.endpoint_id() != Some(self.link) =>
            {
                Ok(None)
            }
            other => other.map(Some),
        }
    }

    /// Commit what an answer showed, only for this link still held (and,
    /// under the state lock, while the ticket holds).
    fn update(&self, change: impl FnOnce(&mut StateFile)) -> Result<bool, Failure> {
        if self.plus.endpoint_id() != Some(self.link) {
            return Ok(false);
        }
        self.account.update_if(self.ticket, change)
    }
}

/// Delete one slot whose client left, recording the deletion first and
/// forgetting the record only once Plus has answered; nothing once the
/// link or the confirmation has moved.
async fn delete_slot(fence: &Fence<'_>, rec: &SlotRecord, slot: [u8; 32]) -> Result<(), Failure> {
    let id = rec.slot.clone();
    if !rec.deleting
        && !fence.update(|f| {
            for r in f.slots.iter_mut().filter(|r| r.slot == id) {
                r.deleting = true;
            }
        })?
    {
        return Ok(());
    }
    let body = crate::plus::proto::map(vec![(1, Value::Bytes(slot.to_vec()))]);
    if fence
        .post("/v1/dir/delete", &body, Replay::Never)
        .await?
        .is_none()
    {
        return Ok(());
    }
    fence.update(|f| f.slots.retain(|r| r.slot != id))?;
    Ok(())
}

/// Write one confirmed client's slot when it is missing, pending or carries
/// an old manifest: the record (owner, version, pending) is saved before
/// the request, and nothing is sent or committed once the link or the
/// confirmation has moved.
async fn write_slot(
    fence: &Fence<'_>,
    slot: [u8; 32],
    pair: &ClientPair,
    manifest: &[u8],
    digest: &str,
) -> Result<(), Failure> {
    let id = hex(&slot);
    let stored = fence
        .account
        .snapshot()
        .slots
        .into_iter()
        .find(|r| r.slot == id);
    if stored
        .as_ref()
        .is_some_and(|r| r.manifest == digest && !r.deleting && !r.pending)
    {
        return Ok(());
    }
    // A pending write is sent again at its version (Plus may hold it, then
    // `conflict` says so); otherwise the next version.
    let mut version = match &stored {
        Some(r) if r.pending => r.version,
        Some(r) => r.version + 1,
        None => 1,
    };
    let identity = hex(pair.identity.as_bytes());
    let record = |version: u64, pending: bool| SlotRecord {
        slot: id.clone(),
        identity: identity.clone(),
        version,
        manifest: digest.to_owned(),
        deleting: false,
        pending,
    };
    let save = |rec: SlotRecord| {
        fence.update(|f| {
            f.slots.retain(|r| r.slot != rec.slot);
            f.slots.push(rec);
        })
    };
    // Ownership and the write first, then the request.
    if !cfg!(mousse_control = "account-slot-unrecorded") && !save(record(version, true))? {
        return Ok(());
    }
    let sealed = pairmail::seal(
        &pair.secret.slot_key(),
        random_bytes::<24>(),
        &pairmail::slot_plaintext(manifest, &[0; pairmail::INBOX_ID_LEN]),
    );
    let put = |version: u64| {
        crate::plus::proto::map(vec![
            (1, Value::Bytes(random_bytes::<16>().to_vec())),
            (2, Value::Bytes(slot.to_vec())),
            (3, Value::Uint(version)),
            (4, Value::Bytes(sealed.clone())),
        ])
    };
    match fence
        .post("/v1/dir/put", &put(version), Replay::Never)
        .await
    {
        Ok(Some(_)) => {}
        Ok(None) => return Ok(()),
        Err(Failure::Plus(e)) if e.code == "conflict" => {
            let Some(listed) = fence
                .post(
                    "/v1/dir/list",
                    &crate::plus::proto::map(vec![]),
                    Replay::Safe,
                )
                .await?
            else {
                return Ok(());
            };
            let current = listed
                .maps(1)?
                .into_iter()
                .find(|s| s.fixed::<32>(1).ok() == Some(slot))
                .and_then(|s| s.opt_uint(2))
                .unwrap_or(0);
            version = current + 1;
            if !save(record(version, true))?
                || fence
                    .post("/v1/dir/put", &put(version), Replay::Never)
                    .await?
                    .is_none()
            {
                return Ok(());
            }
        }
        Err(e) => return Err(e),
    }
    save(record(version, false))?;
    Ok(())
}

/// This computer's member statement (§4.1), posted once per change.
async fn post_statement(
    engine: &Engine,
    bound: &Bound<'_>,
    me: &Me,
    still: Gate<'_>,
) -> Result<(), Failure> {
    let (plus, account) = (bound.plus, bound.account);
    let file = account.snapshot();
    let current = bytes(&file.statement)
        .and_then(|e| SignedMember::decode(&e).ok())
        .filter(|m| {
            let s = m.statement();
            s.account == me.account
                && s.endpoint == me.endpoint
                && s.identity == me.identity
                && s.agreement == me.agreement
                && s.kind == me.kind
        });
    if current.is_some() && file.posted {
        return Ok(());
    }
    let (member, request) = match (current, fixed::<16>(&file.request)) {
        (Some(m), Some(request)) => (m, request),
        _ => {
            let statement = MemberStatement {
                account: me.account,
                endpoint: me.endpoint,
                plus_key: plus.key()?.public_key(),
                identity: me.identity,
                agreement: me.agreement,
                kind: me.kind,
                issued_at: engine.clock.now(),
            };
            let m = SignedMember::sign(statement, &*engine.signer)
                .map_err(|e| Failure::local("account_state", format!("member statement: {e:?}")))?;
            let request = random_bytes::<16>();
            let (env, req) = (hex(m.envelope()), hex(&request));
            account.update(|f| {
                f.statement = Some(env);
                f.request = Some(req);
                f.posted = false;
            })?;
            (m, request)
        }
    };
    let posted = plus
        .account_member_for(me.endpoint.0, still, request, member.envelope())
        .await;
    // Plus's answer counts only for the link still bound.
    bound.settle(posted)?;
    account.update(|f| f.posted = true)
}

/// Hand a verified list (`bytes`, its envelope) to the host's grant table,
/// and tell the app about client apps that joined. `now` and `mono` are the
/// wall and monotonic times sampled together when it was checked: the
/// absolute deadline and half-life come from them, however long the save
/// in between took. Gives nothing while a revocation is not saved.
#[allow(clippy::too_many_arguments)]
/// Install a verified list: whether the host took it.
fn apply(
    engine: &Engine,
    account: &Account,
    list: &VerifiedList,
    me: &Me,
    bytes: &[u8],
    (now, mono): (u64, u64),
    (epoch, still): (u64, &dyn Fn() -> bool),
) -> bool {
    if account.unsaved_revocation.load(Ordering::SeqCst) {
        return false;
    }
    // The binding the list came under has ended: nothing of it is noted.
    let Some(deadline) =
        account.note_deadline(epoch, list.not_after.0, list.issued_at.0, (now, mono))
    else {
        return false;
    };
    // The grants and their deadline together, under the host's lock: no
    // grant is live without it, and one already passed installs nothing.
    let deadline = (!cfg!(mousse_control = "account-wall-clock-only")).then_some(Millis(deadline));
    // ... and only while the binding the list was fetched under holds,
    // checked under that same lock.
    let checked = || {
        let ok = still();
        if ok {
            install_pause_for_tests();
        }
        ok
    };
    // A one-way manual pairing also wins. If we cannot read the peer
    // store we cannot prove that this identity is unpaired.
    let manual = (crate::limits::helper().account_computers() == 1)
        .then(|| {
            mousse_net_io::store::PeerStore::in_dir(&engine.state_dir)
                .load()
                .ok()
        })
        .flatten();
    let automatic = |pin: &IdentityPublicKey| {
        manual
            .as_ref()
            .is_some_and(|rows| !rows.iter().any(|p| p.identity == hex(pin.as_bytes())))
    };
    let (accepted, joined, saved) = engine
        .host
        .sync_account_for_peers(list, me, deadline, epoch, &checked, &automatic);
    // Only a list the host took counts as installed (for the next poll's
    // half-life), and only in the binding it was taken under: a binding
    // that ended after the host answered keeps nothing of it.
    if !accepted {
        let mut t = account.timing();
        if t.epoch == epoch {
            t.installed = None;
        }
        return false;
    }
    account.note_installed(
        epoch,
        bytes,
        list.not_after.0,
        list.issued_at.0,
        (now, mono),
    );
    if let Err(e) = saved {
        applog::line(format!("account trust: grant table not saved: {e}"));
    }
    let members: Vec<Json> = list
        .members
        .iter()
        .filter(|m| m.member.statement().identity != me.identity)
        .map(|m| {
            let s = m.member.statement();
            json!({
                "identity": hex(s.identity.as_bytes()),
                "kind": match s.kind { AccountKind::ClientApp => "client", AccountKind::Computer => "computer" },
                "platform": m.platform,
                "endpoint": hex(&s.endpoint.0),
            })
        })
        .collect();
    {
        let timing = account.timing();
        if timing.epoch != epoch || !still() {
            return false;
        }
        let mut s = account.status.lock().unwrap_or_else(|e| e.into_inner());
        s.state = State::Active;
        s.order = Some(list.order);
        s.not_after = Some(list.not_after.0);
        let new = list
            .members
            .iter()
            .map(|m| m.member.statement())
            .filter(|m| m.kind == AccountKind::Computer && m.identity != me.identity)
            .filter(|m| {
                let key = hex(m.identity.as_bytes());
                !s.members.iter().any(|old| old["identity"] == key)
            })
            .map(|m| m.identity);
        account
            .newly_listed
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .extend(new);
        s.members = members;
    }
    for identity in joined {
        let platform = list
            .members
            .iter()
            .find(|m| m.member.statement().identity == identity)
            .map(|m| m.platform.clone())
            .unwrap_or_default();
        engine.event(json!({
            "ev": "account.joined",
            "identity": hex(identity.as_bytes()),
            "platform": platform,
        }));
    }
    account.announce(engine);
    engine.event(json!({ "ev": "account" }));
    true
}

/// The approvals fetcher (§16): after a list was installed, fetch the
/// approvals other computers made for this one, and the computers' labels,
/// when it can matter: the first list of a binding, a changed list, or an
/// account phone waiting here. While one waits, it also asks every few
/// polls: Plus holds the list request of a computer that was not waiting
/// when an approval came. An older Plus marks sharing unsupported; any
/// other failure waits for the next turn.
async fn fetch_shared(engine: Arc<Engine>, plus: Arc<Plus>, account: Arc<Account>) {
    let every = Duration::from_secs(crate::limits::helper().plus_account_poll_secs() * 6);
    while plus.wait_linked().await {
        let Some(gen) = plus.link_generation() else {
            continue;
        };
        tokio::select! {
            () = account.fetch.notified() => {}
            () = tokio::time::sleep(every) => {}
            () = plus.link_ended(gen) => continue,
        }
        let view = {
            let mut view = account.view.lock().unwrap_or_else(|e| e.into_inner());
            view.as_mut().map(|(epoch, list, me, changed)| {
                let seen = (*epoch, list.clone(), me.clone(), *changed);
                *changed = false;
                seen
            })
        };
        let Some((epoch, list, me, changed)) = view else {
            continue;
        };
        let shared = &account.shared;
        let first = !shared.fetched_in(epoch);
        if engine.host.account_epoch() != epoch
            || (!first && !changed && engine.host.account_pending().is_empty())
        {
            continue;
        }
        let endpoint = me.endpoint.0;
        let still = || {
            plus.link_generation() == Some(gen)
                && plus.endpoint_id() == Some(endpoint)
                && engine.host.account_epoch() == epoch
        };
        match plus.account_approvals_for(endpoint, &still).await {
            Ok(a) => {
                shared.set_supported(true);
                shared.note_fetched(epoch);
                shared.set_labels(a.labels);
                if !a.approvals.is_empty() {
                    shared_pause_for_tests().await;
                }
                if still() {
                    apply_shared(&engine, &account, (epoch, &list), &me, &a.approvals);
                }
                engine.event(json!({ "ev": "account" }));
            }
            Err(e) if e.is_unsupported() => {
                shared.note_fetched(epoch);
                if shared.set_supported(false) {
                    engine.event(json!({ "ev": "account" }));
                }
            }
            Err(e) => {
                applog::line(format!("account sharing: approvals not fetched: {e}"));
            }
        }
    }
}

/// Apply each approval that names this computer, only when all of §16
/// holds: approvals from other computers are on here, it verifies against
/// the installed list ([`verify_approval`]), and its phone is waiting here
/// (no grant, no block, no stored choice: checked again by the host under
/// its lock). The phone is allowed with the approval's role, its choice
/// recording the approver, and its card ends with `by`. Every other
/// approval is ignored; those refused (setting off, not verified, the
/// phone blocked here) are counted in `sharedIgnored`, while one for a
/// phone already allowed or paired here is simply done.
fn apply_shared(
    engine: &Engine,
    account: &Account,
    (epoch, list): (u64, &VerifiedList),
    me: &Me,
    approvals: &[Vec<u8>],
) {
    let accept = engine.host.account_accept_shared()
        || cfg!(mousse_control = "account-shared-setting-ignored");
    let mut ignored = 0u64;
    for envelope in approvals {
        if !accept {
            ignored += 1;
            continue;
        }
        let approval = match verify_approval(envelope, list, me, engine.clock.now(), skew()) {
            Ok(a) => a,
            Err(e) => {
                applog::line(format!("account sharing: approval ignored: {e}"));
                ignored += 1;
                continue;
            }
        };
        let waiting = engine
            .host
            .account_pending()
            .into_iter()
            .any(|p| p.identity == approval.client_identity && p.endpoint == approval.client);
        if !waiting {
            let blocked = engine
                .host
                .denials()
                .iter()
                .any(|d| d.identity == approval.client_identity);
            if blocked {
                ignored += 1;
            }
            continue;
        }
        let request = Account::request_of(&approval.client_identity, &approval.client);
        // As a local Allow: the card and the grant change together under
        // the cards' lock.
        let mut asked = account.asked.lock().unwrap_or_else(|e| e.into_inner());
        let allowed = engine.host.allow_account_shared(
            &approval.client_identity,
            &approval.client,
            approval.role.clone(),
            approval.approver,
            list,
            epoch,
        );
        match allowed {
            Ok(()) => {}
            Err(AllowError::NotSaved(e)) => {
                applog::line(format!("account sharing: allowed, not saved: {e}"));
            }
            Err(e) => {
                drop(asked);
                applog::line(format!("account sharing: approval not applied: {e}"));
                ignored += 1;
                continue;
            }
        }
        asked.remove(&request);
        drop(asked);
        engine.event(json!({
            "ev": "approval.ended",
            "kind": "account",
            "request": request,
            "reason": "allowed",
            "role": approval.role.as_str(),
            "by": hex(&approval.approver.0),
        }));
    }
    account.shared.set_ignored(ignored);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plus_is_asked_without_the_order_once_the_list_is_past_half_life() {
        // Issued at 1 000, valid to 1 060, checked at wall 1 000 / mono
        // 5 000: half-life at mono 35 000, whatever the wall clock does.
        let half = half_life_at(1_060, 1_000, 1_000, 5_000);
        assert_eq!(half, 35_000);
        let known = Some((1, 7));
        assert_eq!(devices_request(Some(half), known, 15_000), (known, 20));
        // Under a whole second left: ask without the order.
        assert_eq!(devices_request(Some(half), known, 34_500), (None, 0));
        assert_eq!(devices_request(Some(half), known, 35_000), (None, 0));
        // Nothing the host accepted: ask without the order.
        assert_eq!(devices_request(None, known, 15_000), (None, 0));
        // A day-long list: the wait is capped at the usual 50 s.
        let day = half_life_at(86_400, 0, 0, 0);
        assert_eq!(devices_request(Some(day), known, 10_000), (known, 50));
        // Checked with the wall clock behind its issue: counted from issue.
        assert_eq!(half_life_at(1_060, 1_000, 900, 5_000), 35_000);
    }

    #[test]
    fn a_repeated_list_never_moves_its_half_life_later() {
        // First seen at wall 1 000 / mono 5 000: half-life at mono 35 000.
        let first = next_half_life(None, 1_060, 1_000, 1_000, 5_000);
        assert_eq!(first, (1_060, 35_000));
        // The same signed list again after the wall clock was set back 20 s,
        // 10 s later: the half-life stays where it was.
        assert_eq!(
            next_half_life(Some(first), 1_060, 1_000, 990, 15_000),
            first
        );
        // A list with a later expiry moves it on.
        assert_eq!(
            next_half_life(Some(first), 1_120, 1_060, 1_060, 65_000),
            (1_120, 95_000)
        );
    }

    #[test]
    fn under_a_whole_second_left_the_order_is_left_out() {
        let known = Some((1, 7));
        assert_eq!(devices_request(Some(35_000), known, 34_001), (None, 0));
        assert_eq!(devices_request(Some(35_000), known, 34_000), (known, 1));
    }

    #[test]
    fn the_deadline_counts_from_the_sample_taken_before_the_check() {
        // Sampled at wall 1 000, mono 5 000 for a list valid to 1 060: the
        // deadline is mono 65 000, however late the install happens.
        assert_eq!(
            next_deadline(None, 1_060, 1_000, 1_000, 5_000),
            (1_060, 65_000)
        );
    }

    #[test]
    fn the_monotonic_deadline_never_moves_later_for_the_same_list() {
        // Accepted at wall 1 000 (issued 1 000, not after 1 060), mono 0.
        let first = next_deadline(None, 1_060, 1_000, 1_000, 0);
        assert_eq!(first, (1_060, 60_000));
        // The same list again after the clock was set back 30 s, 10 s on.
        let again = next_deadline(Some(first), 1_060, 1_000, 980, 10_000);
        assert_eq!(again, first);
        // A clock set back before a fresh list cannot stretch it either:
        // the time left counts from its issue.
        let fresh = next_deadline(Some(first), 1_100, 1_040, 900, 40_000);
        assert_eq!(fresh, (1_100, 100_000));
    }

    #[test]
    fn the_list_is_asked_again_at_once_unless_plus_answered_the_same_at_once() {
        let poll = Duration::from_secs(5);
        assert_eq!(pause_after(true, Duration::ZERO, poll), Duration::ZERO);
        assert_eq!(
            pause_after(false, Duration::from_secs(50), poll),
            Duration::ZERO
        );
        assert_eq!(pause_after(false, Duration::from_millis(30), poll), poll);
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "mousse-account-{tag}-{}-{}",
            std::process::id(),
            hex(&random_bytes::<4>())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A pinned, enrolled state as the task writes it.
    fn enrolled() -> StateFile {
        use mousse_net_core::account::{key_id, AgreementKey, KeyLink};
        use mousse_net_core::identity::SoftwareKey;
        let mut rng = mousse_net_io::rng::os_rng();
        let root = SoftwareKey::generate(&mut rng);
        let link = KeyLink {
            signer: key_id(&root.public_key()),
            generation: 1,
            key: root.public_key(),
            issued_at: UnixTime(1),
            previous_until: UnixTime(1),
        };
        let pin = KeyPin::first_use(&[link.sign(&root)]).unwrap();
        let identity = SoftwareKey::generate(&mut rng);
        let statement = MemberStatement {
            account: AccountId([2; 16]),
            endpoint: EndpointId([1; 16]),
            plus_key: identity.public_key(),
            identity: identity.public_key(),
            agreement: AgreementKey::generate(&mut rng).public_key(),
            kind: AccountKind::Computer,
            issued_at: UnixTime(1),
        };
        let member = SignedMember::sign(statement, &identity).unwrap();
        StateFile {
            version: FILE_VERSION,
            endpoint: Some(hex(&[1; 16])),
            account: Some(hex(&[2; 16])),
            pin: Pin::Pinned {
                key: hex(&pin.to_cbor()),
            },
            statement: Some(hex(member.envelope())),
            request: Some(hex(&[3; 16])),
            posted: true,
            checkpoint: Some(Checkpoint {
                epoch: 1,
                sequence: 4,
                digest: [5; 32],
                not_after: 9,
            }),
            key_changed: false,
            slots: vec![SlotRecord {
                slot: hex(&[6; 32]),
                identity: hex(identity.public_key().as_bytes()),
                version: 2,
                manifest: hex(&[7; 32]),
                deleting: false,
                pending: true,
            }],
        }
    }

    fn read_json(v: &Json) -> Result<StateFile, String> {
        read_state(Some(Ok(serde_json::to_vec(v).unwrap())), true)
    }

    #[test]
    fn unreadable_state_on_an_established_link_is_not_a_first_link() {
        let fresh = StateFile {
            version: FILE_VERSION,
            ..StateFile::default()
        };
        // Nothing on disk, no account key: a first link.
        assert_eq!(read_state(None, false), Ok(fresh.clone()));
        // The state is gone but the account key is there: it was linked.
        assert!(read_state(None, true).is_err());
        // Unreadable, malformed or from another version: never empty.
        assert!(read_state(
            Some(Err(std::io::ErrorKind::PermissionDenied.into())),
            false
        )
        .is_err());
        assert!(read_state(Some(Ok(b"{not json".to_vec())), false).is_err());
        let mut other = serde_json::to_value(enrolled()).unwrap();
        other["version"] = json!(99);
        assert!(read_json(&other).is_err());
        let good = enrolled();
        assert_eq!(read_json(&serde_json::to_value(&good).unwrap()), Ok(good));
    }

    /// Every field of an enrolled state has one meaning: none missing,
    /// `null` where it means something else, or out of step with the pin
    /// reads as a fresh start.
    #[test]
    fn every_field_of_an_established_state_has_a_meaning() {
        let good = serde_json::to_value(enrolled()).unwrap();
        let keys: Vec<String> = good.as_object().unwrap().keys().cloned().collect();
        for key in &keys {
            let mut v = good.clone();
            v.as_object_mut().unwrap().remove(key);
            assert!(read_json(&v).is_err(), "{key} missing read as {v}");
        }
        let damaged = |change: &dyn Fn(&mut Json)| {
            let mut v = good.clone();
            change(&mut v);
            read_json(&v)
        };
        // A pin of null, or first use once a statement was posted.
        assert!(damaged(&|v| v["pin"] = Json::Null).is_err());
        assert!(damaged(&|v| v["pin"] = json!({"state": "first_use"})).is_err());
        assert!(damaged(&|v| v["pin"] = json!({"state": "pinned", "key": "00ff"})).is_err());
        assert!(damaged(&|v| v["pin"] = json!({"state": "pinned"})).is_err());
        assert!(damaged(&|v| v["endpoint"] = Json::Null).is_err());
        assert!(damaged(&|v| v["account"] = json!("ab")).is_err());
        assert!(damaged(&|v| v["request"] = Json::Null).is_err());
        assert!(damaged(&|v| v["statement"] = json!("00")).is_err());
        assert!(
            damaged(&|v| {
                v["statement"] = Json::Null;
                v["request"] = Json::Null;
            })
            .is_err(),
            "posted with nothing posted"
        );
        assert!(
            damaged(&|v| v["clients"] = json!([])).is_err(),
            "unknown field"
        );
        assert!(damaged(&|v| v["pin"] = json!({"state": "lost", "endpoint": null})).is_err());
        // What the task itself writes reads back.
        assert!(damaged(&|v| {
            v["statement"] = Json::Null;
            v["request"] = Json::Null;
            v["posted"] = json!(false);
            v["checkpoint"] = Json::Null;
        })
        .is_ok());
        let mut first = enrolled();
        first.pin = Pin::FirstUse;
        first.statement = None;
        first.request = None;
        first.posted = false;
        first.slots.clear();
        assert!(read_json(&serde_json::to_value(&first).unwrap()).is_ok());
        first.key_changed = true;
        assert!(read_json(&serde_json::to_value(&first).unwrap()).is_err());
        let lost = StateFile {
            version: FILE_VERSION,
            pin: Pin::Lost {
                endpoint: Some(hex(&[1; 16])),
            },
            ..StateFile::default()
        };
        assert!(read_json(&serde_json::to_value(&lost).unwrap()).is_ok());
    }

    /// Every object in the file, at every depth: a field taken away or an
    /// unknown one added is damage, never a default.
    #[test]
    fn every_nested_field_is_required_and_nothing_else_is_allowed() {
        // Every object, objects in arrays (slot records) included, by
        // JSON pointer.
        fn walk(node: &Json, at: String, paths: &mut Vec<String>) {
            match node {
                Json::Object(map) => {
                    paths.push(at.clone());
                    for (k, v) in map {
                        walk(v, format!("{at}/{k}"), paths);
                    }
                }
                Json::Array(items) => {
                    for (i, v) in items.iter().enumerate() {
                        walk(v, format!("{at}/{i}"), paths);
                    }
                }
                _ => {}
            }
        }
        let lost = |endpoint: Option<String>| StateFile {
            version: FILE_VERSION,
            pin: Pin::Lost { endpoint },
            ..StateFile::default()
        };
        let fixtures = [enrolled(), lost(Some(hex(&[1; 16]))), lost(None)];
        for fixture in fixtures {
            let good = serde_json::to_value(&fixture).unwrap();
            assert_eq!(read_json(&good), Ok(fixture), "{good}");
            let mut paths = Vec::new();
            walk(&good, String::new(), &mut paths);
            for path in paths {
                let obj = |v: &mut Json, f: &dyn Fn(&mut serde_json::Map<String, Json>)| {
                    f(v.pointer_mut(&path).unwrap().as_object_mut().unwrap())
                };
                let mut extra = good.clone();
                obj(&mut extra, &|m| {
                    m.insert("unknown".into(), json!(1));
                });
                assert!(
                    read_json(&extra).is_err(),
                    "unknown field at {path:?} read as {extra}"
                );
                let keys: Vec<String> = good
                    .pointer(&path)
                    .unwrap()
                    .as_object()
                    .unwrap()
                    .keys()
                    .cloned()
                    .collect();
                for key in keys {
                    let mut v = good.clone();
                    obj(&mut v, &|m| {
                        m.remove(&key);
                    });
                    assert!(read_json(&v).is_err(), "{path:?}.{key} missing read as {v}");
                }
            }
        }
    }

    /// The format is version 2; an older file is damage by its version.
    #[test]
    fn an_older_format_is_refused_by_its_version() {
        let mut v = serde_json::to_value(enrolled()).unwrap();
        assert_eq!(v["version"], json!(2));
        v["version"] = json!(1);
        let why = read_json(&v).unwrap_err();
        assert!(why.contains("version 1"), "{why}");
    }

    /// Slot records too: each field present and meaningful, and none
    /// before the pin.
    #[test]
    fn every_slot_record_has_a_meaning() {
        let good = serde_json::to_value(enrolled()).unwrap();
        assert!(read_json(&good).is_ok());
        let keys: Vec<String> = good["slots"][0]
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        for key in &keys {
            let mut v = good.clone();
            v["slots"][0].as_object_mut().unwrap().remove(key);
            assert!(read_json(&v).is_err(), "slot {key} missing read as {v}");
        }
        let damaged = |change: &dyn Fn(&mut Json)| {
            let mut v = good.clone();
            change(&mut v);
            read_json(&v)
        };
        assert!(damaged(&|v| v["slots"][0]["slot"] = json!("abcd")).is_err());
        assert!(damaged(&|v| v["slots"][0]["identity"] = json!("not hex")).is_err());
        // Hex, but no public key: short, or 65 bytes not on the curve.
        assert!(damaged(&|v| v["slots"][0]["identity"] = json!("ab")).is_err());
        assert!(damaged(&|v| v["slots"][0]["identity"] = json!(hex(&[4; 65]))).is_err());
        assert!(damaged(&|v| v["slots"][0]["slot"] = json!(hex(&[6; 33]))).is_err());
        assert!(damaged(&|v| v["slots"][0]["manifest"] = json!(hex(&[7; 31]))).is_err());
        assert!(damaged(&|v| v["slots"][0]["manifest"] = json!("")).is_err());
        assert!(damaged(&|v| v["slots"][0]["version"] = json!(0)).is_err());
        assert!(
            damaged(&|v| {
                let first = v["slots"][0].clone();
                v["slots"].as_array_mut().unwrap().push(first);
            })
            .is_err(),
            "the same slot twice"
        );
        assert!(
            damaged(&|v| {
                v["pin"] = json!({"state": "first_use"});
                v["statement"] = Json::Null;
                v["request"] = Json::Null;
                v["posted"] = json!(false);
            })
            .is_err(),
            "slots before the pin"
        );
    }

    /// The damaged file is kept aside before anything replaces it; if it
    /// cannot be, it stays as it is and the damage stays.
    #[test]
    fn a_damaged_state_is_kept_aside_before_it_is_replaced() {
        let dir = temp_dir("damaged");
        std::fs::write(dir.join(ACCOUNT_FILE), b"{ torn").unwrap();
        let account = Account::new(&dir, KeyStorage::InsecureFile, "test", Some([7; 16]));
        // The backup cannot be written (a folder is in the way): nothing
        // changes.
        let blocked = dir.join("in-the-way");
        std::fs::create_dir_all(blocked.join("inside")).unwrap();
        assert!(account.settle_damage_to(&blocked).is_err());
        assert_eq!(std::fs::read(dir.join(ACCOUNT_FILE)).unwrap(), b"{ torn");
        assert!(account.damaged.lock().unwrap().is_some());
        // It can: the copy first, then the lost state of that link.
        let backup = dir.join("kept");
        account.settle_damage_to(&backup).unwrap();
        assert_eq!(std::fs::read(&backup).unwrap(), b"{ torn");
        let now = read_state(Some(std::fs::read(dir.join(ACCOUNT_FILE))), true).unwrap();
        assert_eq!(
            now.pin,
            Pin::Lost {
                endpoint: Some(hex(&[7; 16]))
            }
        );
        assert!(lost_for(&now, Some([7; 16])));
        assert!(!lost_for(&now, Some([8; 16])), "a new link is not lost");
        assert!(!lost_for(&now, None));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn groups_slots_concurrent_fresh_lists_share_one_fetch() {
        let dir = temp_dir("groups-fresh");
        let account = Account::new(&dir, KeyStorage::InsecureFile, "test", None);
        let fetches = std::sync::atomic::AtomicUsize::new(0);
        let fetch = || async {
            fetches.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(50)).await;
            Err::<FreshList, _>(Failure::Bad("no list".into()))
        };
        let (a, b, c) = tokio::join!(
            account.coalesced([1; CHALLENGE_LEN], fetch),
            account.coalesced([1; CHALLENGE_LEN], fetch),
            account.coalesced([1; CHALLENGE_LEN], fetch)
        );
        assert_eq!(fetches.load(Ordering::SeqCst), 1, "one fetch for all three");
        assert!(a.is_err() && b.is_err() && c.is_err());
        // A request that comes after it finished fetches again.
        let _ = account.coalesced([1; CHALLENGE_LEN], fetch).await;
        assert_eq!(fetches.load(Ordering::SeqCst), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn groups_slots_fresh_fetches_for_other_challenges_run_side_by_side() {
        let dir = temp_dir("groups-fresh-parallel");
        let account = Account::new(&dir, KeyStorage::InsecureFile, "test", None);
        let running = std::sync::atomic::AtomicUsize::new(0);
        let most = std::sync::atomic::AtomicUsize::new(0);
        let fetch = || async {
            let now = running.fetch_add(1, Ordering::SeqCst) + 1;
            most.fetch_max(now, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(50)).await;
            running.fetch_sub(1, Ordering::SeqCst);
            Err::<FreshList, _>(Failure::Bad("no list".into()))
        };
        let _ = tokio::join!(
            account.coalesced([1; CHALLENGE_LEN], fetch),
            account.coalesced([2; CHALLENGE_LEN], fetch),
            account.coalesced([3; CHALLENGE_LEN], fetch)
        );
        assert_eq!(
            most.load(Ordering::SeqCst),
            3,
            "no fetch waited for another"
        );
        assert!(
            account.fresh.lock().unwrap().is_empty(),
            "nothing left behind"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn groups_slots_drop_online_forgets_fresh_fetches_in_flight() {
        let dir = temp_dir("groups-fresh-drop");
        let account = Account::new(&dir, KeyStorage::InsecureFile, "test", None);
        let gate = tokio::sync::Notify::new();
        let fetches = std::sync::atomic::AtomicUsize::new(0);
        let slow = || async {
            fetches.fetch_add(1, Ordering::SeqCst);
            gate.notified().await;
            Err::<FreshList, _>(Failure::NotLinked)
        };
        let first = account.coalesced([1; CHALLENGE_LEN], slow);
        let check = async {
            tokio::task::yield_now().await;
            assert_eq!(account.fresh.lock().unwrap().len(), 1);
            // Unlinked meanwhile: nothing of it is kept for the next request.
            account.drop_online();
            assert!(account.fresh.lock().unwrap().is_empty());
            gate.notify_one();
        };
        let (answer, ()) = tokio::join!(first, check);
        assert!(matches!(answer, Err(Failure::NotLinked)));
        // The same challenge after the drop fetches anew.
        let again = || async {
            fetches.fetch_add(1, Ordering::SeqCst);
            Err::<FreshList, _>(Failure::Bad("no list".into()))
        };
        let _ = account.coalesced([1; CHALLENGE_LEN], again).await;
        assert_eq!(fetches.load(Ordering::SeqCst), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn groups_slots_another_challenge_is_never_answered_by_a_shared_fetch() {
        let dir = temp_dir("groups-fresh-other");
        let account = Account::new(&dir, KeyStorage::InsecureFile, "test", None);
        let fetches = std::sync::atomic::AtomicUsize::new(0);
        let fetch = || async {
            fetches.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(50)).await;
            Err::<FreshList, _>(Failure::Bad("no list".into()))
        };
        let _ = tokio::join!(
            account.coalesced([1; CHALLENGE_LEN], fetch),
            account.coalesced([2; CHALLENGE_LEN], fetch)
        );
        assert_eq!(fetches.load(Ordering::SeqCst), 2, "one fetch per challenge");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn fresh_list() -> FreshList {
        FreshList {
            account: AccountId([2; 16]),
            list: VerifiedList {
                order: Order {
                    epoch: 1,
                    sequence: 4,
                },
                issued_at: UnixTime(100),
                not_after: UnixTime(9_000),
                list_not_after: UnixTime(9_000),
                members: Vec::new(),
                members_digest: [0; 32],
            },
            bytes: vec![1, 2],
            chain: vec![vec![3]],
            verified_at: 500,
            proof: vec![4, 5, 6],
            proved_at: 499,
        }
    }

    #[test]
    fn groups_slots_a_fresh_request_plus_refuses_is_unavailable() {
        let invalid = Failure::Plus(super::super::proto::PlusError {
            status: 400,
            code: "invalid".into(),
            retry_after: None,
        });
        let e = fresh_answer(Err(invalid), None, Some(1)).unwrap_err();
        assert_eq!(e.local_code(), Some("unavailable"));
        assert!(e.to_string().contains("invalid"));
    }

    #[test]
    fn groups_slots_a_fresh_answer_carries_the_proof_and_when_plus_answered() {
        let v = fresh_answer(Ok(fresh_list()), None, Some(7)).unwrap();
        assert_eq!(v["state"], "ok");
        assert_eq!(v["fresh"], true);
        assert_eq!(
            v["fresh_envelope"],
            super::super::client::base64url(&[4, 5, 6])
        );
        assert_eq!(v["issued_at"], 499, "when Plus answered the challenge");
        assert_eq!(v["list_issued_at"], 100);
        assert_eq!(v["verified_online_at"], 500);
        assert_eq!(v["link"], 7);
        // No proof, or one that does not verify: a failure, never `ok`.
        let refused = Failure::Bad("Plus sent no fresh proof".into());
        assert_eq!(
            fresh_answer(Err(refused.clone()), None, Some(7)),
            Err(refused)
        );
    }

    #[test]
    fn groups_slots_a_fresh_list_is_never_the_one_in_memory() {
        // Plus down: the failure, whatever list is held.
        let outage = Failure::Plus(super::super::proto::PlusError {
            status: 503,
            code: "unavailable".into(),
            retry_after: None,
        });
        assert_eq!(
            fresh_answer(Err(outage.clone()), None, Some(3)),
            Err(outage)
        );
        // Unlinked meanwhile: `none`, for the link the request was for.
        let v = fresh_answer(Err(Failure::NotLinked), Some("aa".into()), Some(3)).unwrap();
        assert_eq!(v, json!({"state": "none", "account": "aa", "link": 3}));
        let v = fresh_answer(
            Err(Failure::local("key_changed", "new chain")),
            None,
            Some(3),
        )
        .unwrap();
        assert_eq!(v["state"], "key_changed");
    }

    #[test]
    fn groups_slots_online_list_is_memory_only_and_goes_with_the_link() {
        let dir = temp_dir("groups-online");
        let account = Account::new(&dir, KeyStorage::InsecureFile, "test", None);
        assert!(account.online().is_none(), "none before a list is verified");
        let key =
            mousse_net_core::identity::SoftwareKey::generate(&mut mousse_net_io::rng::os_rng())
                .public_key();
        *account.online.lock().unwrap() = Some(OnlineList {
            link: [1; 16],
            gen: 0,
            list: VerifiedList {
                order: Order {
                    epoch: 1,
                    sequence: 1,
                },
                issued_at: UnixTime(1),
                not_after: UnixTime(2),
                list_not_after: UnixTime(2),
                members: Vec::new(),
                members_digest: [0; 32],
            },
            me: Me {
                account: AccountId([2; 16]),
                endpoint: EndpointId([1; 16]),
                identity: key,
                agreement: key,
                kind: AccountKind::Computer,
            },
            bytes: vec![1],
            verified_at: 1,
            expired: false,
        });
        let file = dir.join(super::super::groups_slots::FILE);
        std::fs::write(&file, b"sealed").unwrap();
        // A restart restores nothing of it.
        let restarted = Account::new(&dir, KeyStorage::InsecureFile, "test", None);
        assert!(restarted.online().is_none());
        assert!(account.online().is_some());
        // A new link (an unlink, another account): it goes, and so does the
        // Groups slot state of the old link.
        account.new_link_generation();
        assert!(account.online().is_none());
        assert!(!file.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn clearing_the_confirmation_stops_slot_work_in_flight() {
        let dir = std::env::temp_dir().join(format!(
            "mousse-account-rev-{}-{}",
            std::process::id(),
            hex(&random_bytes::<4>())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let account = Account::new(&dir, KeyStorage::InsecureFile, "test", None);
        let link = [1; 16];
        assert!(account.ticket(link).is_none(), "nothing confirmed yet");
        account.confirm(link, Vec::new());
        let ticket = account.ticket(link).unwrap();
        assert!(account.holds(ticket));
        // A new key chain (or a list that cannot count) clears it: the
        // batch started under it sends and commits nothing more, even once
        // a later list confirms the same clients again.
        account.unconfirm();
        assert!(!account.holds(ticket));
        account.confirm(link, Vec::new());
        assert!(!account.holds(ticket));
        let record = SlotRecord {
            slot: "aa".into(),
            identity: "bb".into(),
            version: 1,
            manifest: String::new(),
            deleting: false,
            pending: true,
        };
        assert!(!account.update_if(ticket, |f| f.slots.push(record)).unwrap());
        assert!(account.snapshot().slots.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn slot_work_from_an_old_link_commits_nothing() {
        let dir = std::env::temp_dir().join(format!(
            "mousse-account-gen-{}-{}",
            std::process::id(),
            hex(&random_bytes::<4>())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let account = Account::new(&dir, KeyStorage::InsecureFile, "test", None);
        account.confirm([1; 16], Vec::new());
        let old = account.ticket([1; 16]).unwrap();
        account.new_link_generation();
        let done = account
            .update_if(old, |f| {
                f.slots.push(SlotRecord {
                    slot: "aa".into(),
                    identity: "bb".into(),
                    version: 1,
                    manifest: String::new(),
                    deleting: false,
                    pending: true,
                })
            })
            .unwrap();
        assert!(!done);
        assert!(account.snapshot().slots.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Answers that change state are checked against the current link
    /// once they arrive: a key chain fetched for a link that has since
    /// moved on pins nothing, and a slot answer for another link commits
    /// nothing.
    #[tokio::test(flavor = "multi_thread")]
    async fn answers_for_a_link_that_moved_on_change_nothing() {
        let standin = crate::plus::plus_standin::PlusStandIn::start();
        let dir = crate::plus::tests::temp_dir("account-moved");
        let (plus, _rx) = crate::plus::tests::linked(&standin, &dir).await;
        let link = plus.endpoint_id().unwrap();
        let account = Account::new(&dir, KeyStorage::InsecureFile, "test", Some(link));
        account
            .update(|f| {
                f.endpoint = Some(hex(&link));
                f.account = Some(hex(&[0xac; 16]));
            })
            .unwrap();
        let bound = Bound::new(&plus, &account, link, 0);
        assert!(bound.holds());
        // The link moves on while the chain is on its way.
        account.new_link_generation();
        // A stale answer, error or not, is the moved binding's.
        let stale: Result<(), Failure> = Err(Failure::Bad("late".into()));
        assert!(bound.settle(stale).is_err_and(|e| is_moved(&e)));
        let keys = keys(&bound).await;
        assert!(keys.as_ref().is_err_and(is_moved), "{:?}", keys.err());
        assert_eq!(standin.request_count("/v1/account/keys"), 1);
        assert!(first_use(&bound).await.is_err_and(|e| is_moved(&e)));
        assert_eq!(account.snapshot().pin, Pin::FirstUse);
        // A slot answer under another link than the one held now.
        account.confirm(link, Vec::new());
        let mut other = link;
        other[0] ^= 1;
        let fence = Fence {
            plus: &plus,
            account: &account,
            ticket: account.ticket(link).unwrap(),
            link: other,
        };
        assert!(!fence.update(|f| f.posted = true).unwrap());
        assert!(!account.snapshot().posted);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Timing (deadline, installed list, half-life) belongs to one account
    /// binding: a new binding starts afresh even for a list whose expiry is
    /// the same or earlier, and a late write from the old one changes
    /// nothing.
    #[test]
    fn a_new_binding_starts_its_timing_afresh() {
        let dir = temp_dir("timing");
        let account = Account::new(&dir, KeyStorage::InsecureFile, "test", None);
        // Binding 0: a list to 1 060, issued 1 000, checked at wall 1 000 /
        // mono 5 000: deadline 65 000, half-life 35 000.
        assert_eq!(
            account.note_deadline(0, 1_060, 1_000, (1_000, 5_000)),
            Some(65_000)
        );
        assert_eq!(
            account.note_installed(0, b"a", 1_060, 1_000, (1_000, 5_000)),
            Some(35_000)
        );
        // The same list again in the same binding: the earliest stays.
        assert_eq!(
            account.note_deadline(0, 1_060, 1_000, (990, 15_000)),
            Some(65_000)
        );
        assert_eq!(
            account.note_installed(0, b"a", 1_060, 1_000, (990, 15_000)),
            Some(35_000)
        );
        // The binding ends (a new link): binding 1.
        account.reset_timing(1);
        assert!(account.timing().installed.is_none());
        assert!(account.timing().deadline.is_none());
        // A late write from binding 0 changes nothing.
        assert_eq!(
            account.note_installed(0, b"a", 1_060, 1_000, (1_000, 5_000)),
            None
        );
        assert_eq!(account.note_deadline(0, 1_060, 1_000, (1_000, 5_000)), None);
        assert!(account.timing().installed.is_none());
        // Binding 1's own list, same expiry, at mono 50 000: fresh, not the
        // old cutoffs.
        assert_eq!(
            account.note_deadline(1, 1_060, 1_000, (1_000, 50_000)),
            Some(110_000)
        );
        assert_eq!(
            account.note_installed(1, b"b", 1_060, 1_000, (1_000, 50_000)),
            Some(80_000)
        );
        // An earlier expiry too.
        account.reset_timing(2);
        assert_eq!(
            account.note_installed(2, b"c", 1_040, 1_000, (1_000, 60_000)),
            Some(80_000)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_updates_never_lose_the_checkpoint() {
        let dir = std::env::temp_dir().join(format!(
            "mousse-account-state-{}-{}",
            std::process::id(),
            hex(&random_bytes::<4>())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let account = Account::new(&dir, KeyStorage::InsecureFile, "test", None);
        let a = account.clone();
        let seen = std::thread::spawn(move || {
            for t in 1..=200u64 {
                a.update(|f| f.posted = t % 2 == 0).unwrap();
            }
        });
        account
            .update(|f| {
                f.checkpoint = Some(Checkpoint {
                    epoch: 1,
                    sequence: 8,
                    digest: [7; 32],
                    not_after: 99,
                })
            })
            .unwrap();
        seen.join().unwrap();
        let on_disk: StateFile =
            serde_json::from_slice(&std::fs::read(dir.join(ACCOUNT_FILE)).unwrap()).unwrap();
        assert_eq!(last_of(&on_disk).unwrap().order.sequence, 8);
        assert!(on_disk.posted);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A pending account phone blocked through any other grant op (here
    /// the host's deny, as `grant.deny` or the control socket call it)
    /// loses its card at once, as `denied`.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_block_through_another_op_ends_the_card_as_denied() {
        use mousse_net_core::grants::OwnerRef;
        use mousse_net_core::identity::SoftwareKey;
        use mousse_net_core::pairing::CpaceExchangeFactory;
        use mousse_net_io::rng::os_rng;
        use mousse_net_io::{Host, HostConfig, SystemClock};
        let dir = crate::plus::tests::temp_dir("account-block-other-op");
        let host_key = SoftwareKey::generate(&mut os_rng());
        let clock = Arc::new(SystemClock::new());
        let config = HostConfig {
            name: "host".into(),
            state_dir: None,
            owner: OwnerRef::from_bytes([7; 16]),
            limits: mousse_net_io::Limits::DEFAULT,
            clock: clock.clone(),
            ticket_identity: None,
            streams: None,
        };
        let (host, _events) =
            Host::new(Arc::new(host_key.clone()), config, CpaceExchangeFactory).unwrap();
        let removal = crate::revoke::Removal::start(host.clone(), &dir);
        let (engine, mut rx) = Engine::new(
            host.clone(),
            removal,
            Arc::new(host_key.clone()),
            clock.clone(),
            dir.clone(),
        );
        // The account lists this computer and a phone it has not allowed.
        let phone_key = SoftwareKey::generate(&mut os_rng());
        let now = UnixTime(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        );
        let member = |k: &SoftwareKey, e: u8, kind| {
            let st = MemberStatement {
                account: AccountId([5; 16]),
                endpoint: EndpointId([e; 16]),
                plus_key: k.public_key(),
                identity: k.public_key(),
                agreement: k.public_key(),
                kind,
                issued_at: now,
            };
            SignedMember::sign(st, k).unwrap()
        };
        let me_m = member(&host_key, 1, AccountKind::Computer);
        let s = me_m.statement();
        let me = Me {
            account: s.account,
            endpoint: s.endpoint,
            identity: s.identity,
            agreement: s.agreement,
            kind: s.kind,
        };
        let not_after = UnixTime(now.0 + 3_600);
        let list = VerifiedList {
            order: Order {
                epoch: 1,
                sequence: 1,
            },
            issued_at: now,
            not_after,
            list_not_after: not_after,
            members: [me_m, member(&phone_key, 2, AccountKind::ClientApp)]
                .into_iter()
                .map(|member| mousse_net_core::account::ListMember {
                    member,
                    platform: "Android".into(),
                })
                .collect(),
            members_digest: [0; 32],
        };
        host.sync_account(&list, &me, None).2.unwrap();
        let account = Account::new(&dir, KeyStorage::InsecureFile, "test-endpoint", None);
        account.announce(&engine);
        let card = rx.recv().await.unwrap();
        assert_eq!(
            (card["ev"].clone(), card["kind"].clone()),
            (json!("approval"), json!("account"))
        );
        // Blocked elsewhere: the next look ends the card as denied.
        host.deny(phone_key.public_key()).unwrap();
        account.announce(&engine);
        let ended = rx.recv().await.unwrap();
        assert_eq!(ended["ev"], "approval.ended", "{ended}");
        assert_eq!(ended["request"], card["request"]);
        assert_eq!(ended["reason"], "denied");
        let _ = std::fs::remove_dir_all(&dir);
    }
    // ----- account.groups.list {fresh} through the Plus stand-in --------

    use crate::plus::plus_standin::{FreshProof, PlusStandIn};

    /// A computer linked at the stand-in with what the fresh path needs:
    /// its account and endpoint, the account key pinned, and its member
    /// statement posted, so the list the stand-in signs names it. Nothing
    /// is verified online yet.
    struct FreshSetup {
        standin: PlusStandIn,
        plus: Arc<Plus>,
        engine: Arc<Engine>,
        account: Arc<Account>,
        endpoint: [u8; 16],
        pin: KeyPin,
        dir: PathBuf,
        _events: (
            tokio::sync::mpsc::UnboundedReceiver<Json>,
            tokio::sync::mpsc::UnboundedReceiver<Json>,
        ),
    }

    async fn fresh_setup(tag: &str) -> FreshSetup {
        use mousse_net_core::grants::OwnerRef;
        use mousse_net_core::identity::SoftwareKey;
        use mousse_net_core::pairing::CpaceExchangeFactory;
        use mousse_net_io::rng::os_rng;
        use mousse_net_io::{Host, HostConfig, SystemClock};
        let standin = PlusStandIn::start();
        let dir = crate::plus::tests::temp_dir(tag);
        let (plus, plus_events) = crate::plus::tests::linked(&standin, &dir).await;
        let host_key = SoftwareKey::generate(&mut os_rng());
        let clock = Arc::new(SystemClock::new());
        let config = HostConfig {
            name: "host".into(),
            state_dir: None,
            owner: OwnerRef::from_bytes([7; 16]),
            limits: mousse_net_io::Limits::DEFAULT,
            clock: clock.clone(),
            ticket_identity: None,
            streams: None,
        };
        let (host, _host_events) =
            Host::new(Arc::new(host_key.clone()), config, CpaceExchangeFactory).unwrap();
        let removal = crate::revoke::Removal::start(host.clone(), &dir);
        let (engine, engine_events) = Engine::new(
            host,
            removal,
            Arc::new(host_key.clone()),
            clock,
            dir.clone(),
        );
        let (account_id, endpoint) = plus.account_ids().await.unwrap();
        let account = Account::new(
            &dir,
            KeyStorage::InsecureFile,
            "test-endpoint",
            Some(endpoint),
        );
        let pin = KeyPin::first_use(&plus.account_keys().await.unwrap()).unwrap();
        let key = hex(&pin.to_cbor());
        account
            .update(|f| {
                f.endpoint = Some(hex(&endpoint));
                f.account = Some(hex(&account_id));
                f.pin = Pin::Pinned { key };
            })
            .unwrap();
        let statement = MemberStatement {
            account: AccountId(account_id),
            endpoint: EndpointId(endpoint),
            plus_key: plus.key().unwrap().public_key(),
            identity: host_key.public_key(),
            agreement: account.agreement().unwrap().public_key(),
            kind: AccountKind::Computer,
            issued_at: engine.clock.now(),
        };
        let member = SignedMember::sign(statement, &host_key).unwrap();
        plus.account_member(random_bytes::<16>(), member.envelope())
            .await
            .unwrap();
        FreshSetup {
            standin,
            plus,
            engine,
            account,
            endpoint,
            pin,
            dir,
            _events: (plus_events, engine_events),
        }
    }

    const CHALLENGE: [u8; CHALLENGE_LEN] = [0x42; CHALLENGE_LEN];

    /// A refused fresh fetch: an error (the op answers `unavailable`, with
    /// no list or chain), nothing of it kept, and a plain list request
    /// after it still has no list (none was verified online).
    async fn refused_fresh(proof: FreshProof, why: &str, tag: &str) {
        let s = fresh_setup(tag).await;
        s.standin.set_fresh_proof(proof);
        let answer = s
            .account
            .groups_list_fresh(&s.engine, &s.plus, CHALLENGE)
            .await;
        let e = answer.expect_err("a refused proof is never an answer");
        assert!(matches!(e, Failure::Bad(_)), "{e:?}");
        assert_eq!(e.local_code(), None, "not a list state: unavailable");
        // Refused for the proof itself: the list before it checked out.
        assert!(e.to_string().contains(why), "{e}");
        // The failure names no list or key chain.
        let chain = s.plus.account_keys().await.unwrap();
        let text = format!("{e} {e:?}");
        for k in &chain {
            assert!(!text.contains(&super::super::client::base64url(k)));
        }
        assert!(s.account.fresh.lock().unwrap().is_empty(), "nothing cached");
        assert!(s.account.online().is_none());
        let plain = s.account.groups_list(&s.engine, &s.plus).await.unwrap();
        assert_eq!(plain["state"], "none", "{plain}");
        assert!(plain.get("list").is_none() && plain.get("chain").is_none());
        let _ = std::fs::remove_dir_all(&s.dir);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn groups_fresh_a_proof_signed_by_another_key_is_refused() {
        refused_fresh(
            FreshProof::ForeignSignature,
            "fresh proof signature does not verify",
            "fresh-foreign",
        )
        .await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn groups_fresh_a_proof_under_an_unpinned_key_is_refused() {
        refused_fresh(
            FreshProof::UnpinnedKey,
            "fresh proof signed by an unpinned key",
            "fresh-unpinned",
        )
        .await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn groups_fresh_a_proof_for_another_challenge_is_refused() {
        refused_fresh(
            FreshProof::OtherChallenge,
            "fresh proof is for another challenge",
            "fresh-challenge",
        )
        .await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn groups_fresh_a_proof_for_another_endpoint_is_refused() {
        refused_fresh(
            FreshProof::OtherEndpoint,
            "fresh proof is for another endpoint",
            "fresh-endpoint",
        )
        .await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn groups_fresh_an_unlink_while_plus_answers_gives_none_for_the_old_link() {
        let s = fresh_setup("fresh-unlink").await;
        // The answer is held while the link changes.
        s.standin.set_answer_delay_ms("/v1/account/devices", 500);
        let old = s.plus.link_generation();
        assert!(old.is_some());
        let fetch = s.account.groups_list_fresh(&s.engine, &s.plus, CHALLENGE);
        let unlink = async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            s.plus.unlink().await.unwrap();
        };
        let (answer, ()) = tokio::join!(fetch, unlink);
        let v = answer.unwrap();
        assert_eq!(v["state"], "none", "{v}");
        assert_eq!(v["link"], json!(old), "the answer is the old link's");
        assert_ne!(s.plus.link_generation(), old);
        assert!(v.get("list").is_none() && v.get("chain").is_none());
        assert!(s.account.fresh.lock().unwrap().is_empty(), "nothing cached");
        assert!(s.account.online().is_none());
        let _ = std::fs::remove_dir_all(&s.dir);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn groups_fresh_a_valid_proof_answers_ok_with_it() {
        let s = fresh_setup("fresh-valid").await;
        let before = s.engine.clock.now().0;
        let v = s
            .account
            .groups_list_fresh(&s.engine, &s.plus, CHALLENGE)
            .await
            .unwrap();
        let after = s.engine.clock.now().0;
        assert_eq!(v["state"], "ok", "{v}");
        assert_eq!(v["fresh"], true);
        let decode =
            |k: &str| crate::plus::plus_standin::base64url_decode(v[k].as_str().unwrap()).unwrap();
        let proof = decode("fresh_envelope");
        let list = decode("list");
        // The answer's issue time is the proof's, which checks out against
        // the same challenge, list and endpoint.
        let proved = verify_fresh(
            &proof,
            &list,
            &CHALLENGE,
            &s.pin,
            EndpointId(s.endpoint),
            UnixTime(after),
            skew(),
        )
        .unwrap();
        assert_eq!(v["issued_at"], json!(proved.0));
        assert!((before..=after).contains(&proved.0));
        assert!(v["list_issued_at"].is_u64());
        assert!(v["chain"].is_array());
        // A fresh answer is never kept as the list verified online.
        assert!(s.account.fresh.lock().unwrap().is_empty());
        let plain = s.account.groups_list(&s.engine, &s.plus).await.unwrap();
        assert_eq!(plain["state"], "none", "{plain}");
        let _ = std::fs::remove_dir_all(&s.dir);
    }
}
