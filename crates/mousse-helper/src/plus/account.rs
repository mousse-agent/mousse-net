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
//! - **Time.** A list lets a device in for the first time only until its
//!   `not after` on the wall clock, and until a deadline on the monotonic
//!   clock that never moves later for the same list, enforced by the host
//!   at its gate.
//! - **An outage cuts nobody off (§5.3).** Devices let in before keep their
//!   access past that time. The last list that verified is kept on disk
//!   with the key it verified under ([`Kept`]), saved in one step with the
//!   replay checkpoint, and is in force again right after a restart
//!   ([`Account::restore`]), for the devices let in before only. Only a
//!   newer signed list, a sign-out here or a removal here ends a link.
//! - **The account's computers tell each other** ([`super::list_share`]):
//!   each hands the other its list and the key chain; the newer list counts
//!   on both, never an older one ([`Account::take_from_peer`]).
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

use mousse_net_core::account::{
    caller_key, pair_secret, verify_approval, verify_kept_list, verify_list, verify_peer_list,
    AccountId, AccountKind, AgreementKey, Approval, ChainError, EndpointId, KeyPin, Last,
    ListError, Me, MemberStatement, Order, SignedApproval, SignedMember, VerifiedList,
    ACCOUNT_KEY_CHAIN_MAX,
};
use mousse_net_core::cbor::{Fields, Value};
use mousse_net_core::identity::IdentityPublicKey;
use mousse_net_core::pairmail::{self, PairSecret};
use mousse_net_core::time::UnixTime;
use mousse_net_core::Millis;
use mousse_net_io::host::AllowError;
use mousse_net_io::keystore::{IdentityStore, KeyStorage};
use mousse_net_io::rng::random_bytes;
use mousse_net_io::store::{hex, identity_from_hex, short_id, unhex, write_atomic};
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

/// 2: every field required at every depth, unknown fields refused. 3: the
/// last list and the key chain are kept.
const FILE_VERSION: u32 = 3;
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
    /// The list the checkpoint is of, as it was signed: in force again after
    /// a restart (§5.3). `null` before the first list, and once a newer one
    /// left this computer out.
    #[serde(deserialize_with = "present")]
    kept: Option<Kept>,
    /// The key chain the pin was read from (envelopes, hex), for the
    /// account's other computers.
    chain: Vec<String>,
    /// The pinned key is gone from Plus's chain; only a new link clears it.
    key_changed: bool,
    /// The directory slots this computer wrote for its client apps, by
    /// slot id (empty before the pin).
    slots: Vec<SlotRecord>,
    /// Devices (endpoint ids) known to have left while the list in force
    /// still names them: one said itself that it signed out, or was taken
    /// off here. They count as not listed, until a list leaves them out.
    left: Vec<String>,
    /// Devices taken off the Mousse ID here that Plus has not confirmed
    /// yet, oldest first. Kept across a sign-out and a new link.
    removing: Vec<Removing>,
}

/// A device taken off the Mousse ID on this computer.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Removing {
    /// The account it was on (hex): a sign-out keeps what waits, for the
    /// next sign-in to the same one.
    account: String,
    /// Its membership (hex).
    pub endpoint: String,
    pub identity: String,
    /// What it was called here.
    name: String,
    /// A computer, so one that can be told directly.
    pub computer: bool,
    at: u64,
    /// Its pairing with this computer, if it has one, is still to be ended.
    unpair: bool,
}

/// The last list that verified.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Kept {
    /// Its envelope (hex).
    list: String,
    /// The pin it verified under (`KeyPin` CBOR, hex): a later rotation of
    /// the account key ends nobody's access here.
    key: String,
}

/// The kept list, without the devices known to have left since, and its
/// envelope.
fn read_kept(kept: &Kept, file: &StateFile, me: &Me) -> Result<(VerifiedList, Vec<u8>), String> {
    let (mut v, list) = read_kept_whole(kept, me)?;
    without_left(&mut v, file);
    Ok((v, list))
}

/// The kept list as it was signed.
fn read_kept_whole(kept: &Kept, me: &Me) -> Result<(VerifiedList, Vec<u8>), String> {
    let list = unhex(&kept.list).map_err(|e| e.to_string())?;
    let v = verify_kept_list(&list, &pin_key(&kept.key)?, me).map_err(|e| e.to_string())?;
    Ok((v, list))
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
    /// Plus itself served the list in this run: only then is a slot deleted.
    live: bool,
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
                || f.kept.is_some()
                || !f.chain.is_empty()
                || !f.slots.is_empty()
            {
                return Err("enrolment went past first use, but no key is pinned".into());
            }
            left_agree(f)?;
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
            if let Some(kept) = &f.kept {
                if f.checkpoint.is_none() {
                    return Err("a list is kept, but no checkpoint".into());
                }
                unhex(&kept.list).map_err(|_| "kept list is not hex")?;
                pin_key(&kept.key)?;
            }
            if f.chain.len() > ACCOUNT_KEY_CHAIN_MAX || f.chain.iter().any(|l| unhex(l).is_err()) {
                return Err("the key chain is not a list of envelopes".into());
            }
            left_agree(f)?;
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

/// [`validate`] for the devices that left or were taken off.
fn left_agree(f: &StateFile) -> Result<(), String> {
    let taken = f.removing.iter().flat_map(|r| [&r.endpoint, &r.account]);
    if f.left
        .iter()
        .chain(taken)
        .any(|e| fixed::<16>(&Some(e.clone())).is_none())
    {
        return Err("a device that left is not an id".into());
    }
    if f.removing
        .iter()
        .any(|r| identity_from_hex(&r.identity).is_err())
    {
        return Err("a device taken off has no public key".into());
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
    /// The last signed list is in force, but Plus does not confirm it: not
    /// yet since the start, or the last round failed (why). The devices let
    /// in before have their access.
    Kept(String),
    /// Plus started a new account key chain: sign in again.
    KeyChanged,
    /// The last round failed, and no list is in force.
    Error(String),
}

impl State {
    fn word(&self) -> &'static str {
        match self {
            State::Off => "off",
            State::SignedOut => "signed_out",
            State::Unsupported => "unsupported",
            State::Active => "active",
            State::Kept(_) => "kept",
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
    /// Wakes the provisioning worker: the confirmed clients changed.
    provision: tokio::sync::Notify,
    /// The link (endpoint id) whose client list a verified list confirmed
    /// in this run, and whether Plus itself served that list: until then,
    /// provisioning does nothing, and before Plus did it deletes nothing
    /// (§7.2).
    confirmed: Mutex<Option<([u8; 16], bool)>>,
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
    /// Wakes the worker that takes devices off the Mousse ID.
    removal: tokio::sync::Notify,
    /// Counts what it finished.
    removals_done: tokio::sync::watch::Sender<u64>,
    /// Held while a list is checked and put in force, so one from Plus and
    /// one from another computer never pass each other.
    taking: Mutex<()>,
    /// The list in force, for the account's other computers
    /// ([`super::list_share`]).
    listed: tokio::sync::watch::Sender<Option<Arc<Listed>>>,
}

/// The list in force: its envelope, the key chain, and the account's other
/// computers on it.
pub struct Listed {
    list: Vec<u8>,
    chain: Vec<Vec<u8>>,
    computers: std::collections::BTreeSet<IdentityPublicKey>,
}

/// What a computer that is on no account sends in place of a list: its
/// membership `endpoint` ended, which the other one may still name.
fn signed_out_message(endpoint: [u8; 16]) -> Vec<u8> {
    crate::plus::proto::map(vec![(3, Value::Bytes(endpoint.to_vec()))])
}

/// Read a [`signed_out_message`]; `None` for any other.
fn read_signed_out(message: &[u8]) -> Option<[u8; 16]> {
    let mut f = Fields::decode(message).ok()?;
    let endpoint = f.bytes(3).ok()?;
    f.finish().ok()?;
    endpoint.try_into().ok()
}

/// The devices `file` says left count as not listed.
fn without_left(list: &mut VerifiedList, file: &StateFile) {
    // Must-fail control (tests only): the word of the device itself, or a
    // removal here, waits for the next list.
    if cfg!(mousse_control = "left-still-listed") {
        return;
    }
    list.members
        .retain(|m| !file.left.contains(&hex(&m.member.statement().endpoint.0)));
}

impl Listed {
    /// What another computer is told: `{1: list, 2: key chain}`.
    pub fn message(&self) -> Vec<u8> {
        crate::plus::proto::map(vec![
            (1, Value::Bytes(self.list.clone())),
            (
                2,
                Value::Array(self.chain.iter().cloned().map(Value::Bytes).collect()),
            ),
        ])
    }

    /// Whether `identity` is another computer of the account.
    pub fn names(&self, identity: &IdentityPublicKey) -> bool {
        self.computers.contains(identity)
    }
}

/// Read a [`Listed::message`].
fn read_listed(message: &[u8]) -> Result<(Vec<u8>, Vec<Vec<u8>>), String> {
    let mut f = Fields::decode(message).map_err(|e| e.to_string())?;
    let list = f.bytes(1).map_err(|e| e.to_string())?;
    let chain = f
        .array(2)
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(|v| match v {
            Value::Bytes(b) => Ok(b),
            _ => Err("a chain link is not bytes".to_owned()),
        })
        .collect::<Result<Vec<_>, _>>()?;
    f.finish().map_err(|e| e.to_string())?;
    if chain.len() > ACCOUNT_KEY_CHAIN_MAX {
        return Err("the key chain is too long".into());
    }
    Ok((list, chain))
}

/// The timing of the installed list, all of it scoped to one account
/// binding (the host's account epoch): a new binding starts with none, and
/// a write for another epoch changes nothing.
#[derive(Default)]
struct Timing {
    epoch: u64,
    /// The installed list's signed `not after` and its monotonic deadline
    /// (ms).
    deadline: Option<(u64, u64)>,
    /// When the list from Plus the host accepted reaches half its lifetime
    /// on the monotonic clock (ms).
    installed: Option<u64>,
    /// The earliest half-life seen for the latest signed expiry:
    /// `(not after, monotonic ms)`.
    half_life: Option<(u64, u64)>,
}

#[derive(Clone, Debug)]
struct Status {
    state: State,
    account: Option<[u8; 16]>,
    order: Option<Order>,
    /// When Plus signed the list in force, and until when it lets a new
    /// device in.
    issued_at: Option<u64>,
    not_after: Option<u64>,
    members: Vec<Json>,
}

impl Status {
    /// No list is in force.
    fn clear_list(&mut self) {
        self.members.clear();
        self.order = None;
        self.issued_at = None;
        self.not_after = None;
    }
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
                issued_at: None,
                not_after: None,
                members: Vec::new(),
            }),
            state: Mutex::new(state),
            timing: Mutex::new(Timing::default()),
            unsaved_revocation: AtomicBool::new(false),
            damaged: Mutex::new(damaged),
            pairs: Mutex::new(Vec::new()),
            provision: tokio::sync::Notify::new(),
            confirmed: Mutex::new(None),
            link_gen: std::sync::atomic::AtomicU64::new(0),
            confirm_rev: std::sync::atomic::AtomicU64::new(0),
            asked: Mutex::new(std::collections::BTreeMap::new()),
            shared: Arc::new(super::shared_allow::Shared::load(dir)),
            view: Mutex::new(None),
            fetch: tokio::sync::Notify::new(),
            removal: tokio::sync::Notify::new(),
            removals_done: tokio::sync::watch::Sender::new(0),
            taking: Mutex::new(()),
            listed: tokio::sync::watch::Sender::new(None),
        })
    }

    /// The list in force and its changes, for the account's other
    /// computers.
    pub fn listed(&self) -> tokio::sync::watch::Receiver<Option<Arc<Listed>>> {
        self.listed.subscribe()
    }

    /// Put the list kept on disk in force again (§5.3), before the host
    /// serves anything: every device on it that was let in here before has
    /// its access back, whatever the clock says and whether or not Plus
    /// answers. Nobody new gets in on it. Nothing happens when this
    /// computer is not signed in as it was then.
    pub fn restore(&self, engine: &Engine) {
        // Must-fail control (tests only): online first after every start.
        if cfg!(mousse_control = "account-list-not-kept") {
            return;
        }
        let _one = self.taking.lock().unwrap_or_else(|e| e.into_inner());
        let file = self.snapshot();
        let held = engine.plus().and_then(|p| p.endpoint_id());
        if held.is_none() || fixed::<16>(&file.endpoint) != held {
            return;
        }
        let (Some(kept), Some(me)) = (&file.kept, me_of(engine, self, &file)) else {
            return;
        };
        let (v, list) = match read_kept(kept, &file, &me) {
            Ok(checked) => checked,
            Err(why) => {
                applog::line(format!(
                    "account trust: the kept list does not count: {why}"
                ));
                return;
            }
        };
        self.status
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .account = Some(me.account.0);
        self.confirm_clients(&v, &me, false);
        let clocks = (engine.clock.now().0, engine.clock.mono().0);
        let epoch = engine.host.account_epoch();
        apply(
            engine,
            self,
            (&v, &me, &list),
            clocks,
            (epoch, &|| true),
            Source::Kept,
        );
        if file.key_changed {
            self.set_state(State::KeyChanged);
        }
    }

    /// Take the list another computer of the account handed over
    /// ([`Listed::message`]): in force here if it is newer than the one held
    /// and signed by a key that counts now, else ignored. Only from a
    /// computer on the list held here. Whether it took effect.
    pub fn take_from_peer(
        &self,
        engine: &Engine,
        peer: &IdentityPublicKey,
        message: &[u8],
    ) -> Result<bool, String> {
        let held = self.listed.borrow().clone();
        if !held.as_ref().is_some_and(|l| l.names(peer)) {
            return Err("not a computer of this account".into());
        }
        if let Some(ended) = read_signed_out(message) {
            let held = crate::peer::crash_point("sign-out-read");
            let _done = crate::peer::HoldDone::new("sign-out-read", held);
            // Must-fail control (tests only): whatever the list names it as.
            let now = self
                .endpoint_of(peer)
                .filter(|e| *e == ended || cfg!(mousse_control = "old-sign-out-ends-new-link"));
            return Ok(now.is_some_and(|e| self.note_left(engine, peer, e)));
        }
        let (list, chain) = read_listed(message)?;
        if held.is_some_and(|l| l.list == list) {
            return Ok(false);
        }
        let Some(plus) = engine.plus() else {
            return Ok(false);
        };
        let file = self.snapshot();
        let Some(me) = me_of(engine, self, &file) else {
            return Ok(false);
        };
        let bound = Bound::new(plus, self, me.endpoint.0, engine.host.account_epoch());
        if file.key_changed || !bound.holds() {
            return Ok(false);
        }
        match take(engine, &bound, &me, &list, Some(&chain), Source::Peer) {
            Ok(Taken::Installed { changed, .. }) => {
                if changed {
                    applog::line("account trust: a newer device list came from another computer");
                }
                Ok(changed)
            }
            Ok(Taken::Left) => {
                applog::line(
                    "account trust: a newer device list from another computer leaves this one out",
                );
                Ok(true)
            }
            Ok(Taken::Refused(ListError::Stale)) => Ok(false),
            Ok(Taken::Refused(e)) => Err(e.to_string()),
            Ok(Taken::NeedChain | Taken::KeyChanged) => Ok(false),
            Err(e) => Err(e.to_string()),
        }
    }

    /// The membership of the device `identity` on the list in force.
    pub fn endpoint_of(&self, identity: &IdentityPublicKey) -> Option<[u8; 16]> {
        let identity = hex(identity.as_bytes());
        let s = self.status.lock().unwrap_or_else(|e| e.into_inner());
        let member = s.members.iter().find(|m| m["identity"] == identity)?;
        fixed::<16>(&member["endpoint"].as_str().map(str::to_owned))
    }

    /// What to say in place of a list while this computer is on no account:
    /// which membership of it ended. `None` while it is on one, or has never
    /// been on any.
    pub fn signed_out(&self, engine: &Engine) -> Option<Vec<u8>> {
        // Read before it is known that nothing links this computer: a new
        // link replaces it.
        let file = self.snapshot();
        let of = match &file.pin {
            Pin::Lost { endpoint } => endpoint,
            _ => &file.endpoint,
        };
        fixed::<16>(of)
            .filter(|_| engine.signed_out())
            .map(signed_out_message)
    }

    /// Another computer of the account says that it took this one off it, as
    /// the member `endpoint`. Its own link with this computer ends here now,
    /// without waiting for Plus. Nothing changes when this computer is a
    /// member under another id by now.
    pub fn taken_off(&self, engine: &Engine, by: &IdentityPublicKey, endpoint: [u8; 16]) {
        let held = crate::peer::crash_point("taken-off-heard");
        let _done = crate::peer::HoldDone::new("taken-off-heard", held);
        // Must-fail control (tests only): a removal from before ends the
        // membership there is now.
        let own = (!cfg!(mousse_control = "old-removal-ends-new-link")).then_some(endpoint);
        if let Some(at) = self.endpoint_of(by) {
            if self.drop_member(engine, own, at, |_| {}).unwrap_or(true) {
                applog::line(format!(
                    "account trust: {} took this computer off the account",
                    short_id(by)
                ));
            }
        }
    }

    /// The device `identity` said that it is on no account any more, when
    /// this computer knew it as `endpoint`: its account link ends here now,
    /// and stays ended whatever list from before names it. A device that
    /// signed in again since has another endpoint, and is not touched.
    pub fn note_left(
        &self,
        engine: &Engine,
        identity: &IdentityPublicKey,
        endpoint: [u8; 16],
    ) -> bool {
        // Not saved: access is closed until it is, which is an end too.
        let gone = self
            .drop_member(engine, None, endpoint, |_| {})
            .unwrap_or(true);
        if gone {
            applog::line(format!(
                "account trust: {} signed out of the account",
                short_id(identity)
            ));
        }
        gone
    }

    /// `endpoint` left: written down with `also`, then its access and what
    /// is shown of it go, all at once. `own`: the membership of this
    /// computer that this is about, if it is about one. `false`: this
    /// computer has another one by now, or `endpoint` is not on the list in
    /// force. An error: not saved, and account access stays closed.
    fn drop_member(
        &self,
        engine: &Engine,
        own: Option<[u8; 16]>,
        endpoint: [u8; 16],
        also: impl FnOnce(&mut StateFile),
    ) -> Result<bool, Failure> {
        let _one = self.taking.lock().unwrap_or_else(|e| e.into_inner());
        let key = hex(&endpoint);
        let listed = {
            let s = self.status.lock().unwrap_or_else(|e| e.into_inner());
            s.members.iter().any(|m| m["endpoint"] == key)
        };
        let before = self.snapshot();
        let Some(me) =
            me_of(engine, self, &before).filter(|me| listed && me.endpoint.0 != endpoint)
        else {
            return Ok(false);
        };
        let mut named = true;
        let saved = self.update(|f| {
            named = own.is_none_or(|own| f.endpoint == Some(hex(&own)));
            if named {
                f.left.push(key.clone());
                also(f);
            }
        });
        if !named {
            return Ok(false);
        }
        if let Err(e) = saved {
            self.revocation_unsaved(engine, &e);
            return Err(e);
        }
        let file = self.snapshot();
        let kept = file.kept.as_ref().map(|k| read_kept(k, &file, &me));
        let v = match kept {
            Some(Ok((v, _))) => v,
            // No list to go by: what the account gave goes, until the next.
            _ => {
                drop_grants(engine, self, false);
                return Ok(true);
            }
        };
        if let Err(e) = engine.host.revoke_account_missing(&v, &me) {
            applog::line(format!("account trust: grant table not saved: {e}"));
        }
        let live = matches!(
            *self.confirmed.lock().unwrap_or_else(|e| e.into_inner()),
            Some((_, true))
        );
        self.confirm_clients(&v, &me, live);
        if let Some((_, view, _, _)) = &mut *self.view.lock().unwrap_or_else(|e| e.into_inner()) {
            view.members
                .retain(|m| m.member.statement().endpoint.0 != endpoint);
        }
        self.status
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .members
            .retain(|m| m["endpoint"] != key);
        self.listed.send_modify(|listed| {
            if let Some(l) = listed {
                *l = Arc::new(Listed {
                    list: l.list.clone(),
                    chain: l.chain.clone(),
                    computers: other_computers(&v, &me),
                });
            }
        });
        self.provision.notify_one();
        self.announce(engine);
        engine.event(json!({ "ev": "account" }));
        Ok(true)
    }

    // ----- Taking a device off the Mousse ID -------------------------------

    /// `plus.device.remove`: take the device `identity` off the Mousse ID.
    /// Its account link ends here now; Plus is told until it confirms
    /// ([`remove_devices`]). `None`: it is not on the Mousse ID. `name` is
    /// what the app shows for it, if this computer has one.
    pub fn remove_device(
        &self,
        engine: &Engine,
        identity: &IdentityPublicKey,
        name: Option<&str>,
    ) -> Result<Option<Removing>, Failure> {
        let key = hex(identity.as_bytes());
        // Read first: the removal is about the member of this link's list.
        let StateFile {
            account, endpoint, ..
        } = self.snapshot();
        let member = {
            let s = self.status.lock().unwrap_or_else(|e| e.into_inner());
            s.members.iter().find(|m| m["identity"] == key).cloned()
        };
        let (Some(member), Some(account), Some(own)) = (member, account, fixed::<16>(&endpoint))
        else {
            return Ok(None);
        };
        let text = |field: &str| member[field].as_str().unwrap_or_default().to_owned();
        let Some(endpoint) = fixed::<16>(&Some(text("endpoint"))) else {
            return Ok(None);
        };
        let entry = Removing {
            account,
            endpoint: hex(&endpoint),
            identity: key,
            name: name.map_or_else(|| text("platform"), str::to_owned),
            computer: text("kind") == "computer",
            at: engine.clock.now().secs(),
            unpair: true,
        };
        let kept = entry.clone();
        let done = self.drop_member(engine, Some(own), endpoint, |f| f.removing.push(kept))?;
        crate::peer::crash_point("device-taken-off");
        self.removal.notify_one();
        Ok(done.then_some(entry))
    }

    /// The pair material of the computer `identity`, taken off here and not
    /// confirmed by Plus: what calling it once more takes, only to tell it.
    fn parting(&self, engine: &Engine, identity: &IdentityPublicKey) -> Option<ClientPair> {
        let file = self.snapshot();
        let me = me_of(engine, self, &file)?;
        let (v, _) = read_kept_whole(file.kept.as_ref()?, &me).ok()?;
        let member = v
            .members
            .iter()
            .map(|m| m.member.statement())
            .filter(|s| s.identity == *identity)
            .find(|s| {
                let endpoint = hex(&s.endpoint.0);
                file.removing.iter().any(|r| r.endpoint == endpoint)
            })?;
        self.pairs_for(&me, std::slice::from_ref(member))
            .ok()?
            .pop()
    }

    /// The secret for a last call to `identity` ([`Account::parting`]).
    pub fn parting_outgoing(
        &self,
        engine: &Engine,
        identity: &IdentityPublicKey,
    ) -> Option<PairSecret> {
        self.parting(engine, identity)?.outbound
    }

    /// The caller key fingerprint `identity` calls with until it knows that
    /// it was taken off.
    pub fn parting_caller(
        &self,
        engine: &Engine,
        identity: &IdentityPublicKey,
    ) -> Option<[u8; 32]> {
        Some(self.parting(engine, identity)?.caller)
    }

    /// Changes whenever Plus confirmed a removal.
    pub fn removals_done(&self) -> tokio::sync::watch::Receiver<u64> {
        self.removals_done.subscribe()
    }

    /// The devices taken off here that Plus has not confirmed yet, as the
    /// app sees them.
    fn removing_json(&self) -> Vec<Json> {
        let of = |r: &Removing| json!({"identity": r.identity, "name": r.name, "account": r.account, "at": r.at});
        self.removing().iter().map(of).collect()
    }

    /// The devices taken off here that Plus has not confirmed yet.
    pub fn removing(&self) -> Vec<Removing> {
        self.snapshot().removing
    }

    /// The devices taken off here whose pairing is still to be ended.
    pub fn to_unpair(&self) -> Vec<(IdentityPublicKey, Removing)> {
        self.removing()
            .into_iter()
            .filter(|r| r.unpair)
            .filter_map(|r| Some((identity_from_hex(&r.identity).ok()?, r)))
            .collect()
    }

    /// The pairing with `identity` ended too: one made from now on stays.
    pub fn unpaired(&self, identity: &IdentityPublicKey) {
        if !self.to_unpair().iter().any(|(pin, _)| pin == identity) {
            return;
        }
        let identity = hex(identity.as_bytes());
        let saved = self.update(|f| {
            for r in f.removing.iter_mut().filter(|r| r.identity == identity) {
                r.unpair = false;
            }
        });
        if let Err(e) = saved {
            applog::line(format!("account trust: {e}"));
        }
    }

    /// Whether Plus confirmed the removal `taken`, waiting at most `within`
    /// for it. `None`: `identity` was not on the Mousse ID now, so any
    /// earlier removal of it from this same Mousse ID. One that waits for
    /// another Mousse ID says nothing here.
    pub async fn removal_confirmed(
        &self,
        identity: &IdentityPublicKey,
        taken: Option<&Removing>,
        within: Duration,
    ) -> bool {
        let identity = hex(identity.as_bytes());
        let account = self.snapshot().account;
        let waits = |r: &Removing| {
            // Must-fail control (tests only): any removal of the device.
            if cfg!(mousse_control = "any-removal-waits") {
                return r.identity == identity;
            }
            match taken {
                Some(taken) => r.endpoint == taken.endpoint,
                None => r.identity == identity && Some(&r.account) == account.as_ref(),
            }
        };
        let mut done = self.removals_done.subscribe();
        let waited = tokio::time::timeout(within, async {
            while self.removing().iter().any(waits) {
                if done.changed().await.is_err() {
                    return;
                }
            }
        });
        waited.await.is_ok()
    }

    /// The account's other devices as `v` names them, with their pair
    /// material; `live`: Plus served the list in this run.
    fn confirm_clients(&self, v: &VerifiedList, me: &Me, live: bool) {
        let clients: Vec<MemberStatement> = v
            .members
            .iter()
            .map(|m| m.member.statement())
            .filter(|s| s.identity != me.identity)
            .cloned()
            .collect();
        match self.pairs_for(me, &clients) {
            Ok(pairs) => self.confirm(me.endpoint.0, pairs, live),
            Err(e) => {
                applog::line(format!("account trust: client pair material: {e}"));
                self.unconfirm();
            }
        }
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

    /// A list from Plus the host installed under binding `epoch`: its
    /// half-life (the earliest for the same expiry in this binding) is
    /// noted and returned. `None`, and nothing changed, for another binding.
    fn note_installed(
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
        let next = next_half_life(t.half_life, not_after, issued_at, now, mono);
        t.half_life = Some(next);
        t.installed = Some(next.1);
        Some(next.1)
    }

    fn new_link_generation(&self) -> u64 {
        self.unconfirm();
        self.link_gen.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// A verified list confirmed `link`'s client apps as `pairs`; `live`:
    /// Plus served it in this run. A first confirmation or a changed one
    /// raises the revision.
    fn confirm(&self, link: [u8; 16], pairs: Vec<ClientPair>, live: bool) {
        let mut confirmed = self.confirmed.lock().unwrap_or_else(|e| e.into_inner());
        let mut current = self.pairs.lock().unwrap_or_else(|e| e.into_inner());
        let same = |a: &[ClientPair], b: &[ClientPair]| {
            a.len() == b.len()
                && a.iter()
                    .zip(b)
                    .all(|(x, y)| x.identity == y.identity && x.caller == y.caller)
        };
        if *confirmed != Some((link, live)) || !same(&current, &pairs) {
            self.confirm_rev.fetch_add(1, Ordering::SeqCst);
        }
        *current = pairs;
        *confirmed = Some((link, live));
    }

    /// Nothing is confirmed any more (a new key chain, a list that cannot
    /// count, a new link): slot work in flight stops; the slots stay.
    fn unconfirm(&self) {
        let mut confirmed = self.confirmed.lock().unwrap_or_else(|e| e.into_inner());
        *confirmed = None;
        self.confirm_rev.fetch_add(1, Ordering::SeqCst);
    }

    /// The standing for slot work on `link`: only while a verified list
    /// has confirmed its clients in this run (§7.2).
    fn ticket(&self, link: [u8; 16]) -> Option<Ticket> {
        let confirmed = self.confirmed.lock().unwrap_or_else(|e| e.into_inner());
        let live = confirmed.filter(|(l, _)| *l == link).map(|(_, live)| live);
        // Must-fail control (tests only): no list is waited for.
        if live.is_none() && !cfg!(mousse_control = "account-slots-unconfirmed") {
            return None;
        }
        Some(Ticket {
            // Must-fail control (tests only): the list kept on disk counts
            // for deletions too.
            live: live.unwrap_or(true) || cfg!(mousse_control = "account-kept-list-deletes"),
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
            "issuedAt": s.issued_at,
            "notAfter": s.not_after,
        });
        // `why`, not `error`: an `error` key marks a failed request.
        if let State::Error(why) | State::Kept(why) = &s.state {
            v["why"] = json!(why);
        }
        // Also while signed out: they are finished at the next sign-in to
        // the same Mousse ID.
        v["removing"] = json!(self.removing_json());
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
        json!({ "members": members, "removing": self.removing_json() })
    }

    /// The state after a round that failed for `why`.
    fn failed(&self, why: impl Into<String>) -> State {
        if self.listed.borrow().is_some() {
            State::Kept(why.into())
        } else {
            State::Error(why.into())
        }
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
    fn agreement(&self) -> Result<AgreementKey, Failure> {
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
    tokio::spawn(watchdog(engine.clone(), account.clone()));
    tokio::spawn(provision(engine.clone(), plus.clone(), account.clone()));
    tokio::spawn(super::shared_allow::run(
        engine.clone(),
        plus.clone(),
        account.clone(),
    ));
    tokio::spawn(fetch_shared(engine.clone(), plus.clone(), account.clone()));
    tokio::spawn(remove_devices(
        engine.clone(),
        plus.clone(),
        account.clone(),
    ));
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
        plus.while_unlinked(|| {
            engine.host.set_signed_out(true);
            sign_out(&engine, &account);
        });
        if !plus.wait_linked().await {
            return;
        }
        engine.host.set_signed_out(false);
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
                account.set_state(account.failed(e.word()));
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
/// checkpoint stays, and so do the removals Plus has not confirmed.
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
    if let Err(e) = account.update(|f| {
        f.slots.clear();
        f.kept = None;
        f.left.clear();
        // Must-fail control (tests only): a removal goes with the sign-out.
        if cfg!(mousse_control = "sign-out-drops-removals") {
            f.removing.clear();
        }
    }) {
        account.revocation_unsaved(engine, &e);
    }
}

/// Ends what the list in force lets in anew at its monotonic deadline (the
/// host checks it too, at its gate).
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
    account.listed.send_replace(None);
    *account.view.lock().unwrap_or_else(|e| e.into_inner()) = None;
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

/// Account access goes on for the devices let in before, and lets nobody
/// new in: this link's Plus cannot be asked any more (its key changed).
fn hold(engine: &Engine, account: &Account, state: State) {
    *account.view.lock().unwrap_or_else(|e| e.into_inner()) = None;
    {
        let mut t = account.timing();
        t.installed = None;
        t.deadline = None;
    }
    engine.host.close_account_admission();
    account.set_state(state);
    account.announce(engine);
}

/// The list of binding `epoch` ran out on the monotonic clock at `deadline`
/// (`(not after, ms)`): it lets nobody new in, checked in the host's install
/// lock against the binding and deadline in force (a newer binding or list
/// is not touched), and its deadline stays, so the same signed list,
/// answered again, lets nobody in either (only a later `not after` can).
/// The devices it let in before stay (§5.3).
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
    applog::line("account trust: the device list ran out on the monotonic clock");
    let mut s = account.status.lock().unwrap_or_else(|e| e.into_inner());
    if s.state == State::Active {
        s.state = State::Kept("expired".into());
    }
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
/// closed, a newer list without it): every account grant goes now.
fn leave(engine: &Engine, account: &Account, state: State) {
    drop_grants(engine, account, true);
    let mut s = account.status.lock().unwrap_or_else(|e| e.into_inner());
    if matches!(state, State::SignedOut) {
        s.account = None;
    }
    s.state = state;
    s.clear_list();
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
                // Taken off before the sign-out, and maybe still on the list
                // that comes: it stays gone.
                left: f
                    .removing
                    .iter()
                    .filter(|r| r.account == hex(&account_id))
                    .map(|r| r.endpoint.clone())
                    .collect(),
                removing: std::mem::take(&mut f.removing),
                ..StateFile::default()
            };
        })?;
        account.removal.notify_one();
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
        hold(engine, account, State::KeyChanged);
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
    match &file.pin {
        Pin::FirstUse => first_use(&bound).await?,
        Pin::Pinned { key } => {
            if let Err(why) = pin_key(key) {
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
        }
        Pin::Lost { .. } => return Ok(lost_wait(engine, account)),
    }

    post_statement(engine, &bound, &me, &still).await?;

    // The list, held by Plus until it changes.
    let last = last_of(&account.snapshot());
    let half_life = {
        let t = account.timing();
        t.installed.filter(|_| t.epoch == bound.epoch)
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
    let mut taken = take(engine, &bound, &me, &list, None, Source::Plus)?;
    if matches!(taken, Taken::NeedChain) {
        // A rotation: follow the chain from the pinned key (§4.3).
        let chain = keys(&bound).await?;
        taken = take(engine, &bound, &me, &list, Some(&chain), Source::Plus)?;
    }
    match taken {
        Taken::Installed { changed, installed } => {
            if installed {
                let timing = account.timing();
                if timing.epoch != bound.epoch || timing.installed.is_none() {
                    return Err(moved());
                }
            }
            Ok(Next::Again(changed))
        }
        Taken::Left | Taken::KeyChanged => Ok(Next::Again(true)),
        Taken::Refused(e) => {
            applog::line(format!("account trust: device list refused: {e}"));
            account.set_state(account.failed(e.to_string()));
            Ok(Next::Wait(Duration::from_secs(
                crate::limits::helper().plus_account_poll_secs(),
            )))
        }
        Taken::NeedChain => Err(Failure::Bad(ListError::UnknownKey.to_string())),
    }
}

/// Where a list came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Source {
    /// Plus, in this run.
    Plus,
    /// Another computer of the account.
    Peer,
    /// This computer's own disk, after a restart.
    Kept,
}

/// What became of a list ([`take`]).
enum Taken {
    /// It is the one held now: whether its order is new, and whether the
    /// host took it.
    Installed { changed: bool, installed: bool },
    /// Signed by a key this computer does not know: the chain is needed.
    NeedChain,
    /// It is newer and leaves this computer out: account access ended.
    Left,
    /// It does not count, and changed nothing.
    Refused(ListError),
    /// Plus's chain does not continue the pinned one.
    KeyChanged,
}

/// Check a list from Plus or from another computer and put it in force:
/// leavers go first, in memory; then the list, its checkpoint and the key it
/// was checked with are saved in one step; then the host's grants follow.
/// `chain`: the key chain that came with it, followed from the pinned key
/// only. A chain another computer sent that does not continue it is
/// ignored: only Plus's own says that the key changed. No waiting in here:
/// one list at a time ([`Account::taking`]).
fn take(
    engine: &Engine,
    bound: &Bound<'_>,
    me: &Me,
    list: &[u8],
    chain: Option<&[Vec<u8>]>,
    source: Source,
) -> Result<Taken, Failure> {
    let account = bound.account;
    let still = || bound.holds();
    let _one = account.taking.lock().unwrap_or_else(|e| e.into_inner());
    if !still() {
        return Err(moved());
    }
    let file = account.snapshot();
    let Pin::Pinned { key } = &file.pin else {
        return Err(moved());
    };
    let held = pin_key(key).map_err(|why| Failure::local("account_state", why))?;
    // Another list may have been taken since this one was asked for.
    let last = last_of(&file);
    let mut pin = held.clone();
    match chain.map(|c| held.advance(c)) {
        None => {}
        Some(Ok(next)) => pin = next,
        Some(Err(_)) if source == Source::Peer => {}
        Some(Err(ChainError::KeyChanged)) => {
            // Nothing confirmed any more: slots stay as they are, and slot
            // work in flight stops. The devices let in before stay in; the
            // owner is asked to sign in again.
            account.unconfirm();
            hold(engine, account, State::KeyChanged);
            if let Err(e) = account.update(|f| f.key_changed = true) {
                account.revocation_unsaved(engine, &e);
                return Err(e);
            }
            return Ok(Taken::KeyChanged);
        }
        Some(Err(e)) => return Err(Failure::Bad(e.to_string())),
    }
    let rotated = pin != held;
    // The pin, and the chain it came from, as they are saved.
    let key = hex(&pin.to_cbor());
    let links: Vec<String> = match chain.filter(|_| rotated) {
        Some(c) => c.iter().map(|l| hex(l)).collect(),
        None => file.chain.clone(),
    };
    // The wall and monotonic clocks, sampled together before the list is
    // checked: its deadline and half-life are counted from this sample.
    let (now, mono) = (engine.clock.now(), engine.clock.mono());
    let checked = match source {
        Source::Peer => verify_peer_list(list, &pin, me, last.as_ref(), now, skew()),
        Source::Plus | Source::Kept => verify_list(list, &pin, me, last.as_ref(), now, skew()),
    };
    match checked {
        Ok(mut v) => {
            let next = v.last();
            // Nothing new from another computer: what is in force stays.
            if source == Source::Peer
                && last.is_some_and(|l| (next.order, next.not_after) <= (l.order, l.not_after))
            {
                return Ok(Taken::Installed {
                    changed: false,
                    installed: false,
                });
            }
            let changed = last.map(|l| l.order) != Some(v.order);
            // A device that left goes on being left out until a list says
            // so too.
            let named: Vec<String> = v
                .members
                .iter()
                .map(|m| hex(&m.member.statement().endpoint.0))
                .collect();
            without_left(&mut v, &file);
            // Phones that left, or changed, lose their grants now; new and
            // extended grants wait for the save below.
            if let Err(e) = engine.host.revoke_account_missing(&v, me) {
                applog::line(format!("account trust: grant table not saved: {e}"));
            }
            crate::peer::crash_point("account-list-checked");
            let saved = account.update(|f| {
                f.checkpoint = Some(Checkpoint::of(&next));
                f.kept = Some(Kept {
                    list: hex(list),
                    key: key.clone(),
                });
                f.pin = Pin::Pinned { key };
                f.chain = links;
                f.left.retain(|e| named.contains(e));
            });
            if let Err(e) = saved {
                account.revocation_unsaved(engine, &e);
                return Err(e);
            }
            account.unsaved_revocation.store(false, Ordering::SeqCst);
            crate::peer::crash_point("account-list-saved");
            // A list that names this computer confirms who its client apps
            // are (in memory: their pair material is derived from it).
            account.confirm_clients(&v, me, source == Source::Plus);
            let installed = apply(
                engine,
                account,
                (&v, me, list),
                (now.0, mono.0),
                (bound.epoch, &still),
                source,
            );
            // Slots follow on their own worker: directory I/O never holds
            // up the next list (and so the next revocation).
            account.provision.notify_one();
            if installed && now < v.not_after {
                // Approvals are fetched on their own worker: never in the
                // way of the next list (and so the next revocation).
                let mut view = account.view.lock().unwrap_or_else(|e| e.into_inner());
                let was_changed = view
                    .as_ref()
                    .is_some_and(|(e, _, _, c)| *e == bound.epoch && *c);
                *view = Some((bound.epoch, v, me.clone(), changed || was_changed));
                drop(view);
                account.fetch.notify_one();
            }
            Ok(Taken::Installed { changed, installed })
        }
        Err(ListError::UnknownKey) if chain.is_none() => Ok(Taken::NeedChain),
        Err(e) if e.drops_access() => {
            leave(engine, account, State::Error(format!("{e}")));
            // Not a member: no slot changes, and slot work in flight stops.
            account.unconfirm();
            let saved = account.update(|f| {
                if let ListError::NotMember(checkpoint) = e {
                    // An authenticated list without this device: it is the
                    // newest, so no older list counts again (§5.1). Plus
                    // lost our statement (a restore) or never had it: post
                    // a new one next round.
                    f.checkpoint = Some(Checkpoint::of(&checkpoint));
                    f.kept = None;
                    f.pin = Pin::Pinned { key };
                    f.chain = links;
                    f.posted = false;
                    f.statement = None;
                    f.request = None;
                }
            });
            if let Err(e) = saved {
                account.revocation_unsaved(engine, &e);
                return Err(e);
            }
            Ok(Taken::Left)
        }
        Err(e) => {
            if rotated && source == Source::Plus {
                // The key moved on, and the list in force was signed before:
                // it lets nobody new in, and those let in stay in.
                hold(engine, account, account.failed("rotated"));
                if let Err(e) = account.update(|f| {
                    f.pin = Pin::Pinned { key };
                    f.chain = links;
                }) {
                    account.revocation_unsaved(engine, &e);
                    return Err(e);
                }
            }
            Ok(Taken::Refused(e))
        }
    }
}

/// Pin the account key Plus serves now (first use, §4.3) and save it,
/// only for a link that still holds once the chain arrives.
async fn first_use(bound: &Bound<'_>) -> Result<(), Failure> {
    let chain = keys(bound).await?;
    let pin = KeyPin::first_use(&chain).map_err(|e| Failure::Bad(e.to_string()))?;
    bound.account.update(|f| {
        f.pin = Pin::Pinned {
            key: hex(&pin.to_cbor()),
        };
        f.chain = chain.iter().map(|l| hex(l)).collect();
    })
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
    // Nothing until a verified list has confirmed this link's client apps
    // in this run (§7.2).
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
    let file = account.snapshot();
    // Deleting a slot retires its id for good: only on a list Plus itself
    // served in this run, never on the kept one or another computer's.
    for rec in file.slots.into_iter().filter(|_| ticket.live) {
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
    // A write tells the listed devices how to reach this computer: any list
    // still in time says who they are.
    let in_time = file
        .checkpoint
        .is_some_and(|c| engine.clock.now().0 < c.not_after);
    // Deletions need no manifest; writes do.
    if let Some(manifest) = engine.manifest().filter(|_| ticket.live || in_time) {
        let digest = hex(&Sha256::digest(&manifest));
        for (slot, pair) in wanted {
            // Retain a disabled computer's slot without publishing updates.
            // Deleting it would permanently retire this binding's slot id.
            if pair.outbound.is_some()
                && !engine.host.live_account(&pair.identity).is_some_and(|g| {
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

/// Hand a verified list, with who checked it and its envelope, to the
/// host's grant table, and tell the app about client apps that joined:
/// whether the host took it. `now` and `mono` are the wall and monotonic
/// times sampled together when it was checked: the absolute deadline and
/// half-life come from them, however long the save in between took. Gives
/// nothing while a revocation is not saved.
fn apply(
    engine: &Engine,
    account: &Account,
    (list, me, bytes): (&VerifiedList, &Me, &[u8]),
    (now, mono): (u64, u64),
    (epoch, still): (u64, &dyn Fn() -> bool),
    source: Source,
) -> bool {
    if account.unsaved_revocation.load(Ordering::SeqCst) {
        return false;
    }
    // The kept list lets nobody new in, whatever the clock says: how long
    // this computer was off is not known.
    let admit = source != Source::Kept || cfg!(mousse_control = "account-kept-list-admits");
    let deadline = if source == Source::Kept {
        None
    } else {
        // The binding the list came under has ended: nothing of it is noted.
        let noted = account.note_deadline(epoch, list.not_after.0, list.issued_at.0, (now, mono));
        let Some(deadline) = noted else {
            return false;
        };
        // The grants and the deadline together, under the host's lock: one
        // already passed lets nobody new in.
        (!cfg!(mousse_control = "account-wall-clock-only")).then_some(Millis(deadline))
    };
    // ... and only while the binding the list was fetched under holds,
    // checked under that same lock.
    let checked = || {
        let ok = still();
        if ok {
            install_pause_for_tests();
        }
        ok
    };
    // Every computer of the account is linked, paired here or not: the
    // account's grant stands beside a pairing's and never replaces it.
    let automatic = crate::limits::helper().account_computers() == 1;
    let (accepted, joined, saved) =
        engine
            .host
            .sync_account_for_peers(list, me, deadline, epoch, &checked, (automatic, admit));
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
    if source == Source::Plus {
        account.note_installed(epoch, list.not_after.0, list.issued_at.0, (now, mono));
    }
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
        match source {
            Source::Plus => s.state = State::Active,
            Source::Kept => s.state = State::Kept("starting".into()),
            // Plus's own answer says how it is doing.
            Source::Peer => {}
        }
        s.order = Some(list.order);
        s.issued_at = Some(list.issued_at.0);
        s.not_after = Some(list.not_after.0);
        s.members = members;
        account.listed.send_replace(Some(Arc::new(Listed {
            list: bytes.to_vec(),
            chain: account
                .snapshot()
                .chain
                .iter()
                .filter_map(|l| unhex(l).ok())
                .collect(),
            computers: other_computers(list, me),
        })));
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

/// The other computers `list` names.
fn other_computers(list: &VerifiedList, me: &Me) -> std::collections::BTreeSet<IdentityPublicKey> {
    list.members
        .iter()
        .map(|m| m.member.statement())
        .filter(|s| s.kind == AccountKind::Computer && s.identity != me.identity)
        .map(|s| s.identity)
        .collect()
}

/// The oldest removal the account signed in to now is to hear of. Another
/// account would answer that there is no such device.
fn next_removal(file: &StateFile) -> Option<&Removing> {
    // Must-fail control (tests only): any account is asked.
    let any = cfg!(mousse_control = "removal-any-account");
    file.removing
        .iter()
        .find(|r| any || Some(&r.account) == file.account.as_ref())
}

/// Tell Plus about the devices taken off the Mousse ID here, one by one,
/// until it confirms each. It answers the same for one that is off already.
/// What waits at a sign-out here waits on, for the next sign-in to the same
/// account: only a computer on it may take a device off.
async fn remove_devices(engine: Arc<Engine>, plus: Arc<Plus>, account: Arc<Account>) {
    let mut backoff = Backoff::new(&super::settings());
    while plus.wait_linked().await {
        let Some(gen) = plus.link_generation() else {
            continue;
        };
        let file = account.snapshot();
        let next = next_removal(&file).cloned();
        let (Some(entry), Some(endpoint)) = (next, fixed::<16>(&file.endpoint)) else {
            tokio::select! {
                () = account.removal.notified() => {}
                () = plus.link_ended(gen) => {}
            }
            continue;
        };
        let bound = Bound::new(&plus, &account, endpoint, engine.host.account_epoch());
        let target = fixed::<16>(&Some(entry.endpoint.clone())).unwrap_or_default();
        let answer = if bound.holds() {
            let still = || bound.holds();
            plus.account_unlink_for(endpoint, &still, &target).await
        } else {
            Err(moved())
        };
        let done = match &answer {
            Ok(()) => true,
            // Gone, or never on this account: there is nothing to take off.
            Err(Failure::Plus(e)) if e.status == 404 && e.code == "not_found" => true,
            Err(e) => {
                applog::line(format!("taking a device off the Mousse ID: {e}"));
                false
            }
        };
        if done {
            backoff.reset();
            let saved = account.update(|f| f.removing.retain(|r| r.endpoint != entry.endpoint));
            if let Err(e) = &saved {
                applog::line(format!("account trust: {e}"));
            }
            if saved.is_ok() {
                account.removals_done.send_modify(|n| *n += 1);
                engine.event(json!({
                    "ev": "account.removed",
                    "identity": entry.identity,
                }));
                continue;
            }
        }
        let wait = match answer {
            Err(e) => e.retry_after().unwrap_or_else(|| backoff.next()),
            Ok(()) => backoff.next(),
        };
        tokio::select! {
            () = tokio::time::sleep(wait) => {}
            () = account.removal.notified() => {}
            () = plus.link_ended(gen) => {}
        }
    }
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
            kept: None,
            chain: Vec::new(),
            left: vec![hex(&[8; 16])],
            removing: vec![Removing {
                account: hex(&[2; 16]),
                endpoint: hex(&[8; 16]),
                identity: hex(identity.public_key().as_bytes()),
                name: "Laptop".into(),
                computer: true,
                at: 7,
                unpair: true,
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
        // What was taken off before is still to be told to Plus.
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

    /// A removal from before a sign-out waits for the account it is about.
    #[test]
    fn a_removal_waits_for_its_own_account() {
        let mut file = enrolled();
        assert_eq!(next_removal(&file), file.removing.first());
        file.account = Some(hex(&[4; 16]));
        assert_eq!(next_removal(&file), None);
        file.removing.push(Removing {
            account: hex(&[4; 16]),
            ..file.removing[0].clone()
        });
        assert_eq!(next_removal(&file), file.removing.last());
    }

    /// The format is version 3; an older file is damage by its version.
    #[test]
    fn an_older_format_is_refused_by_its_version() {
        let mut v = serde_json::to_value(enrolled()).unwrap();
        assert_eq!(v["version"], json!(3));
        v["version"] = json!(2);
        let why = read_json(&v).unwrap_err();
        assert!(why.contains("version 2"), "{why}");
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
        account.confirm(link, Vec::new(), true);
        let ticket = account.ticket(link).unwrap();
        assert!(account.holds(ticket));
        // A new key chain (or a list that cannot count) clears it: the
        // batch started under it sends and commits nothing more, even once
        // a later list confirms the same clients again.
        account.unconfirm();
        assert!(!account.holds(ticket));
        account.confirm(link, Vec::new(), true);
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
        account.confirm([1; 16], Vec::new(), true);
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
        account.confirm(link, Vec::new(), true);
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
            account.note_installed(0, 1_060, 1_000, (1_000, 5_000)),
            Some(35_000)
        );
        // The same list again in the same binding: the earliest stays.
        assert_eq!(
            account.note_deadline(0, 1_060, 1_000, (990, 15_000)),
            Some(65_000)
        );
        assert_eq!(
            account.note_installed(0, 1_060, 1_000, (990, 15_000)),
            Some(35_000)
        );
        // The binding ends (a new link): binding 1.
        account.reset_timing(1);
        assert!(account.timing().installed.is_none());
        assert!(account.timing().deadline.is_none());
        // A late write from binding 0 changes nothing.
        assert_eq!(
            account.note_installed(0, 1_060, 1_000, (1_000, 5_000)),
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
            account.note_installed(1, 1_060, 1_000, (1_000, 50_000)),
            Some(80_000)
        );
        // An earlier expiry too.
        account.reset_timing(2);
        assert_eq!(
            account.note_installed(2, 1_040, 1_000, (1_000, 60_000)),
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
}
