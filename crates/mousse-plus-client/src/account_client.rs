//! The client role of account trust (`docs/account-trust-design.md` §7): what
//! a client app on a Mousse Plus account (a phone) needs to reach the
//! account's computers with no pairing. Behind the `account-access` feature;
//! the computers have it on with `MOUSSE_NET_ACCOUNT_ACCESS=1`.
//!
//! [`AccountClient::sync`] posts this device's member statement (kind
//! client), fetches the account's signed device list and checks it with
//! `mousse_net_core::account::verify_list`: the account key pinned on first
//! use and followed only along its signed chain, and the replay checkpoint,
//! the same rules a computer keeps. [`AccountClient::computer`] derives the
//! pair secret with one listed computer, reads that computer's directory
//! slot and checks that the manifest in it is the computer's own; the
//! [`ComputerAccess`] it returns holds what dialing the computer through
//! its hosted relay takes: its identity pin, its relay routes and the
//! per-pair caller key the computer lists at its relay
//! ([`ComputerAccess::dial`] does it with a [`Caller`]).
//!
//! Each computer asks its owner once before an account phone gets in
//! (§15): until the owner taps Allow there, the computer refuses the phone with
//! `AWAITING_APPROVAL`, which [`ComputerAccess::dial`] returns as
//! [`DialError::AwaitingApproval`]. The app shows "Waiting for Allow on
//! <computer>" and dials again later; nothing else is wrong.
//!
//! A [`ComputerAccess`] stays tied to its client: once a newer list no
//! longer names the computer or this device, or this device is signed out,
//! it dials no more ([`ComputerAccess::usable`]). Connections it made
//! before that are the app's to close. A list Plus did not renew, or an
//! answer that does not check out, ends nothing: an outage never cuts a
//! device off (§5.3).
//!
//! The reason codes of the [`Failure::Local`] errors here: `account_state`
//! (this link's state was lost, or Plus named another account for it: link
//! Plus again), `account_key` (the account key chain was replaced: link
//! Plus again), `link_moved` (the Plus link changed while a sync ran),
//! `state_file` (the state file could not be written), `state` (stored
//! state is not usable) and `plus_key_load` / `identity_sign` (a key did
//! not load or sign).
//!
//! What it keeps, in `account-client.json` next to the Plus client's file:
//! the link it belongs to, the pin, this device's statement and the replay
//! checkpoint, every field always written. A file that cannot be read or
//! does not hold together is kept aside and the link it belonged to gets
//! nothing until Plus is linked again; a pin is never taken on first use
//! on an established link. Everything Plus serves is checked here; nothing
//! it says adds trust on its own.
//!
//! Beside it, in `account-client-kept.json`, it keeps the last device list
//! as signed and the last manifest each computer gave, so an app that
//! starts while Mousse's servers are away still reaches its computers:
//! [`AccountClient::view`] and [`AccountClient::kept_computer`] answer from
//! it at once, without asking anybody. The app stores nothing more for
//! this; it opens the client on the same folder with the same keys. The
//! file counts only for the link it was written under and only while its
//! list is the newest one this device has taken, and it is deleted when
//! that link ends. One that is missing, damaged or out of step costs
//! nothing but that start without the servers.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use mousse_net_core::account::{
    caller_key, pair_secret, verify_kept_list, verify_list, AccountId, AccountKind, AgreementKey,
    ChainError, EndpointId, KeyPin, Last, ListError, Me, MemberStatement, Order, SignedMember,
    VerifiedList,
};
use mousse_net_core::cbor::Value;
use mousse_net_core::codes::ErrorCode;
use mousse_net_core::identity::IdentityPublicKey;
use mousse_net_core::manifest::{Envelope, Manifest};
use mousse_net_core::pairmail::{self, PairSecret};
use mousse_net_core::relay::{close, Class, RefuseReason, RelayClientKey};
use mousse_net_core::relay_endpoint::RelayRoute;
use mousse_net_core::time::UnixTime;
use mousse_net_io::caller::Caller;
use mousse_net_io::clock::Clock;
use mousse_net_io::conn::{CloseReason, Connection};
use mousse_net_io::limits::Limits;
use mousse_net_io::pool::{Ended, Failure as Attempt, RaceError};
use mousse_net_io::relay::{dial_call, relay_failure, RelayDialer, RelayError, RelayScope};
use mousse_net_io::rng::random_bytes;
use mousse_net_io::store::{hex, short_id, unhex, write_atomic, write_atomic_checked};
use mousse_net_io::{NetError, SharedSigner};
use serde::{Deserialize, Serialize};
use serde_json::Value as Json;

use crate::client::{Failure, Plus};
use crate::proto::map;

/// The client's account state file, beside the Plus client's.
pub const STATE_FILE: &str = "account-client.json";

const FILE_VERSION: u32 = 1;

/// What reaching the computers takes without Plus, beside the state file.
pub const KEPT_FILE: &str = "account-client-kept.json";

const KEPT_VERSION: u32 = 1;

/// The error while the state of this link is lost.
fn lost() -> Failure {
    Failure::local("account_state", "account state lost: link Plus again")
}

/// The error once a newer list leaves this device out.
const NOT_ON_ACCOUNT: &str = "this device is not on the account";

/// Why a sync stopped: the Plus link moved on while it ran.
fn moved() -> Failure {
    Failure::local("link_moved", "the Plus link moved on")
}

/// The error once the pinned account key is gone from Plus's chain.
fn key_changed() -> Failure {
    Failure::local(
        "account_key",
        "the account key chain was replaced: link Plus again",
    )
}

/// How long a statement not yet taken by Plus is posted again as it is:
/// Plus refuses one issued more than its clock skew (600 s) ago, so an
/// older one is signed again, with a new request id.
const STATEMENT_FRESH_SECS: u64 = 300;

// ---------------------------------------------------------------------------
// State

/// The saved state. Every field is always written, required at every
/// depth, unknown ones refused, and every value has one meaning for its
/// [`Pin`] state; anything else is damage, never a fresh start.
#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct StateFile {
    version: u32,
    /// The Plus link (endpoint) this state belongs to; a new link starts
    /// over. Set on every state but a lost one.
    #[serde(deserialize_with = "present")]
    endpoint: Option<String>,
    #[serde(deserialize_with = "present")]
    account: Option<String>,
    pin: Pin,
    /// This device's member statement and its request id (both or
    /// neither; only once pinned), and whether Plus took it.
    #[serde(deserialize_with = "present")]
    statement: Option<String>,
    #[serde(deserialize_with = "present")]
    request: Option<String>,
    posted: bool,
    /// The replay checkpoint; `null` before the first list. Kept across a
    /// new link to the same account.
    #[serde(deserialize_with = "present")]
    checkpoint: Option<Checkpoint>,
    /// The pinned key is gone from Plus's chain: only a new link clears it.
    key_changed: bool,
    /// The highest manifest sequence taken from each computer's slot: an
    /// older one served again is refused. Kept across a new link; only
    /// computers the last list named.
    manifests: Vec<SeenManifest>,
}

/// The newest slot manifest taken from one computer.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct SeenManifest {
    /// The computer's identity key (SEC1, hex).
    computer: String,
    sequence: u64,
}

/// What a link's state knows of the account key.
#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
enum Pin {
    /// A new link: nothing pinned or posted yet.
    #[default]
    FirstUse,
    /// The pinned account key (`KeyPin` CBOR, hex).
    Pinned { key: String },
    /// The state of the link to `endpoint` (hex; `null`: no link then) was
    /// lost: that link gets nothing; a new link starts over.
    Lost {
        #[serde(deserialize_with = "present")]
        endpoint: Option<String>,
    },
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

/// An `Option` field that must be there: `null` is a value, a missing
/// field an error.
fn present<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(d)
}

fn fixed<const N: usize>(text: &Option<String>) -> Option<[u8; N]> {
    text.as_deref()
        .and_then(|t| unhex(t).ok())
        .and_then(|b| b.try_into().ok())
}

fn pin_key(key: &str) -> Result<KeyPin, String> {
    unhex(key)
        .map_err(|_| "pin is not hex".to_owned())
        .and_then(|b| KeyPin::decode(&b).map_err(|e| format!("pin: {e}")))
}

/// Whether a slot's manifest may be used at `now`, given the highest
/// sequence taken from that computer before (`seen`): not past its
/// `expires_at`, and never older than one already taken (a slot served
/// again from before the computer moved its routes).
fn check_slot(seen: Option<u64>, manifest: &Manifest, now: UnixTime) -> Result<(), String> {
    if now.0 >= manifest.expires_at {
        return Err("the slot's manifest has expired".into());
    }
    if cfg!(mousse_control = "account-client-slot-rollback") {
        // Must-fail control (tests only): an older manifest counts again.
        return Ok(());
    }
    match seen {
        Some(seen) if manifest.sequence < seen => Err(format!(
            "the slot's manifest is older than one already taken ({} < {seen})",
            manifest.sequence
        )),
        _ => Ok(()),
    }
}

fn fresh() -> StateFile {
    StateFile {
        version: FILE_VERSION,
        ..StateFile::default()
    }
}

/// The saved state from its bytes: the version first, then every field
/// required and nothing else allowed, the file exactly what this state
/// writes back, and its values in agreement.
fn read_state(bytes: &[u8]) -> Result<StateFile, String> {
    let raw: Json = serde_json::from_slice(bytes).map_err(|e| format!("malformed: {e}"))?;
    match raw.get("version").and_then(Json::as_u64) {
        Some(v) if v == u64::from(FILE_VERSION) => {}
        Some(v) => return Err(format!("version {v}")),
        None => return Err("no version".into()),
    }
    let file: StateFile =
        serde_json::from_value(raw.clone()).map_err(|e| format!("malformed: {e}"))?;
    if serde_json::to_value(&file).ok().as_ref() != Some(&raw) {
        return Err("holds fields this format does not".into());
    }
    validate(&file)?;
    Ok(file)
}

fn validate(f: &StateFile) -> Result<(), String> {
    let mut seen = std::collections::BTreeSet::new();
    for m in &f.manifests {
        unhex(&m.computer)
            .ok()
            .and_then(|b| IdentityPublicKey::from_sec1(&b).ok())
            .ok_or("a manifest's computer is not an identity key")?;
        if !seen.insert(&m.computer) {
            return Err("a computer's manifest is recorded twice".into());
        }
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
                pin: f.pin.clone(),
                ..fresh()
            };
            if *f != only {
                return Err("a lost state carries other fields".into());
            }
        }
        Pin::FirstUse => {
            ids()?;
            if f.statement.is_some() || f.request.is_some() || f.posted || f.key_changed {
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
                    unhex(statement)
                        .ok()
                        .and_then(|b| SignedMember::decode(&b).ok())
                        .ok_or("statement does not decode")?;
                }
                _ => return Err("statement, request and posted disagree".into()),
            }
        }
    }
    Ok(())
}

fn lost_for(file: &StateFile, link: Option<[u8; 16]>) -> bool {
    matches!(&file.pin, Pin::Lost { endpoint } if link.is_some() && fixed::<16>(endpoint) == link)
}

/// What the last sync and the computers' slots gave, as signed, for a start
/// while Plus is away. Checked again in full when it is read.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Kept {
    version: u32,
    /// The Plus link (endpoint, hex) it was taken under.
    endpoint: String,
    /// The signed device list (hex).
    list: String,
    /// The account key pin that list was checked under (`KeyPin` CBOR, hex).
    key: String,
    computers: Vec<KeptComputer>,
}

/// The last manifest one computer gave.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct KeptComputer {
    /// The computer's identity key (SEC1, hex).
    computer: String,
    /// The membership (endpoint, hex) it gave it under.
    endpoint: String,
    /// The manifest as the computer signed it (hex).
    manifest: String,
}

impl KeptComputer {
    fn is_of(&self, s: &MemberStatement) -> bool {
        self.computer == hex(s.identity.as_bytes()) && self.endpoint == hex(&s.endpoint.0)
    }
}

/// The kept file and the account it names, if all of it holds for `link`:
/// written under that link, its list signed under the pin kept with it,
/// naming this device, and the very list `state` took last. A list this
/// device has since seen replaced never counts again, whatever became of
/// the file.
fn read_kept(
    bytes: &[u8],
    link: [u8; 16],
    state: &StateFile,
    me: impl FnOnce([u8; 16], [u8; 16]) -> Me,
) -> Result<(Kept, AccountView), String> {
    let kept: Kept = serde_json::from_slice(bytes).map_err(|e| format!("malformed: {e}"))?;
    if kept.version != KEPT_VERSION {
        return Err(format!("version {}", kept.version));
    }
    if kept.endpoint != hex(&link) || fixed::<16>(&state.endpoint) != Some(link) {
        return Err("it belongs to another link".into());
    }
    let account = fixed::<16>(&state.account).ok_or("no account")?;
    let list = unhex(&kept.list).map_err(|_| "the list is not hex")?;
    let me = me(account, link);
    let checked = verify_kept_list(&list, &pin_key(&kept.key)?, &me)
        .map_err(|e| format!("device list refused: {e}"))?;
    let newest = state.checkpoint.is_some_and(|c| {
        let (newest, this) = (c.last(), checked.last());
        newest.order == this.order && newest.members_digest == this.members_digest
    });
    // Must-fail control (tests only): a list since replaced counts again.
    if !newest && !cfg!(mousse_control = "account-client-kept-any-list") {
        return Err("its list is not the newest one taken".into());
    }
    let view = AccountView::of(&checked, &me).ok_or("the list does not name this device")?;
    Ok((kept, view))
}

/// Why the saved state cannot be used, and the Plus link it belonged to.
#[derive(Clone, Debug)]
struct Damage {
    why: String,
    link: Option<[u8; 16]>,
}

// ---------------------------------------------------------------------------
// The client

/// A client app's side of account trust, for one Plus link.
pub struct AccountClient {
    plus: Arc<Plus>,
    dir: PathBuf,
    identity: SharedSigner,
    agreement: AgreementKey,
    clock: Arc<dyn Clock>,
    skew_secs: u64,
    state: Mutex<StateFile>,
    damaged: Mutex<Option<Damage>>,
    /// One sync at a time, so a slower one never moves the replay
    /// checkpoint back.
    syncing: tokio::sync::Mutex<()>,
    /// What [`KEPT_FILE`] holds; nothing without a list of this link.
    kept: Mutex<Option<Kept>>,
    /// What the last sync verified, shared with every [`ComputerAccess`].
    latest: Arc<Latest>,
    #[cfg(debug_assertions)]
    link_seen_gone: Mutex<Option<Then>>,
}

#[cfg(debug_assertions)]
type Then = Box<dyn FnOnce() + Send>;

/// What one sync took: the account, its signed list, the pin (hex) that one
/// was checked under, and whether the checkpoint is saved for good.
type Synced = (AccountView, Vec<u8>, String, Result<(), Failure>);

/// The account as the last sync verified it; nothing after a sync that
/// failed closed. Every [`ComputerAccess`] checks it before it dials.
struct Latest {
    clock: Arc<dyn Clock>,
    /// The Plus link (endpoint) held now: what was verified under another
    /// one counts no more, from the moment that one ended.
    link: Box<dyn Fn() -> Option<[u8; 16]> + Send + Sync>,
    view: Mutex<Option<AccountView>>,
}

/// Whether two statements of a computer give the same pair material.
fn same_member(a: &MemberStatement, b: &MemberStatement) -> bool {
    a.account == b.account
        && a.endpoint == b.endpoint
        && a.identity == b.identity
        && a.agreement == b.agreement
        && a.kind == b.kind
}

impl Latest {
    fn set(&self, view: Option<AccountView>) {
        *self.view.lock().unwrap_or_else(|e| e.into_inner()) = view;
    }

    fn view(&self) -> Option<AccountView> {
        let view = self.view.lock().unwrap_or_else(|e| e.into_inner());
        view.as_ref().filter(|v| self.holds(v)).cloned()
    }

    /// Whether the link `view` was verified under is still the one held.
    fn holds(&self, view: &AccountView) -> bool {
        // Must-fail control (tests only): it outlives its link.
        cfg!(mousse_control = "account-client-kept-outlives-link")
            || (self.link)() == Some(view.me.endpoint.0)
    }

    /// Whether what was made of `computer`'s statement while this device was
    /// the member `own` still counts: an error once this device is another
    /// member (it signed in again, to the same account too), or the last
    /// list no longer names the computer with that statement (gone, or
    /// listed again with new keys). How old the list is does not matter.
    fn names(&self, own: EndpointId, computer: &MemberStatement) -> Result<(), DialError> {
        let view = self.view.lock().unwrap_or_else(|e| e.into_inner());
        let Some(view) = view.as_ref().filter(|v| self.holds(v)) else {
            return Err(DialError::NotListed);
        };
        // Must-fail control (tests only): only the computer's side counts.
        if view.me.endpoint != own && !cfg!(mousse_control = "account-client-access-any-link") {
            return Err(DialError::NotListed);
        }
        if !view
            .computers
            .iter()
            .any(|c| same_member(&c.statement, computer))
        {
            return Err(DialError::NotListed);
        }
        // Must-fail control (tests only): a list Plus did not renew in time
        // cuts this device off.
        if cfg!(mousse_control = "account-client-outage-cuts-off")
            && self.clock.now() >= view.not_after
        {
            return Err(DialError::NotListed);
        }
        Ok(())
    }
}

/// The account as the last verified list names it.
#[derive(Clone, Debug)]
pub struct AccountView {
    /// The account.
    pub account: AccountId,
    /// The list's order.
    pub order: Order,
    /// Until when Plus vouches for it. Its computers stay usable after
    /// that, until a newer list says otherwise.
    pub not_after: UnixTime,
    /// This device's statement, as the list names it.
    pub me: MemberStatement,
    /// The account's computers.
    pub computers: Vec<AccountComputer>,
}

impl AccountView {
    /// The account as `list` names it for `me`; nothing if it leaves `me`
    /// out.
    fn of(list: &VerifiedList, me: &Me) -> Option<Self> {
        let statements = || list.members.iter().map(|m| (m, m.member.statement()));
        Some(Self {
            account: me.account,
            order: list.order,
            not_after: list.not_after,
            me: statements()
                .map(|(_, s)| s)
                .find(|s| s.identity == me.identity)
                .cloned()?,
            computers: statements()
                .filter(|(_, s)| s.kind == AccountKind::Computer)
                .map(|(m, s)| AccountComputer {
                    statement: s.clone(),
                    platform: m.platform.clone(),
                })
                .collect(),
        })
    }

    /// The statement of `computer`, if the account has it.
    fn computer(&self, computer: &IdentityPublicKey) -> Option<&MemberStatement> {
        self.computers
            .iter()
            .map(|c| &c.statement)
            .find(|s| s.identity == *computer)
    }
}

/// One computer on the account.
#[derive(Clone, Debug)]
pub struct AccountComputer {
    /// Its signed statement: its identity, endpoint and agreement key.
    pub statement: MemberStatement,
    /// Plus's platform text, unsigned, display only.
    pub platform: String,
}

impl AccountClient {
    /// The account client for `plus`, keeping its state in `dir`. The
    /// device signs with `identity` (its identity key, the one it dials
    /// computers with) and agrees pair secrets with `agreement`; the app
    /// keeps both.
    ///
    /// While the link is still the one the last sync ran under, the account
    /// is known again at once ([`AccountClient::view`]), as that sync left
    /// it, without asking Plus.
    pub fn open(
        plus: Arc<Plus>,
        dir: &Path,
        identity: SharedSigner,
        agreement: AgreementKey,
        clock: Arc<dyn Clock>,
        limits: Limits,
    ) -> Arc<Self> {
        let (state, damaged) = match std::fs::read(dir.join(STATE_FILE)) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (fresh(), None),
            Err(e) => (fresh(), Some(format!("unreadable: {e}"))),
            Ok(bytes) => match read_state(&bytes) {
                Ok(state) => (state, None),
                Err(why) => (fresh(), Some(why)),
            },
        };
        let link = plus.endpoint_id();
        let latest = Arc::new(Latest {
            clock: clock.clone(),
            link: {
                let plus = plus.clone();
                Box::new(move || plus.endpoint_id())
            },
            view: Mutex::new(None),
        });
        let client = Arc::new(Self {
            plus,
            dir: dir.to_path_buf(),
            identity,
            agreement,
            clock,
            skew_secs: limits.core().clock_skew_secs(),
            state: Mutex::new(state),
            damaged: Mutex::new(damaged.map(|why| Damage { why, link })),
            syncing: tokio::sync::Mutex::new(()),
            kept: Mutex::new(None),
            latest,
            #[cfg(debug_assertions)]
            link_seen_gone: Mutex::new(None),
        });
        client.take_kept(link);
        client
    }

    /// Put what was kept for `link` in force. What does not hold, or an
    /// ended link left, is deleted: it can never count again.
    fn take_kept(&self, link: Option<[u8; 16]>) {
        // Must-fail control (tests only): a start knows nothing until Plus
        // answers.
        if cfg!(mousse_control = "account-client-not-kept") {
            return;
        }
        let Ok(bytes) = std::fs::read(self.dir.join(KEPT_FILE)) else {
            return;
        };
        let state = self.snapshot();
        match link.map(|link| read_kept(&bytes, link, &state, |a, e| self.me(a, e))) {
            Some(Ok((kept, view))) => {
                *self.kept_lock() = Some(kept);
                self.latest.set(Some(view));
            }
            Some(Err(_)) | None => self.drop_kept(link),
        }
    }

    fn kept_lock(&self) -> MutexGuard<'_, Option<Kept>> {
        self.kept.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Change what is kept and save it. A failed save is not an error: a
    /// file left behind counts only while its list is the newest taken.
    fn keep(&self, change: impl FnOnce(&mut Option<Kept>)) {
        let mut current = self.kept_lock();
        let before = current.clone();
        change(&mut current);
        if *current == before {
            return;
        }
        if let Some(bytes) = current.as_ref().and_then(|k| serde_json::to_vec(k).ok()) {
            let _ = write_atomic(&self.dir.join(KEPT_FILE), &bytes);
        }
    }

    /// The link `ended` is over, or any but the one held now: nothing of it
    /// stays, in memory or on disk. What belongs to a link made since stays.
    fn drop_kept(&self, ended: Option<[u8; 16]>) {
        let mut current = self.kept_lock();
        let held = self.plus.endpoint_id().filter(|l| Some(*l) != ended);
        // Must-fail control (tests only): whatever is kept by now goes.
        if held.is_some()
            && fixed::<16>(&current.as_ref().map(|k| k.endpoint.clone())) == held
            && !cfg!(mousse_control = "account-client-drops-new-link")
        {
            return;
        }
        self.latest.set(None);
        *current = None;
        let _ = std::fs::remove_file(self.dir.join(KEPT_FILE));
    }

    fn snapshot(&self) -> StateFile {
        self.lock().clone()
    }

    fn lock(&self) -> MutexGuard<'_, StateFile> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Change the state and save it as one step ([`AccountClient::put`]).
    fn update(&self, change: impl FnOnce(&mut StateFile)) -> Result<(), Failure> {
        self.put(change)?
    }

    /// Change the state and save it as one step. An error: the save failed
    /// before the file was replaced, and the state in memory is as it was.
    /// `Ok(Err(..))`: the file was replaced and only making it durable
    /// failed; the new state is in memory too and what it says holds, so
    /// this client decides the same as one opened on that file.
    fn put(&self, change: impl FnOnce(&mut StateFile)) -> Result<Result<(), Failure>, Failure> {
        let mut current = self.lock();
        let mut next = current.clone();
        change(&mut next);
        if next == *current {
            return Ok(Ok(()));
        }
        let bytes = serde_json::to_vec_pretty(&next)
            .map_err(|e| Failure::local("state_file", e.to_string()))?;
        match write_atomic_checked(&self.dir.join(STATE_FILE), &bytes) {
            Ok(()) => {
                *current = next;
                Ok(Ok(()))
            }
            Err(f) => {
                let failed = Failure::local("state_file", f.error.to_string());
                if !f.in_place {
                    return Err(failed);
                }
                *current = next;
                Ok(Err(failed))
            }
        }
    }

    /// Damage found at open: keep the damaged file aside, then mark the
    /// link it belonged to lost. If it cannot be kept aside, nothing is
    /// replaced and the damage stays.
    fn settle_damage(&self) -> Result<(), Failure> {
        let mut damaged = self.damaged.lock().unwrap_or_else(|e| e.into_inner());
        let Some(damage) = damaged.clone() else {
            return Ok(());
        };
        let path = self.dir.join(STATE_FILE);
        let backup = self.dir.join(format!(
            "{STATE_FILE}.damaged-{}",
            hex(&random_bytes::<4>())
        ));
        let kept = match std::fs::read(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.to_string()),
            Ok(original) => write_atomic(&backup, &original).map_err(|e| e.to_string()),
        };
        if let Err(e) = kept {
            return Err(Failure::local(
                "state_file",
                format!("{STATE_FILE} ({}) could not be kept aside: {e}", damage.why),
            ));
        }
        let lost = StateFile {
            pin: Pin::Lost {
                endpoint: damage.link.map(|l| hex(&l)),
            },
            ..fresh()
        };
        self.update(|f| *f = lost)?;
        *damaged = None;
        Ok(())
    }

    /// This device's short id (16 hex characters of its identity key's
    /// fingerprint): what a computer's approval card shows for it, for the
    /// app to show beside "Waiting for Allow".
    pub fn short_id(&self) -> String {
        short_id(&self.identity.public_key())
    }

    fn me(&self, account: [u8; 16], endpoint: [u8; 16]) -> Me {
        Me {
            account: AccountId(account),
            endpoint: EndpointId(endpoint),
            identity: self.identity.public_key(),
            agreement: self.agreement.public_key(),
            kind: AccountKind::ClientApp,
        }
    }

    /// Post this device's statement, fetch the account's device list and
    /// check it (pin, chain, replay checkpoint, membership): the account
    /// as it now stands. Fails closed: a list that does not check out, a
    /// key chain Plus replaced, or lost state gives nothing, and every
    /// [`ComputerAccess`] stops dialing. Only one sync runs at a time; a
    /// failure to reach Plus leaves the last verified list in force until
    /// it runs out.
    pub async fn sync(&self) -> Result<AccountView, Failure> {
        let _one = self.syncing.lock().await;
        let held = self.plus.endpoint_id();
        let result = self.sync_once().await;
        match &result {
            Ok((view, list, key, _)) => {
                self.keep(|kept| {
                    self.latest.set(Some(view.clone()));
                    let mut computers = kept.take().map(|k| k.computers).unwrap_or_default();
                    computers.retain(|k| view.computers.iter().any(|c| k.is_of(&c.statement)));
                    *kept = Some(Kept {
                        version: KEPT_VERSION,
                        endpoint: hex(&view.me.endpoint.0),
                        list: hex(list),
                        key: key.clone(),
                        computers,
                    });
                });
                // Only the listed computers' manifests are kept. A failed
                // save keeps more, never less.
                let listed: Vec<String> = view
                    .computers
                    .iter()
                    .map(|c| hex(c.statement.identity.as_bytes()))
                    .collect();
                let _ = self.update(|f| f.manifests.retain(|m| listed.contains(&m.computer)));
            }
            // Signed out (unlinked, or the account closed), another link, or
            // a newer list without this device: nothing holds any more.
            Err(e)
                if e.is_signed_out()
                    || matches!(e, Failure::Bad(why) if why == NOT_ON_ACCOUNT)
                    || matches!(e.local_code(), Some("account_state" | "link_moved")) =>
            {
                self.drop_kept(held)
            }
            // Plus out of reach, an answer that does not check out, or a
            // local write: the last list holds.
            Err(_) => {}
        }
        let (view, _, _, saved) = result?;
        saved.map(|()| view)
    }

    /// One sync: the account, the signed list and the pin (hex) that say
    /// so, and whether it is saved for good. It is in force either way.
    async fn sync_once(&self) -> Result<Synced, Failure> {
        if !self.plus.is_linked() {
            return Err(Failure::NotLinked);
        }
        self.settle_damage()?;
        let held = self.plus.endpoint_id();
        if lost_for(&self.snapshot(), held) {
            return Err(lost());
        }
        let (account_id, endpoint) = self.plus.account_ids().await?;
        let still = || self.plus.endpoint_id() == Some(endpoint);
        if !still() || held != Some(endpoint) {
            return Err(moved());
        }
        let file = self.snapshot();
        if lost_for(&file, Some(endpoint)) {
            return Err(lost());
        }
        if fixed::<16>(&file.endpoint) == Some(endpoint)
            && fixed::<16>(&file.account) != Some(account_id)
        {
            // Plus names another account for the same link: that is not a
            // new link, so the pin, checkpoint and key latch stay and the
            // link gets nothing until it is made again.
            return Err(Failure::local(
                "account_state",
                "Plus named another account for this link: link Plus again",
            ));
        }
        if fixed::<16>(&file.endpoint) != Some(endpoint) {
            // A new link (or a first one): start over, pin included; the
            // checkpoint carries over within the same account.
            self.drop_kept(Some(endpoint));
            let same_account = fixed::<16>(&file.account) == Some(account_id);
            self.update(|f| {
                *f = StateFile {
                    endpoint: Some(hex(&endpoint)),
                    account: Some(hex(&account_id)),
                    checkpoint: f.checkpoint.filter(|_| same_account),
                    manifests: std::mem::take(&mut f.manifests),
                    ..fresh()
                };
            })?;
        }
        let file = self.snapshot();
        if file.key_changed {
            return Err(key_changed());
        }
        let me = self.me(account_id, endpoint);
        let mut pin = match &file.pin {
            Pin::FirstUse => {
                let chain = self.plus.account_keys().await?;
                if !still() {
                    return Err(moved());
                }
                let pin = KeyPin::first_use(&chain).map_err(|e| Failure::Bad(e.to_string()))?;
                let key = hex(&pin.to_cbor());
                self.update(|f| f.pin = Pin::Pinned { key })?;
                pin
            }
            Pin::Pinned { key } => pin_key(key).map_err(|e| Failure::local("state", e))?,
            Pin::Lost { .. } => return Err(lost()),
        };
        self.post_statement(&me, &still).await?;

        let last = self.snapshot().checkpoint.map(|c| c.last());
        let last = if cfg!(mousse_control = "account-client-no-checkpoint") {
            // Must-fail control (tests only): every list checked as if it
            // were the first.
            None
        } else {
            last
        };
        let list = self
            .plus
            .account_devices_for(endpoint, &still, None, 0)
            .await?;
        if !still() {
            return Err(moved());
        }
        let now = self.clock.now();
        let mut checked = verify_list(&list, &pin, &me, last.as_ref(), now, self.skew_secs);
        if checked == Err(ListError::UnknownKey) {
            // A rotation: follow the chain from the pinned key only.
            let chain = self.plus.account_keys().await?;
            if !still() {
                return Err(moved());
            }
            match pin.advance(&chain) {
                Ok(next) => {
                    pin = next;
                    let key = hex(&pin.to_cbor());
                    self.update(|f| f.pin = Pin::Pinned { key })?;
                    // Read the clock again: the chain fetch took time.
                    let now = self.clock.now();
                    checked = verify_list(&list, &pin, &me, last.as_ref(), now, self.skew_secs);
                }
                Err(ChainError::KeyChanged) => {
                    self.update(|f| f.key_changed = true)?;
                    return Err(key_changed());
                }
                Err(e) => return Err(Failure::Bad(e.to_string())),
            }
        }
        match checked {
            Ok(v) => {
                let checkpoint = Checkpoint::of(&v.last());
                let saved = self.put(|f| f.checkpoint = Some(checkpoint))?;
                // Must-fail control (tests only): the list before stays.
                if cfg!(mousse_control = "account-client-late-save-ignored") {
                    saved.clone()?;
                }
                let view = AccountView::of(&v, &me)
                    .ok_or_else(|| Failure::Bad("the list does not name this device".into()))?;
                Ok((view, list, hex(&pin.to_cbor()), saved))
            }
            Err(ListError::NotMember(checkpoint)) => {
                // The newest list, without this device: no older list counts
                // again; post a new statement next time. It ends access here
                // whether or not that could be saved.
                let _ = self.update(|f| {
                    f.checkpoint = Some(Checkpoint::of(&checkpoint));
                    f.posted = false;
                    f.statement = None;
                    f.request = None;
                });
                Err(Failure::Bad(NOT_ON_ACCOUNT.into()))
            }
            Err(e) => Err(Failure::Bad(format!("device list refused: {e}"))),
        }
    }

    /// This device's member statement (kind client), posted once per
    /// change, retried with the same request id.
    async fn post_statement(
        &self,
        me: &Me,
        still: &(dyn Fn() -> bool + Sync),
    ) -> Result<(), Failure> {
        let file = self.snapshot();
        let current = file
            .statement
            .as_deref()
            .and_then(|t| unhex(t).ok())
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
        // Not taken yet and too old for Plus to take: sign it again, with a
        // new request id, so enrolment never sticks on a stale statement.
        let now = self.clock.now();
        let current = current
            .filter(|m| now.0.saturating_sub(m.statement().issued_at.0) <= STATEMENT_FRESH_SECS);
        let (member, request) = match (current, fixed::<16>(&file.request)) {
            (Some(m), Some(request)) => (m, request),
            _ => {
                let statement = MemberStatement {
                    account: me.account,
                    endpoint: me.endpoint,
                    plus_key: self
                        .plus
                        .key()
                        .map_err(|e| Failure::local("plus_key_load", e.to_string()))?
                        .public_key(),
                    identity: me.identity,
                    agreement: me.agreement,
                    kind: me.kind,
                    issued_at: now,
                };
                let m = SignedMember::sign(statement, &*self.identity).map_err(|e| {
                    Failure::local("identity_sign", format!("member statement: {e:?}"))
                })?;
                let request = random_bytes::<16>();
                let (env, req) = (hex(m.envelope()), hex(&request));
                self.update(|f| {
                    f.statement = Some(env);
                    f.request = Some(req);
                    f.posted = false;
                })?;
                (m, request)
            }
        };
        self.plus
            .account_member_for(me.endpoint.0, still, request, member.envelope())
            .await?;
        if !still() {
            return Err(moved());
        }
        self.update(|f| f.posted = true)
    }

    /// The account as this device last verified it, without asking Plus:
    /// also right after [`AccountClient::open`], from what the last run
    /// kept, however long ago that was. Nothing before the first sync of a
    /// link and once the link ended. An app shows it at start and syncs
    /// meanwhile.
    pub fn view(&self) -> Option<AccountView> {
        let view = self.latest.view();
        if view.is_none() && self.plus.endpoint_id().is_none() {
            #[cfg(debug_assertions)]
            {
                let then = self.link_seen_gone().take();
                if let Some(then) = then {
                    then();
                }
            }
            self.drop_kept(None);
        }
        view
    }

    /// Test hook (debug builds): what to do once, right after
    /// [`AccountClient::view`] saw that there is no link.
    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn link_seen_gone(&self) -> MutexGuard<'_, Option<Then>> {
        self.link_seen_gone
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// The statement of `computer` in the last verified account, this
    /// device's own membership there, and the pair secret of the two.
    fn pair(
        &self,
        computer: &IdentityPublicKey,
    ) -> Result<(EndpointId, MemberStatement, PairSecret), Failure> {
        let bad = |e: DialError| Failure::Bad(e.to_string());
        let view = self.view().ok_or(bad(DialError::NotListed))?;
        let statement = view
            .computer(computer)
            .ok_or_else(|| Failure::Bad("not a computer on the account".into()))?;
        let own = view.me.endpoint;
        self.latest.names(own, statement).map_err(bad)?;
        let secret = pair_secret(&self.agreement, &view.me, statement)
            .map_err(|e| Failure::Bad(format!("pair secret: {e:?}")))?;
        Ok((own, statement.clone(), secret))
    }

    /// What reaching `computer` takes, from what this device kept: the
    /// account of [`AccountClient::view`] and the last manifest the computer
    /// gave under the same membership, checked again as signed by it. Asks
    /// nobody, so an app dials with it first, also while Plus is away, and
    /// calls [`AccountClient::computer`] for newer routes. The manifest may
    /// be past its `expires_at`: its routes are the last ones known, and
    /// trying them costs nothing. Nothing if no manifest was taken yet.
    pub fn kept_computer(&self, computer: &IdentityPublicKey) -> Option<ComputerAccess> {
        let (own, statement, secret) = self.pair(computer).ok()?;
        let kept = self
            .kept_lock()
            .as_ref()?
            .computers
            .iter()
            .find(|k| k.is_of(&statement))?
            .manifest
            .clone();
        let envelope = Envelope::decode(&unhex(&kept).ok()?).ok()?;
        let manifest = Manifest::open(&envelope, computer).ok()?;
        // A newer one was taken, and this device stopped before it kept that.
        // Must-fail control (tests only): the older routes are offered.
        if self.seen(&hex(computer.as_bytes())) > Some(manifest.sequence)
            && !cfg!(mousse_control = "account-client-kept-older-manifest")
        {
            return None;
        }
        Some(self.access(own, statement, manifest, &secret))
    }

    /// The highest manifest sequence taken from `computer` (hex).
    fn seen(&self, computer: &str) -> Option<u64> {
        let state = self.lock();
        let mut all = state.manifests.iter();
        all.find(|m| m.computer == computer).map(|m| m.sequence)
    }

    fn access(
        &self,
        own: EndpointId,
        statement: MemberStatement,
        manifest: Manifest,
        secret: &PairSecret,
    ) -> ComputerAccess {
        ComputerAccess {
            pin: statement.identity,
            own,
            statement,
            manifest,
            caller: RelayClientKey::new(caller_key(secret)),
            latest: self.latest.clone(),
        }
    }

    /// What reaching `computer` takes, as the last sync names it: the
    /// pair secret derived with its current statement, its account
    /// directory slot read, and the manifest in it checked as signed by
    /// it, not past its `expires_at` and never older than one already taken
    /// from it. The routes and the relay caller key it gives are in the
    /// returned [`ComputerAccess`]. Nothing if a sync meanwhile no longer
    /// names the computer with the same statement.
    ///
    /// While Plus cannot say (out of reach, or an error of its own) this is
    /// [`AccountClient::kept_computer`]. Its word that there is no such slot
    /// (`404`) and a slot that does not check out are errors as ever.
    pub async fn computer(&self, computer: &IdentityPublicKey) -> Result<ComputerAccess, Failure> {
        let (own, statement, secret) = self.pair(computer)?;
        let slot = self
            .plus
            .post_anonymous(
                "/v1/dir/get",
                &map(vec![(1, Value::Bytes(secret.slot_id().to_vec()))]),
            )
            .await
            .and_then(|got| Ok(got.bytes(2)?));
        let sealed = match slot {
            Ok(sealed) => sealed,
            Err(Failure::Plus(e)) if e.status == 404 => return Err(Failure::Plus(e)),
            Err(e) => return self.kept_computer(computer).ok_or(e),
        };
        let plain = pairmail::open(&secret.slot_key(), &sealed)
            .map_err(|e| Failure::Bad(format!("slot: {e}")))?;
        let (signed, _inbox) =
            pairmail::split_slot(&plain).map_err(|e| Failure::Bad(format!("slot: {e}")))?;
        let envelope = Envelope::decode(signed).map_err(|e| Failure::Bad(e.to_string()))?;
        let manifest = if cfg!(mousse_control = "account-client-unpinned-manifest") {
            // Must-fail control (tests only): the manifest counts unchecked.
            Manifest::decode(&envelope.record).map_err(|e| Failure::Bad(e.to_string()))?
        } else {
            Manifest::open(&envelope, computer)
                .map_err(|e| Failure::Bad(format!("slot manifest: {e}")))?
        };
        let key = hex(computer.as_bytes());
        let seen = self.seen(&key);
        check_slot(seen, &manifest, self.clock.now()).map_err(Failure::Bad)?;
        // Still the computer's current statement.
        self.latest
            .names(own, &statement)
            .map_err(|e| Failure::Bad(e.to_string()))?;
        let sequence = manifest.sequence;
        // Saved but maybe not for good: this manifest is the newest one
        // taken all the same, so it is kept too.
        let saved = self.put(
            |f| match f.manifests.iter_mut().find(|m| m.computer == key) {
                Some(m) => m.sequence = m.sequence.max(sequence),
                None => f.manifests.push(SeenManifest {
                    computer: key.clone(),
                    sequence,
                }),
            },
        )?;
        let now = KeptComputer {
            computer: key,
            endpoint: hex(&statement.endpoint.0),
            manifest: hex(signed),
        };
        self.keep(|kept| {
            // Nothing is kept beside a list that does not name it (the link
            // ended, or the account changed, since the check above).
            let Some(kept) = kept.as_mut() else { return };
            if self.latest.names(own, &statement).is_err() {
                return;
            }
            kept.computers.retain(|k| k.computer != now.computer);
            kept.computers.push(now);
        });
        saved?;
        Ok(self.access(own, statement, manifest, &secret))
    }
}

// ---------------------------------------------------------------------------
// Reaching a computer

/// What dialing one account computer through its hosted relay takes.
pub struct ComputerAccess {
    pin: IdentityPublicKey,
    /// This device's membership the caller key was derived under.
    own: EndpointId,
    /// The computer's statement this was derived from.
    statement: MemberStatement,
    manifest: Manifest,
    caller: RelayClientKey,
    latest: Arc<Latest>,
}

/// Why [`ComputerAccess::dial`] did not connect. Each outcome has a
/// stable word ([`DialError::word`]) for the app.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DialError {
    /// `awaiting_approval`: the computer has not allowed this device yet
    /// (`GOAWAY` `AWAITING_APPROVAL`, §15). Its owner is asked on that
    /// computer's approval card; the app shows "Waiting for Allow on
    /// <computer>" with [`AccountClient::short_id`] to compare, and dials
    /// again later. It comes after the computer's join-proof wait (up to
    /// 10 s), so `within` should allow for that. It comes through the
    /// hosted relay too: the computer lists a waiting device there.
    AwaitingApproval,
    /// `not_authorized`: the computer refused this device
    /// (`NOT_AUTHORIZED`, `GRANT_REVOKED` or `NOT_PAIRED`): blocked there,
    /// or no longer allowed.
    NotAuthorized,
    /// `signed_out`: the computer is not signed in to the account any more
    /// (`SIGNED_OUT`). The list says so too once the servers heard it.
    SignedOut,
    /// `cancelled`: the computer's owner answered while this connection
    /// waited (`CANCELLED`); the next dial gets the answer.
    Cancelled,
    /// `route_not_allowed`: the computer refused this route only
    /// (`ROUTE_NOT_ALLOWED`): this device's access there does not include
    /// the way it came in on (the relay, say). The dial goes on with the
    /// next route; this is what is left when none got through.
    RouteNotAllowed,
    /// `refused`: the computer closed the connection with another code.
    Refused(ErrorCode),
    /// `relay_refused`: the computer's relay did not put the call through
    /// (`UNREACHABLE`, or `REFUSED` for this caller). By design the relay
    /// does not say why, so each of these comes back as this one word: the
    /// computer is offline (not connected to its relay), this device is
    /// not listed there (blocked, removed, or no longer on the account),
    /// the computer's relay lease is not funded, or its relay is over its
    /// caller cap.
    RelayRefused,
    /// `relay_limit`: the relay refused the call for a limit of its own
    /// (`REFUSED(limit)`, or closed with its limit code), such as this
    /// device's open calls to the computer. Try again later.
    RelayLimit,
    /// `relay_removed`: the relay ended the call because the computer took
    /// this device out of its relay list (it was blocked or removed, or
    /// left the account) while the call was being set up.
    RelayRemoved,
    /// `update_needed`: the computer and this device share no protocol
    /// version; one of them needs updating.
    UpdateNeeded,
    /// `unreachable`: no route answered: the relay could not be reached or
    /// stopped the call, a name did not resolve, or the connection dropped.
    /// What the last attempt said.
    Unreachable(String),
    /// `not_listed`: the last sync no longer names the computer, or failed
    /// closed. Sync again; access is gone until a list names it.
    NotListed,
    /// `timeout`: the time given ran out first.
    Timeout,
    /// `failed`: anything else (the computer's TLS did not match its pin,
    /// a relay that is not the one named, a protocol error); what it said.
    Failed(String),
}

impl DialError {
    /// The stable word for the app.
    pub fn word(&self) -> &'static str {
        match self {
            Self::AwaitingApproval => "awaiting_approval",
            Self::NotAuthorized => "not_authorized",
            Self::SignedOut => "signed_out",
            Self::Cancelled => "cancelled",
            Self::RouteNotAllowed => "route_not_allowed",
            Self::Refused(_) => "refused",
            Self::RelayRefused => "relay_refused",
            Self::RelayLimit => "relay_limit",
            Self::RelayRemoved => "relay_removed",
            Self::UpdateNeeded => "update_needed",
            Self::Unreachable(_) => "unreachable",
            Self::NotListed => "not_listed",
            Self::Timeout => "timeout",
            Self::Failed(_) => "failed",
        }
    }

    /// The outcome of a [`Caller`] dial to the computer, for apps that dial
    /// with [`ComputerAccess::routes`] and [`ComputerAccess::caller_key`]
    /// themselves; [`ComputerAccess::dial`] maps its errors the same way.
    pub fn from_net(e: &NetError) -> Self {
        match e {
            NetError::Closed(CloseReason::Peer(code)) => match code {
                ErrorCode::AwaitingApproval => Self::AwaitingApproval,
                ErrorCode::NotAuthorized | ErrorCode::GrantRevoked | ErrorCode::NotPaired => {
                    Self::NotAuthorized
                }
                ErrorCode::SignedOut => Self::SignedOut,
                ErrorCode::Cancelled => Self::Cancelled,
                ErrorCode::RouteNotAllowed => Self::RouteNotAllowed,
                code => Self::Refused(*code),
            },
            NetError::Closed(
                CloseReason::PipeClosed | CloseReason::Io(_) | CloseReason::Unresponsive,
            )
            | NetError::Io(_) => Self::Unreachable(e.to_string()),
            NetError::Timeout(_) => Self::Timeout,
            NetError::Version { .. } => Self::UpdateNeeded,
            e => Self::Failed(e.to_string()),
        }
    }

    /// The outcome of a relay call that failed.
    fn from_relay(e: &RelayError) -> Self {
        match e {
            RelayError::Unreachable => Self::RelayRefused,
            RelayError::Refused(RefuseReason::Limit) => Self::RelayLimit,
            RelayError::Refused(_) => Self::RelayRefused,
            RelayError::Closed(Some(close::REMOVED)) => Self::RelayRemoved,
            RelayError::Closed(Some(close::LIMIT)) => Self::RelayLimit,
            RelayError::Closed(_) | RelayError::Io(_) | RelayError::Timeout => {
                Self::Unreachable(e.word().into())
            }
            RelayError::WrongRelay
            | RelayError::Tls(_)
            | RelayError::Upgrade(_)
            | RelayError::Protocol(_) => Self::Failed(e.word().into()),
        }
    }

    /// The computer's own answer: the same on every route. A refusal of
    /// one route (`route_not_allowed`) is not: the next route may get in.
    fn is_computer_answer(&self) -> bool {
        matches!(
            self,
            Self::AwaitingApproval
                | Self::NotAuthorized
                | Self::SignedOut
                | Self::Cancelled
                | Self::Refused(_)
                | Self::UpdateNeeded
        )
    }
}

impl std::fmt::Display for DialError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(code) => write!(f, "refused: {}", code.name()),
            Self::Unreachable(why) | Self::Failed(why) => write!(f, "{}: {why}", self.word()),
            other => f.write_str(other.word()),
        }
    }
}

impl std::error::Error for DialError {}

impl ComputerAccess {
    /// The computer's identity key: the pin for its TLS.
    pub fn pin(&self) -> IdentityPublicKey {
        self.pin
    }

    /// The computer's manifest, checked as signed by it.
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    /// The per-pair caller key the computer lists at its relays.
    pub fn caller_key(&self) -> &RelayClientKey {
        &self.caller
    }

    /// Whether this may still be used: this device is the member it was
    /// made for, and the last list names the computer. After a sign-out it
    /// never works again, also once signed in to the same account: get a new
    /// one ([`AccountClient::kept_computer`], [`AccountClient::computer`]).
    /// Apps that dial with [`ComputerAccess::routes`] and
    /// [`ComputerAccess::caller_key`] check it before every dial and drop
    /// this once it fails.
    pub fn usable(&self) -> Result<(), DialError> {
        self.latest.names(self.own, &self.statement)
    }

    /// The computer's relay routes, from its manifest.
    pub fn routes(&self) -> Vec<RelayRoute> {
        self.manifest
            .routes
            .iter()
            .flat_map(|r| r.routes())
            .collect()
    }

    /// Dial the computer through its relay routes with the per-pair
    /// caller key, and connect as `caller` (this device's identity), pinned
    /// to the computer; returns once the computer has let it in. `dialer`
    /// (one per process) races every address of every route, each up to
    /// the peer TLS pinned to the computer; the first through is admitted,
    /// and if that fails for a reason other than the computer's own answer,
    /// the rest race again. The whole dial, name lookups included, ends
    /// within `within`. Only `public` and `tailnet` relay addresses are
    /// dialled (§7.3). Nothing is dialled once [`ComputerAccess::usable`]
    /// fails, and a connection made as it stopped holding is closed. Apps
    /// with their own route handling use [`ComputerAccess::routes`] and
    /// [`ComputerAccess::caller_key`] instead.
    pub async fn dial(
        &self,
        dialer: &RelayDialer,
        caller: &Caller,
        within: Duration,
    ) -> Result<Connection, DialError> {
        self.usable()?;
        let deadline = tokio::time::Instant::now() + within;
        let budget = |now: tokio::time::Instant| deadline.saturating_duration_since(now);
        let mut targets = dialer
            .targets(
                &self.routes(),
                RelayScope::Peer,
                budget(tokio::time::Instant::now()),
            )
            .await;
        if targets.is_empty() {
            return Err(DialError::Unreachable("no relay route".into()));
        }
        let mut last = DialError::Unreachable("no relay route".into());
        while !targets.is_empty() {
            self.usable()?;
            let raced = dialer
                .race_targets(
                    targets.clone(),
                    budget(tokio::time::Instant::now()),
                    |t, by| async move {
                        self.usable().map_err(Attempt::Final)?;
                        let left = by.saturating_duration_since(tokio::time::Instant::now());
                        let pipe = dial_call(
                            &t.addr,
                            t.route.relay,
                            t.route.handle,
                            &self.caller,
                            Class::Interactive,
                            left,
                        )
                        .await
                        .map_err(|e| match relay_failure(e) {
                            Attempt::Target(e) => Attempt::Target(DialError::from_relay(&e)),
                            Attempt::Answer(e) | Attempt::Final(e) => {
                                Attempt::Answer(DialError::from_relay(&e))
                            }
                        })?;
                        caller
                            .step1(pipe, self.pin)
                            .await
                            .map_err(|e| answer(DialError::from_net(&e)))
                    },
                )
                .await;
            let won = match raced {
                Ok(won) => won,
                Err(RaceError::Stopped { error, .. }) => return Err(error),
                // Any other failure once the time is spent is the time
                // running out.
                Err(e) if e.timed_out() || tokio::time::Instant::now() >= deadline => {
                    return Err(DialError::Timeout)
                }
                Err(e) => return Err(e.last().cloned().unwrap_or(last)),
            };
            let left = budget(tokio::time::Instant::now());
            match tokio::time::timeout(left, caller.dial_passed(won.conn)).await {
                Err(_) => return Err(DialError::Timeout),
                Ok(Ok(conn)) => {
                    if let Err(e) = self.usable() {
                        conn.close(ErrorCode::GrantRevoked);
                        return Err(e);
                    }
                    return Ok(conn);
                }
                Ok(Err(e)) => {
                    let e = DialError::from_net(&e);
                    if e.is_computer_answer() {
                        return Err(e);
                    }
                    dialer.ended(&won.target, won.established, Ended::Failed);
                    targets.retain(|t| *t != won.target);
                    last = e;
                }
            }
        }
        Err(last)
    }
}

/// The computer's own answer ends the race; anything else lets the other
/// routes go on.
fn answer(e: DialError) -> Attempt<DialError> {
    if e.is_computer_answer() {
        Attempt::Final(e)
    } else {
        Attempt::Answer(e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pinned() -> StateFile {
        use mousse_net_core::account::{key_id, KeyLink};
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
            kind: AccountKind::ClientApp,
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
            manifests: vec![SeenManifest {
                computer: hex(identity.public_key().as_bytes()),
                sequence: 3,
            }],
        }
    }

    fn read_json(v: &Json) -> Result<StateFile, String> {
        read_state(&serde_json::to_vec(v).unwrap())
    }

    /// Every object, at every depth: a field taken away or an unknown one
    /// added is damage, never a default.
    #[test]
    fn every_field_is_required_and_nothing_else_is_allowed() {
        fn walk(node: &Json, at: String, paths: &mut Vec<String>) {
            match node {
                Json::Object(m) => {
                    paths.push(at.clone());
                    for (k, v) in m {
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
            pin: Pin::Lost { endpoint },
            ..fresh()
        };
        for fixture in [pinned(), lost(Some(hex(&[1; 16]))), lost(None)] {
            let good = serde_json::to_value(&fixture).unwrap();
            assert_eq!(read_json(&good), Ok(fixture), "{good}");
            let mut paths = Vec::new();
            walk(&good, String::new(), &mut paths);
            for path in paths {
                let mut extra = good.clone();
                extra
                    .pointer_mut(&path)
                    .unwrap()
                    .as_object_mut()
                    .unwrap()
                    .insert("unknown".into(), Json::from(1));
                assert!(read_json(&extra).is_err(), "unknown at {path:?}");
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
                    v.pointer_mut(&path)
                        .unwrap()
                        .as_object_mut()
                        .unwrap()
                        .remove(&key);
                    assert!(read_json(&v).is_err(), "{path:?}.{key} missing read as {v}");
                }
            }
        }
    }

    /// Values that disagree are damage: no pin once a statement was posted,
    /// a pin that does not decode, an older format.
    #[test]
    fn values_that_disagree_are_damage() {
        let good = serde_json::to_value(pinned()).unwrap();
        let damaged = |change: &dyn Fn(&mut Json)| {
            let mut v = good.clone();
            change(&mut v);
            read_json(&v)
        };
        assert!(damaged(&|v| v["pin"] = Json::Null).is_err());
        assert!(damaged(&|v| v["pin"] = serde_json::json!({"state": "first_use"})).is_err());
        assert!(
            damaged(&|v| v["pin"] = serde_json::json!({"state": "pinned", "key": "00ff"})).is_err()
        );
        assert!(damaged(&|v| v["request"] = Json::Null).is_err());
        assert!(damaged(&|v| v["version"] = Json::from(2)).is_err());
        assert!(damaged(&|v| v["manifests"][0]["computer"] = Json::from("00ff")).is_err());
        assert!(damaged(&|v| {
            let first = v["manifests"][0].clone();
            v["manifests"].as_array_mut().unwrap().push(first);
        })
        .is_err());
        assert!(damaged(&|v| {
            v["statement"] = Json::Null;
            v["request"] = Json::Null;
            v["posted"] = Json::from(false);
            v["checkpoint"] = Json::Null;
        })
        .is_ok());
    }

    /// Every dial outcome maps to its own variant and stable word: the
    /// computer's answers, the relay's and the local ones.
    #[test]
    fn each_dial_outcome_has_its_own_variant_and_word() {
        let peer = |code| DialError::from_net(&NetError::Closed(CloseReason::Peer(code)));
        let cases = [
            (peer(ErrorCode::AwaitingApproval), "awaiting_approval"),
            (peer(ErrorCode::NotAuthorized), "not_authorized"),
            (peer(ErrorCode::GrantRevoked), "not_authorized"),
            (peer(ErrorCode::NotPaired), "not_authorized"),
            (peer(ErrorCode::SignedOut), "signed_out"),
            (peer(ErrorCode::Cancelled), "cancelled"),
            (peer(ErrorCode::RouteNotAllowed), "route_not_allowed"),
            (peer(ErrorCode::CertExpired), "refused"),
            (
                DialError::from_net(&NetError::Closed(CloseReason::PipeClosed)),
                "unreachable",
            ),
            (
                DialError::from_net(&NetError::Io(std::io::Error::other("reset"))),
                "unreachable",
            ),
            (DialError::from_net(&NetError::Timeout("step 1")), "timeout"),
            (
                DialError::from_net(&NetError::Tls("bad certificate".into())),
                "failed",
            ),
            (
                DialError::from_net(&NetError::Version {
                    reason: CloseReason::Peer(ErrorCode::UnsupportedVersion),
                    peer_minor: Some(0),
                }),
                "update_needed",
            ),
            (
                DialError::from_relay(&RelayError::Unreachable),
                "relay_refused",
            ),
            (
                DialError::from_relay(&RelayError::Refused(RefuseReason::NotAuthorized)),
                "relay_refused",
            ),
            (
                DialError::from_relay(&RelayError::Refused(RefuseReason::Admission)),
                "relay_refused",
            ),
            (
                DialError::from_relay(&RelayError::Refused(RefuseReason::Limit)),
                "relay_limit",
            ),
            (
                DialError::from_relay(&RelayError::Closed(Some(close::LIMIT))),
                "relay_limit",
            ),
            (
                DialError::from_relay(&RelayError::Closed(Some(close::REMOVED))),
                "relay_removed",
            ),
            (
                DialError::from_relay(&RelayError::Io(std::io::Error::other("refused"))),
                "unreachable",
            ),
            (DialError::from_relay(&RelayError::Timeout), "unreachable"),
            (
                DialError::from_relay(&RelayError::Closed(Some(close::RELAY_STOPPING))),
                "unreachable",
            ),
            (
                DialError::from_relay(&RelayError::Closed(None)),
                "unreachable",
            ),
            (DialError::from_relay(&RelayError::WrongRelay), "failed"),
            (
                DialError::from_relay(&RelayError::Protocol("bad".into())),
                "failed",
            ),
            (DialError::NotListed, "not_listed"),
        ];
        for (outcome, word) in cases {
            assert_eq!(outcome.word(), word, "{outcome:?}");
        }
        assert_eq!(
            peer(ErrorCode::CertExpired),
            DialError::Refused(ErrorCode::CertExpired)
        );
        // Only the computer's own answers end the dial on the first route.
        assert!(peer(ErrorCode::AwaitingApproval).is_computer_answer());
        assert!(!DialError::from_relay(&RelayError::Unreachable).is_computer_answer());
        // A refused route is skipped: the dial tries the next one.
        assert!(!peer(ErrorCode::RouteNotAllowed).is_computer_answer());
        assert!(DialError::UpdateNeeded.is_computer_answer());
    }

    fn statement(
        key: &mousse_net_core::identity::SoftwareKey,
        endpoint: u8,
        kind: AccountKind,
    ) -> MemberStatement {
        let mut rng = mousse_net_io::rng::os_rng();
        MemberStatement {
            account: AccountId([2; 16]),
            endpoint: EndpointId([endpoint; 16]),
            plus_key: key.public_key(),
            identity: key.public_key(),
            agreement: AgreementKey::generate(&mut rng).public_key(),
            kind,
            issued_at: UnixTime(1),
        }
    }

    fn view_of(computers: &[&MemberStatement], not_after: UnixTime) -> AccountView {
        let phone =
            mousse_net_core::identity::SoftwareKey::generate(&mut mousse_net_io::rng::os_rng());
        AccountView {
            account: AccountId([2; 16]),
            order: Order {
                epoch: 1,
                sequence: 1,
            },
            not_after,
            me: statement(&phone, 9, AccountKind::ClientApp),
            computers: computers
                .iter()
                .map(|s| AccountComputer {
                    statement: (*s).clone(),
                    platform: String::new(),
                })
                .collect(),
        }
    }

    /// Access follows the last sync: a computer it no longer names, one it
    /// names again with new keys (a new link) and the end of the link stop
    /// it; a list Plus did not renew in time does not.
    #[test]
    fn access_follows_the_last_sync() {
        use mousse_net_core::identity::SoftwareKey;
        let clock = Arc::new(mousse_net_io::clock::ManualClock::new());
        let latest = Latest {
            clock: clock.clone(),
            link: Box::new(|| Some([9; 16])),
            view: Mutex::new(None),
        };
        let own = EndpointId([9; 16]);
        let mut rng = mousse_net_io::rng::os_rng();
        let (desk_key, other_key) = (
            SoftwareKey::generate(&mut rng),
            SoftwareKey::generate(&mut rng),
        );
        let desk = statement(&desk_key, 1, AccountKind::Computer);
        let other = statement(&other_key, 2, AccountKind::Computer);
        assert_eq!(latest.names(own, &desk), Err(DialError::NotListed));
        let until = UnixTime(clock.now().0 + 60);
        latest.set(Some(view_of(&[&desk], until)));
        assert!(latest.names(own, &desk).is_ok());
        assert_eq!(latest.names(own, &other), Err(DialError::NotListed));
        // The same statement posted again later (only `issued_at` moves)
        // gives the same pair material: still current.
        let reposted = MemberStatement {
            issued_at: UnixTime(50),
            ..desk.clone()
        };
        latest.set(Some(view_of(&[&reposted], until)));
        assert!(latest.names(own, &desk).is_ok());
        // The computer linked again: same identity, new endpoint and keys.
        // Access derived from the old statement stops.
        let relinked = statement(&desk_key, 3, AccountKind::Computer);
        latest.set(Some(view_of(&[&relinked], until)));
        assert_eq!(latest.names(own, &desk), Err(DialError::NotListed));
        assert!(latest.names(own, &relinked).is_ok());
        // Control `account-client-outage-cuts-off` ends it here.
        clock.advance(61);
        assert!(latest.names(own, &relinked).is_ok());
        // Made while this device was another member of the same account.
        // Control `account-client-access-any-link`.
        let before = EndpointId([8; 16]);
        assert_eq!(latest.names(before, &relinked), Err(DialError::NotListed));
        latest.set(None);
        assert_eq!(latest.names(own, &relinked), Err(DialError::NotListed));
    }

    /// A slot's manifest counts only before its `expires_at`, and never
    /// when it is older than one already taken from that computer.
    #[test]
    fn an_expired_or_older_slot_manifest_is_refused() {
        let key =
            mousse_net_core::identity::SoftwareKey::generate(&mut mousse_net_io::rng::os_rng());
        let manifest = |sequence: u64, expires_at: u64| Manifest {
            host: key.public_key(),
            sequence,
            issued_at: 1,
            expires_at,
            routes: Vec::new(),
        };
        let now = UnixTime(1_000);
        assert!(check_slot(None, &manifest(5, 2_000), now).is_ok());
        assert!(check_slot(Some(5), &manifest(5, 2_000), now).is_ok());
        assert!(check_slot(Some(4), &manifest(5, 2_000), now).is_ok());
        assert!(check_slot(Some(6), &manifest(5, 2_000), now).is_err());
        assert!(check_slot(None, &manifest(5, 1_000), now).is_err());
        assert!(check_slot(None, &manifest(5, 999), now).is_err());
    }

    #[test]
    fn a_lost_state_belongs_to_its_link_only() {
        let lost = StateFile {
            pin: Pin::Lost {
                endpoint: Some(hex(&[7; 16])),
            },
            ..fresh()
        };
        assert!(lost_for(&lost, Some([7; 16])));
        assert!(!lost_for(&lost, Some([8; 16])));
        assert!(!lost_for(&lost, None));
    }
}
