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
//! What it keeps, in `account-client.json` next to the Plus client's file:
//! the link it belongs to, the pin, this device's statement and the replay
//! checkpoint, every field always written. A file that cannot be read or
//! does not hold together is kept aside and the link it belonged to gets
//! nothing until Plus is linked again; a pin is never taken on first use
//! on an established link. Everything Plus serves is checked here; nothing
//! it says adds trust on its own.

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use mousse_net_core::account::{
    caller_key, pair_secret, verify_list, AccountId, AccountKind, AgreementKey, ChainError,
    EndpointId, KeyPin, Last, ListError, Me, MemberStatement, Order, SignedMember,
};
use mousse_net_core::cbor::Value;
use mousse_net_core::identity::IdentityPublicKey;
use mousse_net_core::manifest::{Envelope, Manifest};
use mousse_net_core::pairmail;
use mousse_net_core::relay::{Class, RelayClientKey};
use mousse_net_core::relay_endpoint::{EndpointHost, RelayEndpoint, RelayRoute};
use mousse_net_core::time::UnixTime;
use mousse_net_io::caller::Caller;
use mousse_net_io::clock::Clock;
use mousse_net_io::conn::Connection;
use mousse_net_io::limits::Limits;
use mousse_net_io::relay::{dial_call, RelayAddr};
use mousse_net_io::rng::random_bytes;
use mousse_net_io::store::{hex, unhex, write_atomic};
use mousse_net_io::SharedSigner;
use serde::{Deserialize, Serialize};
use serde_json::Value as Json;

use crate::client::{Failure, Plus};
use crate::proto::map;

/// The client's account state file, beside the Plus client's.
pub const STATE_FILE: &str = "account-client.json";

const FILE_VERSION: u32 = 1;

/// What the errors say while the state of this link is lost.
const LOST: &str = "account state lost: link Plus again";

/// Why a sync stopped: the Plus link moved on while it ran.
const MOVED: &str = "the Plus link moved on";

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
}

/// The account as the last verified list names it.
#[derive(Clone, Debug)]
pub struct AccountView {
    /// The account.
    pub account: AccountId,
    /// The list's order.
    pub order: Order,
    /// When it stops counting: no computer of it is to be used after.
    pub not_after: UnixTime,
    /// This device's statement, as the list names it.
    pub me: MemberStatement,
    /// The account's computers.
    pub computers: Vec<AccountComputer>,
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
        Arc::new(Self {
            plus,
            dir: dir.to_path_buf(),
            identity,
            agreement,
            clock,
            skew_secs: limits.core().clock_skew_secs(),
            state: Mutex::new(state),
            damaged: Mutex::new(damaged.map(|why| Damage { why, link })),
        })
    }

    fn snapshot(&self) -> StateFile {
        self.lock().clone()
    }

    fn lock(&self) -> MutexGuard<'_, StateFile> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Change the state and save it as one step; on a failed save the
    /// state in memory stays as it was.
    fn update(&self, change: impl FnOnce(&mut StateFile)) -> Result<(), Failure> {
        let mut current = self.lock();
        let mut next = current.clone();
        change(&mut next);
        if next == *current {
            return Ok(());
        }
        let bytes = serde_json::to_vec_pretty(&next).map_err(|e| Failure::Local(e.to_string()))?;
        write_atomic(&self.dir.join(STATE_FILE), &bytes)
            .map_err(|e| Failure::Local(e.to_string()))?;
        *current = next;
        Ok(())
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
            return Err(Failure::Local(format!(
                "{STATE_FILE} ({}) could not be kept aside: {e}",
                damage.why
            )));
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
    /// key chain Plus replaced, or lost state gives nothing.
    pub async fn sync(&self) -> Result<AccountView, Failure> {
        if !self.plus.is_linked() {
            return Err(Failure::NotLinked);
        }
        self.settle_damage()?;
        let held = self.plus.endpoint_id();
        if lost_for(&self.snapshot(), held) {
            return Err(Failure::Local(LOST.into()));
        }
        let (account_id, endpoint) = self.plus.account_ids().await?;
        let still = || self.plus.endpoint_id() == Some(endpoint);
        if !still() || held != Some(endpoint) {
            return Err(Failure::Local(MOVED.into()));
        }
        let file = self.snapshot();
        if lost_for(&file, Some(endpoint)) {
            return Err(Failure::Local(LOST.into()));
        }
        if fixed::<16>(&file.endpoint) != Some(endpoint)
            || fixed::<16>(&file.account) != Some(account_id)
        {
            // A new link (or a first one): start over, pin included; the
            // checkpoint carries over within the same account.
            let same_account = fixed::<16>(&file.account) == Some(account_id);
            self.update(|f| {
                *f = StateFile {
                    endpoint: Some(hex(&endpoint)),
                    account: Some(hex(&account_id)),
                    checkpoint: f.checkpoint.filter(|_| same_account),
                    ..fresh()
                };
            })?;
        }
        let file = self.snapshot();
        if file.key_changed {
            return Err(Failure::Local(
                "the account key chain was replaced: link Plus again".into(),
            ));
        }
        let me = self.me(account_id, endpoint);
        let mut pin = match &file.pin {
            Pin::FirstUse => {
                let chain = self.plus.account_keys().await?;
                if !still() {
                    return Err(Failure::Local(MOVED.into()));
                }
                let pin = KeyPin::first_use(&chain).map_err(|e| Failure::Bad(e.to_string()))?;
                let key = hex(&pin.to_cbor());
                self.update(|f| f.pin = Pin::Pinned { key })?;
                pin
            }
            Pin::Pinned { key } => pin_key(key).map_err(Failure::Local)?,
            Pin::Lost { .. } => return Err(Failure::Local(LOST.into())),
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
            return Err(Failure::Local(MOVED.into()));
        }
        let now = self.clock.now();
        let mut checked = verify_list(&list, &pin, &me, last.as_ref(), now, self.skew_secs);
        if checked == Err(ListError::UnknownKey) {
            // A rotation: follow the chain from the pinned key only.
            let chain = self.plus.account_keys().await?;
            if !still() {
                return Err(Failure::Local(MOVED.into()));
            }
            match pin.advance(&chain) {
                Ok(next) => {
                    pin = next;
                    let key = hex(&pin.to_cbor());
                    self.update(|f| f.pin = Pin::Pinned { key })?;
                    checked = verify_list(&list, &pin, &me, last.as_ref(), now, self.skew_secs);
                }
                Err(ChainError::KeyChanged) => {
                    self.update(|f| f.key_changed = true)?;
                    return Err(Failure::Local(
                        "the account key chain was replaced: link Plus again".into(),
                    ));
                }
                Err(e) => return Err(Failure::Bad(e.to_string())),
            }
        }
        match checked {
            Ok(v) => {
                let checkpoint = Checkpoint::of(&v.last());
                self.update(|f| f.checkpoint = Some(checkpoint))?;
                let mine = v
                    .members
                    .iter()
                    .map(|m| m.member.statement())
                    .find(|s| s.identity == me.identity)
                    .cloned()
                    .ok_or_else(|| Failure::Bad("the list does not name this device".into()))?;
                Ok(AccountView {
                    account: AccountId(account_id),
                    order: v.order,
                    not_after: v.not_after,
                    me: mine,
                    computers: v
                        .members
                        .iter()
                        .filter(|m| m.member.statement().kind == AccountKind::Computer)
                        .map(|m| AccountComputer {
                            statement: m.member.statement().clone(),
                            platform: m.platform.clone(),
                        })
                        .collect(),
                })
            }
            Err(ListError::NotMember(checkpoint)) => {
                // The newest list, without this device: no older list counts
                // again; post a new statement next time.
                self.update(|f| {
                    f.checkpoint = Some(Checkpoint::of(&checkpoint));
                    f.posted = false;
                    f.statement = None;
                    f.request = None;
                })?;
                Err(Failure::Bad("this device is not on the account".into()))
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
        let (member, request) = match (current, fixed::<16>(&file.request)) {
            (Some(m), Some(request)) => (m, request),
            _ => {
                let statement = MemberStatement {
                    account: me.account,
                    endpoint: me.endpoint,
                    plus_key: self
                        .plus
                        .key()
                        .map_err(|e| Failure::Local(e.to_string()))?
                        .public_key(),
                    identity: me.identity,
                    agreement: me.agreement,
                    kind: me.kind,
                    issued_at: self.clock.now(),
                };
                let m = SignedMember::sign(statement, &*self.identity)
                    .map_err(|e| Failure::Local(format!("member statement: {e:?}")))?;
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
            return Err(Failure::Local(MOVED.into()));
        }
        self.update(|f| f.posted = true)
    }

    /// What reaching `computer` (a computer `view` names) takes: the pair
    /// secret derived with it, its directory slot read and its manifest
    /// checked as its own. Nothing once the list has run out.
    pub async fn computer(
        &self,
        view: &AccountView,
        computer: &IdentityPublicKey,
    ) -> Result<ComputerAccess, Failure> {
        if self.clock.now() >= view.not_after {
            return Err(Failure::Bad("the device list ran out".into()));
        }
        let c = view
            .computers
            .iter()
            .find(|c| c.statement.identity == *computer)
            .ok_or_else(|| Failure::Bad("not a computer on the account".into()))?;
        let secret = pair_secret(&self.agreement, &view.me, &c.statement)
            .map_err(|e| Failure::Bad(format!("pair secret: {e:?}")))?;
        let got = self
            .plus
            .post_anonymous(
                "/v1/dir/get",
                &map(vec![(1, Value::Bytes(secret.slot_id().to_vec()))]),
            )
            .await?;
        let sealed = got.bytes(2)?;
        let plain = pairmail::open(&secret.slot_key(), &sealed)
            .map_err(|e| Failure::Bad(format!("slot: {e}")))?;
        let (manifest, _inbox) =
            pairmail::split_slot(&plain).map_err(|e| Failure::Bad(format!("slot: {e}")))?;
        let envelope = Envelope::decode(manifest).map_err(|e| Failure::Bad(e.to_string()))?;
        let manifest = if cfg!(mousse_control = "account-client-unpinned-manifest") {
            // Must-fail control (tests only): the manifest counts unchecked.
            Manifest::decode(&envelope.record).map_err(|e| Failure::Bad(e.to_string()))?
        } else {
            Manifest::open(&envelope, computer)
                .map_err(|e| Failure::Bad(format!("slot manifest: {e}")))?
        };
        Ok(ComputerAccess {
            pin: *computer,
            manifest,
            caller: RelayClientKey::new(caller_key(&secret)),
            not_after: view.not_after,
        })
    }
}

// ---------------------------------------------------------------------------
// Reaching a computer

/// What dialing one account computer through its hosted relay takes.
pub struct ComputerAccess {
    pin: IdentityPublicKey,
    manifest: Manifest,
    caller: RelayClientKey,
    not_after: UnixTime,
}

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

    /// When the list this came from runs out: not to be used after.
    pub fn not_after(&self) -> UnixTime {
        self.not_after
    }

    /// The computer's relay routes, from its manifest.
    pub fn routes(&self) -> Vec<RelayRoute> {
        self.manifest
            .routes
            .iter()
            .flat_map(|r| r.routes())
            .collect()
    }

    /// Dial the computer through its relay routes in turn with the per-pair
    /// caller key, and connect as `caller` (this device's identity), pinned
    /// to the computer; returns once the computer has let it in. Apps with
    /// their own route handling use [`ComputerAccess::routes`] and
    /// [`ComputerAccess::caller_key`] instead.
    pub async fn dial(&self, caller: &Caller, within: Duration) -> Result<Connection, String> {
        let mut last = "no relay route".to_owned();
        for route in self.routes() {
            let addrs = match resolve(&route.endpoint).await {
                Ok(a) => a,
                Err(e) => {
                    last = e;
                    continue;
                }
            };
            for addr in addrs {
                let pipe = match dial_call(
                    &addr,
                    route.relay,
                    route.handle,
                    &self.caller,
                    Class::Interactive,
                    within,
                )
                .await
                {
                    Ok(pipe) => pipe,
                    Err(e) => {
                        last = e.word().to_owned();
                        continue;
                    }
                };
                match tokio::time::timeout(within, caller.dial(pipe, self.pin)).await {
                    Ok(Ok(conn)) => return Ok(conn),
                    Ok(Err(e)) => last = e.to_string(),
                    Err(_) => last = "timeout".into(),
                }
            }
        }
        Err(last)
    }
}

async fn resolve(endpoint: &RelayEndpoint) -> Result<Vec<RelayAddr>, String> {
    match &endpoint.host {
        EndpointHost::Dns(name) => Ok(tokio::net::lookup_host((name.as_str(), endpoint.port))
            .await
            .map_err(|e| e.to_string())?
            .map(|addr| RelayAddr {
                addr,
                name: Some(name.clone()),
            })
            .collect()),
        _ => endpoint
            .host_text()
            .trim_matches(|c| c == '[' || c == ']')
            .parse::<IpAddr>()
            .map(|ip| {
                vec![RelayAddr {
                    addr: SocketAddr::new(ip, endpoint.port),
                    name: None,
                }]
            })
            .map_err(|e| e.to_string()),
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
        assert!(damaged(&|v| {
            v["statement"] = Json::Null;
            v["request"] = Json::Null;
            v["posted"] = Json::from(false);
            v["checkpoint"] = Json::Null;
        })
        .is_ok());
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
