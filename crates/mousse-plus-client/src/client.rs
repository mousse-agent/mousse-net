//! The helper's Plus client (design A.3 to A.8, E-L2): linking through the
//! browser (a return link, with the handoff code brought back to a loopback
//! listener or pasted) or with a code the user types there, access tokens,
//! account and usage (cached on disk and shown at once), unlinking, relay
//! admission tokens and lease blocks with request ids stored before they
//! are sent.
//!
//! Nothing here starts before the helper is ready, and nothing waits on
//! Plus at start: every call runs in the background with backoff
//! (`MOUSSE_NET_PLUS_RETRY_*`). Plus is never a trust anchor: nothing it
//! serves adds a grant, a pin, a manifest or a removal.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mousse_net_core::identity::{PublicKey, SoftwareKey};
use mousse_net_io::rng::random_bytes;
use mousse_net_io::store::{hex, unhex, write_atomic, write_atomic_checked};
use mousse_net_io::Clock;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as Json};
use sha2::{Digest, Sha256};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::Instant;

use super::http::{Origin, Replay, Response, Transport, TransportError};
use super::link_return;
use super::proto::{
    self, AdmissionToken, Answer, BadAnswer, Block, Class, ClassCode, PlusError, PlusSigner,
};
use crate::{ms, Log, Settings};

/// The client's file, in the endpoint's folder.
pub const PLUS_FILE: &str = "plus.json";

/// See [`Plus::on_link_change`].
pub type LinkHook = Arc<dyn Fn() + Send + Sync>;

/// See `Plus::hook` (tests).
#[cfg(test)]
type TestHook = Arc<dyn Fn(&str) + Send + Sync>;

/// Longest browser URL (key 6) the app is given.
const BROWSER_URL_MAX: usize = 2048;

/// The loopback listener of a return link serves until the link's expiry
/// if nothing ends it before, measured from now, but at least this long
/// (a clock behind or ahead of Plus's does not cut it short) ...
const RETURN_LIFETIME_MIN_SECS: u64 = 15 * 60;

/// ... and at most this long.
const RETURN_LIFETIME_MAX_SECS: u64 = 3600;

/// Codes the loopback listener may hand in per link: the redirect after
/// approval and one **Open Mousse** after it. More come only by paste.
pub const RETURNED_CODES_MAX: u32 = 2;

/// Polls in a row that may send one handoff code without an answer about
/// it before another queued code goes first.
const UNANSWERED_SENDS_MAX: u32 = 2;

/// The time an avatar upload may take beyond the usual request limit.
const UPLOAD_EXTRA: Duration = Duration::from_secs(60);

/// Rejected codes remembered per link.
const REJECTED_CODES_MAX: usize = 32;

/// Key of the approved poll answer of a return link that names the
/// approving account (its email; mousse-plus `docs/link-api.md`).
pub const LINKED_ACCOUNT_KEY: u64 = 3;

/// Longest account name kept from it.
const LINKED_ACCOUNT_MAX: usize = 320;

/// Why a Plus call failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// `MOUSSE_NET_PLUS_URL` is not set.
    NotConfigured,
    /// This endpoint is not linked to an account.
    NotLinked,
    /// No HTTP answer.
    Transport(TransportError),
    /// Plus answered with an error.
    Plus(PlusError),
    /// The signed token request was outside Plus's clock window.
    ClockSkew { server_time: Option<u64> },
    /// Plus answered something this build cannot read.
    Bad(String),
    /// No link through the browser is waiting for a code.
    NoLink,
    /// A pasted code that is not 8 characters from the code alphabet.
    BadCode,
    /// A pasted code Plus already refused for this link.
    CodeRejected,
    /// A local failure (key store, files): a reason code the app can show,
    /// and what happened. Neither carries a secret. The codes:
    ///
    /// - `plus_key_create`: a new Plus key could not be made or stored (the
    ///   OS keystore refused it, or its file could not be written).
    /// - `plus_key_load`: the stored Plus key could not be read.
    /// - `plus_key_set_aside`: a lost Plus key could not be set aside.
    /// - `plus_key_sign`: the Plus key did not sign.
    /// - `state_file`: a state file could not be written or read.
    /// - `state`: stored state is not usable.
    /// - `username_invalid`: not a username Plus takes (3 to 24 of
    ///   lowercase `a-z 0-9 _ . -`, starting with a letter); not sent.
    /// - `profile_empty`: a profile change that changes nothing; not sent.
    /// - `avatar_too_large`: an avatar over 5 MB; not sent.
    /// - `avatar_type`: an avatar that is not PNG, JPEG or WebP; not sent.
    ///
    /// The helper adds its own (`account_key`, `account_state`, `too_large`,
    /// `link_moved`).
    Local(&'static str, String),
}

impl Failure {
    /// A [`Failure::Local`].
    pub fn local(code: &'static str, detail: impl Into<String>) -> Self {
        Failure::Local(code, detail.into())
    }

    /// The reason code of a [`Failure::Local`], which the app can show.
    pub fn local_code(&self) -> Option<&'static str> {
        match self {
            Failure::Local(code, _) => Some(code),
            _ => None,
        }
    }

    /// The error word the app channel uses.
    pub fn word(&self) -> String {
        match self {
            Failure::NotConfigured => "plus_off".into(),
            Failure::NotLinked => "not_linked".into(),
            Failure::Transport(_) => "unreachable".into(),
            Failure::Plus(e) if e.code.is_empty() => "plus_error".into(),
            Failure::Plus(e) => e.code.clone(),
            Failure::Bad(_) => "bad_answer".into(),
            Failure::ClockSkew { .. } => "clock_skew".into(),
            Failure::Local(..) => "local".into(),
            Failure::NoLink => "no_link".into(),
            Failure::BadCode => "bad_code".into(),
            Failure::CodeRejected => "code_rejected".into(),
        }
    }

    /// Whether the same request may work later unchanged.
    pub fn is_transient(&self) -> bool {
        match self {
            Failure::Transport(_) => true,
            Failure::Plus(e) => e.is_transient(),
            _ => false,
        }
    }

    /// Whether the server does not serve this API minor or route (an older
    /// Plus): `version`, or `not_found` for a route it does not know.
    pub fn is_unsupported(&self) -> bool {
        matches!(self, Failure::Plus(e) if e.code == "version" || (e.status == 404 && e.code == "not_found"))
    }

    /// Whether this endpoint is signed out or Plus verified its revocation.
    pub fn is_signed_out(&self) -> bool {
        matches!(self, Failure::NotLinked)
            || matches!(self, Failure::Plus(e) if e.status == 401 && e.code == "unlinked")
    }

    /// Plus's own `retry after`, if it gave one.
    pub fn retry_after(&self) -> Option<Duration> {
        match self {
            Failure::Plus(e) => e.retry_after.map(Duration::from_secs),
            _ => None,
        }
    }
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Failure::NotConfigured => f.write_str("Plus is not set up on this device"),
            Failure::NotLinked => f.write_str("this device is not signed in to Plus"),
            Failure::Transport(e) => write!(f, "{e}"),
            Failure::Plus(e) => write!(f, "{e}"),
            Failure::Bad(e) => write!(f, "{e}"),
            Failure::ClockSkew {
                server_time: Some(time),
            } => write!(
                f,
                "Plus refused the request because of clock skew (server time {time})"
            ),
            Failure::ClockSkew { server_time: None } => {
                f.write_str("Plus refused the request because of clock skew")
            }
            Failure::Local(_, e) => f.write_str(e),
            Failure::NoLink => f.write_str("no sign-in through the browser is waiting for a code"),
            Failure::BadCode => f.write_str("that is not a sign-in code"),
            Failure::CodeRejected => f.write_str("Plus did not accept that code"),
        }
    }
}

impl From<BadAnswer> for Failure {
    fn from(e: BadAnswer) -> Self {
        Failure::Bad(e.0)
    }
}

/// A link in progress, as stored.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct StoredLink {
    /// Link id (hex, 16 bytes).
    pub id: String,
    /// The code the user types, shown as `XXXX-XXXX`.
    pub user_code: String,
    /// Where the user types it.
    pub verify_url: String,
    /// When Plus said it expires (the helper polls past it anyway).
    pub expires_at: u64,
    /// The poll interval Plus asked for.
    pub poll_ms: u64,
    /// For a return link (its start named a return target and Plus
    /// answered key 6): the page the app opens in the browser, key 6 with
    /// `#v=<verifier>`. It holds the verifier, so it is kept only here
    /// and given only to the app, never logged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser_url: Option<String>,
    /// For a return link: the handoff codes that came back.
    #[serde(default, flatten)]
    pub handoff: HandoffCodes,
}

/// The handoff codes of a return link.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct HandoffCodes {
    /// Codes not tried yet, in the order they go out (key 4 of the poll).
    /// A pasted code goes first; nothing replaces a code not yet tried.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub codes: Vec<String>,
    /// Codes Plus answered pending to, which are wrong: never sent again.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rejected: Vec<String>,
    /// Codes taken from the loopback listener (at most
    /// [`RETURNED_CODES_MAX`]).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub returned: u32,
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

/// What became of a handoff code the app link brought back
/// ([`Plus::link_returned`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Returned {
    /// Queued: the next new poll that reaches it sends it.
    Queued,
    /// Already queued; nothing changed.
    AlreadyQueued,
    /// Plus already refused this code for this link: not sent again.
    Refused,
    /// Not taken: this link already took [`RETURNED_CODES_MAX`] returned
    /// codes. More come only by paste ([`Plus::link_code`]).
    Dropped,
}

/// How a handoff code was taken.
enum Taken {
    New,
    /// A pasted code the listener had queued: it goes first now.
    Promoted,
    Known,
    Rejected,
    TooMany,
}

#[derive(Serialize, Deserialize, Default, Clone)]
struct PlusFile {
    version: u32,
    /// The origin this state belongs to; another origin starts afresh.
    origin: String,
    #[serde(default)]
    endpoint_id: Option<String>,
    /// This link's own id (hex), new at every approval, also one that
    /// names the same endpoint again. State kept for a link names it, so a
    /// later link never takes that state for its own. Set and cleared with
    /// `endpoint_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    link_id: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    revoked: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    rotate_key: bool,
    #[serde(default)]
    link: Option<StoredLink>,
    /// The last link result the app should see (`approved`, `denied`,
    /// `expired`, `gone`).
    #[serde(default)]
    link_result: Option<String>,
    /// The account a return link was approved in, as Plus named it in the
    /// approved poll answer (its email), for "Linked to <email>".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    linked_account: Option<String>,
    #[serde(default)]
    account: Option<Json>,
    #[serde(default)]
    usage: Option<Json>,
    /// The Mousse ID profile as last fetched: `{username, avatarUrl,
    /// revision}`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    profile: Option<Json>,
    #[serde(default)]
    fetched_at: u64,
    /// Lease request ids by `relay|boot|handle|class` (hex), stored before
    /// the request is sent and cleared when its block arrives.
    #[serde(default)]
    lease_requests: BTreeMap<String, String>,
    /// The same for admission tokens, by `relay|registration key`.
    #[serde(default)]
    admission_requests: BTreeMap<String, String>,
}

fn is_false(value: &bool) -> bool {
    !*value
}

impl PlusFile {
    fn endpoint(&self) -> Option<[u8; 16]> {
        unhex(self.endpoint_id.as_deref()?).ok()?.try_into().ok()
    }

    fn link_id(&self) -> Option<[u8; 16]> {
        unhex(self.link_id.as_deref()?).ok()?.try_into().ok()
    }

    fn clear_account(&mut self) {
        self.account = None;
        self.usage = None;
        self.profile = None;
        self.fetched_at = 0;
        self.linked_account = None;
        self.lease_requests.clear();
        self.admission_requests.clear();
    }
}

enum LinkState {
    SignedOut,
    Linking,
    Linked(Linked),
    Revoked,
}

impl LinkState {
    fn from_file(file: &PlusFile) -> Self {
        if file.revoked {
            Self::Revoked
        } else if let (Some(endpoint), Some(link_id)) = (file.endpoint(), file.link_id()) {
            Self::Linked(Linked {
                endpoint,
                link_id,
                refresh: Arc::default(),
            })
        } else if file.link.is_some() {
            Self::Linking
        } else {
            Self::SignedOut
        }
    }
}

struct Link {
    gen: u64,
    state: LinkState,
}

/// Where this endpoint stands with Plus (`plus.status` `state`, and the
/// `plus.state` event).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlusState {
    /// Not linked to Plus.
    Unlinked,
    /// A link was started and waits for the person to finish it.
    Linking,
    /// Linked, the latest Plus request got an answer, and a hosted relay
    /// registration is live where this endpoint keeps them.
    Connected,
    /// Linked and Plus answers, but no hosted relay registration is live.
    Degraded,
    /// Linked, and Plus has not answered since `since` (Unix seconds).
    Offline {
        /// When Plus stopped answering.
        since: u64,
    },
}

impl PlusState {
    /// The name `plus.status` gives it.
    pub fn name(self) -> &'static str {
        match self {
            Self::Unlinked => "unlinked",
            Self::Linking => "linking",
            Self::Connected => "connected",
            Self::Degraded => "degraded",
            Self::Offline { .. } => "offline",
        }
    }
}

/// Whether this endpoint keeps hosted relay registrations (a computer
/// does, a phone does not), and whether one is live.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hosting {
    /// No hosted relays here: being linked and answered is connected.
    Unused,
    /// A hosted relay registration is live.
    Live,
    /// Hosted relays apply, and none is live.
    Down,
}

#[derive(Clone)]
struct Linked {
    endpoint: [u8; 16],
    link_id: [u8; 16],
    refresh: Arc<tokio::sync::Mutex<Refresh>>,
}

/// The current link in one read ([`Plus::current_link`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CurrentLink {
    /// Its generation in this process.
    pub gen: u64,
    /// Its own id, new at every approval and kept across restarts.
    pub id: [u8; 16],
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Binding {
    gen: u64,
    endpoint: [u8; 16],
}

#[derive(Default)]
struct Refresh {
    token: Option<(Arc<str>, u64)>,
    blocked: Option<(Failure, Option<Instant>)>,
}

struct RetiredLink {
    endpoint: [u8; 16],
    key: Arc<dyn PlusSigner>,
}

/// What loading the Plus key found.
pub enum KeyLoad {
    /// There is no Plus key yet.
    None,
    /// The Plus key.
    Key(Arc<dyn PlusSigner>),
    /// The key is gone for good (its keystore item lost, or one this build
    /// may not read): the link made with it goes.
    Lost(String),
    /// Another failure (a locked keystore): it decides nothing.
    Failed(String),
}

/// Where the Plus key lives: the helper's identity store, or a phone's
/// platform keystore. Separate from the identity key, so Plus never learns
/// an identity key (A.3).
pub trait PlusKeyStore: Send + Sync {
    /// The stored key, if any.
    fn load(&self) -> KeyLoad;
    /// Whether a lost key was set aside (a new key goes under a new name).
    fn has_set_aside(&self) -> bool;
    /// Make a new key; `fresh` after a lost one, under a name no earlier
    /// key used.
    fn create(&self, fresh: bool) -> Result<Arc<dyn PlusSigner>, String>;
    /// Set a lost key aside at `now` (Unix seconds).
    fn set_aside(&self, now: u64) -> Result<(), String>;
}

/// One endpoint's Plus client.
pub struct Plus {
    dir: PathBuf,
    transport: Transport,
    pub(crate) clock: Arc<dyn Clock>,
    keys: Box<dyn PlusKeyStore>,
    key: Mutex<Option<Arc<dyn PlusSigner>>>,
    settings: Settings,
    log: Log,
    link: watch::Sender<Link>,
    cleanup: Mutex<Option<tokio::task::AbortHandle>>,
    file: Mutex<()>,
    events: mpsc::UnboundedSender<Json>,
    /// A poll task runs (`.0`), and a link was started while it was
    /// ending (`.1`): [`Plus::poll_done`] then polls it.
    polling: Mutex<(bool, bool)>,
    /// Set by [`Plus::close`]: no background work starts any more.
    closed: std::sync::atomic::AtomicBool,
    /// The background tasks running (sign-in poll, account refresh), to
    /// end on [`Plus::close`].
    tasks: Mutex<Vec<tokio::task::AbortHandle>>,
    /// Plus could not be reached since this time (Unix seconds).
    outage: Mutex<Option<u64>>,
    /// Whether this endpoint keeps hosted relay registrations, and whether
    /// one is live ([`Plus::set_hosting`]).
    hosting: Mutex<Hosting>,
    /// The last state `plus.state` told.
    told: Mutex<Option<PlusState>>,
    /// The account kind a new link declares (account trust, API 1.1).
    link_kind: Mutex<Option<u64>>,
    /// The device mark's source and scope ([`Plus::set_device_source`]).
    device_source: Mutex<Option<(Vec<u8>, Vec<u8>)>>,
    /// Told before the link changes (approval, unlink, a forgotten link).
    link_hook: Mutex<Option<LinkHook>>,
    /// Serializes link transitions and publication of data tied to a link.
    /// The change hook runs while the old generation is still visible.
    link_mutation: Mutex<()>,
    /// Called at named points of a link change (tests: to make another
    /// change happen right there).
    #[cfg(test)]
    test_hook: Mutex<Option<TestHook>>,
    /// The next checked save is made but reported as not made durable, as
    /// when the rename worked and the folder sync failed (tests).
    #[cfg(test)]
    not_durable_next: std::sync::atomic::AtomicBool,
    /// The loopback listener of the pending return link, by link id.
    returning: Mutex<Option<(String, link_return::Serving)>>,
    /// The handoff codes of a return link as this run knows them, by link
    /// id. They are ahead of `plus.json` when saving them there failed.
    handoff: Mutex<Option<(String, HandoffCodes)>>,
    /// A handoff code arrived: the poll goes now rather than after its wait.
    wake: tokio::sync::Notify,
    /// The link generation whose Plus refused the list routes at
    /// [`crate::account::ACCOUNT_LIST_MINOR`], and when (monotonic ms):
    /// they go at 1.1 for that link until
    /// [`crate::account::LIST_MINOR_RETRY_SECS`] have passed. A new link
    /// asks 1.2 again at once.
    pub(crate) list_minor_refused: Mutex<Option<(u64, u64)>>,
}

fn platform() -> String {
    let os = match std::env::consts::OS {
        "macos" => "macOS",
        "windows" => "Windows",
        "linux" => "Linux",
        "android" => "Android",
        "ios" => "iOS",
        other => other,
    };
    let arch = match std::env::consts::ARCH {
        "aarch64" => "arm64",
        "x86_64" => "x64",
        other => other,
    };
    format!("{os} {arch}")
}

/// How long the loopback listener of a link expiring at `expires_at` (by
/// Plus's clock) serves, when this clock reads `now`.
pub fn return_lifetime(expires_at: u64, now: u64) -> Duration {
    Duration::from_secs(
        expires_at
            .saturating_sub(now)
            .clamp(RETURN_LIFETIME_MIN_SECS, RETURN_LIFETIME_MAX_SECS),
    )
}

/// The approving account an approved poll answer names (return links),
/// when it is plain text of a sane length.
fn linked_account(answer: &Answer) -> Option<String> {
    answer
        .opt_text(LINKED_ACCOUNT_KEY)
        .ok()
        .flatten()
        .filter(|a| {
            !a.is_empty() && a.len() <= LINKED_ACCOUNT_MAX && !a.chars().any(char::is_control)
        })
}

/// Whether a `link/start` refusal means a Plus that takes no return target
/// (keys 4 and 5): it answers `invalid` to keys it does not know.
fn refuses_return(answer: &Result<Answer, Failure>) -> bool {
    matches!(answer, Err(Failure::Plus(e)) if matches!(e.code.as_str(), "invalid" | "bad_request"))
}

/// A key for the stored request-id maps.
pub fn lease_key(relay: &[u8; 32], boot: &[u8; 16], handle: &[u8; 32], class: Class) -> String {
    format!(
        "{}|{}|{}|{}",
        hex(relay),
        hex(boot),
        hex(handle),
        class.code()
    )
}

impl Plus {
    /// The client for the endpoint in `dir` (its folder), or `None` when
    /// no Plus URL is set (`MOUSSE_NET_PLUS_URL` in the helper). Reads
    /// nothing from the network. Every request looks the Plus host up with
    /// `resolver` ([`crate::system_resolver`] outside tests) and races its
    /// addresses.
    #[allow(clippy::too_many_arguments)]
    pub fn open(
        url: Option<&str>,
        dir: &Path,
        clock: Arc<dyn Clock>,
        keys: Box<dyn PlusKeyStore>,
        settings: Settings,
        log: Log,
        events: mpsc::UnboundedSender<Json>,
        resolver: Arc<dyn crate::Resolver>,
    ) -> Result<Option<Arc<Self>>, String> {
        let Some(url) = url else {
            return Ok(None);
        };
        let mut transport = Transport::new(Origin::parse(url)?, &settings, resolver)?;
        transport.log = log.clone();
        let plus = Arc::new(Self {
            dir: dir.to_path_buf(),
            transport,
            clock,
            keys,
            key: Mutex::new(None),
            settings,
            log,
            link: watch::Sender::new(Link {
                gen: 0,
                state: LinkState::SignedOut,
            }),
            cleanup: Mutex::default(),
            file: Mutex::new(()),
            events,
            polling: Mutex::new((false, false)),
            closed: std::sync::atomic::AtomicBool::new(false),
            tasks: Mutex::new(Vec::new()),
            outage: Mutex::new(None),
            hosting: Mutex::new(Hosting::Unused),
            told: Mutex::new(None),
            link_kind: Mutex::new(None),
            device_source: Mutex::new(None),
            link_hook: Mutex::new(None),
            link_mutation: Mutex::new(()),
            #[cfg(test)]
            test_hook: Mutex::new(None),
            #[cfg(test)]
            not_durable_next: std::sync::atomic::AtomicBool::new(false),
            returning: Mutex::new(None),
            handoff: Mutex::new(None),
            wake: tokio::sync::Notify::new(),
            list_minor_refused: Mutex::new(None),
        });
        plus.link
            .send_modify(|link| link.state = LinkState::from_file(&plus.load()));
        // `plus.state` tells changes from here on.
        *plus.told.lock().unwrap_or_else(|e| e.into_inner()) = Some(plus.state());
        Ok(Some(plus))
    }

    /// Start the background work after ready: resume a link in progress
    /// and refresh the account.
    pub fn start(self: &Arc<Self>) {
        let file = self.load();
        if file.link.is_some() {
            self.spawn_poll();
        }
        if file.endpoint_id.is_some() {
            let plus = self.clone();
            self.spawn_task(async move {
                let _ = plus.refresh_with_retry().await;
            });
        }
    }

    /// Run `work` in the background unless the client is closed; kept so
    /// [`Plus::close`] can end it.
    fn spawn_task(&self, work: impl std::future::Future<Output = ()> + Send + 'static) {
        let mut tasks = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
        if self.is_closed() {
            return;
        }
        tasks.retain(|t| !t.is_finished());
        tasks.push(tokio::spawn(work).abort_handle());
    }

    fn is_closed(&self) -> bool {
        self.closed.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Stop this client for good: the sign-in poll and the account refresh
    /// end now, the loopback listener closes, and nothing starts again
    /// (a later [`Plus::link_start`] fails with the local code `closed`).
    /// What is stored stays: a pending link is still in `plus.json`, and a
    /// client opened on the same folder later polls it again. For an app
    /// that leaves a Plus URL and may come back to it, so two clients never
    /// poll one folder. The background tasks hold the client, so dropping
    /// it alone doesn't end them.
    pub fn close(&self) {
        let tasks = {
            let mut tasks = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
            self.closed.store(true, std::sync::atomic::Ordering::SeqCst);
            std::mem::take(&mut *tasks)
        };
        for task in tasks {
            task.abort();
        }
        // A write of `plus.json` under way ends first; every later one sees
        // the flag and writes nothing, so a client opened on the folder
        // after this returns is never overwritten by this one.
        drop(self.file.lock().unwrap_or_else(|e| e.into_inner()));
        self.link.send_modify(|_| {});
        if let Some(task) = self
            .cleanup
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            task.abort();
        }
        *self.polling.lock().unwrap_or_else(|e| e.into_inner()) = (false, false);
        self.stop_return(None);
    }

    /// The failure of anything asked of a closed client.
    fn closed_failure() -> Failure {
        Failure::local("closed", "this Plus client is closed")
    }

    /// The return link pending in the client state of `dir` for the Plus at
    /// `url`, without opening a client: for an app that keeps a folder per
    /// Plus URL to find which one a returned code belongs to (a return link
    /// names no Plus). `None` when there is none, the state belongs to
    /// another Plus, or it can't be read.
    pub fn pending_return_link(dir: &Path, url: &str) -> Option<StoredLink> {
        let origin = Origin::parse(url).ok()?.text;
        let bytes = fs::read(dir.join(PLUS_FILE)).ok()?;
        let file = serde_json::from_slice::<PlusFile>(&bytes).ok()?;
        if file.origin != origin {
            return None;
        }
        file.link.filter(|l| l.browser_url.is_some())
    }

    fn path(&self) -> PathBuf {
        self.dir.join(PLUS_FILE)
    }

    fn load(&self) -> PlusFile {
        let origin = self.transport.origin().text.clone();
        let file = match fs::read(self.path()) {
            Ok(bytes) => serde_json::from_slice::<PlusFile>(&bytes).unwrap_or_default(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => PlusFile::default(),
            Err(e) => {
                (self.log)(&format!("plus.json: {e}"));
                PlusFile::default()
            }
        };
        if file.origin != origin {
            // Another Plus: nothing of the old one applies.
            return PlusFile {
                version: 1,
                origin,
                ..PlusFile::default()
            };
        }
        file
    }

    fn update<T>(&self, change: impl FnOnce(&mut PlusFile) -> T) -> Result<T, Failure> {
        let _lock = self.file.lock().unwrap_or_else(|e| e.into_inner());
        if self.is_closed() {
            return Err(Self::closed_failure());
        }
        let mut file = self.load();
        let out = change(&mut file);
        file.version = 1;
        let bytes =
            serde_json::to_vec(&file).map_err(|e| Failure::local("state_file", e.to_string()))?;
        write_atomic(&self.path(), &bytes)
            .map_err(|e| Failure::local("state_file", format!("{PLUS_FILE}: {e}")))?;
        Ok(out)
    }

    /// [`Plus::update`] for a change that may decide to write nothing
    /// (`None`), telling a failed save that left the file as it was
    /// (`false`) from one whose replacement readers see already but that
    /// was not made durable (`true`).
    fn update_checked<T>(
        &self,
        change: impl FnOnce(&mut PlusFile) -> Option<T>,
    ) -> Result<Option<T>, (Failure, bool)> {
        let _lock = self.file.lock().unwrap_or_else(|e| e.into_inner());
        if self.is_closed() {
            return Err((Self::closed_failure(), false));
        }
        let mut file = self.load();
        let Some(out) = change(&mut file) else {
            return Ok(None);
        };
        file.version = 1;
        let bytes = serde_json::to_vec(&file)
            .map_err(|e| (Failure::local("state_file", e.to_string()), false))?;
        write_atomic_checked(&self.path(), &bytes).map_err(|e| {
            (
                Failure::local("state_file", format!("{PLUS_FILE}: {}", e.error)),
                e.in_place,
            )
        })?;
        #[cfg(test)]
        if self
            .not_durable_next
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return Err((
                Failure::local("state_file", "folder sync failed (test)"),
                true,
            ));
        }
        Ok(Some(out))
    }

    fn now(&self) -> u64 {
        self.clock.now().secs()
    }

    /// The Plus key, made on first use and kept like the identity key.
    ///
    /// A Plus key that is lost (its Keychain item gone, or one this build
    /// may not read) never touches the endpoint: its record is set aside
    /// (`plus-key.json.lost-<time>`, bytes kept), Plus reads as not linked,
    /// and this call makes a new key under a name no earlier key used, for
    /// the next Link. The account still lists the old link; without its key
    /// it can't be unlinked from here.
    pub fn key(&self) -> Result<Arc<dyn PlusSigner>, Failure> {
        let mut slot = self.key.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(k) = slot.as_ref() {
            return Ok(k.clone());
        }
        if self.load().rotate_key {
            return self.rotate_key(&mut slot);
        }
        let key = self.key_from(self.keys.load())?;
        *slot = Some(key.clone());
        Ok(key)
    }

    /// The Plus key from what loading it gave: the key loaded, or a new one.
    #[doc(hidden)]
    pub fn key_from(&self, loaded: KeyLoad) -> Result<Arc<dyn PlusSigner>, Failure> {
        let loaded = match loaded {
            KeyLoad::Lost(detail) => {
                self.lose_key(&detail)?;
                KeyLoad::None
            }
            loaded => loaded,
        };
        let made = match loaded {
            KeyLoad::Key(key) => return Ok(key),
            KeyLoad::Failed(e) => {
                return Err(Failure::local("plus_key_load", format!("Plus key: {e}")))
            }
            KeyLoad::None if self.keys.has_set_aside() => {
                // A start cut short after the set-aside but before the link
                // was forgotten: the link made with the lost key goes now.
                let file = self.load();
                if file.endpoint_id.is_some() || file.link.is_some() {
                    self.forget_link()?;
                }
                self.keys.create(true)
            }
            KeyLoad::None | KeyLoad::Lost(_) => self.keys.create(false),
        };
        made.map_err(|e| {
            (self.log)(&format!("the Plus key could not be made: {e}"));
            Failure::local("plus_key_create", format!("Plus key: {e}"))
        })
    }

    /// The Plus key is lost: forget the link here, as an unlink does, so
    /// the app shows Plus as not linked, then set the key aside. A start cut
    /// short between the two does the rest on its next try (`key_from`).
    fn lose_key(&self, detail: &str) -> Result<(), Failure> {
        (self.log)(&format!(
            "the Plus key is lost ({detail}); it is set aside and Plus is no longer linked here"
        ));
        self.forget_link()?;
        self.keys
            .set_aside(self.now())
            .map_err(|e| Failure::local("plus_key_set_aside", format!("Plus key: {e}")))
    }

    /// Whoever binds work to the link (account trust) is told before the
    /// link changes: the hook runs while the old link is still the one held,
    /// and the change is made only after it returns.
    pub fn on_link_change(&self, hook: LinkHook) {
        *self.link_hook.lock().unwrap_or_else(|e| e.into_inner()) = Some(hook);
    }

    /// Run the test hook at `at` (tests only; nothing otherwise).
    #[cfg(test)]
    fn hook(&self, at: &str) {
        let hook = self
            .test_hook
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(hook) = hook {
            hook(at);
        }
    }

    #[cfg(not(test))]
    fn hook(&self, _at: &str) {}

    fn link_changing(&self) {
        let hook = self
            .link_hook
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(hook) = hook {
            hook();
        }
    }

    // Call with link_mutation held. Linked work is fenced by the generation,
    // even when Plus approves the same endpoint again.
    fn publish_link(&self, state: LinkState) {
        self.link.send_modify(|link| {
            link.gen = link.gen.checked_add(1).expect("link generation exhausted");
            link.state = state;
        });
        self.tell_state();
    }

    /// Where this endpoint stands with Plus now.
    pub fn state(&self) -> PlusState {
        let linking = match &self.link.borrow().state {
            LinkState::Linked(_) => false,
            LinkState::Linking => true,
            LinkState::SignedOut | LinkState::Revoked => return PlusState::Unlinked,
        };
        if linking {
            return PlusState::Linking;
        }
        if let Some(since) = *self.outage.lock().unwrap_or_else(|e| e.into_inner()) {
            return PlusState::Offline { since };
        }
        match *self.hosting.lock().unwrap_or_else(|e| e.into_inner()) {
            Hosting::Down => PlusState::Degraded,
            Hosting::Unused | Hosting::Live => PlusState::Connected,
        }
    }

    /// Hosted relays apply here and one is live (`true`) or none is.
    pub fn set_hosting(&self, hosting: Hosting) {
        let changed = {
            let mut h = self.hosting.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::replace(&mut *h, hosting) != hosting
        };
        if changed {
            self.tell_state();
        }
    }

    /// `plus.state` with the whole status, when the state changed.
    fn tell_state(&self) {
        let state = self.state();
        {
            let mut told = self.told.lock().unwrap_or_else(|e| e.into_inner());
            if *told == Some(state) {
                return;
            }
            *told = Some(state);
        }
        let mut event = self.status();
        event["ev"] = json!("plus.state");
        self.event(event);
    }

    fn clear_link(&self, rotate: bool) -> Result<(), Failure> {
        self.link_changing();
        let saved = self.update_checked(|file| {
            file.endpoint_id = None;
            file.link_id = None;
            file.link = None;
            file.link_result = None;
            file.revoked = false;
            file.rotate_key |= rotate;
            file.clear_account();
            Some(())
        });
        match saved {
            Ok(_) => {}
            Err((e, true)) => (self.log)(&format!("Plus sign-out: {e}")),
            Err((e, false)) => return Err(e),
        }
        self.stop_return(None);
        Ok(())
    }

    /// Forget the link made with a lost key.
    fn forget_link(&self) -> Result<(), Failure> {
        let _change = self.link_mutation.lock().unwrap_or_else(|e| e.into_inner());
        self.clear_link(false)?;
        self.publish_link(LinkState::SignedOut);
        self.event(json!({"ev": "plus.link", "state": "unlinked"}));
        Ok(())
    }

    fn rotate_key(
        &self,
        slot: &mut Option<Arc<dyn PlusSigner>>,
    ) -> Result<Arc<dyn PlusSigner>, Failure> {
        *slot = None;
        let key = self.update(|file| -> Result<Arc<dyn PlusSigner>, Failure> {
            self.keys
                .set_aside(self.now())
                .map_err(|e| Failure::local("plus_key_set_aside", format!("Plus key: {e}")))?;
            let key = self
                .keys
                .create(true)
                .map_err(|e| Failure::local("plus_key_create", format!("Plus key: {e}")))?;
            file.rotate_key = false;
            Ok(key)
        })??;
        *slot = Some(key.clone());
        Ok(key)
    }

    fn revoke(&self, binding: Binding) {
        let _change = self.link_mutation.lock().unwrap_or_else(|e| e.into_inner());
        if !self.holds(binding) {
            return;
        }
        self.link_changing();
        if let Err(e) = self.update(|file| {
            file.revoked = true;
            file.clear_account();
        }) {
            (self.log)(&format!("Plus revocation: {e}"));
        }
        self.publish_link(LinkState::Revoked);
        self.event(json!({"ev": "plus.link", "state": "unlinked", "already_unlinked": true}));
    }

    fn note_reached(&self, reached: bool) {
        {
            let mut outage = self.outage.lock().unwrap_or_else(|e| e.into_inner());
            match (reached, outage.is_some()) {
                (true, true) => *outage = None,
                (false, false) => *outage = Some(self.now()),
                _ => return,
            }
        }
        self.tell_state();
    }

    fn event(&self, value: Json) {
        let _ = self.events.send(value);
    }

    /// One request, no auth or the given one; the body of a 2xx answer.
    async fn call(
        &self,
        path: &str,
        body: Option<&[u8]>,
        auth: Option<&str>,
        replay: Replay,
    ) -> Result<Answer, Failure> {
        self.call_at(path, body, auth, 0, Duration::ZERO, replay)
            .await
    }

    /// [`Plus::call`] at API minor `minor`, with `extra` time for a
    /// long-poll.
    pub(crate) async fn call_at(
        &self,
        path: &str,
        body: Option<&[u8]>,
        auth: Option<&str>,
        minor: u32,
        extra: Duration,
        replay: Replay,
    ) -> Result<Answer, Failure> {
        self.call_gated(path, body, auth, minor, extra, None, replay)
            .await
    }

    /// [`Plus::call_at`] with a transport gate (asked right before the
    /// request is written); a withdrawn request is `NotLinked` and says
    /// nothing about whether Plus can be reached.
    #[allow(clippy::too_many_arguments)]
    async fn call_gated(
        &self,
        path: &str,
        body: Option<&[u8]>,
        auth: Option<&str>,
        minor: u32,
        extra: Duration,
        gate: Option<crate::http::Gate<'_>>,
        replay: Replay,
    ) -> Result<Answer, Failure> {
        let response = self
            .transport
            .request_gated(path, body, auth, minor, extra, gate, replay)
            .await;
        if matches!(response, Err(TransportError::Withdrawn)) {
            return Err(Failure::NotLinked);
        }
        self.note_reached(response.is_ok());
        let response = response.map_err(Failure::Transport)?;
        if !(200..300).contains(&response.status) {
            return Err(Self::response_error(&response));
        }
        Ok(Answer::decode(&response.body)?)
    }

    fn response_error(response: &Response) -> Failure {
        let mut error = PlusError::from_body(response.status, &response.body);
        if error.status == 400 && error.code == "clock_skew" {
            return Failure::ClockSkew {
                server_time: Answer::decode(&response.body)
                    .ok()
                    .and_then(|answer| answer.opt_uint(3)),
            };
        }
        if response.status == 429 {
            error.retry_after = response.retry_after.or(error.retry_after);
        }
        Failure::Plus(error)
    }

    fn linked(&self) -> Result<(Binding, Linked), Failure> {
        let link = self.link.borrow();
        match &link.state {
            LinkState::Linked(linked) => Ok((
                Binding {
                    gen: link.gen,
                    endpoint: linked.endpoint,
                },
                linked.clone(),
            )),
            _ => Err(Failure::NotLinked),
        }
    }

    fn linked_id(&self) -> Result<[u8; 16], Failure> {
        self.linked().map(|(binding, _)| binding.endpoint)
    }

    fn holds(&self, binding: Binding) -> bool {
        !self.is_closed() && self.link_generation() == Some(binding.gen)
    }

    /// The current linked generation, for work bound to this link.
    pub fn link_generation(&self) -> Option<u64> {
        let link = self.link.borrow();
        (!self.is_closed() && matches!(link.state, LinkState::Linked(_))).then_some(link.gen)
    }

    /// The current link in one read: its generation and id, taken together
    /// so work bound to a link can never pair one link's generation with
    /// another link's id.
    pub fn current_link(&self) -> Option<CurrentLink> {
        if self.is_closed() {
            return None;
        }
        self.linked().ok().map(|(binding, linked)| CurrentLink {
            gen: binding.gen,
            id: linked.link_id,
        })
    }

    /// Run a local sign-out action only while no linked generation is held.
    pub fn while_unlinked(&self, action: impl FnOnce()) {
        let _change = self.link_mutation.lock().unwrap_or_else(|e| e.into_inner());
        if !self.is_closed() && !self.is_linked() {
            action();
        }
    }

    /// Park a poller until a link is available. Returns false on close.
    pub async fn wait_linked(&self) -> bool {
        self.wait_for_link(|link| matches!(link.state, LinkState::Linked(_)))
            .await;
        !self.is_closed()
    }

    /// Resolves when work bound to `gen` should stop.
    pub async fn link_ended(&self, gen: u64) {
        self.wait_for_link(|link| link.gen != gen || !matches!(link.state, LinkState::Linked(_)))
            .await;
    }

    async fn wait_for_link(&self, condition: impl Fn(&Link) -> bool) {
        let mut link = self.link.subscribe();
        let _ = link
            .wait_for(|link| self.is_closed() || condition(link))
            .await;
    }

    async fn mint_token(
        &self,
        endpoint: [u8; 16],
        key: &dyn PlusSigner,
        gate: crate::http::Gate<'_>,
    ) -> Result<(Arc<str>, u64), Failure> {
        let body = proto::token_request(
            key,
            &endpoint,
            &self.transport.origin().text,
            self.now(),
            &random_bytes::<16>(),
        )
        .map_err(|e| Failure::local("plus_key_sign", format!("Plus key: {e}")))?;
        let answer = self
            .call_gated(
                "/v1/token",
                Some(&body),
                None,
                0,
                Duration::ZERO,
                Some(gate),
                Replay::Never,
            )
            .await?;
        Ok((answer.text(1)?.into(), answer.uint(2)?))
    }

    async fn token(
        &self,
        binding: Binding,
        linked: &Linked,
        rejected: Option<&Arc<str>>,
    ) -> Result<Arc<str>, Failure> {
        let mut refresh = linked.refresh.lock().await;
        let open = || self.holds(binding);
        if !open() {
            return Err(Failure::NotLinked);
        }
        if let Some((token, expires)) = refresh.token.as_ref() {
            if self.now() < *expires && rejected.is_none_or(|old| !Arc::ptr_eq(old, token)) {
                return Ok(token.clone());
            }
        }
        refresh.token = None;
        if let Some((error, until)) = &refresh.blocked {
            if until.is_none_or(|deadline| Instant::now() < deadline) {
                let mut error = error.clone();
                if let (Some(deadline), Failure::Plus(e)) = (until, &mut error) {
                    if e.status == 429 {
                        let left = deadline.saturating_duration_since(Instant::now());
                        e.retry_after = Some(left.as_secs() + u64::from(left.subsec_nanos() > 0));
                    }
                }
                return Err(error);
            }
        }
        refresh.blocked = None;
        let answer = async {
            let key = self.key()?;
            let mut answer = self.mint_token(binding.endpoint, &*key, &open).await;
            if matches!(&answer, Err(Failure::Plus(e)) if e.status == 409 && e.code == "replay")
                && open()
            {
                answer = self.mint_token(binding.endpoint, &*key, &open).await;
            }
            answer
        }
        .await;
        if !open() {
            return Err(Failure::NotLinked);
        }
        match answer {
            Ok((token, expires)) => {
                refresh.token = Some((token.clone(), expires));
                Ok(token)
            }
            Err(e) => {
                if matches!(&e, Failure::Plus(e) if e.status == 401 && e.code == "unlinked") {
                    self.revoke(binding);
                } else {
                    let delay = match &e {
                        Failure::Plus(e)
                            if (e.status == 401 && e.code == "unauthorized")
                                || (e.status == 400 && e.code == "wrong_audience") =>
                        {
                            None
                        }
                        Failure::Plus(e) if e.status == 409 && e.code == "replay" => {
                            return Err(Failure::Plus(e.clone()))
                        }
                        _ => Some(
                            e.retry_after()
                                .unwrap_or(Duration::from_secs(1))
                                .max(Duration::from_secs(1)),
                        ),
                    };
                    refresh.blocked =
                        Some((e.clone(), delay.and_then(|d| Instant::now().checked_add(d))));
                }
                Err(e)
            }
        }
    }

    async fn bearer(
        &self,
        path: &str,
        body: Option<&[u8]>,
        replay: Replay,
    ) -> Result<Answer, Failure> {
        self.bearer_at(path, body, 0, Duration::ZERO, replay).await
    }

    /// [`Plus::bearer`] at API minor `minor`, with `extra` time for a
    /// long-poll. A 401 gets a fresh token once; a second 401 means this
    /// endpoint is no longer linked (or its account is closed).
    pub(crate) async fn bearer_at(
        &self,
        path: &str,
        body: Option<&[u8]>,
        minor: u32,
        extra: Duration,
        replay: Replay,
    ) -> Result<Answer, Failure> {
        self.bearer_bound(path, body, minor, extra, None, replay)
            .await
    }

    /// [`Plus::bearer_at`], bound (when `bound` is given) to one endpoint
    /// and a caller's fence: the token sent, and the one a 401 is renewed
    /// with, are that endpoint's, and the fence is asked before every
    /// request. Once the link has moved on or the fence says no, nothing
    /// more is sent: `NotLinked`.
    pub(crate) async fn bearer_bound(
        &self,
        path: &str,
        body: Option<&[u8]>,
        minor: u32,
        extra: Duration,
        bound: Option<([u8; 16], &(dyn Fn() -> bool + Sync))>,
        replay: Replay,
    ) -> Result<Answer, Failure> {
        let (binding, linked) = self.linked()?;
        let open = || {
            self.holds(binding)
                && bound.is_none_or(|(endpoint, fence)| endpoint == binding.endpoint && fence())
        };
        if !open() {
            return Err(Failure::NotLinked);
        }
        let mut rejected = None;
        loop {
            let token = self.token(binding, &linked, rejected.as_ref()).await?;
            if !open() {
                return Err(Failure::NotLinked);
            }
            let auth = format!("Bearer {token}");
            let answer = self
                .call_gated(path, body, Some(&auth), minor, extra, Some(&open), replay)
                .await;
            if !self.holds(binding) {
                return Err(Failure::NotLinked);
            }
            match answer {
                Err(Failure::Plus(e)) if e.status == 401 && rejected.is_none() => {
                    rejected = Some(token);
                    if !open() {
                        return Err(Failure::NotLinked);
                    }
                }
                other => return other,
            }
        }
    }

    // ----- Link ------------------------------------------------------------

    /// What the app shows at once: the cached state.
    pub fn status(&self) -> Json {
        let file = self.load();
        let linked = self.is_linked() && file.endpoint_id.is_some() && !file.revoked;
        let state = self.state();
        json!({
            "url": self.origin(),
            "state": state.name(),
            "since": match state {
                PlusState::Offline { since } => Some(since),
                _ => None,
            },
            "link": file.link.as_ref().map(|l| json!({
                "user_code": l.user_code,
                "verify_url": l.verify_url,
                "expires_at": l.expires_at,
                "browser_url": l.browser_url,
            })),
            "link_result": file.link_result,
            "linked_account": linked.then_some(file.linked_account).flatten(),
            "account": linked.then_some(file.account).flatten(),
            "usage": linked.then_some(file.usage).flatten(),
            "fetched_at": if linked { file.fetched_at } else { 0 },
            "profile": linked.then_some(file.profile).flatten(),
        })
    }

    /// `plus.link.start`: start a link. Polling runs in the background
    /// until Plus answers approved, denied, expired or `not_found`, never
    /// stopping at the helper's own copy of the expiry.
    ///
    /// The start names a loopback listener as the return target (key 4)
    /// and sends SHA-256 of a fresh 32-byte verifier `v` (key 5). When Plus
    /// answers with a browser URL (key 6) it is a return link: the app
    /// opens key 6 with `#v=<v>`, and the Plus page approves only with
    /// `v`, so someone who learns the handle alone can't approve it. The
    /// browser then comes back to the listener with the handoff code, and
    /// the poll sends it (key 4). Otherwise the app shows the user code and
    /// opens the verify URL, as before. An older Plus answers `invalid` to
    /// keys 4 and 5; the start is then sent once more without them.
    pub async fn link_start(self: &Arc<Self>) -> Result<StoredLink, Failure> {
        self.link_start_to(ReturnTarget::Loopback).await
    }

    /// [`Plus::link_start`] with the return target the browser comes back
    /// to: the helper's loopback listener, or the phone app's own link
    /// (`com.ryspa.mousse:/plus/return`), which the app hands to
    /// [`Plus::link_code`]. Both send the same verifier hash.
    pub async fn link_start_to(
        self: &Arc<Self>,
        target: ReturnTarget,
    ) -> Result<StoredLink, Failure> {
        if self.is_closed() {
            return Err(Self::closed_failure());
        }
        let key = self.key()?;
        let plus_key = key.public_key();
        let platform = platform();
        let verifier = random_bytes::<32>();
        let verifier_hash: [u8; 32] = Sha256::digest(verifier).into();
        let mut listener = None;
        let target = match target {
            ReturnTarget::Loopback => match link_return::Listener::bind().await {
                Ok(l) => {
                    let t = l.target();
                    listener = Some(l);
                    Some(t)
                }
                Err(e) => {
                    (self.log)(&format!(
                        "Plus link: no loopback listener ({e}); linking with the typed code"
                    ));
                    None
                }
            },
            ReturnTarget::AppLink => Some(proto::APP_RETURN_TARGET.to_owned()),
        };
        let mut returning = target.as_deref().map(|t| (t, &verifier_hash));
        let mut answer = self.start_call(&plus_key, &platform, returning).await;
        if returning.is_some() && refuses_return(&answer) {
            (self.log)(
                "Plus link: Plus takes no return target (an older Plus); linking with the typed code",
            );
            listener = None;
            returning = None;
            answer = self.start_call(&plus_key, &platform, None).await;
        }
        let answer = answer?;
        let browser_url = match returning {
            Some(_) => self
                .browser_url(&answer)?
                .map(|url| format!("{url}#v={}", base64url(&verifier))),
            None => None,
        };
        let link = StoredLink {
            id: hex(&answer.fixed::<16>(1)?),
            user_code: answer.text(2)?,
            verify_url: answer.text(3)?,
            expires_at: answer.uint(4)?,
            poll_ms: answer.uint(5)?,
            browser_url,
            handoff: HandoffCodes::default(),
        };
        // The replacement and the reset of the codes known in memory are one
        // step under the handoff lock (taken before the file lock, as in
        // `change_codes`): a code taken for a newer start is never cleared
        // by an older one.
        {
            let current_key = self.key.lock().unwrap_or_else(|e| e.into_inner());
            if current_key
                .as_ref()
                .is_none_or(|current| !Arc::ptr_eq(current, &key))
            {
                return Err(Failure::NotLinked);
            }
            let _change = self.link_mutation.lock().unwrap_or_else(|e| e.into_inner());
            let mut slot = self.handoff.lock().unwrap_or_else(|e| e.into_inner());
            self.update(|f| {
                f.link = Some(link.clone());
                f.link_result = None;
            })?;
            if matches!(self.link.borrow().state, LinkState::SignedOut) {
                self.link
                    .send_modify(|link| link.state = LinkState::Linking);
            }
            self.hook("start_stored");
            *slot = None;
        }
        match listener.filter(|_| link.browser_url.is_some()) {
            Some(listener) => self.serve_return(&link, listener),
            None => self.keep_return(&link.id, None),
        }
        self.spawn_poll();
        // Closed while the start was under way: no poll runs for it here
        // (the link stays stored for the next client on the folder).
        if self.is_closed() {
            return Err(Self::closed_failure());
        }
        Ok(link)
    }

    /// One `link/start` call. With an account kind set it goes at API 1.1
    /// with key 3 (account trust, docs/account-trust-design.md §4.4, so the
    /// approval page shows what this device is); a Plus without 1.1
    /// answers `version`, and the start goes again at 1.0 without it. The
    /// device mark (key 7), when there is one ([`Plus::device_mark`]),
    /// goes only with the kind: Plus refuses a mark without one.
    async fn start_call(
        &self,
        plus_key: &PublicKey,
        platform: &str,
        returning: Option<(&str, &[u8; 32])>,
    ) -> Result<Answer, Failure> {
        let kind = *self.link_kind.lock().unwrap_or_else(|e| e.into_inner());
        let mark = self.device_mark(kind);
        let mark = mark.as_ref();
        if let Some(kind) = kind {
            let body = proto::link_start(plus_key, platform, Some(kind), returning, mark);
            match self
                .call_at(
                    "/v1/link/start",
                    Some(&body),
                    None,
                    1,
                    Duration::ZERO,
                    Replay::Never,
                )
                .await
            {
                Err(e) if e.is_unsupported() => {}
                other => return other,
            }
        }
        let body = proto::link_start(plus_key, platform, None, returning, None);
        self.call("/v1/link/start", Some(&body), None, Replay::Never)
            .await
    }

    /// The device mark a new link of `kind` sends (`link/start` key 7):
    /// only with both an account kind ([`Plus::set_link_kind`]) and a
    /// device source ([`Plus::set_device_source`]), bound to this client's
    /// Plus origin. A client with account access off sets no kind and
    /// sends no mark.
    fn device_mark(&self, kind: Option<u64>) -> Option<[u8; 32]> {
        let kind = u8::try_from(kind?).ok()?;
        let source = self.device_source.lock().unwrap_or_else(|e| e.into_inner());
        let (source, scope) = source.as_ref()?;
        proto::device_mark(&self.transport.origin().mark_origin(), kind, source, scope)
    }

    /// Key 6 of a `link/start` answer, the browser URL: `https://`, or
    /// `http://` only from a Plus served over `http://` (debug builds, on
    /// loopback), with a host and no fragment. Plus treats a start it
    /// answered with key 6 as a return link, which the typed code no
    /// longer finds, so a key 6 the app can't open fails the start rather
    /// than falling back.
    fn browser_url(&self, answer: &Answer) -> Result<Option<String>, Failure> {
        let Some(url) = answer.opt_text(proto::LINK_START_BROWSER_URL)? else {
            return Ok(None);
        };
        let http_ok = self.transport.origin().text.starts_with("http://");
        let scheme = url.starts_with("https://") || (http_ok && url.starts_with("http://"));
        if scheme
            && url.len() <= BROWSER_URL_MAX
            && url.bytes().all(|b| b.is_ascii_graphic() && b != b'#')
            && link_return::origin_of(&url).is_some()
        {
            return Ok(Some(url));
        }
        Err(Failure::Bad(
            "the browser URL is not one the app opens".into(),
        ))
    }

    /// Serve the loopback listener for the return link `link` until the
    /// link ends (or its lifetime passes, as a backstop). It takes codes
    /// only from navigations whose `Referer` has the browser URL's origin.
    fn serve_return(self: &Arc<Self>, link: &StoredLink, listener: link_return::Listener) {
        let Some(origin) = link.browser_url.as_deref().and_then(link_return::origin_of) else {
            return self.keep_return(&link.id, None);
        };
        let lifetime = return_lifetime(link.expires_at, self.now());
        let plus = Arc::downgrade(self);
        let id = link.id.clone();
        let serving = listener.serve(lifetime, origin, self.settings, move |code| {
            if let Some(plus) = plus.upgrade() {
                if let Err(e) = plus.take_handoff(Some(&id), &code) {
                    (plus.log)(&format!("Plus link: a handoff code came back: {e}"));
                }
            }
        });
        self.keep_return(&link.id, Some(serving));
    }

    /// Make `serving` the loopback listener (or none), if the stored link
    /// is still `id`; checked under the file lock, so of two starts at the
    /// same time the listener kept is the one of the link kept. Otherwise
    /// `serving` is dropped and the current listener stays.
    fn keep_return(&self, id: &str, serving: Option<link_return::Serving>) {
        let _file = self.file.lock().unwrap_or_else(|e| e.into_inner());
        // A closed client keeps no listener (`close` takes this lock after
        // setting the flag, then stops any listener kept before).
        if !self.is_closed() && self.load().link.is_some_and(|l| l.id == id) {
            *self.returning.lock().unwrap_or_else(|e| e.into_inner()) =
                serving.map(|s| (id.to_owned(), s));
        }
    }

    /// Stop the loopback listener: of the link `id`, or any.
    fn stop_return(&self, id: Option<&str>) {
        let mut returning = self.returning.lock().unwrap_or_else(|e| e.into_inner());
        if returning
            .as_ref()
            .is_some_and(|(of, _)| id.is_none_or(|id| id == of))
        {
            *returning = None;
        }
    }

    /// The pending link as stored (tests).
    #[doc(hidden)]
    pub fn pending_link(&self) -> Option<StoredLink> {
        self.load().link
    }

    /// The loopback listener kept, if any: its link id and port (tests).
    #[doc(hidden)]
    pub fn return_listener(&self) -> Option<(String, u16)> {
        self.returning
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|(id, s)| (id.clone(), s.port()))
    }

    /// The port of the loopback listener of the return link (tests).
    #[doc(hidden)]
    pub fn return_listener_port(&self) -> Option<u16> {
        self.return_listener().map(|(_, port)| port)
    }

    /// `plus.link.code`: a handoff code the person pasted (the page's
    /// **Show code**), for the pending return link. Either case, with or
    /// without the middle hyphen. It goes out before any code the listener
    /// brought.
    pub fn link_code(&self, typed: &str) -> Result<(), Failure> {
        let code = link_return::normalize_pasted(typed).ok_or(Failure::BadCode)?;
        match self.take_handoff(None, &code)? {
            Taken::Rejected => Err(Failure::CodeRejected),
            _ => Ok(()),
        }
    }

    /// A handoff code the app link brought back
    /// ([`ReturnTarget::AppLink`]), for the pending return link. Taken as
    /// the loopback listener takes one: exactly a code as it travels, after
    /// the codes already queued, and at most [`RETURNED_CODES_MAX`] per
    /// link, so links any app can fire can't push wrong codes until Plus
    /// denies the link. More come only by paste ([`Self::link_code`]).
    /// What became of it: [`Returned`].
    pub fn link_returned(&self, code: &str) -> Result<Returned, Failure> {
        if !proto::is_link_code(code) {
            return Err(Failure::BadCode);
        }
        let link = self.pending_link().ok_or(Failure::NoLink)?;
        Ok(match self.take_handoff(Some(&link.id), code)? {
            Taken::New | Taken::Promoted => Returned::Queued,
            Taken::Known => Returned::AlreadyQueued,
            Taken::Rejected => Returned::Refused,
            Taken::TooMany => Returned::Dropped,
        })
    }

    /// A handoff code for the pending return link: from the loopback
    /// listener of link `id` (`Some`), or pasted (`None`). It joins the
    /// codes not yet tried (a pasted one first), unless it is known or was
    /// refused already; the listener hands in at most
    /// [`RETURNED_CODES_MAX`]. A new code wakes the poll.
    fn take_handoff(&self, id: Option<&str>, code: &str) -> Result<Taken, Failure> {
        if self.is_closed() {
            return Err(Self::closed_failure());
        }
        let link = self
            .load()
            .link
            .filter(|l| l.browser_url.is_some() && id.is_none_or(|id| id == l.id))
            .ok_or(Failure::NoLink)?;
        let pasted = id.is_none();
        let taken = self
            .change_codes(
                &link.id,
                |c| {
                    if c.rejected.iter().any(|r| r == code) {
                        return Taken::Rejected;
                    }
                    if let Some(at) = c.codes.iter().position(|k| k == code) {
                        // A pasted code is the one the person has now: it goes
                        // out first on the next new poll (a poll whose answer
                        // was lost still sends its own code again first).
                        if pasted && at > 0 {
                            let code = c.codes.remove(at);
                            c.codes.insert(0, code);
                            return Taken::Promoted;
                        }
                        return Taken::Known;
                    }
                    if pasted {
                        c.codes.insert(0, code.to_owned());
                    } else if c.returned >= RETURNED_CODES_MAX {
                        return Taken::TooMany;
                    } else {
                        c.returned += 1;
                        c.codes.push(code.to_owned());
                    }
                    Taken::New
                },
                |_| {},
            )
            .ok_or_else(|| match self.is_closed() {
                true => Self::closed_failure(),
                false => Failure::NoLink,
            })?;
        match taken {
            Taken::Promoted => {
                (self.log)("Plus link: a pasted handoff code goes first");
                self.wake.notify_one();
            }
            Taken::New => {
                (self.log)(match pasted {
                    true => "Plus link: a handoff code was pasted",
                    false => "Plus link: a handoff code came back",
                });
                self.wake.notify_one();
            }
            Taken::Known | Taken::Rejected => {}
            Taken::TooMany => {
                (self.log)(
                    "Plus link: another handoff code came back; only a pasted code is taken now",
                );
            }
        }
        Ok(taken)
    }

    /// The handoff codes of `link` as this run knows them.
    fn codes_of(&self, link: &StoredLink) -> HandoffCodes {
        match &*self.handoff.lock().unwrap_or_else(|e| e.into_inner()) {
            Some((id, codes)) if *id == link.id => codes.clone(),
            _ => link.handoff.clone(),
        }
    }

    /// Change the handoff codes of the return link `id`: in `plus.json`,
    /// and in memory (a failed save keeps the change for this run); then
    /// `told` runs with the outcome. All of it is one step under the handoff
    /// lock, which a start and a cancel take too, so a change and what is
    /// said of it always belong to the link still pending. `None`, nothing
    /// changed and nothing told, when `id` is no longer the stored link.
    fn change_codes<T>(
        &self,
        id: &str,
        change: impl FnOnce(&mut HandoffCodes) -> T,
        told: impl FnOnce(&T),
    ) -> Option<T> {
        let mut slot = self.handoff.lock().unwrap_or_else(|e| e.into_inner());
        let stored = self.load().link.filter(|l| l.id == id)?;
        self.hook("codes_checked");
        let mut codes = match &*slot {
            Some((of, codes)) if of == id => codes.clone(),
            _ => stored.handoff,
        };
        let out = change(&mut codes);
        let saved = self.update(|f| match f.link.as_mut().filter(|l| l.id == id) {
            Some(pending) => {
                pending.handoff = codes.clone();
                true
            }
            None => false,
        });
        match saved {
            // Ended meanwhile (a result was stored): nothing to change.
            Ok(false) => return None,
            Ok(true) => {}
            // Not saved. A start or cancel waits on this lock, but a result
            // stored meanwhile (`finish_link`) may have ended the link: it
            // must still be the stored one.
            Err(e) => {
                // Closed: no poll of this client will use the codes and the
                // next client can't read them, so nothing is kept (the
                // caller answers `closed`).
                if self.is_closed() || self.load().link.is_none_or(|l| l.id != id) {
                    return None;
                }
                (self.log)(&format!(
                    "Plus link: keeping the handoff codes failed ({e}); they are used until the helper stops"
                ));
            }
        }
        *slot = Some((id.to_owned(), codes));
        told(&out);
        Some(out)
    }

    /// Plus answered pending to a poll with `code`: the code is wrong (a
    /// right one is only given out at approval), so it is not sent again.
    /// A pending answer for a link no longer stored (replaced or
    /// cancelled) changes nothing and says nothing.
    fn reject_code(&self, id: &str, code: &str) {
        self.change_codes(
            id,
            |c| {
                c.codes.retain(|k| k != code);
                if !c.rejected.iter().any(|r| r == code) {
                    if c.rejected.len() >= REJECTED_CODES_MAX {
                        c.rejected.remove(0);
                    }
                    c.rejected.push(code.to_owned());
                }
            },
            |_| {
                (self.log)("Plus link: Plus did not take a handoff code");
                self.event(json!({"ev": "plus.link", "state": "code_rejected"}));
            },
        );
    }

    /// Declare this device's account kind on every new link (0 client app,
    /// 1 computer; docs/account-trust-design.md §3).
    pub fn set_link_kind(&self, kind: u64) {
        *self.link_kind.lock().unwrap_or_else(|e| e.into_inner()) = Some(kind);
    }

    /// What this device's mark is made from, sent with every new link once
    /// a link kind is set too ([`proto::device_mark`]): `source` outlives
    /// the device's Mousse data (on a computer the OS machine id and user,
    /// on Android `ANDROID_ID`), and `scope` keeps installs or profiles
    /// that share it apart (empty on a phone). Both stay on the device;
    /// Plus sees only the mark. Without a call no mark is sent.
    pub fn set_device_source(&self, source: Vec<u8>, scope: Vec<u8>) {
        *self.device_source.lock().unwrap_or_else(|e| e.into_inner()) = Some((source, scope));
    }

    /// `plus.link.cancel`: stop polling and forget the link.
    pub fn link_cancel(&self) -> Result<(), Failure> {
        // Under the handoff lock, as a start: the codes known in memory go
        // with the link they belong to.
        let ended = {
            let _change = self.link_mutation.lock().unwrap_or_else(|e| e.into_inner());
            let mut slot = self.handoff.lock().unwrap_or_else(|e| e.into_inner());
            let mut taken = None;
            let ended = match self.update_checked(|f| {
                taken = f.link.take().map(|l| l.id);
                Some(())
            }) {
                Ok(_) => taken,
                // Replaced but not made durable: every reader sees the link
                // gone now, so its listener goes too (a retry finds no link
                // and would leave it).
                Err((e, true)) => {
                    (self.log)(&format!(
                        "Plus link: the cancel is saved but not made durable: {e}"
                    ));
                    taken
                }
                Err((e, false)) => return Err(e),
            };
            *slot = None;
            self.link.send_if_modified(|link| {
                if matches!(link.state, LinkState::Linking) {
                    link.state = LinkState::SignedOut;
                    return true;
                }
                false
            });
            ended
        };
        self.hook("cancel_stored");
        // Only the cancelled link's listener: one a later start kept stays.
        if let Some(id) = ended {
            self.stop_return(Some(&id));
        }
        Ok(())
    }

    fn spawn_poll(self: &Arc<Self>) {
        {
            let mut polling = self.polling.lock().unwrap_or_else(|e| e.into_inner());
            if polling.0 {
                polling.1 = true;
                return;
            }
            *polling = (true, false);
        }
        let plus = self.clone();
        self.spawn_task(async move {
            let approved = plus.poll_link().await;
            plus.poll_done();
            // After the hand-off: a link started meanwhile is polled now.
            if approved {
                // The profile first, so the `plus.status` the refresh
                // raises carries it, and a caller waiting for that status
                // finds nothing more in flight.
                let _ = plus.profile().await;
                let _ = plus.refresh().await;
            }
        });
    }

    /// The poll task ends: a link started while it was ending (whose
    /// `spawn_poll` found it still running) gets its own poll.
    fn poll_done(self: &Arc<Self>) {
        let again = std::mem::take(&mut *self.polling.lock().unwrap_or_else(|e| e.into_inner())).1;
        if again && self.load().link.is_some() {
            self.spawn_poll();
        }
    }

    /// Poll until the stored link ends; whether it ended approved.
    async fn poll_link(self: &Arc<Self>) -> bool {
        let mut backoff = Backoff::new(&self.settings);
        // The handoff code of a poll Plus gave no state for (lost, refused,
        // or an answer without one), with its link id and how many polls in
        // a row sent it so: the next poll of that link sends it once more,
        // whatever came meanwhile; after a second such poll another code
        // goes first (docs/phase34-design.md, "Return link"). Plus counts a
        // wrong code each time it reads it, so a stale code whose answers
        // are lost must not spend the five wrong tries while another waits.
        let mut unanswered: Option<(String, String, u32)> = None;
        while !self.is_closed() {
            let gen = self.link.borrow().gen;
            let Some(link) = self.load().link else {
                return false;
            };
            let Ok(id) = unhex(&link.id).map(|b| <[u8; 16]>::try_from(b.as_slice())) else {
                return false;
            };
            let Ok(id) = id else {
                return false;
            };
            let key = match self.key() {
                Ok(k) => k,
                Err(e) => {
                    (self.log)(&format!("Plus link: {e}"));
                    return false;
                }
            };
            // A lost key ended the link it was started with.
            if self.load().link.is_none() {
                return false;
            }
            // Key 4 only for a return link: the code of an unanswered poll
            // once more, else the first code not yet tried (after a code
            // went unanswered twice, the first other one).
            let handoff = match link.browser_url {
                Some(_) => {
                    let codes = self.codes_of(&link).codes;
                    match &unanswered {
                        Some((of, code, sent)) if *of == link.id && codes.contains(code) => {
                            if *sent < UNANSWERED_SENDS_MAX {
                                Some(code.clone())
                            } else {
                                codes.iter().find(|c| *c != code).or(Some(code)).cloned()
                            }
                        }
                        _ => codes.first().cloned(),
                    }
                }
                None => None,
            };
            let body = match proto::link_poll(&*key, &id, self.now(), handoff.as_deref()) {
                Ok(body) => body,
                Err(e) => {
                    // A platform key can fail for a moment (a locked keystore):
                    // the link stays pending, so wait and sign again.
                    (self.log)(&format!("Plus link: Plus key: {e}"));
                    tokio::time::sleep(backoff.next()).await;
                    continue;
                }
            };
            // Counted as unanswered until Plus says otherwise.
            unanswered = handoff.clone().map(|code| {
                let sent = match &unanswered {
                    Some((of, c, sent)) if *of == link.id && *c == code => sent + 1,
                    _ => 1,
                };
                (link.id.clone(), code, sent)
            });
            let polled = tokio::time::Instant::now();
            // A code that comes back may cut the wait short only after a
            // plain pending answer, never a retry-after or a backoff.
            let mut early = false;
            let open = || !self.is_closed() && self.link.borrow().gen == gen;
            let answer = tokio::select! {
                answer = self.call_gated("/v1/link/poll", Some(&body), None, 0, Duration::ZERO, Some(&open), Replay::Never) => answer,
                () = self.wait_for_link(|link| link.gen != gen) => continue,
            };
            if !open() {
                continue;
            }
            let wait = match answer {
                // No state: not an answer about the code, which is sent again.
                Ok(answer) if answer.uint(1).is_err() => {
                    (self.log)("Plus link poll: an answer with no state");
                    backoff.next().max(ms(link.poll_ms.max(1)))
                }
                Ok(answer) => {
                    backoff.reset();
                    unanswered = None;
                    let state = answer.uint(1).unwrap_or_default();
                    let settled = match state {
                        0 => {
                            if let Some(code) = &handoff {
                                self.reject_code(&link.id, code);
                            }
                            early = true;
                            None
                        }
                        1 => {
                            let endpoint = answer.fixed::<16>(2).ok();
                            let account = linked_account(&answer);
                            Some(
                                self.settle_link(gen, &link.id, "approved", endpoint, account)
                                    .await,
                            )
                        }
                        2 => Some(self.settle_link(gen, &link.id, "denied", None, None).await),
                        _ => Some(self.settle_link(gen, &link.id, "expired", None, None).await),
                    };
                    match settled {
                        // The link polled was replaced meanwhile: poll the
                        // new one.
                        Some(Settled::Superseded) => continue,
                        Some(Settled::Stored) => return state == 1,
                        // A late approval of a replaced link was taken.
                        Some(Settled::Adopted) => return true,
                        None => ms(link.poll_ms.max(1)),
                    }
                }
                Err(Failure::Plus(e)) if e.code == "not_found" => {
                    match self.settle_link(gen, &link.id, "gone", None, None).await {
                        Settled::Superseded => continue,
                        _ => return false,
                    }
                }
                Err(e) if e.is_transient() || matches!(e, Failure::Transport(_)) => e
                    .retry_after()
                    .unwrap_or_else(|| backoff.next())
                    .max(ms(link.poll_ms.max(1))),
                // Plus refused the poll for good (400 `invalid` and the
                // like): a code it carried is not sent again, and the next
                // goes out. Not an answer about the signature or the link
                // (401, 404) or a pace (408, 429).
                Err(Failure::Plus(e))
                    if handoff.is_some()
                        && (400..500).contains(&e.status)
                        && ![401, 404, 408, 429].contains(&e.status) =>
                {
                    (self.log)(&format!(
                        "Plus link poll: the handoff code was refused: {e}"
                    ));
                    if let Some(code) = &handoff {
                        self.reject_code(&link.id, code);
                    }
                    unanswered = None;
                    backoff.next().max(ms(link.poll_ms.max(1)))
                }
                Err(e) => {
                    // A stale or refused poll (clock skew): try again later,
                    // the result stays readable at Plus until it expires.
                    (self.log)(&format!("Plus link poll: {e}"));
                    backoff.next()
                }
            };
            // A handoff code that came back goes out now, though not
            // faster than the poll interval.
            tokio::select! {
                _ = tokio::time::sleep(wait) => {}
                () = self.wait_for_link(|link| link.gen != gen) => {}
                _ = self.wake.notified(), if early => {
                    tokio::time::sleep_until(polled + ms(link.poll_ms.max(1))).await;
                }
            }
        }
        false
    }

    /// Store the result of the pending link `id`, trying again after a
    /// failed save for as long as there is something to store (Plus's
    /// answer is not asked for again, and the link stays pending here
    /// until it is saved).
    async fn settle_link(
        &self,
        gen: u64,
        id: &str,
        result: &str,
        endpoint: Option<[u8; 16]>,
        account: Option<String>,
    ) -> Settled {
        let mut backoff = Backoff::new(&self.settings);
        loop {
            match self.finish_link(gen, id, result, endpoint, account.as_deref()) {
                Finished::Saved(settled) => return settled,
                Finished::Superseded => return Settled::Superseded,
                Finished::NotSaved => tokio::time::sleep(backoff.next()).await,
            }
        }
    }

    /// Store the result of link `id` once.
    ///
    /// A result for a link no longer stored (a new start or a cancel came
    /// first) is dropped, except an approval naming an endpoint: Plus has
    /// made that endpoint for this device's Plus key already, so it is
    /// taken as this device's link (an adoption). Plus keeps one endpoint
    /// per Plus key, so a link started meanwhile could not add another:
    /// it is ended too. The app hears `approved` and can unlink. Unlinking
    /// at Plus instead would need a token round trip that can fail and
    /// leave the same unknown device, and would undo an approval the
    /// person made in their own account.
    fn finish_link(
        &self,
        gen: u64,
        id: &str,
        result: &str,
        endpoint: Option<[u8; 16]>,
        account: Option<&str>,
    ) -> Finished {
        let _change = self.link_mutation.lock().unwrap_or_else(|e| e.into_inner());
        if self.link.borrow().gen != gen {
            return Finished::Superseded;
        }
        // Whoever binds work to the link hears of it first, and only when
        // this result changes the endpoint held (stored or adopted).
        if let Some(ep) = endpoint {
            let f = self.load();
            let current = f.link.as_ref().is_some_and(|pending| pending.id == id);
            let adopted = result == "approved" && f.endpoint_id.as_deref() != Some(&hex(&ep));
            if current || adopted {
                self.link_changing();
            }
        }
        let mut decided = Settled::Superseded;
        // The pending link this result ends: `id`, or for an adoption the
        // link started meanwhile.
        let mut ended = None;
        let link_id = random_bytes::<16>();
        let saved = self.update_checked(|f| {
            let current = f.link.as_ref().is_some_and(|pending| pending.id == id);
            let settled = match (current, result, endpoint) {
                (true, ..) => Settled::Stored,
                (false, "approved", Some(ep)) if f.endpoint_id.as_deref() != Some(&hex(&ep)) => {
                    Settled::Adopted
                }
                _ => return None,
            };
            ended = f.link.take().map(|l| l.id);
            f.link_result = Some(result.to_owned());
            if let Some(ep) = endpoint {
                // Another endpoint (maybe another account): the profile
                // kept was the old link's.
                f.clear_account();
                f.revoked = false;
                f.endpoint_id = Some(hex(&ep));
                f.link_id = Some(hex(&link_id));
                f.linked_account = account.map(str::to_owned);
            }
            decided = settled;
            Some(())
        });
        let settled = match saved {
            Ok(Some(())) => decided,
            Ok(None) => return Finished::Superseded,
            // Replaced but not made durable: every reader sees the result
            // now, so it is told (a crash that undoes the replacement leaves
            // the link pending, and the next start polls it again).
            Err((e, true)) => {
                (self.log)(&format!(
                    "Plus link: the {result} result is saved but not made durable: {e}"
                ));
                decided
            }
            Err((e, false)) => {
                (self.log)(&format!(
                    "Plus link: saving the {result} result failed: {e}"
                ));
                return Finished::NotSaved;
            }
        };
        if settled == Settled::Adopted {
            (self.log)("Plus link: a replaced link was approved; this device is linked by it");
        }
        if let Some(endpoint) = endpoint {
            self.publish_link(LinkState::Linked(Linked {
                endpoint,
                link_id,
                refresh: Arc::default(),
            }));
        } else {
            self.link.send_if_modified(|link| {
                if matches!(link.state, LinkState::Linking) {
                    link.state = LinkState::SignedOut;
                    return true;
                }
                false
            });
        }
        drop(_change);
        self.hook("result_stored");
        // Only what belonged to the link ended here: a link started after
        // this result keeps its codes and listener.
        if let Some(ended) = &ended {
            let mut slot = self.handoff.lock().unwrap_or_else(|e| e.into_inner());
            if slot.as_ref().is_some_and(|(of, _)| of == ended) {
                *slot = None;
            }
            drop(slot);
            self.stop_return(Some(ended));
        }
        let _change = self.link_mutation.lock().unwrap_or_else(|e| e.into_inner());
        let published = if endpoint.is_some() { gen + 1 } else { gen };
        if self.link.borrow().gen != published {
            return Finished::Superseded;
        }
        (self.log)(&format!("Plus link: {result}"));
        let mut event = json!({"ev": "plus.link", "state": result});
        if let (Some(account), Some(_)) = (account, endpoint) {
            event["linked_account"] = json!(account);
        }
        self.event(event);
        Finished::Saved(settled)
    }

    // ----- Account ---------------------------------------------------------

    /// [`Plus::refresh`] as a person asks for it (the app's
    /// `plus.refresh`): the profile is read again too, so a picture or
    /// username changed elsewhere shows now rather than at the next
    /// periodic read. That read runs on its own: the answer never waits for
    /// it or fails with it, and a failed read is only logged. One read
    /// against two for the account, it usually lands first, so the
    /// `plus.status` the refresh raises already carries it.
    pub async fn refresh_with_profile(self: &Arc<Self>) -> Result<Json, Failure> {
        let plus = self.clone();
        self.spawn_task(async move {
            match plus.profile().await {
                Ok(_) => {}
                // Signed out (the refresh says so), or a Plus without
                // profiles: nothing to tell.
                Err(e) if e.is_unsupported() || matches!(e, Failure::NotLinked) => {}
                Err(e) => (plus.log)(&format!(
                    "Plus profile: reading it on a refresh failed: {e}"
                )),
            }
        });
        self.refresh().await
    }

    /// `GET /v1/account` and `GET /v1/usage`, cached on disk; then a
    /// `plus.status` event.
    pub async fn refresh(&self) -> Result<Json, Failure> {
        let (binding, _) = self.linked()?;
        let still = || self.holds(binding);
        let bound = Some((binding.endpoint, &still as _));
        let account = self
            .bearer_bound("/v1/account", None, 0, Duration::ZERO, bound, Replay::Safe)
            .await?;
        let usage = self
            .bearer_bound("/v1/usage", None, 0, Duration::ZERO, bound, Replay::Safe)
            .await?;
        let account = json!({
            "plan": match account.opt_uint(1) {
                Some(1) => "active",
                Some(2) => "past_due",
                Some(3) => "cancelled",
                _ => "none",
            },
            "plan_id": account.text(2).ok(),
            "period_ends_at": account.opt_uint(3),
            "linked_endpoints": account.opt_uint(5),
        });
        let pool = |a: &Answer, key: u64| -> Result<Json, Failure> {
            let p = a.map(key)?;
            Ok(json!({
                "allowance": p.opt_uint(1),
                "used": p.opt_uint(2),
                "reserved": p.opt_uint(3),
                "available": p.opt_uint(4),
                "debt": p.opt_uint(5),
            }))
        };
        let this = usage.map(5).ok();
        let usage = json!({
            "period_starts_at": usage.opt_uint(1),
            "period_ends_at": usage.opt_uint(2),
            "bulk": pool(&usage, 3)?,
            "interactive": pool(&usage, 4)?,
            "this_device": this.map(|t| json!({
                "bulk_used": t.opt_uint(1),
                "interactive_used": t.opt_uint(2),
            })),
        });
        let now = self.now();
        let _change = self.link_mutation.lock().unwrap_or_else(|e| e.into_inner());
        if !still() {
            return Err(Failure::NotLinked);
        }
        self.update(|f| {
            f.account = Some(account);
            f.usage = Some(usage);
            f.fetched_at = now;
        })?;
        let status = self.status();
        let mut event = status.clone();
        event["ev"] = json!("plus.status");
        self.event(event);
        Ok(status)
    }

    async fn refresh_with_retry(&self) -> Result<Json, Failure> {
        let gen = self.link_generation().ok_or(Failure::NotLinked)?;
        let mut backoff = Backoff::new(&self.settings);
        loop {
            match self.refresh().await {
                Err(e) if e.is_transient() => {
                    tokio::select! {
                        _ = tokio::time::sleep(e.retry_after().unwrap_or_else(|| backoff.next())) => {}
                        _ = self.link_ended(gen) => return Err(Failure::NotLinked),
                    }
                }
                other => return other,
            }
        }
    }

    /// Sign out locally before contacting Plus. The remote request can only
    /// use the retired credentials, even if a new link is already approved.
    pub async fn unlink(self: &Arc<Self>) -> Result<(), Failure> {
        self.unlink_with(|_, _| Ok(())).await
    }

    /// Sign out and run the caller's local cleanup for the old binding
    /// before publishing SignedOut. The cleanup runs under the link lock.
    pub async fn unlink_with(
        self: &Arc<Self>,
        prune: impl FnOnce(&str, Option<[u8; 16]>) -> Result<(), Failure>,
    ) -> Result<(), Failure> {
        if cfg!(mousse_control = "unlink-refused-keeps-link") {
            // Must-fail control: rely on the remote unlink and keep local state.
            let body = proto::unlink_request(&random_bytes::<16>());
            return self
                .bearer("/v1/endpoint/unlink", Some(&body), Replay::Safe)
                .await
                .map(|_| ());
        }
        let (attempt, local) = {
            let mut key = self.key.lock().unwrap_or_else(|e| e.into_inner());
            let _change = self.link_mutation.lock().unwrap_or_else(|e| e.into_inner());
            if self.is_closed() {
                return Err(Self::closed_failure());
            }
            let file = self.load();
            if file.endpoint_id.is_none() && file.link.is_none() && !file.rotate_key {
                return Ok(());
            }
            let old = (!file.revoked)
                .then(|| {
                    let endpoint = file.endpoint()?;
                    let key = key.clone().or_else(|| match self.keys.load() {
                        KeyLoad::Key(key) => Some(key),
                        _ => None,
                    })?;
                    Some(RetiredLink { endpoint, key })
                })
                .flatten();
            let (mut token, mut cooldown) = (None, None);
            if let Ok((_, linked)) = self.linked() {
                if let Ok(refresh) = linked.refresh.try_lock() {
                    token = refresh
                        .token
                        .as_ref()
                        .filter(|(_, expires)| self.now() < *expires)
                        .map(|(token, _)| token.clone());
                    if let Some((Failure::Plus(e), deadline)) = &refresh.blocked {
                        if e.status == 429 {
                            cooldown = *deadline;
                        }
                    }
                }
            }
            let saved = self.clear_link(true);
            self.hook("unlink_saved");
            saved?;
            let rotation = self.rotate_key(&mut key);
            let pruned = prune(&file.origin, file.endpoint());
            self.publish_link(LinkState::SignedOut);
            let mut event = json!({"ev": "plus.link", "state": "unlinked"});
            if file.revoked {
                event["already_unlinked"] = json!(true);
            }
            self.event(event);
            let attempt = old.map(|old| self.start_unlink(old, token, cooldown));
            (attempt, rotation.and(pruned))
        };
        if let Some(attempt) = attempt {
            let _ = attempt.await;
        }
        local
    }

    async fn try_unlink(&self, old: &RetiredLink, token: Option<Arc<str>>) -> Result<(), Failure> {
        let open = || !self.is_closed();
        let result = tokio::time::timeout(Duration::from_secs(3), async {
            let token = match token {
                Some(token) => token,
                None => self.mint_token(old.endpoint, &*old.key, &open).await?.0,
            };
            let body = proto::unlink_request(&random_bytes::<16>());
            let auth = format!("Bearer {token}");
            let response = self
                .transport
                .request_gated(
                    "/v1/endpoint/unlink",
                    Some(&body),
                    Some(&auth),
                    0,
                    Duration::ZERO,
                    Some(&open),
                    Replay::Safe,
                )
                .await
                .map_err(Failure::Transport)?;
            if response.status == 200 {
                Ok(())
            } else {
                Err(Self::response_error(&response))
            }
        })
        .await;
        result.unwrap_or(Err(Failure::Transport(TransportError::Timeout)))
    }

    fn start_unlink(
        self: &Arc<Self>,
        old: RetiredLink,
        token: Option<Arc<str>>,
        cooldown: Option<Instant>,
    ) -> oneshot::Receiver<()> {
        let (attempted, attempt) = oneshot::channel();
        let mut cleanup = self.cleanup.lock().unwrap_or_else(|e| e.into_inner());
        if self.is_closed() {
            return attempt;
        }
        if let Some(task) = cleanup.take() {
            task.abort();
        }
        let plus = Arc::downgrade(self);
        let mut backoff = Backoff::new(&self.settings);
        let task = tokio::spawn(async move {
            let deadline = Instant::now() + Duration::from_secs(24 * 60 * 60);
            let now = Instant::now();
            let retry_after = if token.is_none() && cooldown.is_some_and(|until| until > now) {
                cooldown.map(|until| until - now)
            } else {
                let Some(client) = plus.upgrade() else { return };
                match client.try_unlink(&old, token).await {
                    Ok(()) => return,
                    Err(e) if e.is_signed_out() => return,
                    Err(e) => {
                        (client.log)(&format!("Plus unlink: {e}"));
                        e.retry_after()
                    }
                }
            };
            let _ = attempted.send(());
            let mut wait = retry_after.unwrap_or_else(|| backoff.next());
            loop {
                let next = Instant::now().checked_add(wait.max(Duration::from_millis(100)));
                let next = next.unwrap_or(deadline).min(deadline);
                tokio::time::sleep_until(next).await;
                if next == deadline {
                    return;
                }
                let Some(client) = plus.upgrade() else { return };
                match tokio::time::timeout_at(deadline, client.try_unlink(&old, None)).await {
                    Ok(Err(e)) if !e.is_signed_out() => {
                        wait = e.retry_after().unwrap_or_else(|| backoff.next());
                    }
                    _ => return,
                }
            }
        });
        *cleanup = Some(task.abort_handle());
        attempt
    }

    // ----- Mousse ID profile -----------------------------------------------

    /// `GET /v1/account/profile`: the account's username and picture. Kept
    /// in `plus.json` (shown by [`Plus::status`] as `profile`), and a
    /// `plus.profile` event `{username, avatarUrl, revision}` when the
    /// revision differs from the one kept.
    pub async fn profile(&self) -> Result<proto::Profile, Failure> {
        let (start, _) = self.linked()?;
        let still = || self.holds(start);
        let answer = self
            .bearer_bound(
                proto::PROFILE_PATH,
                None,
                0,
                Duration::ZERO,
                Some((start.endpoint, &still)),
                Replay::Safe,
            )
            .await?;
        let profile = proto::Profile::from_answer(&answer)?;
        self.keep_profile(start, &profile)?;
        Ok(profile)
    }

    /// `PUT /v1/account/profile` with what changes: a new `username`
    /// and/or one of the default pictures ([`Plus::avatar_defaults`]).
    /// Checked first: a username outside the rule is `username_invalid`
    /// and nothing is sent. Plus's refusals come back as they are:
    /// `taken`, `invalid`, `reserved`, `rate_limited`. Answers the profile
    /// as it is now.
    pub async fn set_profile(
        &self,
        username: Option<&str>,
        default_avatar: Option<&str>,
    ) -> Result<proto::Profile, Failure> {
        if username.is_none() && default_avatar.is_none() {
            return Err(Failure::local("profile_empty", "nothing to change"));
        }
        if username.is_some_and(|u| !proto::username_ok(u)) {
            return Err(Failure::local(
                "username_invalid",
                "a username is 3 to 24 of lowercase a-z, 0-9, _ . -, starting with a letter",
            ));
        }
        let (start, _) = self.linked()?;
        let body = proto::ProfileUpdate {
            username: username.map(str::to_owned),
            default_avatar: default_avatar.map(str::to_owned),
        }
        .encode();
        let answer = self
            .bearer_send(
                start,
                proto::PROFILE_PATH,
                crate::http::Sending {
                    method: "PUT",
                    body: &body,
                    content_type: "application/cbor",
                    max: proto::REQUEST_MAX,
                },
                Duration::ZERO,
            )
            .await?;
        // The new profile, if Plus answered it; read it otherwise.
        if answer.opt_uint(3).is_some() {
            let profile = proto::Profile::from_answer(&answer)?;
            self.keep_profile(start, &profile)?;
            return Ok(profile);
        }
        self.profile().await
    }

    /// `POST /v1/account/avatar`: `image` (PNG, JPEG or WebP, at most 5 MB,
    /// checked here first: `avatar_type`, `avatar_too_large`) becomes the
    /// account's picture. Answers its URL; the profile is read again after.
    pub async fn upload_avatar(&self, image: &[u8]) -> Result<String, Failure> {
        if image.len() > proto::AVATAR_MAX {
            return Err(Failure::local(
                "avatar_too_large",
                format!("a picture is at most {} bytes", proto::AVATAR_MAX),
            ));
        }
        let Some(content_type) = proto::avatar_type(image) else {
            return Err(Failure::local(
                "avatar_type",
                "a picture is a PNG, JPEG or WebP image",
            ));
        };
        let (binding, _) = self.linked()?;
        let answer = self
            .bearer_send(
                binding,
                proto::AVATAR_PATH,
                crate::http::Sending {
                    method: "POST",
                    body: image,
                    content_type,
                    max: proto::AVATAR_MAX,
                },
                UPLOAD_EXTRA,
            )
            .await?;
        let url = answer.text(1)?;
        if let Err(e) = self.profile().await {
            (self.log)(&format!(
                "Plus profile: reading it after the upload failed: {e}"
            ));
        }
        Ok(url)
    }

    /// `GET /v1/account/username?check=<name>`: whether `name` is free to
    /// take, and if not why (`taken`, `invalid`, `reserved`) and a name
    /// Plus suggests. A name outside the rule is `Unavailable("invalid")`
    /// here, without asking Plus.
    pub async fn check_username(&self, name: &str) -> Result<proto::UsernameCheck, Failure> {
        if !proto::username_ok(name) {
            return Ok(proto::UsernameCheck::Unavailable {
                reason: "invalid".into(),
                suggestion: None,
            });
        }
        let answer = self
            .bearer(&proto::username_check_path(name), None, Replay::Safe)
            .await?;
        Ok(proto::UsernameCheck::from_answer(&answer)?)
    }

    /// `GET /v1/avatars/defaults`: the pictures a profile may pick by id.
    pub async fn avatar_defaults(&self) -> Result<Vec<proto::AvatarDefault>, Failure> {
        let answer = self
            .bearer(proto::AVATAR_DEFAULTS_PATH, None, Replay::Safe)
            .await?;
        Ok(proto::AvatarDefaults::from_answer(&answer)?.defaults)
    }

    /// Keep `profile`, read under `binding`, if that link is
    /// still held and its revision is at least the one kept (a late read
    /// never rolls back a newer one); a `plus.profile` event when it
    /// differs from the one kept. That includes a new picture URL at the
    /// same revision: Plus gives a default picture whose image was replaced
    /// a new URL without a new revision (mousse-plus `profile-api.md`).
    fn keep_profile(&self, binding: Binding, profile: &proto::Profile) -> Result<(), Failure> {
        let _change = self.link_mutation.lock().unwrap_or_else(|e| e.into_inner());
        if !self.holds(binding) {
            return Err(Failure::NotLinked);
        }
        let kept = json!({
            "username": profile.username,
            "avatarUrl": profile.avatar_url,
            "revision": profile.revision,
        });
        let mut new = false;
        self.update(|f| {
            let held = f.profile.as_ref().and_then(|p| p["revision"].as_u64());
            if held.is_some_and(|r| profile.revision < r) {
                return;
            }
            new = f.profile.as_ref() != Some(&kept);
            f.profile = Some(kept.clone());
        })?;
        if new {
            let mut event = kept;
            event["ev"] = json!("plus.profile");
            self.event(event);
        }
        Ok(())
    }

    /// A bearer request that is not a `GET` or a CBOR `POST`: `method` with
    /// `body` of `content_type`. A refused token is renewed once. An empty
    /// answer body reads as an empty map.
    async fn bearer_send(
        &self,
        binding: Binding,
        path: &str,
        sending: crate::http::Sending<'_>,
        extra: Duration,
    ) -> Result<Answer, Failure> {
        let (current, linked) = self.linked()?;
        if current != binding {
            return Err(Failure::NotLinked);
        }
        let open = || self.holds(binding);
        let send = |token: Arc<str>| async move {
            let auth = format!("Bearer {token}");
            let response = self
                .transport
                .request_with_gated(path, sending, Some(&auth), extra, Some(&open))
                .await;
            if !open() || matches!(response, Err(TransportError::Withdrawn)) {
                return Err(Failure::NotLinked);
            }
            self.note_reached(response.is_ok());
            let response = response.map_err(Failure::Transport)?;
            if !(200..300).contains(&response.status) {
                return Err(Self::response_error(&response));
            }
            if response.body.is_empty() {
                return Ok(Answer::decode(&proto::map(vec![]))?);
            }
            Ok(Answer::decode(&response.body)?)
        };
        let token = self.token(binding, &linked, None).await?;
        match send(token.clone()).await {
            Err(Failure::Plus(e)) if e.status == 401 => {
                send(self.token(binding, &linked, Some(&token)).await?).await
            }
            other => other,
        }
    }

    // ----- Relay admission and leases (A.7, A.8) ----------------------------

    /// The fleet (`GET /v1/relays`): `(identity key, region, endpoints)`.
    /// An entry whose key is not 65 bytes is skipped.
    pub async fn relays(&self) -> Result<Vec<proto::FleetEntry>, Failure> {
        let answer = self.bearer("/v1/relays", None, Replay::Safe).await?;
        Ok(proto::FleetAnswer::from_answer(&answer)?.relays)
    }

    /// An admission token for `registration`'s handle on `relay_id`. The
    /// request id is stored before sending and reused until a token
    /// arrives, so a retry after a lost answer is the same request.
    pub async fn admission(
        &self,
        relay_id: &[u8; 32],
        registration: &SoftwareKey,
    ) -> Result<AdmissionToken, Failure> {
        let gen = self.link_generation().ok_or(Failure::NotLinked)?;
        self.admission_for(gen, relay_id, registration).await
    }

    /// [`Plus::admission`] only for the link generation `gen` that owns the
    /// registration: under any other link (signed out and back in since)
    /// nothing is sent and it fails with [`Failure::NotLinked`].
    pub async fn admission_for(
        &self,
        gen: u64,
        relay_id: &[u8; 32],
        registration: &SoftwareKey,
    ) -> Result<AdmissionToken, Failure> {
        let (binding, _) = self.linked()?;
        if binding.gen != gen {
            return Err(Failure::NotLinked);
        }
        let key = format!(
            "{}|{}",
            hex(relay_id),
            hex(registration.public_key().as_bytes())
        );
        let request_id = self.stored_request_id(binding, &key, false)?;
        let proof = proto::handle_proof(registration, relay_id, &binding.endpoint);
        let body =
            proto::admission_request(&request_id, relay_id, &registration.public_key(), &proof);
        let still = || self.holds(binding);
        let answer = self
            .bearer_bound(
                "/v1/relay-admission",
                Some(&body),
                0,
                Duration::ZERO,
                Some((binding.endpoint, &still)),
                Replay::Safe,
            )
            .await?;
        let token = AdmissionToken::parse(&answer.bytes(1)?)?;
        if &token.relay_id != relay_id
            || token.handle != proto::handle(relay_id, &registration.public_key())
        {
            return Err(Failure::Bad(
                "admission token for another relay or handle".into(),
            ));
        }
        let _change = self.link_mutation.lock().unwrap_or_else(|e| e.into_inner());
        if !still() {
            return Err(Failure::NotLinked);
        }
        self.update(|f| {
            f.admission_requests.remove(&key);
        })?;
        Ok(token)
    }

    /// The next block for `handle` and `class` on `relay_id`'s boot
    /// `boot_id`. The request id is stored before sending and reused for
    /// every retry, also after a restart, until a block arrives (A.8).
    pub async fn lease(
        &self,
        relay_id: &[u8; 32],
        boot_id: &[u8; 16],
        handle: &[u8; 32],
        class: Class,
    ) -> Result<Block, Failure> {
        let gen = self.link_generation().ok_or(Failure::NotLinked)?;
        self.lease_for(gen, relay_id, boot_id, handle, class).await
    }

    /// Request a block only for the generation that owns this registration.
    pub async fn lease_for(
        &self,
        gen: u64,
        relay_id: &[u8; 32],
        boot_id: &[u8; 16],
        handle: &[u8; 32],
        class: Class,
    ) -> Result<Block, Failure> {
        let (binding, _) = self.linked()?;
        if binding.gen != gen {
            return Err(Failure::NotLinked);
        }
        let key = lease_key(relay_id, boot_id, handle, class);
        let request_id = self.stored_request_id(binding, &key, true)?;
        let body = proto::lease_request(&request_id, relay_id, boot_id, handle, class);
        let still = || self.holds(binding);
        let answer = self
            .bearer_bound(
                "/v1/lease",
                Some(&body),
                0,
                Duration::ZERO,
                Some((binding.endpoint, &still)),
                Replay::Safe,
            )
            .await?;
        let block = Block::parse(&answer.bytes(1)?)?;
        if &block.relay_id != relay_id
            || &block.boot_id != boot_id
            || &block.handle != handle
            || block.class != class
        {
            return Err(Failure::Bad(
                "block for another relay, boot, handle or class".into(),
            ));
        }
        let _change = self.link_mutation.lock().unwrap_or_else(|e| e.into_inner());
        if !still() {
            return Err(Failure::NotLinked);
        }
        self.update(|f| {
            f.lease_requests.remove(&key);
        })?;
        Ok(block)
    }

    /// The stored request id for `key`, made and stored durably first if
    /// there is none.
    fn stored_request_id(
        &self,
        binding: Binding,
        key: &str,
        lease: bool,
    ) -> Result<[u8; 16], Failure> {
        let _change = self.link_mutation.lock().unwrap_or_else(|e| e.into_inner());
        if !self.holds(binding) {
            return Err(Failure::NotLinked);
        }
        self.update(|f| {
            let ids = if lease {
                &mut f.lease_requests
            } else {
                &mut f.admission_requests
            };
            if cfg!(mousse_control = "new-request-id-on-retry") {
                // Must-fail control (tests only): every try is a new
                // request.
                ids.remove(key);
            }
            let id = ids
                .entry(key.to_owned())
                .or_insert_with(|| hex(&random_bytes::<16>()))
                .clone();
            unhex(&id)
                .ok()
                .and_then(|b| <[u8; 16]>::try_from(b.as_slice()).ok())
                .unwrap_or_default()
        })
    }

    /// Plus origin, for local data scoped to this service.
    pub fn origin(&self) -> &str {
        &self.transport.origin().text
    }

    /// This endpoint's id as the local link records it, without asking
    /// Plus: `None` when not linked.
    pub fn endpoint_id(&self) -> Option<[u8; 16]> {
        if self.is_closed() {
            let file = self.load();
            return if file.revoked { None } else { file.endpoint() };
        }
        self.linked_id().ok()
    }

    /// Whether this endpoint is linked.
    pub fn is_linked(&self) -> bool {
        self.endpoint_id().is_some()
    }

    /// A bearer `POST` for the directory and mailbox (E-L3); `replay` says
    /// whether it may be sent again on another Plus address once written.
    pub async fn post_bearer(
        &self,
        path: &str,
        body: &[u8],
        replay: Replay,
    ) -> Result<Answer, Failure> {
        self.bearer(path, Some(body), replay).await
    }

    /// [`Plus::post_bearer`] for `endpoint` only, while `still` holds: the
    /// token, and the one a refused token is renewed with, are that
    /// endpoint's, and `still` is asked before every request. When the link
    /// has moved to another endpoint, or `still` says no, nothing more is
    /// sent and the answer is `NotLinked`. For work that belongs to one
    /// link (account directory slots), so a write for an old link never
    /// goes out under a new one.
    pub async fn post_bearer_for(
        &self,
        endpoint: [u8; 16],
        path: &str,
        body: &[u8],
        replay: Replay,
        still: &(dyn Fn() -> bool + Sync),
    ) -> Result<Answer, Failure> {
        self.bearer_bound(
            path,
            Some(body),
            0,
            Duration::ZERO,
            Some((endpoint, still)),
            replay,
        )
        .await
    }

    /// A bearer `POST` of `body` to `path` at API minor `minor`, for the
    /// linked endpoint, whose HTTP answer is passed back as it came: its
    /// status and raw body, error answers included (the caller reads Plus
    /// error maps itself). The token is obtained and renewed on a 401 as in
    /// [`Plus::post_bearer_for`], and only for the endpoint linked when the
    /// call starts. `NotLinked` when not linked; `Transport` when Plus
    /// gives no HTTP answer.
    pub async fn post_bearer_raw(
        &self,
        path: &str,
        body: &[u8],
        minor: u32,
    ) -> Result<(u16, Vec<u8>), Failure> {
        let (binding, linked) = self.linked()?;
        let open = || self.holds(binding);
        let gate: crate::http::Gate<'_> = &open;
        let mut rejected = None;
        loop {
            let token = self.token(binding, &linked, rejected.as_ref()).await?;
            let auth = format!("Bearer {token}");
            let response = self
                .transport
                .request_gated(
                    path,
                    Some(body),
                    Some(&auth),
                    minor,
                    Duration::ZERO,
                    Some(gate),
                    Replay::Never,
                )
                .await;
            if !open() || matches!(response, Err(TransportError::Withdrawn)) {
                return Err(Failure::NotLinked);
            }
            self.note_reached(response.is_ok());
            let response = response.map_err(Failure::Transport)?;
            if response.status == 401 && rejected.is_none() {
                rejected = Some(token);
                continue;
            }
            return Ok((response.status, response.body));
        }
    }

    /// An anonymous `POST` (directory reads).
    pub async fn post_anonymous(&self, path: &str, body: &[u8]) -> Result<Answer, Failure> {
        self.call(path, Some(body), None, Replay::Safe).await
    }

    /// A `POST` with a deposit token.
    pub async fn post_deposit(
        &self,
        path: &str,
        body: &[u8],
        token: &[u8; 32],
    ) -> Result<Answer, Failure> {
        let auth = format!("Deposit {}", base64url(token));
        self.call(path, Some(body), Some(&auth), Replay::Never)
            .await
    }
}

/// base64url without padding.
pub fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        let chars = chunk.len() + 1;
        for i in 0..chars {
            out.push(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    out
}

/// Where the browser comes back to on a link through the browser.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReturnTarget {
    /// A one-time listener on `127.0.0.1` (the helper on a computer).
    Loopback,
    /// The phone app's own link, `com.ryspa.mousse:/plus/return`: no
    /// listener; the app passes the code to [`Plus::link_code`].
    AppLink,
}

/// How a link's result was stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Settled {
    /// The stored link's own result.
    Stored,
    /// The approval of a link replaced meanwhile, taken as this device's
    /// link (see [`Plus::finish_link`]).
    Adopted,
    /// The link is no longer stored and there was nothing to keep.
    Superseded,
}

/// What storing a link's result came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Finished {
    /// Stored, and the app told.
    Saved(Settled),
    /// The link is no longer the stored one and there was nothing to keep.
    Superseded,
    /// The file could not be saved: the link is still pending.
    NotSaved,
}

/// Waits that double from [`Settings::retry_first_ms`] up to
/// [`Settings::retry_max_ms`] (`MOUSSE_NET_PLUS_RETRY_*` in the helper).
pub struct Backoff {
    first: u64,
    max: u64,
    next: u64,
}

impl Backoff {
    /// From the first wait.
    pub fn new(settings: &Settings) -> Self {
        Self {
            first: settings.retry_first_ms,
            max: settings.retry_max_ms,
            next: settings.retry_first_ms,
        }
    }

    /// The next wait.
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Duration {
        let wait = self.next;
        self.next = (self.next.saturating_mul(2)).min(self.max);
        ms(wait)
    }

    /// Back to the first wait.
    pub fn reset(&mut self) {
        self.next = self.first;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64url_matches_known_values() {
        assert_eq!(base64url(b""), "");
        assert_eq!(base64url(b"f"), "Zg");
        assert_eq!(base64url(b"fo"), "Zm8");
        assert_eq!(base64url(b"foo"), "Zm9v");
        assert_eq!(base64url(&[0xfb, 0xff]), "-_8");
    }

    #[test]
    fn backoff_doubles_up_to_the_maximum() {
        let settings = Settings::default();
        let mut b = Backoff::new(&settings);
        let first = b.next();
        assert_eq!(first, ms(settings.retry_first_ms));
        assert_eq!(b.next(), first * 2);
        for _ in 0..40 {
            b.next();
        }
        assert_eq!(b.next(), ms(settings.retry_max_ms));
    }

    /// A key store whose signer fails its first signatures, as a locked
    /// platform keystore does for a moment.
    #[cfg(feature = "standin")]
    struct FlakyKeys {
        key: Mutex<Option<SoftwareKey>>,
        failures: Arc<std::sync::atomic::AtomicUsize>,
    }

    #[cfg(feature = "standin")]
    struct FlakySigner(SoftwareKey, Arc<std::sync::atomic::AtomicUsize>);

    #[cfg(feature = "standin")]
    impl PlusSigner for FlakySigner {
        fn public_key(&self) -> mousse_net_core::identity::PublicKey {
            self.0.public_key()
        }
        fn sign_raw(
            &self,
            message: &[u8],
        ) -> Result<mousse_net_core::identity::RawSignature, String> {
            use std::sync::atomic::Ordering;
            if self.1.load(Ordering::SeqCst) > 0 {
                self.1.fetch_sub(1, Ordering::SeqCst);
                return Err("keystore locked".into());
            }
            Ok(self.0.sign_raw(message))
        }
    }

    #[cfg(feature = "standin")]
    impl PlusKeyStore for FlakyKeys {
        fn load(&self) -> KeyLoad {
            match self.key.lock().unwrap().clone() {
                Some(key) => KeyLoad::Key(Arc::new(FlakySigner(key, self.failures.clone()))),
                None => KeyLoad::None,
            }
        }
        fn has_set_aside(&self) -> bool {
            false
        }
        fn create(&self, _fresh: bool) -> Result<Arc<dyn PlusSigner>, String> {
            let key = SoftwareKey::generate(&mut mousse_net_io::rng::os_rng());
            *self.key.lock().unwrap() = Some(key.clone());
            Ok(Arc::new(FlakySigner(key, self.failures.clone())))
        }
        fn set_aside(&self, _now: u64) -> Result<(), String> {
            self.key.lock().unwrap().take();
            Ok(())
        }
    }

    /// A signing failure while polling waits and signs again: the link
    /// still reaches its result.
    #[cfg(feature = "standin")]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_poll_whose_signature_fails_for_a_moment_is_tried_again() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let standin = crate::standin::PlusStandIn::start();
        standin.set_link_poll_ms(10);
        let dir = std::env::temp_dir().join(format!(
            "mousse-plus-client-flaky-{}-{}",
            std::process::id(),
            hex(&random_bytes::<4>())
        ));
        fs::create_dir_all(&dir).unwrap();
        let failures = Arc::new(AtomicUsize::new(0));
        let keys = FlakyKeys {
            key: Mutex::new(Some(SoftwareKey::generate(
                &mut mousse_net_io::rng::os_rng(),
            ))),
            failures: failures.clone(),
        };
        let settings = Settings {
            retry_first_ms: 10,
            retry_max_ms: 20,
            ..Settings::default()
        };
        let (tx, mut rx) = mpsc::unbounded_channel();
        let plus = Plus::open(
            Some(&standin.url()),
            &dir,
            Arc::new(mousse_net_io::SystemClock::new()),
            Box::new(keys),
            settings,
            crate::no_log(),
            tx,
            crate::system_resolver(),
        )
        .unwrap()
        .unwrap();
        let link = plus.link_start().await.unwrap();
        // The next three signatures fail; the poll goes on after them.
        failures.store(3, Ordering::SeqCst);
        let approval = link.browser_url.clone().unwrap_or(link.user_code.clone());
        assert!(standin.approve(&approval).is_some());
        loop {
            let ev = tokio::time::timeout(Duration::from_secs(20), rx.recv())
                .await
                .expect("plus.link in time")
                .unwrap();
            if ev["ev"] == "plus.link" {
                assert_eq!(ev["state"], "approved");
                break;
            }
        }
        assert_eq!(failures.load(Ordering::SeqCst), 0);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A bearer call bound to one endpoint sends nothing for another, and
    /// a refused token is renewed and sent again only while the caller's
    /// fence still holds.
    #[cfg(feature = "standin")]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_bound_bearer_call_never_goes_out_under_another_link() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let standin = crate::standin::PlusStandIn::start();
        standin.set_link_poll_ms(10);
        let dir = std::env::temp_dir().join(format!(
            "mousse-plus-client-bound-{}-{}",
            std::process::id(),
            hex(&random_bytes::<4>())
        ));
        fs::create_dir_all(&dir).unwrap();
        let keys = FlakyKeys {
            key: Mutex::new(Some(SoftwareKey::generate(
                &mut mousse_net_io::rng::os_rng(),
            ))),
            failures: Arc::new(AtomicUsize::new(0)),
        };
        let settings = Settings {
            retry_first_ms: 10,
            retry_max_ms: 20,
            ..Settings::default()
        };
        let (tx, mut rx) = mpsc::unbounded_channel();
        let plus = Plus::open(
            Some(&standin.url()),
            &dir,
            Arc::new(mousse_net_io::SystemClock::new()),
            Box::new(keys),
            settings,
            crate::no_log(),
            tx,
            crate::system_resolver(),
        )
        .unwrap()
        .unwrap();
        let link = plus.link_start().await.unwrap();
        standin
            .approve(link.browser_url.as_deref().unwrap_or(&link.user_code))
            .unwrap();
        // The approval, then the refresh after it (its token request is
        // done before the counts below).
        let mut linked = false;
        loop {
            let ev = tokio::time::timeout(Duration::from_secs(20), rx.recv())
                .await
                .expect("plus.link and plus.status in time")
                .unwrap();
            linked |= ev["ev"] == "plus.link";
            if linked && ev["ev"] == "plus.status" {
                break;
            }
        }
        let me = plus.endpoint_id().unwrap();
        let list = proto::map(vec![]);
        let always = || true;
        let tokens = standin.request_count("/v1/token");
        // Another endpoint: no token, no request.
        let mut other = me;
        other[0] ^= 1;
        let r = plus
            .post_bearer_for(other, "/v1/dir/list", &list, Replay::Safe, &always)
            .await;
        assert!(matches!(r, Err(Failure::NotLinked)), "{:?}", r.err());
        assert_eq!(standin.request_count("/v1/token"), tokens);
        assert_eq!(standin.request_count("/v1/dir/list"), 0);
        // Its own endpoint: sent.
        plus.post_bearer_for(me, "/v1/dir/list", &list, Replay::Safe, &always)
            .await
            .unwrap();
        assert_eq!(standin.request_count("/v1/dir/list"), 1);
        // The fence gone before the call: nothing sent.
        let never = || false;
        let r = plus
            .post_bearer_for(me, "/v1/dir/list", &list, Replay::Safe, &never)
            .await;
        assert!(matches!(r, Err(Failure::NotLinked)), "{:?}", r.err());
        assert_eq!(standin.request_count("/v1/dir/list"), 1);
        // The account routes bound the same way: the member post and the
        // device poll go out for this link only.
        let r = plus.account_member_for(other, &always, [9; 16], b"x").await;
        assert!(matches!(r, Err(Failure::NotLinked)), "{:?}", r.err());
        let r = plus.account_devices_for(other, &always, None, 0).await;
        assert!(matches!(r, Err(Failure::NotLinked)), "{:?}", r.err());
        let r = plus.account_devices_for(me, &never, None, 0).await;
        assert!(matches!(r, Err(Failure::NotLinked)), "{:?}", r.err());
        assert_eq!(standin.request_count("/v1/account/member"), 0);
        assert_eq!(standin.request_count("/v1/account/devices"), 0);
        // A refused token, and the fence gone by the time it is renewed:
        // the request is not sent again.
        standin.fail_next("/v1/dir/list", "unauthorized", 401, None);
        let asked = AtomicUsize::new(0);
        // Open for the first request's three looks (before and after its
        // token, and at write time), closed from the renewal on.
        let once = || asked.fetch_add(1, Ordering::SeqCst) < 3;
        let r = plus
            .post_bearer_for(me, "/v1/dir/list", &list, Replay::Safe, &once)
            .await;
        assert!(r.is_err());
        assert_eq!(standin.request_count("/v1/dir/list"), 2);
        let _ = fs::remove_dir_all(&dir);
    }

    /// Whoever binds work to the link hears of every link change before
    /// it happens: on approval and on unlink, while the old link is still
    /// the one held.
    #[cfg(feature = "standin")]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_link_change_is_announced_before_it_happens() {
        use std::sync::Mutex as StdMutex;
        let standin = crate::standin::PlusStandIn::start();
        standin.set_link_poll_ms(10);
        let dir = std::env::temp_dir().join(format!(
            "mousse-plus-client-hook-{}-{}",
            std::process::id(),
            hex(&random_bytes::<4>())
        ));
        fs::create_dir_all(&dir).unwrap();
        let keys = FlakyKeys {
            key: Mutex::new(Some(SoftwareKey::generate(
                &mut mousse_net_io::rng::os_rng(),
            ))),
            failures: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        };
        let (tx, mut rx) = mpsc::unbounded_channel();
        let plus = Plus::open(
            Some(&standin.url()),
            &dir,
            Arc::new(mousse_net_io::SystemClock::new()),
            Box::new(keys),
            Settings {
                retry_first_ms: 10,
                retry_max_ms: 20,
                ..Settings::default()
            },
            crate::no_log(),
            tx,
            crate::system_resolver(),
        )
        .unwrap()
        .unwrap();
        let seen: Arc<StdMutex<Vec<Option<[u8; 16]>>>> = Arc::default();
        let (s, p) = (seen.clone(), plus.clone());
        plus.on_link_change(Arc::new(move || s.lock().unwrap().push(p.endpoint_id())));
        let link = plus.link_start().await.unwrap();
        standin
            .approve(link.browser_url.as_deref().unwrap_or(&link.user_code))
            .unwrap();
        loop {
            let ev = tokio::time::timeout(Duration::from_secs(20), rx.recv())
                .await
                .expect("plus.link in time")
                .unwrap();
            if ev["ev"] == "plus.link" {
                break;
            }
        }
        // Approval: heard before the new link was held.
        assert_eq!(*seen.lock().unwrap(), vec![None]);
        let me = plus.endpoint_id().unwrap();
        plus.unlink().await.unwrap();
        // Unlink: heard while the old link was still held.
        assert_eq!(*seen.lock().unwrap(), vec![None, Some(me)]);
        assert_eq!(plus.endpoint_id(), None);
        let _ = fs::remove_dir_all(&dir);
    }

    /// An unlink whose answer is late, while a new link is approved: the
    /// unlink ends only the link it started with. The new link stays, and
    /// its binding is not ended by the old unlink.
    #[cfg(feature = "standin")]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_late_unlink_never_clears_a_newer_link() {
        use std::sync::Mutex as StdMutex;
        let standin = crate::standin::PlusStandIn::start();
        standin.set_link_poll_ms(10);
        let dir = std::env::temp_dir().join(format!(
            "mousse-plus-client-late-{}-{}",
            std::process::id(),
            hex(&random_bytes::<4>())
        ));
        fs::create_dir_all(&dir).unwrap();
        let keys = FlakyKeys {
            key: Mutex::new(Some(SoftwareKey::generate(
                &mut mousse_net_io::rng::os_rng(),
            ))),
            failures: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        };
        let (tx, mut rx) = mpsc::unbounded_channel();
        let plus = Plus::open(
            Some(&standin.url()),
            &dir,
            Arc::new(mousse_net_io::SystemClock::new()),
            Box::new(keys),
            Settings {
                retry_first_ms: 10,
                retry_max_ms: 20,
                ..Settings::default()
            },
            crate::no_log(),
            tx,
            crate::system_resolver(),
        )
        .unwrap()
        .unwrap();
        async fn approved(rx: &mut mpsc::UnboundedReceiver<Json>) {
            loop {
                let ev = tokio::time::timeout(Duration::from_secs(20), rx.recv())
                    .await
                    .expect("plus.link in time")
                    .unwrap();
                if ev["ev"] == "plus.link" && ev["state"] == "approved" {
                    break;
                }
            }
        }
        let link = plus.link_start().await.unwrap();
        standin
            .approve(link.browser_url.as_deref().unwrap_or(&link.user_code))
            .unwrap();
        approved(&mut rx).await;
        let old = plus.endpoint_id().unwrap();
        let seen: Arc<StdMutex<Vec<Option<[u8; 16]>>>> = Arc::default();
        let (s, p) = (seen.clone(), plus.clone());
        plus.on_link_change(Arc::new(move || s.lock().unwrap().push(p.endpoint_id())));
        // Plus unlinks at once, but its answer takes 2 s.
        standin.set_answer_delay_ms("/v1/endpoint/unlink", 2_000);
        let p = plus.clone();
        let unlink = tokio::spawn(async move { p.unlink().await });
        tokio::time::sleep(Duration::from_millis(500)).await;
        let link = plus.link_start().await.unwrap();
        let new = standin
            .approve(link.browser_url.as_deref().unwrap_or(&link.user_code))
            .unwrap();
        assert_ne!(new, old);
        approved(&mut rx).await;
        assert_eq!(plus.endpoint_id(), Some(new));
        unlink.await.unwrap().unwrap();
        // The old binding ended before the new link was approved.
        assert_eq!(plus.endpoint_id(), Some(new));
        assert_eq!(*seen.lock().unwrap(), vec![Some(old), None]);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A client on `standin` with a fixed software key, in a fresh folder.
    #[cfg(feature = "standin")]
    fn standin_client(
        standin: &crate::standin::PlusStandIn,
        tag: &str,
    ) -> (Arc<Plus>, mpsc::UnboundedReceiver<Json>, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "mousse-plus-client-{tag}-{}-{}",
            std::process::id(),
            hex(&random_bytes::<4>())
        ));
        fs::create_dir_all(&dir).unwrap();
        let keys = FlakyKeys {
            key: Mutex::new(Some(SoftwareKey::generate(
                &mut mousse_net_io::rng::os_rng(),
            ))),
            failures: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        };
        let settings = Settings {
            retry_first_ms: 10,
            retry_max_ms: 50,
            ..Settings::default()
        };
        let (tx, rx) = mpsc::unbounded_channel();
        let plus = Plus::open(
            Some(&standin.url()),
            &dir,
            Arc::new(mousse_net_io::SystemClock::new()),
            Box::new(keys),
            settings,
            crate::no_log(),
            tx,
            crate::system_resolver(),
        )
        .unwrap()
        .unwrap();
        (plus, rx, dir)
    }

    /// What the website approval of `link` goes by.
    #[cfg(feature = "standin")]
    fn approval(link: &StoredLink) -> String {
        link.browser_url
            .clone()
            .unwrap_or_else(|| link.user_code.clone())
    }

    #[cfg(feature = "standin")]
    async fn wait_link_event(rx: &mut mpsc::UnboundedReceiver<Json>) -> Json {
        tokio::time::timeout(Duration::from_secs(20), async {
            while let Some(ev) = rx.recv().await {
                if ev["ev"] == "plus.link" {
                    return ev;
                }
            }
            panic!("events ended before plus.link");
        })
        .await
        .expect("plus.link in time")
    }

    /// The `plus.link` events sent so far.
    #[cfg(feature = "standin")]
    fn link_events(rx: &mut mpsc::UnboundedReceiver<Json>) -> Vec<Json> {
        std::iter::from_fn(|| rx.try_recv().ok())
            .filter(|ev| ev["ev"] == "plus.link")
            .collect()
    }

    /// Plus approved a link that a new start replaced (or a cancel ended)
    /// before its answer came: Plus made the endpoint, so it is taken as
    /// this device's link, never left as a device only Plus knows. Other
    /// late results change nothing.
    #[cfg(feature = "standin")]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_late_approval_of_a_replaced_link_is_kept() {
        let standin = crate::standin::PlusStandIn::start();
        standin.set_link_poll_ms(60_000);
        standin.set_browser_returns(false);
        let (plus, mut rx, dir) = standin_client(&standin, "late");
        // Whoever binds work to the link hears of an adoption first, while
        // the old endpoint is still the one held.
        let seen: Arc<Mutex<Vec<Option<[u8; 16]>>>> = Arc::default();
        let (s, p) = (seen.clone(), plus.clone());
        plus.on_link_change(Arc::new(move || {
            s.lock().unwrap().push(p.endpoint_id());
        }));
        let first = plus.link_start().await.unwrap();
        let second = plus.link_start().await.unwrap();
        assert_ne!(first.id, second.id);
        assert!(plus.return_listener().is_some());
        // Late results that keep nothing: the replaced link's denial, or an
        // approval without an endpoint id.
        let gen = plus.link.borrow().gen;
        let late = plus.settle_link(gen, &first.id, "denied", None, None).await;
        assert_eq!(late, Settled::Superseded);
        let late = plus
            .settle_link(gen, &first.id, "approved", None, None)
            .await;
        assert_eq!(late, Settled::Superseded);
        assert!(link_events(&mut rx).is_empty());
        assert_eq!(plus.pending_link().unwrap().id, second.id);
        // The replaced link's approval, with the endpoint Plus made.
        let ep = [7u8; 16];
        let late = plus
            .settle_link(
                gen,
                &first.id,
                "approved",
                Some(ep),
                Some("ana@example.com".into()),
            )
            .await;
        assert_eq!(late, Settled::Adopted);
        assert_eq!(*seen.lock().unwrap(), vec![None]);
        assert!(plus.is_linked());
        assert_eq!(plus.load().endpoint_id, Some(hex(&ep)));
        assert_eq!(plus.status()["linked_account"], "ana@example.com");
        // Plus keeps one endpoint per key: the newer link could add none.
        assert!(plus.pending_link().is_none());
        assert!(plus.return_listener().is_none());
        let events = link_events(&mut rx);
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0]["state"], "approved");
        assert_eq!(events[0]["linked_account"], "ana@example.com");
        // The same approval again (a repeated answer) changes nothing.
        let again = plus
            .settle_link(gen, &first.id, "approved", Some(ep), None)
            .await;
        assert_eq!(again, Settled::Superseded);
        assert!(link_events(&mut rx).is_empty());
        assert_eq!(seen.lock().unwrap().len(), 1);

        // After a cancel, too.
        plus.unlink().await.ok();
        let cancelled = plus.link_start().await.unwrap();
        plus.link_cancel().unwrap();
        let held = plus.endpoint_id();
        let ep = [8u8; 16];
        let gen = plus.link.borrow().gen;
        let late = plus
            .settle_link(gen, &cancelled.id, "approved", Some(ep), None)
            .await;
        assert_eq!(late, Settled::Adopted);
        assert_eq!(plus.load().endpoint_id, Some(hex(&ep)));
        assert_eq!(seen.lock().unwrap().last(), Some(&held));
        let _ = fs::remove_dir_all(&dir);
    }

    /// Make `plus` call `then` once, the first time a link change reaches
    /// the point `at`.
    #[cfg(feature = "standin")]
    fn hook_once(plus: &Arc<Plus>, at: &'static str, then: impl FnOnce() + Send + 'static) {
        let then = Mutex::new(Some(then));
        *plus.test_hook.lock().unwrap() = Some(Arc::new(move |here: &str| {
            if here == at {
                if let Some(then) = then.lock().unwrap().take() {
                    then();
                }
            }
        }));
    }

    /// A handoff code that comes while a start is storing its link, and
    /// that can't be saved, is kept in memory: the start's reset of the
    /// codes happens before it, not after.
    #[cfg(all(unix, feature = "standin"))]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_code_taken_while_a_start_stores_its_link_is_kept() {
        use std::os::unix::fs::PermissionsExt;
        let standin = crate::standin::PlusStandIn::start();
        standin.set_link_poll_ms(60_000);
        // The first poll sends the code; its answer comes long after the
        // checks below.
        standin.set_answer_delay_ms("/v1/link/poll", 5_000);
        let (plus, _rx, dir) = standin_client(&standin, "startlock");
        let mode = |dir: &std::path::Path, m| {
            fs::set_permissions(dir, fs::Permissions::from_mode(m)).unwrap()
        };
        mode(&dir, 0o555);
        // A privileged user writes anyway: nothing to test then.
        let privileged = fs::write(dir.join("probe"), b"").is_ok();
        mode(&dir, 0o755);
        if privileged {
            let _ = fs::remove_dir_all(&dir);
            return;
        }
        let code = "BCDFGHJK";
        let taker: Arc<Mutex<Option<std::thread::JoinHandle<()>>>> = Arc::default();
        let (p, t, d) = (Arc::downgrade(&plus), taker.clone(), dir.clone());
        hook_once(&plus, "start_stored", move || {
            // The link is stored; a code for it comes now and can't be
            // saved, so only memory holds it.
            mode(&d, 0o555);
            let plus = p.upgrade().unwrap();
            let id = plus.load().link.unwrap().id;
            *t.lock().unwrap() = Some(std::thread::spawn(move || {
                let _ = plus.take_handoff(Some(&id), code);
            }));
            std::thread::sleep(Duration::from_millis(300));
        });
        plus.link_start().await.unwrap();
        taker.lock().unwrap().take().unwrap().join().unwrap();
        mode(&dir, 0o755);
        assert_eq!(
            plus.codes_of(&plus.pending_link().unwrap()).codes,
            vec![code]
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// A cancel stops only the listener of the link it cancelled: a link
    /// started right after it keeps its own.
    #[cfg(feature = "standin")]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_cancel_leaves_the_listener_of_a_later_link() {
        let standin = crate::standin::PlusStandIn::start();
        standin.set_link_poll_ms(60_000);
        let (plus, _rx, dir) = standin_client(&standin, "cancellistener");
        let first = plus.link_start().await.unwrap();
        assert_eq!(plus.return_listener().unwrap().0, first.id);
        let later: Arc<Mutex<Option<StoredLink>>> = Arc::default();
        let (p, l) = (Arc::downgrade(&plus), later.clone());
        hook_once(&plus, "cancel_stored", move || {
            let plus = p.upgrade().unwrap();
            let link = tokio::runtime::Handle::current().block_on(plus.link_start());
            *l.lock().unwrap() = Some(link.unwrap());
        });
        let p = plus.clone();
        tokio::task::spawn_blocking(move || p.link_cancel())
            .await
            .unwrap()
            .unwrap();
        let later = later
            .lock()
            .unwrap()
            .take()
            .expect("a start during the cancel");
        assert_eq!(plus.pending_link().unwrap().id, later.id);
        assert_eq!(plus.return_listener().map(|(id, _)| id), Some(later.id));
        let _ = fs::remove_dir_all(&dir);
    }

    /// Taking over a late approval ends the link pending then, with its
    /// listener; a link started right after keeps its own.
    #[cfg(feature = "standin")]
    #[tokio::test(flavor = "multi_thread")]
    async fn an_adoption_leaves_the_listener_of_a_later_link() {
        let standin = crate::standin::PlusStandIn::start();
        standin.set_link_poll_ms(60_000);
        let (plus, _rx, dir) = standin_client(&standin, "adoptlistener");
        let first = plus.link_start().await.unwrap();
        let second = plus.link_start().await.unwrap();
        assert_eq!(plus.return_listener().unwrap().0, second.id);
        let later: Arc<Mutex<Option<StoredLink>>> = Arc::default();
        let (p, l) = (Arc::downgrade(&plus), later.clone());
        hook_once(&plus, "result_stored", move || {
            let plus = p.upgrade().unwrap();
            let link = tokio::runtime::Handle::current().block_on(plus.link_start());
            *l.lock().unwrap() = Some(link.unwrap());
        });
        let (p, id) = (plus.clone(), first.id.clone());
        let done = tokio::task::spawn_blocking(move || {
            let gen = p.link.borrow().gen;
            p.finish_link(gen, &id, "approved", Some([7u8; 16]), None)
        })
        .await
        .unwrap();
        assert!(matches!(done, Finished::Saved(Settled::Adopted)));
        let later = later
            .lock()
            .unwrap()
            .take()
            .expect("a start during the adoption");
        assert_eq!(plus.return_listener().map(|(id, _)| id), Some(later.id));
        let _ = fs::remove_dir_all(&dir);
    }

    /// A code refused for a link whose result was stored meanwhile, when
    /// the refusal can't be saved either, says nothing: the link is gone.
    #[cfg(all(unix, feature = "standin"))]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_refusal_for_a_link_ended_meanwhile_says_nothing() {
        use std::os::unix::fs::PermissionsExt;
        let standin = crate::standin::PlusStandIn::start();
        standin.set_link_poll_ms(60_000);
        standin.set_answer_delay_ms("/v1/link/poll", 5_000);
        let (plus, mut rx, dir) = standin_client(&standin, "endedrefusal");
        let mode = |dir: &std::path::Path, m| {
            fs::set_permissions(dir, fs::Permissions::from_mode(m)).unwrap()
        };
        mode(&dir, 0o555);
        let privileged = fs::write(dir.join("probe"), b"").is_ok();
        mode(&dir, 0o755);
        if privileged {
            let _ = fs::remove_dir_all(&dir);
            return;
        }
        let link = plus.link_start().await.unwrap();
        let (stored_tx, stored_rx) = std::sync::mpsc::channel::<()>();
        let stored_rx = Mutex::new(Some(stored_rx));
        let finisher: Arc<Mutex<Option<std::thread::JoinHandle<()>>>> = Arc::default();
        let (p, f, d, id) = (
            Arc::downgrade(&plus),
            finisher.clone(),
            dir.clone(),
            link.id.clone(),
        );
        let stored_tx = Mutex::new(stored_tx);
        *plus.test_hook.lock().unwrap() = Some(Arc::new(move |at: &str| match at {
            // The refusal checked the link; now its result is stored (by
            // another thread), and then nothing can be saved.
            "codes_checked" => {
                let Some(stored) = stored_rx.lock().unwrap().take() else {
                    return;
                };
                let (plus, id) = (p.upgrade().unwrap(), id.clone());
                *f.lock().unwrap() = Some(std::thread::spawn(move || {
                    let gen = plus.link.borrow().gen;
                    plus.finish_link(gen, &id, "denied", None, None);
                }));
                stored.recv().unwrap();
                mode(&d, 0o555);
            }
            "result_stored" => {
                let _ = stored_tx.lock().unwrap().send(());
            }
            _ => {}
        }));
        plus.reject_code(&link.id, "BCDFGHJK");
        finisher.lock().unwrap().take().unwrap().join().unwrap();
        *plus.test_hook.lock().unwrap() = None;
        mode(&dir, 0o755);
        let states: Vec<Json> = link_events(&mut rx)
            .into_iter()
            .map(|e| e["state"].clone())
            .collect();
        assert_eq!(states, vec![json!("denied")]);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A cancel whose save was made but not made durable has still taken
    /// the link away, and stops its listener (a retry would find no link).
    #[cfg(feature = "standin")]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_cancel_not_made_durable_stops_its_listener() {
        let standin = crate::standin::PlusStandIn::start();
        standin.set_link_poll_ms(60_000);
        let (plus, _rx, dir) = standin_client(&standin, "cancelsync");
        let link = plus.link_start().await.unwrap();
        assert_eq!(plus.return_listener().unwrap().0, link.id);
        plus.not_durable_next
            .store(true, std::sync::atomic::Ordering::SeqCst);
        plus.link_cancel().unwrap();
        assert!(plus.pending_link().is_none());
        assert_eq!(plus.return_listener(), None);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A pending answer to a code for a link no longer stored says nothing
    /// and leaves the codes as they are.
    #[cfg(feature = "standin")]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_rejected_code_of_a_replaced_link_is_ignored() {
        let standin = crate::standin::PlusStandIn::start();
        standin.set_link_poll_ms(60_000);
        standin.set_browser_returns(false);
        let (plus, mut rx, dir) = standin_client(&standin, "rejectold");
        let first = plus.link_start().await.unwrap();
        let second = plus.link_start().await.unwrap();
        plus.link_code("BCDFGHJK").unwrap();
        let before = plus.handoff.lock().unwrap().clone();
        assert_eq!(
            before.as_ref().map(|(id, c)| (id.clone(), c.codes.clone())),
            Some((second.id.clone(), vec!["BCDFGHJK".to_owned()]))
        );
        plus.reject_code(&first.id, "BCDFGHJK");
        assert!(link_events(&mut rx).is_empty());
        assert_eq!(*plus.handoff.lock().unwrap(), before);
        assert_eq!(
            plus.pending_link().unwrap().handoff.codes,
            vec!["BCDFGHJK".to_owned()]
        );
        // Control: for the stored link it is rejected and said.
        plus.reject_code(&second.id, "BCDFGHJK");
        let events = link_events(&mut rx);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["state"], "code_rejected");
        assert_eq!(
            plus.pending_link().unwrap().handoff.rejected,
            vec!["BCDFGHJK"]
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// A link started while the last poll task was still ending (its
    /// approval refresh, say) is polled once that task hands off.
    #[cfg(feature = "standin")]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_link_started_while_a_poll_ends_is_still_polled() {
        let standin = crate::standin::PlusStandIn::start();
        let (plus, mut rx, dir) = standin_client(&standin, "pollhandoff");
        // An earlier poll task is still running.
        *plus.polling.lock().unwrap() = (true, false);
        let started = plus.link_start().await.unwrap();
        assert_eq!(*plus.polling.lock().unwrap(), (true, true));
        // A late answer for another link cannot consume this one.
        assert_eq!(
            plus.finish_link(0, "obsolete", "denied", None, None),
            Finished::Superseded
        );
        assert_eq!(plus.pending_link().unwrap().id, started.id);
        assert!(standin.approve(&approval(&started)).is_some());
        // That task ends now.
        plus.poll_done();
        assert_eq!(wait_link_event(&mut rx).await["state"], "approved");
        assert!(plus.is_linked());
        let _ = fs::remove_dir_all(&dir);
    }

    /// Account trust and an older Plus together: the kind (1.1) is refused
    /// with `version`, keys 4 and 5 with `invalid`, so four starts end in a
    /// typed link.
    #[cfg(feature = "standin")]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_kind_and_a_return_target_both_refused_end_in_a_typed_link() {
        let standin = crate::standin::PlusStandIn::start();
        standin.serve_minor(0);
        standin.set_return_links(crate::standin::ReturnLinks::Refused);
        let (plus, mut rx, dir) = standin_client(&standin, "bothold");
        plus.set_link_kind(1);
        let link = plus.link_start().await.unwrap();
        assert_eq!(standin.request_count("/v1/link/start"), 4);
        assert_eq!(link.browser_url, None);
        assert!(plus.return_listener().is_none());
        assert_eq!(standin.return_target(&link.user_code), None);
        assert!(standin.approve(&link.user_code).is_some());
        assert_eq!(wait_link_event(&mut rx).await["state"], "approved");
        let _ = fs::remove_dir_all(&dir);
    }

    /// The device mark (key 7) goes with a link only when both a kind and
    /// a device source are set, only with the kind (API 1.1), and is the
    /// mark of this client's Plus origin, kind, source and scope.
    #[cfg(feature = "standin")]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_link_sends_the_device_mark_only_with_a_kind_and_a_source() {
        let standin = crate::standin::PlusStandIn::start();
        // A source but no kind (account access off): no mark.
        let (source_only, _rx1, dir1) = standin_client(&standin, "marksource");
        source_only.set_device_source(b"machine".to_vec(), b"scope".to_vec());
        source_only.link_start().await.unwrap();
        // A kind but no source: no mark.
        let (kind_only, _rx2, dir2) = standin_client(&standin, "markkind");
        kind_only.set_link_kind(1);
        kind_only.link_start().await.unwrap();
        assert_eq!(standin.link_start_marks(), vec![None, None]);
        // Both: the mark.
        let (both, _rx3, dir3) = standin_client(&standin, "markboth");
        both.set_link_kind(1);
        both.set_device_source(b"machine".to_vec(), b"scope".to_vec());
        both.link_start().await.unwrap();
        let origin = crate::http::Origin::parse(&standin.url())
            .unwrap()
            .mark_origin();
        assert_eq!(origin, standin.url());
        let want = proto::device_mark(&origin, 1, b"machine", b"scope").unwrap();
        assert_eq!(standin.link_start_marks(), vec![None, None, Some(want)]);
        // A Plus without 1.1 refuses the kind: the start without it carries
        // no mark either, since Plus takes a mark only with a kind.
        standin.serve_minor(0);
        both.link_start().await.unwrap();
        assert_eq!(standin.request_count("/v1/link/start"), 5);
        assert_eq!(
            standin.link_start_marks(),
            vec![None, None, Some(want), None]
        );
        for dir in [dir1, dir2, dir3] {
            let _ = fs::remove_dir_all(&dir);
        }
    }

    /// The phone's return target: the app link, the same verifier, no
    /// listener; the app hands the code in from its link.
    #[cfg(feature = "standin")]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_phone_link_returns_to_the_app_link() {
        let standin = crate::standin::PlusStandIn::start();
        // The browser can't follow an app link here: the code is read.
        standin.set_browser_returns(false);
        let (plus, mut rx, dir) = standin_client(&standin, "applink");
        let link = plus.link_start_to(ReturnTarget::AppLink).await.unwrap();
        assert_eq!(
            standin.return_target(&link.user_code).as_deref(),
            Some(proto::APP_RETURN_TARGET)
        );
        assert!(plus.return_listener().is_none());
        let url = link.browser_url.clone().expect("a browser URL");
        let v = crate::standin::base64url_decode(url.split_once("#v=").unwrap().1).unwrap();
        let hash: [u8; 32] = Sha256::digest(&v).into();
        assert_eq!(standin.verifier_hash(&link.user_code), Some(hash));
        assert!(standin.approve(&url).is_some());
        let code = standin.handoff_code(&link.user_code).unwrap();
        plus.link_code(&code).unwrap();
        assert_eq!(wait_link_event(&mut rx).await["state"], "approved");
        assert!(plus.is_linked());
        let _ = fs::remove_dir_all(&dir);
    }

    /// Codes the app link brings back are capped like the listener's: five
    /// wrong ones can't deny the link (Plus denies at five), and the
    /// pasted right code still finishes it.
    #[cfg(feature = "standin")]
    #[tokio::test(flavor = "multi_thread")]
    async fn returned_app_link_codes_are_capped_and_cannot_deny_the_link() {
        let standin = crate::standin::PlusStandIn::start();
        standin.set_browser_returns(false);
        let (plus, mut rx, dir) = standin_client(&standin, "returned");
        let link = plus.link_start_to(ReturnTarget::AppLink).await.unwrap();
        assert_eq!(plus.link_returned("nope"), Err(Failure::BadCode));
        assert_eq!(plus.link_returned("bcdfghjk"), Err(Failure::BadCode));
        assert!(standin.approve(&link.browser_url.unwrap()).is_some());
        let right = standin.handoff_code(&link.user_code).unwrap();
        let wrong: Vec<String> = ["BCDFGHJK", "CDFGHJKL", "DFGHJKLM", "FGHJKLMN", "GHJKLMNP"]
            .into_iter()
            .filter(|c| *c != right)
            .map(str::to_owned)
            .collect();
        // Two are queued; the same one again changes nothing; the rest are
        // dropped, and the app is told.
        assert_eq!(plus.link_returned(&wrong[0]), Ok(Returned::Queued));
        assert_eq!(plus.link_returned(&wrong[0]), Ok(Returned::AlreadyQueued));
        for code in &wrong[1..] {
            let expected = match code == &wrong[1] {
                true => Returned::Queued,
                false => Returned::Dropped,
            };
            assert_eq!(plus.link_returned(code), Ok(expected), "{code}");
        }
        let pending = plus.pending_link().unwrap();
        let codes = plus.codes_of(&pending);
        assert_eq!(codes.returned, RETURNED_CODES_MAX);
        assert_eq!(codes.codes.len() + codes.rejected.len(), 2);
        // Both wrong codes go out and are refused; the link stays open.
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        while plus.codes_of(&plus.pending_link().unwrap()).rejected.len() < 2 {
            assert!(std::time::Instant::now() < deadline, "wrong codes sent");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // A code Plus refused is not taken again.
        assert_eq!(plus.link_returned(&wrong[0]), Ok(Returned::Refused));
        // Over the cap, even the right code is taken only by paste.
        assert_eq!(plus.link_returned(&right), Ok(Returned::Dropped));
        assert!(plus.pending_link().is_some());
        plus.link_code(&right).unwrap();
        let mut rejected = 0;
        loop {
            match wait_link_event(&mut rx).await["state"].as_str() {
                Some("code_rejected") => rejected += 1,
                state => {
                    assert_eq!(state, Some("approved"));
                    break;
                }
            }
        }
        assert_eq!(rejected, 2);
        assert!(plus.is_linked());
        assert_eq!(plus.link_returned(&right), Err(Failure::NoLink));
        let _ = fs::remove_dir_all(&dir);
    }

    /// A closed client polls no more, closes its listener and starts
    /// nothing; the link it left is finished by the next client on the
    /// folder, with the same Plus key (an app switching Plus URLs A → B → A
    /// has one poll, not two).
    #[cfg(feature = "standin")]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_closed_client_stops_polling_and_the_next_one_takes_over() {
        let standin = crate::standin::PlusStandIn::start();
        standin.set_link_poll_ms(20);
        standin.set_return_links(crate::standin::ReturnLinks::NoBrowserUrl);
        let dir = std::env::temp_dir().join(format!(
            "mousse-plus-client-close-{}-{}",
            std::process::id(),
            hex(&random_bytes::<4>())
        ));
        fs::create_dir_all(&dir).unwrap();
        let key = SoftwareKey::generate(&mut mousse_net_io::rng::os_rng());
        let open = |tx| {
            Plus::open(
                Some(&standin.url()),
                &dir,
                Arc::new(mousse_net_io::SystemClock::new()),
                Box::new(FlakyKeys {
                    key: Mutex::new(Some(key.clone())),
                    failures: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                }),
                Settings {
                    retry_first_ms: 10,
                    retry_max_ms: 50,
                    ..Settings::default()
                },
                crate::no_log(),
                tx,
                crate::system_resolver(),
            )
            .unwrap()
            .unwrap()
        };
        let (tx, _rx) = mpsc::unbounded_channel();
        let first = open(tx);
        let link = first.link_start().await.unwrap();
        let polled = || standin.request_count("/v1/link/poll");
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while polled() < 2 {
            assert!(std::time::Instant::now() < deadline, "first polls");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        first.close();
        // An answer already on the way may still land; then nothing.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let after = polled();
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(polled(), after, "a closed client still polls");
        let e = first.link_start().await.unwrap_err();
        assert_eq!(e.local_code(), Some("closed"));
        // The link stays stored; a new client on the folder, with the same
        // Plus key, polls it and finishes it.
        assert_eq!(first.pending_link().unwrap().id, link.id);
        let (tx, mut rx) = mpsc::unbounded_channel();
        let second = open(tx);
        second.start();
        assert!(standin.approve(&link.user_code).is_some());
        assert_eq!(wait_link_event(&mut rx).await["state"], "approved");
        assert!(second.is_linked());
        assert!(standin.poll_states().contains(&1), "an approved answer");
        // The closed client never wrote over it.
        assert!(first.is_linked());
        second.close();
        let _ = fs::remove_dir_all(&dir);
    }

    /// After close, a handoff code is refused as `closed`, never reported
    /// queued (no poll of this client would send it, and the next client
    /// couldn't read it); also when the close comes while it is taken.
    #[cfg(feature = "standin")]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_closed_client_takes_no_handoff_code() {
        let standin = crate::standin::PlusStandIn::start();
        standin.set_link_poll_ms(60_000);
        let (plus, _rx, dir) = standin_client(&standin, "closedcode");
        plus.link_start_to(ReturnTarget::AppLink).await.unwrap();
        // Closed while the code is being taken.
        let p = Arc::downgrade(&plus);
        hook_once(&plus, "codes_checked", move || p.upgrade().unwrap().close());
        let e = plus.link_returned("BCDFGHJK").unwrap_err();
        assert_eq!(e.local_code(), Some("closed"));
        *plus.test_hook.lock().unwrap() = None;
        // Closed before.
        let e = plus.link_returned("CDFGHJKL").unwrap_err();
        assert_eq!(e.local_code(), Some("closed"));
        let e = plus.link_code("DFGH-JKLM").unwrap_err();
        assert_eq!(e.local_code(), Some("closed"));
        let codes = Plus::pending_return_link(&dir, &standin.url())
            .unwrap()
            .handoff;
        assert!(codes.codes.is_empty(), "{:?}", codes.codes);
        let _ = fs::remove_dir_all(&dir);
    }

    /// An unlink asked of a closed client sends nothing; one whose answer
    /// comes after the close says that Plus unlinked but nothing was saved.
    #[cfg(feature = "standin")]
    #[tokio::test(flavor = "multi_thread")]
    async fn an_unlink_and_close_say_what_happened() {
        let standin = crate::standin::PlusStandIn::start();
        standin.set_link_poll_ms(10);
        standin.set_return_links(crate::standin::ReturnLinks::NoBrowserUrl);
        let linked = |tag: &'static str| {
            let standin = &standin;
            async move {
                let (plus, mut rx, dir) = standin_client(standin, tag);
                let link = plus.link_start().await.unwrap();
                standin.approve(&link.user_code).unwrap();
                assert_eq!(wait_link_event(&mut rx).await["state"], "approved");
                (plus, dir)
            }
        };
        // Closed first: nothing is sent.
        let (plus, dir) = linked("closedunlink").await;
        plus.close();
        let e = plus.unlink().await.unwrap_err();
        assert_eq!(e.local_code(), Some("closed"));
        assert_eq!(standin.request_count("/v1/endpoint/unlink"), 0);
        assert!(plus.is_linked());
        let _ = fs::remove_dir_all(&dir);
        // Close while Plus answers: local sign-out was already saved.
        let (plus, dir) = linked("lateunlink").await;
        standin.set_answer_delay_ms("/v1/endpoint/unlink", 500);
        let p = plus.clone();
        let unlink = tokio::spawn(async move { p.unlink().await });
        while standin.request_count("/v1/endpoint/unlink") == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        plus.close();
        unlink.await.unwrap().unwrap();
        assert!(!plus.is_linked());
        assert!(plus.load().endpoint_id.is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    /// The next event named `name`.
    #[cfg(feature = "standin")]
    async fn next_event(rx: &mut mpsc::UnboundedReceiver<Json>, name: &str) -> Json {
        loop {
            let ev = tokio::time::timeout(Duration::from_secs(20), rx.recv())
                .await
                .expect("event in time")
                .expect("event");
            if ev["ev"] == name {
                return ev;
            }
        }
    }

    /// The Mousse ID profile: read (Plus's `null` reads as none), kept in
    /// the status, a `plus.profile` event only when it changed; a
    /// username and a default picture set, the rule checked before
    /// sending, Plus's refusals passed on as they are; the defaults
    /// listed.
    #[cfg(feature = "standin")]
    #[tokio::test(flavor = "multi_thread")]
    async fn the_profile_is_read_kept_and_set() {
        let standin = crate::standin::PlusStandIn::start();
        standin.set_link_poll_ms(10);
        standin.set_return_links(crate::standin::ReturnLinks::NoBrowserUrl);
        let (plus, mut rx, dir) = standin_client(&standin, "profile");
        let link = plus.link_start().await.unwrap();
        standin.approve(&link.user_code).unwrap();
        assert_eq!(wait_link_event(&mut rx).await["state"], "approved");
        // Read after the link, with no username or picture yet (nulls).
        let ev = next_event(&mut rx, "plus.profile").await;
        assert_eq!(ev["username"], Json::Null);
        assert_eq!(ev["avatarUrl"], Json::Null);
        assert_eq!(ev["revision"], 1);
        assert_eq!(plus.status()["profile"]["revision"], 1);
        // Nothing changed: no event.
        let p = plus.profile().await.unwrap();
        assert_eq!(p.username, None);

        // Checked here, never sent.
        let before = standin.request_count(proto::PROFILE_PATH);
        for bad in ["ab", "Ada", "1ada", "ada lovelace"] {
            let e = plus.set_profile(Some(bad), None).await.unwrap_err();
            assert_eq!(e.local_code(), Some("username_invalid"), "{bad}");
        }
        let e = plus.set_profile(None, None).await.unwrap_err();
        assert_eq!(e.local_code(), Some("profile_empty"));
        assert_eq!(standin.request_count(proto::PROFILE_PATH), before);

        // Plus's refusals, as they are.
        standin.take_username("grace");
        let e = plus.set_profile(Some("grace"), None).await.unwrap_err();
        assert_eq!(e.word(), "taken");
        let e = plus.set_profile(Some("admin"), None).await.unwrap_err();
        assert_eq!(e.word(), "reserved");
        let e = plus.set_profile(None, Some("unicorn")).await.unwrap_err();
        assert_eq!(e.word(), "invalid");
        standin.fail_next(proto::PROFILE_PATH, "rate_limited", 429, Some(30));
        let e = plus.set_profile(Some("ada"), None).await.unwrap_err();
        assert_eq!(e.word(), "rate_limited");

        // Set: Plus answers `{}`, so the profile is read again.
        let p = plus.set_profile(Some("ada"), Some("fox")).await.unwrap();
        assert_eq!(p.username.as_deref(), Some("ada"));
        assert!(p.avatar_url.as_deref().unwrap().ends_with("/fox.png"));
        let ev = next_event(&mut rx, "plus.profile").await;
        assert_eq!(ev["username"], "ada");
        assert_eq!(ev["revision"], p.revision);
        assert_eq!(plus.status()["profile"]["username"], "ada");

        // Changed on the website: the next read says so.
        standin.rename_on_site("ada.l");
        let p = plus.profile().await.unwrap();
        assert_eq!(p.username.as_deref(), Some("ada.l"));
        assert_eq!(
            next_event(&mut rx, "plus.profile").await["username"],
            "ada.l"
        );

        // Checking names: free, taken (with a suggestion), reserved, and
        // outside the rule (not sent).
        use proto::UsernameCheck::{Available, Unavailable};
        assert_eq!(plus.check_username("bob").await.unwrap(), Available);
        assert_eq!(
            plus.check_username("ada.l").await.unwrap(),
            Available,
            "its own"
        );
        assert_eq!(
            plus.check_username("grace").await.unwrap(),
            Unavailable {
                reason: "taken".into(),
                suggestion: Some("grace1".into())
            }
        );
        assert_eq!(
            plus.check_username("admin").await.unwrap(),
            Unavailable {
                reason: "reserved".into(),
                suggestion: None
            }
        );
        let checks = standin.request_count(proto::USERNAME_CHECK_PATH);
        assert_eq!(
            plus.check_username("Bob").await.unwrap(),
            Unavailable {
                reason: "invalid".into(),
                suggestion: None
            }
        );
        assert_eq!(standin.request_count(proto::USERNAME_CHECK_PATH), checks);

        let defaults = plus.avatar_defaults().await.unwrap();
        let ids: Vec<&str> = defaults.iter().map(|d| d.id.as_str()).collect();
        assert_eq!(ids, crate::standin::STANDIN_AVATARS);

        // Unlinked: the profile goes with the link.
        plus.unlink().await.unwrap();
        assert_eq!(plus.status()["profile"], Json::Null);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A new link over an old one: the old link's profile goes with it, so
    /// a failed read after the approval shows none rather than the old
    /// account's, and the next read raises `plus.profile` even at the same
    /// revision. A late read never rolls back a newer revision.
    #[cfg(feature = "standin")]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_new_link_drops_the_old_profile_and_a_late_read_never_rolls_back() {
        let standin = crate::standin::PlusStandIn::start();
        standin.set_link_poll_ms(10);
        standin.set_return_links(crate::standin::ReturnLinks::NoBrowserUrl);
        let (plus, mut rx, dir) = standin_client(&standin, "relinkprofile");
        let link = plus.link_start().await.unwrap();
        standin.approve(&link.user_code).unwrap();
        assert_eq!(wait_link_event(&mut rx).await["state"], "approved");
        next_event(&mut rx, "plus.profile").await;
        let set = plus.set_profile(Some("ada"), None).await.unwrap();
        next_event(&mut rx, "plus.profile").await;
        let old = plus.endpoint_id().unwrap();

        // Unlinked on the website, then linked again: a new endpoint, and
        // the read after the approval fails.
        standin.unlink_endpoint(old);
        standin.fail_next(proto::PROFILE_PATH, "internal", 500, None);
        let link = plus.link_start().await.unwrap();
        standin.approve(&link.user_code).unwrap();
        assert_eq!(wait_link_event(&mut rx).await["state"], "approved");
        next_event(&mut rx, "plus.status").await;
        assert_ne!(plus.endpoint_id().unwrap(), old);
        assert_eq!(plus.status()["profile"], Json::Null);
        // The next read: an event, though the revision is the same.
        let again = plus.profile().await.unwrap();
        assert_eq!(again.revision, set.revision);
        assert_eq!(next_event(&mut rx, "plus.profile").await["username"], "ada");

        // A late read of an older revision changes nothing.
        let (binding, _) = plus.linked().unwrap();
        let newer = proto::Profile {
            username: Some("ada.new".into()),
            avatar_url: None,
            revision: set.revision + 5,
        };
        plus.keep_profile(binding, &newer).unwrap();
        assert_eq!(
            next_event(&mut rx, "plus.profile").await["username"],
            "ada.new"
        );
        let late = proto::Profile {
            username: Some("ada.old".into()),
            avatar_url: None,
            revision: set.revision + 1,
        };
        plus.keep_profile(binding, &late).unwrap();
        assert_eq!(plus.status()["profile"]["username"], "ada.new");
        // The same revision again: kept, no event.
        plus.keep_profile(binding, &newer).unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        while let Ok(ev) = rx.try_recv() {
            assert_ne!(ev["ev"], "plus.profile", "{ev}");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    /// A refresh a person asks for reads the profile too: a picture whose
    /// image Plus replaced (a new URL at the same revision) raises
    /// `plus.profile`, and nothing changed raises nothing. A failed profile
    /// read never fails the account answer, and a slow one never holds it.
    #[cfg(feature = "standin")]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_refresh_reads_the_profile_and_shows_a_new_url_at_the_same_revision() {
        let standin = crate::standin::PlusStandIn::start();
        let (plus, mut rx, dir) = linked_client(&standin, "refreshprofile").await;
        let (_, _, revision) = standin.profile();
        assert_eq!(plus.status()["profile"]["revision"], revision);

        let redrawn = format!("{}/avatars/default/lilac-2.png", standin.url());
        standin.replace_picture_on_site(&redrawn);
        plus.refresh_with_profile().await.unwrap();
        let ev = next_event(&mut rx, "plus.profile").await;
        assert_eq!(ev["avatarUrl"], redrawn.as_str());
        assert_eq!(ev["revision"], revision);
        assert_eq!(plus.status()["profile"]["avatarUrl"], redrawn.as_str());

        // Nothing changed: read again, no event.
        let reads = standin.request_count(proto::PROFILE_PATH);
        plus.refresh_with_profile().await.unwrap();
        while standin.request_count(proto::PROFILE_PATH) == reads {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        while let Ok(ev) = rx.try_recv() {
            assert_ne!(ev["ev"], "plus.profile", "{ev}");
        }

        // A failed profile read: the account answer all the same.
        standin.fail_next(proto::PROFILE_PATH, "internal", 500, None);
        let status = plus.refresh_with_profile().await.unwrap();
        assert!(status["account"].is_object(), "{status}");
        assert_eq!(status["profile"]["avatarUrl"], redrawn.as_str());

        // A slow one: answered without it, its news comes after.
        let later = format!("{}/avatars/default/lilac-3.png", standin.url());
        standin.replace_picture_on_site(&later);
        standin.set_answer_delay_ms(proto::PROFILE_PATH, 2_000);
        let status = plus.refresh_with_profile().await.unwrap();
        assert_eq!(status["profile"]["avatarUrl"], redrawn.as_str());
        let ev = next_event(&mut rx, "plus.profile").await;
        assert_eq!(ev["avatarUrl"], later.as_str());
        assert_eq!(ev["revision"], revision);
        let _ = fs::remove_dir_all(&dir);
    }

    /// An avatar: PNG, JPEG or WebP of at most 5 MB, checked before it is
    /// sent; sent raw with its type, and the profile read again.
    #[cfg(feature = "standin")]
    #[tokio::test(flavor = "multi_thread")]
    async fn an_avatar_is_checked_then_uploaded() {
        let standin = crate::standin::PlusStandIn::start();
        standin.set_link_poll_ms(10);
        standin.set_return_links(crate::standin::ReturnLinks::NoBrowserUrl);
        let (plus, mut rx, dir) = standin_client(&standin, "avatar");
        let link = plus.link_start().await.unwrap();
        standin.approve(&link.user_code).unwrap();
        assert_eq!(wait_link_event(&mut rx).await["state"], "approved");
        next_event(&mut rx, "plus.profile").await;

        let e = plus.upload_avatar(b"GIF89a....").await.unwrap_err();
        assert_eq!(e.local_code(), Some("avatar_type"));
        let mut big = b"\x89PNG\r\n\x1a\n".to_vec();
        big.resize(proto::AVATAR_MAX + 1, 0);
        let e = plus.upload_avatar(&big).await.unwrap_err();
        assert_eq!(e.local_code(), Some("avatar_too_large"));
        assert_eq!(standin.request_count(proto::AVATAR_PATH), 0);

        // The largest allowed, a WebP.
        let mut webp = b"RIFF\0\0\0\0WEBPVP8 ".to_vec();
        webp.resize(proto::AVATAR_MAX, 7);
        let url = plus.upload_avatar(&webp).await.unwrap();
        let (kind, bytes) = standin.last_avatar().unwrap();
        assert_eq!(kind, "image/webp");
        assert_eq!(bytes, webp);
        let ev = next_event(&mut rx, "plus.profile").await;
        assert_eq!(ev["avatarUrl"], url.as_str());
        assert_eq!(plus.status()["profile"]["avatarUrl"], url.as_str());
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "standin")]
    async fn linked_client(
        standin: &crate::standin::PlusStandIn,
        tag: &str,
    ) -> (Arc<Plus>, mpsc::UnboundedReceiver<Json>, PathBuf) {
        standin.set_link_poll_ms(10);
        let (plus, mut rx, dir) = standin_client(standin, tag);
        finish_sign_in(standin, &plus, &mut rx).await;
        (plus, rx, dir)
    }

    #[cfg(feature = "standin")]
    async fn finish_sign_in(
        standin: &crate::standin::PlusStandIn,
        plus: &Arc<Plus>,
        rx: &mut mpsc::UnboundedReceiver<Json>,
    ) {
        let link = plus.link_start().await.unwrap();
        standin.approve(&approval(&link)).unwrap();
        assert_eq!(wait_link_event(rx).await["state"], "approved");
        next_event(rx, "plus.status").await;
    }

    #[cfg(feature = "standin")]
    async fn concurrent_refreshes(plus: &Arc<Plus>) -> Vec<Result<Json, Failure>> {
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..16 {
            let plus = plus.clone();
            tasks.spawn(async move { plus.refresh().await });
        }
        let mut results = Vec::new();
        while let Some(result) = tasks.join_next().await {
            results.push(result.unwrap());
        }
        results
    }

    #[cfg(feature = "standin")]
    #[tokio::test(flavor = "multi_thread")]
    async fn an_unlink_after_the_website_unlinked_signs_out_here() {
        let standin = crate::standin::PlusStandIn::start();
        let (plus, mut rx, dir) = linked_client(&standin, "already-unlinked").await;
        standin.unlink_endpoint(plus.endpoint_id().unwrap());
        plus.unlink().await.unwrap();
        assert!(!plus.is_linked());
        assert_eq!(wait_link_event(&mut rx).await["state"], "unlinked");
        assert!(plus.load().endpoint_id.is_none());
        plus.close();
        let _ = fs::remove_dir_all(&dir);

        let (plus, mut rx, dir) = linked_client(&standin, "unlink-not-found").await;
        standin.fail_next("/v1/endpoint/unlink", "not_found", 404, None);
        plus.unlink().await.unwrap();
        assert!(!plus.is_linked());
        assert_eq!(wait_link_event(&mut rx).await["state"], "unlinked");
        plus.close();
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "standin")]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_dashboard_unlink_revokes_one_binding_without_a_token_storm() {
        let standin = crate::standin::PlusStandIn::start();
        let (plus, mut rx, dir) = linked_client(&standin, "revoked").await;
        standin.unlink_endpoint(plus.endpoint_id().unwrap());
        let before = standin.request_count("/v1/token");
        let results = concurrent_refreshes(&plus).await;
        assert!(results
            .iter()
            .all(|r| r.as_ref().unwrap_err().is_signed_out()));
        assert_eq!(standin.request_count("/v1/token") - before, 1);
        assert!(matches!(plus.link.borrow().state, LinkState::Revoked));
        assert!(plus.load().revoked);
        assert!(!plus.is_linked());
        assert_eq!(plus.status()["account"], Json::Null);
        assert_eq!(wait_link_event(&mut rx).await["already_unlinked"], true);
        assert!(
            tokio::time::timeout(Duration::from_millis(30), plus.wait_linked())
                .await
                .is_err()
        );
        let accounts = standin.request_count("/v1/account");
        concurrent_refreshes(&plus).await;
        assert_eq!(standin.request_count("/v1/account"), accounts);
        assert_eq!(standin.request_count("/v1/token") - before, 1);
        plus.unlink().await.unwrap();
        assert!(matches!(plus.link.borrow().state, LinkState::SignedOut));
        assert!(plus.load().endpoint_id.is_none());
        plus.close();
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "standin")]
    #[tokio::test(flavor = "multi_thread")]
    async fn token_replay_retries_and_clock_skew_keeps_the_link() {
        let standin = crate::standin::PlusStandIn::start();
        let (plus, _, dir) = linked_client(&standin, "clock").await;
        let (binding, linked) = plus.linked().unwrap();
        let before = standin.request_count("/v1/token");
        linked.refresh.lock().await.token = None;
        standin.fail_next("/v1/token", "replay", 409, None);
        plus.refresh().await.unwrap();
        assert_eq!(standin.request_count("/v1/token") - before, 2);

        linked.refresh.lock().await.token = None;
        standin.fail_next("/v1/token", "clock_skew", 400, None);
        let results = concurrent_refreshes(&plus).await;
        assert!(results.iter().all(|r| matches!(
            r,
            Err(Failure::ClockSkew {
                server_time: Some(_)
            })
        )));
        assert_eq!(standin.request_count("/v1/token") - before, 3);
        assert!(plus.holds(binding));
        tokio::time::sleep(Duration::from_secs(1)).await;
        plus.refresh().await.unwrap();
        assert!(plus.holds(binding));
        plus.close();
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "standin")]
    #[tokio::test(flavor = "multi_thread")]
    async fn unauthorized_and_wrong_audience_are_shared_without_retrying() {
        for (status, code) in [(401, "unauthorized"), (400, "wrong_audience")] {
            let standin = crate::standin::PlusStandIn::start();
            let (plus, _, dir) = linked_client(&standin, code).await;
            let (binding, linked) = plus.linked().unwrap();
            linked.refresh.lock().await.token = None;
            let before = standin.request_count("/v1/token");
            standin.fail_next("/v1/token", code, status, None);
            let results = concurrent_refreshes(&plus).await;
            assert!(results
                .iter()
                .all(|r| r.as_ref().unwrap_err().word() == code));
            assert_eq!(standin.request_count("/v1/token") - before, 1);
            assert!(plus.holds(binding));
            plus.close();
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[cfg(feature = "standin")]
    #[tokio::test(flavor = "multi_thread")]
    async fn retry_after_is_shared_and_prefers_the_http_header() {
        for header in [Some(1), None] {
            let standin = crate::standin::PlusStandIn::start();
            let (plus, _, dir) = linked_client(&standin, "cooldown").await;
            let (_, linked) = plus.linked().unwrap();
            linked.refresh.lock().await.token = None;
            let before = standin.request_count("/v1/token");
            standin.rate_limit_next("/v1/token", header, if header.is_some() { 60 } else { 1 });
            let results = concurrent_refreshes(&plus).await;
            assert!(results
                .iter()
                .all(|r| r.as_ref().unwrap_err().retry_after() == Some(Duration::from_secs(1))));
            assert_eq!(standin.request_count("/v1/token") - before, 1);
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert!(concurrent_refreshes(&plus).await.iter().all(Result::is_ok));
            assert_eq!(standin.request_count("/v1/token") - before, 2);
            plus.close();
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[cfg(feature = "standin")]
    #[tokio::test(flavor = "multi_thread")]
    async fn an_old_refresh_cannot_publish_under_a_new_generation() {
        let standin = crate::standin::PlusStandIn::start();
        let (plus, mut rx, dir) = linked_client(&standin, "refresh-publication").await;
        let (binding, _) = plus.linked().unwrap();
        standin.set_answer_delay_ms("/v1/usage", 500);
        let before = standin.request_count("/v1/usage");
        let p = plus.clone();
        let old = tokio::spawn(async move { p.refresh().await });
        tokio::time::timeout(Duration::from_secs(5), async {
            while standin.request_count("/v1/usage") == before {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        let link = plus.link_start().await.unwrap();
        assert_eq!(standin.approve(&approval(&link)), Some(binding.endpoint));
        assert_eq!(wait_link_event(&mut rx).await["state"], "approved");
        assert_ne!(plus.link_generation(), Some(binding.gen));
        assert!(matches!(old.await.unwrap(), Err(Failure::NotLinked)));
        plus.close();
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "standin")]
    #[tokio::test(flavor = "multi_thread")]
    async fn local_unlink_can_relink_before_cleanup_of_the_old_endpoint() {
        for rate_limited in [true, false] {
            let standin = crate::standin::PlusStandIn::start();
            let (plus, mut rx, dir) = linked_client(&standin, "unlink-relink").await;
            let (binding, linked) = plus.linked().unwrap();
            let key = plus.key().unwrap().public_key();
            let posts = standin.request_count("/v1/endpoint/unlink");
            if rate_limited {
                standin.fail_next("/v1/endpoint/unlink", "rate_limited", 429, Some(1));
            } else {
                // The offline exchange never makes it to the unlink POST.
                linked.refresh.lock().await.token = None;
                standin.lose_next_answer("/v1/token");
            }
            plus.unlink().await.unwrap();
            assert!(matches!(plus.link.borrow().state, LinkState::SignedOut));
            assert!(plus.load().endpoint_id.is_none());
            assert_ne!(plus.key().unwrap().public_key(), key);
            assert_eq!(wait_link_event(&mut rx).await["state"], "unlinked");
            assert_eq!(
                standin.request_count("/v1/endpoint/unlink") - posts,
                usize::from(rate_limited)
            );

            finish_sign_in(&standin, &plus, &mut rx).await;
            let replacement = plus.endpoint_id().unwrap();
            assert_ne!(replacement, binding.endpoint);
            tokio::time::timeout(Duration::from_secs(5), async {
                while standin.linked_endpoints().contains(&binding.endpoint) {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap();
            assert_eq!(standin.linked_endpoints(), vec![replacement]);
            assert_eq!(
                standin.request_count("/v1/endpoint/unlink") - posts,
                1 + usize::from(rate_limited)
            );
            plus.refresh().await.unwrap();
            plus.close();
            let _ = fs::remove_dir_all(&dir);
        }
    }

    /// An unlink whose save failed for another reason keeps that reason,
    /// even when the client closes right after: only the closed refusal
    /// itself is `unlinked_not_saved`.
    #[cfg(all(unix, feature = "standin"))]
    #[tokio::test(flavor = "multi_thread")]
    async fn an_unlink_save_failure_keeps_its_reason() {
        use std::os::unix::fs::PermissionsExt;
        let standin = crate::standin::PlusStandIn::start();
        standin.set_link_poll_ms(10);
        standin.set_return_links(crate::standin::ReturnLinks::NoBrowserUrl);
        let (plus, mut rx, dir) = standin_client(&standin, "unlinkreason");
        let mode = |m| fs::set_permissions(&dir, fs::Permissions::from_mode(m)).unwrap();
        mode(0o555);
        let privileged = fs::write(dir.join("probe"), b"").is_ok();
        mode(0o755);
        if privileged {
            let _ = fs::remove_dir_all(&dir);
            return;
        }
        let link = plus.link_start().await.unwrap();
        standin.approve(&link.user_code).unwrap();
        assert_eq!(wait_link_event(&mut rx).await["state"], "approved");
        // The save fails (read-only folder), and the client closes before
        // the unlink looks at why.
        mode(0o555);
        let p = Arc::downgrade(&plus);
        hook_once(&plus, "unlink_saved", move || p.upgrade().unwrap().close());
        let e = plus.unlink().await.unwrap_err();
        mode(0o755);
        assert_eq!(e.local_code(), Some("state_file"), "{e}");
        let _ = fs::remove_dir_all(&dir);
    }

    /// A closed client writes nothing more to its folder, so it can't
    /// overwrite what a client opened after it stored.
    #[cfg(feature = "standin")]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_closed_client_writes_nothing() {
        let standin = crate::standin::PlusStandIn::start();
        standin.set_link_poll_ms(60_000);
        let (plus, _rx, dir) = standin_client(&standin, "closedwrite");
        let link = plus.link_start().await.unwrap();
        plus.close();
        let before = fs::read(dir.join(PLUS_FILE)).unwrap();
        let e = plus.link_cancel().unwrap_err();
        assert_eq!(e.local_code(), Some("closed"));
        assert_eq!(fs::read(dir.join(PLUS_FILE)).unwrap(), before);
        assert_eq!(plus.pending_link().unwrap().id, link.id);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A start under way when the client closes fails with `closed`
    /// rather than reporting a link no poll follows.
    #[cfg(feature = "standin")]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_start_under_way_at_close_fails_closed() {
        let standin = crate::standin::PlusStandIn::start();
        standin.set_link_poll_ms(60_000);
        standin.set_answer_delay_ms("/v1/link/start", 500);
        let (plus, _rx, dir) = standin_client(&standin, "closedstart");
        let p = plus.clone();
        let start = tokio::spawn(async move { p.link_start().await });
        while standin.request_count("/v1/link/start") == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        plus.close();
        let e = start.await.unwrap().unwrap_err();
        assert_eq!(e.local_code(), Some("closed"));
        assert_eq!(plus.return_listener(), None);
        let _ = fs::remove_dir_all(&dir);
    }

    /// The return link pending in a folder can be read without a client,
    /// for the Plus it belongs to only.
    #[cfg(feature = "standin")]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_pending_return_link_is_found_by_folder_and_plus() {
        let standin = crate::standin::PlusStandIn::start();
        standin.set_link_poll_ms(60_000);
        let (plus, _rx, dir) = standin_client(&standin, "findlink");
        assert_eq!(Plus::pending_return_link(&dir, &standin.url()), None);
        let link = plus.link_start_to(ReturnTarget::AppLink).await.unwrap();
        let found = Plus::pending_return_link(&dir, &standin.url()).unwrap();
        assert_eq!(found.id, link.id);
        assert_eq!(
            Plus::pending_return_link(&dir, "https://other.example"),
            None
        );
        plus.link_cancel().unwrap();
        assert_eq!(Plus::pending_return_link(&dir, &standin.url()), None);
        plus.close();
        let _ = fs::remove_dir_all(&dir);
    }

    /// A pasted code the listener had queued already goes first; a code
    /// at the front already stays where it is.
    #[cfg(feature = "standin")]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_pasted_code_the_listener_queued_goes_first() {
        let standin = crate::standin::PlusStandIn::start();
        standin.set_link_poll_ms(60_000);
        let (plus, _rx, dir) = standin_client(&standin, "promote");
        let link = plus.link_start().await.unwrap();
        assert!(link.browser_url.is_some());
        // The first poll is out (with no code); the next is a minute away.
        while standin.request_count("/v1/link/poll") == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let (a, b) = ("BCDFGHJK", "CDFGHJKL");
        plus.take_handoff(Some(&link.id), a).unwrap();
        plus.take_handoff(Some(&link.id), b).unwrap();
        let codes = || plus.codes_of(&plus.pending_link().unwrap()).codes;
        assert_eq!(codes(), vec![a, b]);
        plus.link_code(b).unwrap();
        assert_eq!(codes(), vec![b, a]);
        plus.link_code(b).unwrap();
        assert_eq!(codes(), vec![b, a]);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A Plus key store that has no key, refuses the first `refusals`
    /// creations, and loads as `load_fails` says.
    #[cfg(feature = "standin")]
    struct RefusingKeys {
        key: SoftwareKey,
        refusals: Arc<std::sync::atomic::AtomicUsize>,
        made: Arc<std::sync::atomic::AtomicBool>,
        load_fails: bool,
    }

    #[cfg(feature = "standin")]
    impl PlusKeyStore for RefusingKeys {
        fn load(&self) -> KeyLoad {
            use std::sync::atomic::Ordering;
            if self.load_fails {
                KeyLoad::Failed("keystore: the item could not be read".into())
            } else if self.made.load(Ordering::SeqCst) {
                KeyLoad::Key(Arc::new(self.key.clone()))
            } else {
                KeyLoad::None
            }
        }
        fn has_set_aside(&self) -> bool {
            false
        }
        fn create(&self, _fresh: bool) -> Result<Arc<dyn PlusSigner>, String> {
            use std::sync::atomic::Ordering;
            if self
                .refusals
                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok()
            {
                return Err("keystore: Platform secure storage failure: DBus error: \
                     Client public key size is invalid"
                    .into());
            }
            self.made.store(true, Ordering::SeqCst);
            Ok(Arc::new(self.key.clone()))
        }
        fn set_aside(&self, _now: u64) -> Result<(), String> {
            Ok(())
        }
    }

    /// A Plus key the keystore would not store fails the start before
    /// anything goes to Plus, as a local failure named `plus_key_create`;
    /// the next start makes the key and goes on. A key that can't be read
    /// is `plus_key_load`.
    #[cfg(feature = "standin")]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_plus_key_the_keystore_refused_is_a_named_local_failure() {
        use std::sync::atomic::{AtomicBool, AtomicUsize};
        let standin = crate::standin::PlusStandIn::start();
        let open = |tag: &str, load_fails: bool| {
            let dir = std::env::temp_dir().join(format!(
                "mousse-plus-client-{tag}-{}-{}",
                std::process::id(),
                hex(&random_bytes::<4>())
            ));
            fs::create_dir_all(&dir).unwrap();
            let keys = RefusingKeys {
                key: SoftwareKey::generate(&mut mousse_net_io::rng::os_rng()),
                refusals: Arc::new(AtomicUsize::new(1)),
                made: Arc::new(AtomicBool::new(false)),
                load_fails,
            };
            let (tx, _rx) = mpsc::unbounded_channel();
            let plus = Plus::open(
                Some(&standin.url()),
                &dir,
                Arc::new(mousse_net_io::SystemClock::new()),
                Box::new(keys),
                Settings::default(),
                crate::no_log(),
                tx,
                crate::system_resolver(),
            )
            .unwrap()
            .unwrap();
            (plus, dir)
        };
        let (plus, dir) = open("refused", false);
        let e = plus.link_start().await.unwrap_err();
        assert_eq!(e.word(), "local");
        assert_eq!(e.local_code(), Some("plus_key_create"));
        assert!(
            e.to_string().contains("Client public key size is invalid"),
            "{e}"
        );
        assert_eq!(standin.request_count("/v1/link/start"), 0);
        // Nothing is kept from the refusal: the next start makes the key.
        plus.link_start().await.unwrap();
        assert_eq!(standin.request_count("/v1/link/start"), 1);
        let _ = fs::remove_dir_all(&dir);

        let (plus, dir) = open("unreadable", true);
        let e = plus.link_start().await.unwrap_err();
        assert_eq!(e.local_code(), Some("plus_key_load"));
        assert_eq!(standin.request_count("/v1/link/start"), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_platform_names_os_and_architecture() {
        let p = platform();
        assert!(!p.is_empty() && p.len() <= 64 && p.contains(' '));
    }

    /// Wall time as the system has it; monotonic time that a test moves on.
    #[cfg(feature = "standin")]
    #[derive(Debug)]
    struct ShiftClock {
        real: mousse_net_io::SystemClock,
        shift_ms: std::sync::atomic::AtomicU64,
    }

    #[cfg(feature = "standin")]
    impl ShiftClock {
        fn new() -> Self {
            Self {
                real: mousse_net_io::SystemClock::new(),
                shift_ms: std::sync::atomic::AtomicU64::new(0),
            }
        }

        fn advance(&self, ms: u64) {
            self.shift_ms
                .fetch_add(ms, std::sync::atomic::Ordering::SeqCst);
        }
    }

    #[cfg(feature = "standin")]
    impl Clock for ShiftClock {
        fn now(&self) -> mousse_net_core::time::UnixTime {
            self.real.now()
        }

        fn mono(&self) -> mousse_net_core::time::Millis {
            let shift = self.shift_ms.load(std::sync::atomic::Ordering::SeqCst);
            mousse_net_core::time::Millis(self.real.mono().0 + shift)
        }
    }

    /// A client of `standin` on `clock`, with a link approved.
    #[cfg(feature = "standin")]
    async fn list_client(
        standin: &crate::standin::PlusStandIn,
        tag: &str,
        clock: Arc<ShiftClock>,
    ) -> (Arc<Plus>, mpsc::UnboundedReceiver<Json>, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "mousse-plus-client-{tag}-{}-{}",
            std::process::id(),
            hex(&random_bytes::<4>())
        ));
        fs::create_dir_all(&dir).unwrap();
        let keys = FlakyKeys {
            key: Mutex::new(Some(SoftwareKey::generate(
                &mut mousse_net_io::rng::os_rng(),
            ))),
            failures: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        };
        let settings = Settings {
            retry_first_ms: 10,
            retry_max_ms: 50,
            ..Settings::default()
        };
        let (tx, rx) = mpsc::unbounded_channel();
        let plus = Plus::open(
            Some(&standin.url()),
            &dir,
            clock,
            Box::new(keys),
            settings,
            crate::no_log(),
            tx,
            crate::system_resolver(),
        )
        .unwrap()
        .unwrap();
        relink(standin, &plus).await;
        (plus, rx, dir)
    }

    /// Start a link and approve it at `standin`; returns once linked.
    #[cfg(feature = "standin")]
    async fn relink(standin: &crate::standin::PlusStandIn, plus: &Arc<Plus>) {
        let link = plus.link_start().await.unwrap();
        standin
            .approve(link.browser_url.as_deref().unwrap_or(&link.user_code))
            .unwrap();
        tokio::time::timeout(Duration::from_secs(20), async {
            while plus.link_generation().is_none() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("linked in time");
    }

    #[cfg(feature = "standin")]
    const DEVICES: &str = "/v1/account/devices";
    #[cfg(feature = "standin")]
    const MEMBER: &str = "/v1/account/member";
    /// Just past the hour a refusal of 1.2 holds.
    #[cfg(feature = "standin")]
    const PAST_THE_HOUR_MS: u64 = crate::account::LIST_MINOR_RETRY_SECS * 1000 + 1;

    /// A Plus that serves 1.2: one request each, at 1.2, and an error
    /// other than `version` is the answer.
    #[cfg(feature = "standin")]
    #[tokio::test(flavor = "multi_thread")]
    async fn the_list_routes_go_once_at_minor_2_to_a_plus_that_serves_it() {
        let standin = crate::standin::PlusStandIn::start();
        standin.serve_minor(2);
        let (plus, _rx, dir) =
            list_client(&standin, "list-minor-2", Arc::new(ShiftClock::new())).await;
        let _ = plus.account_devices(None, 0).await;
        assert_eq!(standin.request_minors(DEVICES), vec![2]);
        let e = plus.account_member([1; 16], b"x").await.unwrap_err();
        assert_eq!(e.word(), "invalid");
        assert_eq!(standin.request_minors(MEMBER), vec![2]);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A Plus that serves 1.1 only, then is upgraded on the same link: one
    /// refusal, 1.1 within the hour (member posts too), and after the hour
    /// 1.2 again, which then stays.
    #[cfg(feature = "standin")]
    #[tokio::test(flavor = "multi_thread")]
    async fn an_upgraded_plus_gets_minor_2_again_after_the_hour_on_the_same_link() {
        let standin = crate::standin::PlusStandIn::start();
        let clock = Arc::new(ShiftClock::new());
        let (plus, _rx, dir) = list_client(&standin, "list-upgrade", clock.clone()).await;
        let link = plus.link_generation();
        let _ = plus.account_devices(None, 0).await;
        assert_eq!(standin.request_minors(DEVICES), vec![2, 1]);
        let _ = plus.account_devices(None, 0).await;
        assert_eq!(
            standin.request_minors(DEVICES),
            vec![2, 1, 1],
            "no refusal again"
        );
        let e = plus.account_member([1; 16], b"x").await.unwrap_err();
        assert_eq!(e.word(), "invalid");
        assert_eq!(standin.request_minors(MEMBER), vec![1]);
        // Plus is upgraded; within the hour the client still says 1.1.
        standin.serve_minor(2);
        let _ = plus.account_devices(None, 0).await;
        assert_eq!(standin.request_minors(DEVICES), vec![2, 1, 1, 1]);
        clock.advance(PAST_THE_HOUR_MS);
        let _ = plus.account_devices(None, 0).await;
        let _ = plus.account_devices(None, 0).await;
        assert_eq!(standin.request_minors(DEVICES), vec![2, 1, 1, 1, 2, 2]);
        let _ = plus.account_member([2; 16], b"y").await.unwrap_err();
        assert_eq!(standin.request_minors(MEMBER), vec![1, 2]);
        assert_eq!(plus.link_generation(), link, "the same link throughout");
        let _ = fs::remove_dir_all(&dir);
    }

    /// An older Plus that stays older: at most one refused request an
    /// hour, and a new link asks 1.2 again at once.
    #[cfg(feature = "standin")]
    #[tokio::test(flavor = "multi_thread")]
    async fn an_older_plus_is_asked_minor_2_once_an_hour_and_on_a_new_link() {
        let standin = crate::standin::PlusStandIn::start();
        let clock = Arc::new(ShiftClock::new());
        let (plus, _rx, dir) = list_client(&standin, "list-older", clock.clone()).await;
        let _ = plus.account_devices(None, 0).await;
        let _ = plus.account_devices(None, 0).await;
        assert_eq!(standin.request_minors(DEVICES), vec![2, 1, 1]);
        clock.advance(PAST_THE_HOUR_MS);
        let _ = plus.account_devices(None, 0).await;
        let _ = plus.account_devices(None, 0).await;
        assert_eq!(standin.request_minors(DEVICES), vec![2, 1, 1, 2, 1, 1]);
        // A new link: Plus may have been upgraded meanwhile.
        plus.unlink().await.unwrap();
        relink(&standin, &plus).await;
        let _ = plus.account_devices(None, 0).await;
        assert_eq!(
            standin.request_minors(DEVICES),
            vec![2, 1, 1, 2, 1, 1, 2, 1]
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// The member post alone: one refusal, 1.1 within the hour, and 1.2
    /// again past it once Plus is upgraded.
    #[cfg(feature = "standin")]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_member_post_falls_back_once_and_asks_minor_2_again_after_the_hour() {
        let standin = crate::standin::PlusStandIn::start();
        let clock = Arc::new(ShiftClock::new());
        let (plus, _rx, dir) = list_client(&standin, "member-upgrade", clock.clone()).await;
        let e = plus.account_member([1; 16], b"x").await.unwrap_err();
        assert_eq!(e.word(), "invalid", "the 1.1 answer");
        assert_eq!(standin.request_minors(MEMBER), vec![2, 1]);
        let _ = plus.account_member([2; 16], b"y").await.unwrap_err();
        assert_eq!(standin.request_minors(MEMBER), vec![2, 1, 1]);
        standin.serve_minor(2);
        clock.advance(PAST_THE_HOUR_MS);
        let _ = plus.account_member([3; 16], b"z").await.unwrap_err();
        let _ = plus.account_member([4; 16], b"w").await.unwrap_err();
        assert_eq!(standin.request_minors(MEMBER), vec![2, 1, 1, 2, 2]);
        let _ = fs::remove_dir_all(&dir);
    }

    /// Only an explicit `version` falls back: on the member post, a
    /// refused request (400 `invalid`), `quota` and a lost answer each go
    /// once, at 1.2; a refused token is renewed and the post sent again at
    /// 1.2 as for every bearer request, never at 1.1.
    #[cfg(feature = "standin")]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_member_post_never_falls_back_without_an_explicit_version() {
        let standin = crate::standin::PlusStandIn::start();
        standin.serve_minor(2);
        let (plus, _rx, dir) =
            list_client(&standin, "member-no-fallback", Arc::new(ShiftClock::new())).await;
        let mut sent = standin.request_count(MEMBER);
        for (code, status) in [("invalid", 400), ("quota", 409)] {
            standin.fail_next(MEMBER, code, status, None);
            let e = plus.account_member([1; 16], b"x").await.unwrap_err();
            assert_eq!(e.word(), code);
            assert_eq!(
                standin.request_count(MEMBER),
                sent + 1,
                "{code}: one request"
            );
            sent += 1;
        }
        // The answer is lost on the way (the post was carried out): no
        // second try at another minor.
        standin.lose_next_answer(MEMBER);
        let e = plus.account_member([2; 16], b"y").await.unwrap_err();
        assert!(matches!(e, Failure::Transport(_)), "{e:?}");
        assert_eq!(standin.request_count(MEMBER), sent + 1, "lost: one request");
        sent += 1;
        // A refused token: renewed, and the post sent again at 1.2.
        standin.fail_next(MEMBER, "unauthorized", 401, None);
        let _ = plus.account_member([3; 16], b"z").await;
        assert_eq!(standin.request_count(MEMBER), sent + 2);
        assert!(
            standin.request_minors(MEMBER).iter().all(|m| *m == 2),
            "never at 1.1: {:?}",
            standin.request_minors(MEMBER)
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// A member post refused at 1.2 and taken at 1.1 is applied once, and
    /// sending it again with the same request id changes nothing.
    #[cfg(feature = "standin")]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_member_post_refused_at_minor_2_is_applied_once_at_minor_1() {
        use mousse_net_core::account::{
            AccountId, AccountKind, EndpointId, MemberStatement, SignedMember,
        };
        let standin = crate::standin::PlusStandIn::start();
        let (plus, _rx, dir) =
            list_client(&standin, "member-once", Arc::new(ShiftClock::new())).await;
        let (account, endpoint) = plus.account_ids().await.unwrap();
        let identity = SoftwareKey::generate(&mut mousse_net_io::rng::os_rng());
        let statement = MemberStatement {
            account: AccountId(account),
            endpoint: EndpointId(endpoint),
            plus_key: plus.key().unwrap().public_key(),
            identity: identity.public_key(),
            agreement: identity.public_key(),
            kind: AccountKind::Computer,
            issued_at: mousse_net_io::SystemClock::new().now(),
        };
        let member = SignedMember::sign(statement, &identity).unwrap();
        plus.account_member([5; 16], member.envelope())
            .await
            .unwrap();
        assert_eq!(standin.request_minors(MEMBER), vec![2, 1]);
        assert_eq!(
            standin.account_statements(account),
            vec![member.envelope().to_vec()]
        );
        // The same request again: still one statement.
        plus.account_member([5; 16], member.envelope())
            .await
            .unwrap();
        assert_eq!(standin.request_minors(MEMBER), vec![2, 1, 1]);
        assert_eq!(
            standin.account_statements(account),
            vec![member.envelope().to_vec()]
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// An upgraded Plus refuses 1.1 for an account above 64 members: in the
    /// remembered hour that `version` sends the request once more at 1.2 at
    /// once, which then stays.
    #[cfg(feature = "standin")]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_version_refusal_at_minor_1_asks_minor_2_again_at_once() {
        let standin = crate::standin::PlusStandIn::start();
        let (plus, _rx, dir) =
            list_client(&standin, "list-downgrade", Arc::new(ShiftClock::new())).await;
        let _ = plus.account_devices(None, 0).await;
        assert_eq!(standin.request_minors(DEVICES), vec![2, 1]);
        standin.serve_minor(2);
        standin.refuse_minors_below(DEVICES, 2);
        plus.account_devices(None, 0).await.unwrap();
        assert_eq!(standin.request_minors(DEVICES), vec![2, 1, 1, 2]);
        plus.account_devices(None, 0).await.unwrap();
        assert_eq!(standin.request_minors(DEVICES), vec![2, 1, 1, 2, 2]);
        let _ = fs::remove_dir_all(&dir);
    }

    /// Both minors refused: the error after exactly two requests, whether
    /// the call began at 1.2 or at a remembered 1.1.
    #[cfg(feature = "standin")]
    #[tokio::test(flavor = "multi_thread")]
    async fn both_minors_refused_answer_version_after_two_requests() {
        let standin = crate::standin::PlusStandIn::start();
        let (plus, _rx, dir) =
            list_client(&standin, "list-both-refused", Arc::new(ShiftClock::new())).await;
        let _ = plus.account_devices(None, 0).await;
        assert_eq!(standin.request_minors(DEVICES), vec![2, 1]);
        // 1.2 not served, 1.1 refused: from the remembered 1.1.
        standin.refuse_minors_below(DEVICES, 2);
        let e = plus.account_devices(None, 0).await.unwrap_err();
        assert_eq!(e.word(), "version");
        assert_eq!(standin.request_minors(DEVICES), vec![2, 1, 1, 2]);
        // And from 1.2 (the remembered refusal was cleared).
        let e = plus.account_devices(None, 0).await.unwrap_err();
        assert_eq!(e.word(), "version");
        assert_eq!(standin.request_minors(DEVICES), vec![2, 1, 1, 2, 2, 1]);
        let _ = fs::remove_dir_all(&dir);
    }

    /// An error other than `version` at 1.2 is final: not sent again, and
    /// the next request still asks 1.2.
    #[cfg(feature = "standin")]
    #[tokio::test(flavor = "multi_thread")]
    async fn other_errors_on_the_list_routes_are_not_retried() {
        let standin = crate::standin::PlusStandIn::start();
        let (plus, _rx, dir) =
            list_client(&standin, "list-other-error", Arc::new(ShiftClock::new())).await;
        standin.fail_next(DEVICES, "forbidden", 403, None);
        let e = plus.account_devices(None, 0).await.unwrap_err();
        assert_eq!(e.word(), "forbidden");
        assert_eq!(standin.request_count(DEVICES), 1, "sent once");
        standin.fail_next(MEMBER, "forbidden", 403, None);
        let e = plus.account_member([1; 16], b"x").await.unwrap_err();
        assert_eq!(e.word(), "forbidden");
        assert_eq!(standin.request_count(MEMBER), 1, "sent once");
        // Nothing learned from them: the next request asks 1.2 first.
        let _ = plus.account_devices(None, 0).await;
        assert_eq!(standin.request_minors(DEVICES), vec![2, 1]);
        let _ = fs::remove_dir_all(&dir);
    }
}
