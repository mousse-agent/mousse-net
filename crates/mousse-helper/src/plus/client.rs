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

use mousse_net_core::cbor::Value;
use mousse_net_core::identity::SoftwareKey;
use mousse_net_io::keystore::{IdentityStore, KeyStorage, KeystoreFailure, StoredIdentity};
use mousse_net_io::rng::random_bytes;
use mousse_net_io::store::{hex, unhex, write_atomic_checked, WriteFailure};
use mousse_net_io::Clock;
use mousse_net_io::NetError;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as Json};
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;

use super::http::{Origin, Transport, TransportError};
use super::link_return;
use crate::applog;
use crate::limits::{helper, ms};
use mousse_net_core::plus::{
    self as wire, map, AdmissionToken, Answer, BadAnswer, Block, Class, PathReport, PlusError,
};

/// The client's file, in the endpoint's folder.
pub const PLUS_FILE: &str = "plus.json";

/// Longest browser URL (key 6) the app is given.
const BROWSER_URL_MAX: usize = 2048;

/// The loopback listener of a return link serves until the link's expiry
/// if nothing ends it before, measured from now, but at least this long
/// (a helper clock behind or ahead of Plus's does not cut it short) ...
const RETURN_LIFETIME_MIN_SECS: u64 = 15 * 60;

/// ... and at most this long.
const RETURN_LIFETIME_MAX_SECS: u64 = 3600;

/// Codes the loopback listener may hand in per link: the redirect after
/// approval and one **Open Mousse** after it. More come only by paste.
pub const RETURNED_CODES_MAX: u32 = 2;

/// Rejected codes remembered per link.
const REJECTED_CODES_MAX: usize = 32;

/// Key of the approved poll answer of a return link that names the
/// approving account (its email; mousse-plus `docs/link-browser-return.md`).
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
    /// Plus answered something this build cannot read.
    Bad(String),
    /// A local failure (key store, files).
    Local(String),
    /// No link through the browser is waiting for a code.
    NoLink,
    /// A pasted code that is not 8 characters from the code alphabet.
    BadCode,
    /// A pasted code Plus already refused for this link.
    CodeRejected,
}

impl Failure {
    /// The error word the app channel uses.
    pub fn word(&self) -> String {
        match self {
            Failure::NotConfigured => "plus_off".into(),
            Failure::NotLinked => "not_linked".into(),
            Failure::Transport(_) => "unreachable".into(),
            Failure::Plus(e) if e.code.is_empty() => "plus_error".into(),
            Failure::Plus(e) => e.code.clone(),
            Failure::Bad(_) => "bad_answer".into(),
            Failure::Local(_) => "local".into(),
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

    /// Limit remote retry hints to a day so all callers can safely set a timer.
    pub fn retry_after(&self) -> Option<Duration> {
        match self {
            Failure::Plus(e) => e
                .retry_after
                .map(|secs| Duration::from_secs(secs.min(86_400))),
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
            Failure::Local(e) => f.write_str(e),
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

/// How a handoff code was taken.
enum Taken {
    New,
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

/// One link to Plus: the endpoint id and the link generation of this
/// client (bumped on every link and unlink, so a relink to the same id is
/// another link). Work bound to one link does not run under another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Link {
    endpoint: [u8; 16],
    generation: u64,
}

impl Link {
    /// A link with these parts (tests).
    #[cfg(test)]
    pub fn for_test(endpoint: [u8; 16], generation: u64) -> Self {
        Self {
            endpoint,
            generation,
        }
    }
}

/// One endpoint's Plus client.
pub struct Plus {
    dir: PathBuf,
    transport: Transport,
    clock: Arc<dyn Clock>,
    /// How the identity key is stored; the Plus key is kept the same way.
    storage: KeyStorage,
    key_store: IdentityStore,
    /// Names the keystore entry.
    endpoint_id: String,
    key: Mutex<Option<SoftwareKey>>,
    /// The access token, its expiry and the link it was issued for.
    token: Mutex<Option<(String, u64, Link)>>,
    /// Held while `plus.json` changes. It guards the link generation (see
    /// [`Link`]), which moves with each change of the endpoint id there.
    file: Mutex<u64>,
    events: mpsc::UnboundedSender<Json>,
    /// A poll task runs; and a link was started while it ran, so another
    /// poll is due when it ends.
    polling: Mutex<(bool, bool)>,
    /// Plus could not be reached since this time (Unix seconds).
    outage: Mutex<Option<u64>>,
    /// The loopback listener of the pending return link, by link id.
    returning: Mutex<Option<(String, link_return::Serving)>>,
    /// The handoff codes of a return link as this run knows them, by link
    /// id. They are ahead of `plus.json` when saving them there failed.
    handoff: Mutex<Option<(String, HandoffCodes)>>,
    /// A handoff code arrived: the poll goes now rather than after its wait.
    wake: tokio::sync::Notify,
}

fn platform() -> String {
    let os = match std::env::consts::OS {
        "macos" => "macOS",
        "windows" => "Windows",
        "linux" => "Linux",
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
    /// `MOUSSE_NET_PLUS_URL` is unset. Reads nothing from the network.
    pub fn open(
        url: Option<&str>,
        dir: &Path,
        clock: Arc<dyn Clock>,
        storage: KeyStorage,
        key_store: IdentityStore,
        endpoint_id: &str,
        events: mpsc::UnboundedSender<Json>,
    ) -> Result<Option<Arc<Self>>, String> {
        let Some(url) = url else {
            return Ok(None);
        };
        let transport = Transport::new(Origin::parse(url)?)?;
        let plus = Arc::new(Self {
            dir: dir.to_path_buf(),
            transport,
            clock,
            storage,
            key_store,
            endpoint_id: endpoint_id.to_owned(),
            key: Mutex::new(None),
            token: Mutex::new(None),
            file: Mutex::new(0),
            events,
            polling: Mutex::new((false, false)),
            outage: Mutex::new(None),
            returning: Mutex::new(None),
            handoff: Mutex::new(None),
            wake: tokio::sync::Notify::new(),
        });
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
            tokio::spawn(async move {
                let _ = plus.refresh_with_retry().await;
            });
        }
    }

    fn path(&self) -> PathBuf {
        self.dir.join(PLUS_FILE)
    }

    fn load(&self) -> PlusFile {
        self.load_checked().unwrap_or_else(|e| {
            applog::line(format!("plus.json: {e}"));
            self.for_origin(PlusFile::default())
        })
    }

    /// [`Plus::load`], with a file that cannot be read or parsed an error
    /// rather than empty. A missing file is empty.
    fn load_checked(&self) -> Result<PlusFile, String> {
        let file = match fs::read(self.path()) {
            Ok(bytes) => serde_json::from_slice::<PlusFile>(&bytes).map_err(|e| e.to_string())?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => PlusFile::default(),
            Err(e) => return Err(e.to_string()),
        };
        Ok(self.for_origin(file))
    }

    /// `file`, or an empty one if it belongs to another Plus.
    fn for_origin(&self, file: PlusFile) -> PlusFile {
        let origin = self.transport.origin().text.clone();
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
        self.change_file(|file, _| Some(change(file)))?
            .ok_or(Failure::NotLinked)
    }

    /// Compare the link and write under the same lock, even for a relink
    /// to the same endpoint. A superseded request writes nothing.
    fn update_if<T>(
        &self,
        link: Link,
        change: impl FnOnce(&mut PlusFile) -> T,
    ) -> Result<Option<T>, Failure> {
        self.change_file(|file, generation| {
            (Self::link_of(file, generation) == Some(link)).then(|| change(file))
        })
    }

    fn change_file<T>(
        &self,
        change: impl FnOnce(&mut PlusFile, u64) -> Option<T>,
    ) -> Result<Option<T>, Failure> {
        self.change_file_checked(change).map_err(|(e, _)| e)
    }

    /// [`Plus::change_file`], telling a failed save that left the file as
    /// it was (`false`) from one whose replacement readers see already but
    /// that was not made durable (`true`).
    fn change_file_checked<T>(
        &self,
        change: impl FnOnce(&mut PlusFile, u64) -> Option<T>,
    ) -> Result<Option<T>, (Failure, bool)> {
        let mut generation = self.file.lock().unwrap_or_else(|e| e.into_inner());
        let mut file = self.load();
        let before = file.endpoint_id.clone();
        let Some(out) = change(&mut file, *generation) else {
            return Ok(None);
        };
        file.version = 1;
        let bytes =
            serde_json::to_vec(&file).map_err(|e| (Failure::Local(e.to_string()), false))?;
        let written = self.write_file(&bytes);
        // Readers see the new file after an in-place failure too: its link
        // is the current one.
        if (written.is_ok() || written.as_ref().is_err_and(|e| e.in_place))
            && file.endpoint_id != before
        {
            *generation = generation.wrapping_add(1);
        }
        written.map_err(|e| (Failure::Local(e.error.to_string()), e.in_place))?;
        Ok(Some(out))
    }

    /// Replace `plus.json`. Debug builds: while `plus.json.save-fails` in
    /// the folder reads `in-place`, the file is replaced and the save then
    /// fails as a failed directory sync would.
    fn write_file(&self, bytes: &[u8]) -> Result<(), WriteFailure> {
        let hook = self.dir.join(format!("{PLUS_FILE}.save-fails"));
        if cfg!(debug_assertions) && std::fs::read(&hook).is_ok_and(|b| b.starts_with(b"in-place"))
        {
            write_atomic_checked(&self.path(), bytes)?;
            return Err(WriteFailure {
                error: NetError::Store("test hook: the directory sync failed".into()),
                in_place: true,
            });
        }
        write_atomic_checked(&self.path(), bytes)
    }

    fn link_of(file: &PlusFile, generation: u64) -> Option<Link> {
        let endpoint = unhex(file.endpoint_id.as_deref()?).ok()?.try_into().ok()?;
        Some(Link {
            endpoint,
            generation,
        })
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
    fn key(&self) -> Result<SoftwareKey, Failure> {
        let mut slot = self.key.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(k) = slot.as_ref() {
            return Ok(k.clone());
        }
        let store = &self.key_store;
        let insecure = self.storage == KeyStorage::InsecureFile;
        let key = self.key_from(store.exists().then(|| store.load(insecure)))?;
        *slot = Some(key.clone());
        Ok(key)
    }

    /// The Plus key from what loading it gave (`None`: there is none yet):
    /// the key loaded, or a new one.
    fn key_from(
        &self,
        loaded: Option<Result<StoredIdentity, NetError>>,
    ) -> Result<SoftwareKey, Failure> {
        let store = &self.key_store;
        let loaded = match loaded {
            Some(Err(NetError::Keystore {
                failure: KeystoreFailure::IdentityLost,
                detail,
            })) => {
                self.lose_key(&detail)?;
                None
            }
            loaded => loaded,
        };
        let stored = match loaded {
            Some(loaded) => loaded,
            None if store.has_set_aside() => {
                // A start cut short after the set-aside but before the link
                // was forgotten: the link made with the lost key goes now.
                let file = self.load();
                if file.endpoint_id.is_some() || file.link.is_some() {
                    self.forget_link()?;
                }
                store.create_fresh(self.storage, &self.endpoint_id)
            }
            None => store.create(self.storage, &self.endpoint_id),
        }
        .map_err(|e| Failure::Local(format!("Plus key: {e}")))?;
        if let Some(e) = stored.move_failed() {
            applog::line(format!(
                "the Plus key could not be moved to where this build keeps it yet ({e}); it is tried again on its next use"
            ));
        }
        Ok(stored.software_key().clone())
    }

    /// The Plus key is lost: forget the link here, as an unlink does, so
    /// the app shows Plus as not linked, then set the key aside. A start cut
    /// short between the two does the rest on its next try (`key_from`).
    fn lose_key(&self, detail: &str) -> Result<(), Failure> {
        applog::line(format!(
            "the Plus key is lost ({detail}); it is set aside and Plus is no longer linked here"
        ));
        self.forget_link()?;
        self.key_store
            .set_aside(self.now())
            .map_err(|e| Failure::Local(format!("Plus key: {e}")))
    }

    /// Forget the link made with a lost key.
    fn forget_link(&self) -> Result<(), Failure> {
        *self.token.lock().unwrap_or_else(|e| e.into_inner()) = None;
        self.stop_return(None);
        self.update(|f| {
            f.endpoint_id = None;
            f.link = None;
            f.account = None;
            f.usage = None;
            f.link_result = None;
            f.linked_account = None;
            f.lease_requests.clear();
            f.admission_requests.clear();
        })?;
        self.event(json!({"ev": "plus.link", "state": "unlinked"}));
        Ok(())
    }

    fn note_reached(&self, reached: bool) {
        let mut outage = self.outage.lock().unwrap_or_else(|e| e.into_inner());
        match (reached, outage.is_some()) {
            (true, true) => {
                *outage = None;
                drop(outage);
                self.event(json!({"ev": "plus.reach", "reachable": true}));
            }
            (false, false) => {
                let since = self.now();
                *outage = Some(since);
                drop(outage);
                self.event(json!({"ev": "plus.reach", "reachable": false, "since": since}));
            }
            _ => {}
        }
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
    ) -> Result<Answer, Failure> {
        let response = self.transport.request(path, body, auth).await;
        self.note_reached(response.is_ok());
        let response = response.map_err(Failure::Transport)?;
        if !(200..300).contains(&response.status) {
            return Err(Failure::Plus(PlusError::from_body(
                response.status,
                &response.body,
            )));
        }
        Ok(Answer::decode(&response.body)?)
    }

    /// A link for tests of work bound to one.
    #[cfg(test)]
    pub fn test_link(endpoint: [u8; 16], generation: u64) -> Link {
        Link {
            endpoint,
            generation,
        }
    }

    /// The current link, `None` while not linked.
    /// Read under the file lock, so the endpoint and generation are of
    /// the same file state.
    pub fn link(&self) -> Option<Link> {
        let generation = self.file.lock().unwrap_or_else(|e| e.into_inner());
        Self::link_of(&self.load(), *generation)
    }

    fn linked_id(&self) -> Result<[u8; 16], Failure> {
        let file = self.load();
        let id = file.endpoint_id.ok_or(Failure::NotLinked)?;
        unhex(&id)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| Failure::Local("stored endpoint id".into()))
    }

    /// An access token and the link it is for. A token is kept only for
    /// the link it was asked for under.
    async fn token(&self, fresh: bool) -> Result<(String, Link), Failure> {
        let now = self.now();
        if !fresh {
            let cached = self.token.lock().unwrap_or_else(|e| e.into_inner()).clone();
            if let Some((t, exp, link)) = cached {
                if now < exp && self.link() == Some(link) {
                    return Ok((t, link));
                }
            }
        }
        // The key first: a lost one unlinks.
        let key = self.key()?;
        let link = self.link().ok_or(Failure::NotLinked)?;
        let nonce = random_bytes::<16>();
        let body = wire::token_request(
            &key,
            &link.endpoint,
            &self.transport.origin().text,
            now,
            &nonce,
        );
        let answer = self.call("/v1/token", Some(&body), None).await?;
        let token = answer.text(1)?;
        let expires = answer.uint(2)?;
        // Not kept when the link changed while it was asked for (and kept
        // tagged with its link, so it serves no other).
        if self.link() == Some(link) {
            *self.token.lock().unwrap_or_else(|e| e.into_inner()) =
                Some((token.clone(), expires, link));
        }
        Ok((token, link))
    }

    /// A request with a bearer token; a refused token is renewed once.
    async fn bearer(&self, path: &str, body: Option<&[u8]>) -> Result<Answer, Failure> {
        self.bearer_as(None, path, body).await
    }

    /// [`Plus::bearer`], only under `link` when given: a token of another
    /// link is never used (the call fails as not linked).
    async fn bearer_as(
        &self,
        link: Option<Link>,
        path: &str,
        body: Option<&[u8]>,
    ) -> Result<Answer, Failure> {
        let for_link = |fresh| async move {
            if link.is_some_and(|l| self.link() != Some(l)) {
                return Err(Failure::NotLinked);
            }
            let (token, got) = self.token(fresh).await?;
            // Also when the link changed while the token was asked for.
            if link.is_some_and(|l| l != got || self.link() != Some(l)) {
                return Err(Failure::NotLinked);
            }
            Ok(format!("Bearer {token}"))
        };
        let auth = for_link(false).await?;
        match self.call(path, body, Some(&auth)).await {
            Err(Failure::Plus(e)) if e.status == 401 => {
                let auth = for_link(true).await?;
                self.call(path, body, Some(&auth)).await
            }
            other => other,
        }
    }

    // ----- Link ------------------------------------------------------------

    /// What the app shows at once: the cached state.
    pub fn status(&self) -> Json {
        let file = self.load();
        let outage = *self.outage.lock().unwrap_or_else(|e| e.into_inner());
        json!({
            "url": self.transport.origin().text,
            "linked": file.endpoint_id.is_some(),
            "link": file.link.as_ref().map(|l| json!({
                "user_code": l.user_code,
                "verify_url": l.verify_url,
                "expires_at": l.expires_at,
                "browser_url": l.browser_url,
            })),
            "link_result": file.link_result,
            "linked_account": file.linked_account,
            "account": file.account,
            "usage": file.usage,
            "fetched_at": file.fetched_at,
            "unreachable_since": outage,
        })
    }

    /// `plus.link.start`: start a link. Polling runs in the background
    /// until Plus answers approved, denied, expired or `not_found`, never
    /// stopping at the helper's own copy of the expiry.
    ///
    /// The start names a loopback listener as the return target (key 3)
    /// and sends SHA-256 of a fresh 32-byte verifier `v` (key 4). When Plus
    /// answers with a browser URL (key 6) it is a return link: the app
    /// opens key 6 with `#v=<v>`, and the Plus page approves only with
    /// `v`, so someone who learns the handle alone can't approve it. The
    /// browser then comes back to the listener with the handoff code, and
    /// the poll sends it (key 4). Otherwise the app shows the user code and
    /// opens the verify URL, as before. An older Plus answers `invalid` to
    /// key 3; the start is then sent once more without keys 3 and 4.
    pub async fn link_start(self: &Arc<Self>) -> Result<StoredLink, Failure> {
        let key = self.key()?;
        let verifier = random_bytes::<32>();
        let body = |target: Option<&str>| {
            let mut fields = vec![
                (1, Value::Bytes(key.public_key().as_bytes().to_vec())),
                (2, Value::Text(platform())),
            ];
            if let Some(target) = target {
                fields.push((3, Value::Text(target.to_owned())));
                fields.push((4, Value::Bytes(Sha256::digest(verifier).to_vec())));
            }
            map(fields)
        };
        let mut listener = match link_return::Listener::bind().await {
            Ok(l) => Some(l),
            Err(e) => {
                applog::line(format!(
                    "Plus link: no loopback listener ({e}); linking with the typed code"
                ));
                None
            }
        };
        let target = listener.as_ref().map(link_return::Listener::target);
        let mut answer = self
            .call("/v1/link/start", Some(&body(target.as_deref())), None)
            .await;
        if target.is_some()
            && matches!(&answer, Err(Failure::Plus(e)) if matches!(e.code.as_str(), "invalid" | "bad_request"))
        {
            applog::line("Plus link: Plus takes no return target (an older Plus); linking with the typed code");
            listener = None;
            answer = self.call("/v1/link/start", Some(&body(None)), None).await;
        }
        let answer = answer?;
        let browser_url = match listener {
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
        self.update(|f| {
            f.link = Some(link.clone());
            f.link_result = None;
        })?;
        *self.handoff.lock().unwrap_or_else(|e| e.into_inner()) = None;
        match listener.filter(|_| link.browser_url.is_some()) {
            Some(listener) => self.serve_return(&link, listener),
            None => self.keep_return(&link.id, None),
        }
        self.spawn_poll();
        Ok(link)
    }

    /// Key 6 of a `link/start` answer, the browser URL: `https://`, or
    /// `http://` only from a Plus served over `http://` (debug builds, on
    /// loopback), with a host and no fragment. Plus treats a start it
    /// answered with key 6 as a return link, which the typed code no
    /// longer finds, so a key 6 the app can't open fails the start rather
    /// than falling back.
    fn browser_url(&self, answer: &Answer) -> Result<Option<String>, Failure> {
        let Some(url) = answer.opt_text(6)? else {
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
        let serving = listener.serve(lifetime, origin, move |code| {
            if let Some(plus) = plus.upgrade() {
                if let Err(e) = plus.take_handoff(Some(&id), &code) {
                    applog::line(format!("Plus link: a handoff code came back: {e}"));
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
        if self.load().link.is_some_and(|l| l.id == id) {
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
    #[cfg(test)]
    pub fn pending_link(&self) -> Option<StoredLink> {
        self.load().link
    }

    /// The loopback listener kept, if any: its link id and port (tests).
    #[cfg(test)]
    pub fn return_listener(&self) -> Option<(String, u16)> {
        self.returning
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|(id, s)| (id.clone(), s.port()))
    }

    /// The port of the loopback listener of the return link (tests).
    #[cfg(test)]
    pub fn return_listener_port(&self) -> Option<u16> {
        self.return_listener().map(|(_, port)| port)
    }

    /// `plus.link.code`: a handoff code the person pasted (the page's
    /// **Show code**), for the pending return link. Either case, with or
    /// without the middle hyphen. It goes out before any code the listener
    /// brought.
    pub fn link_code(self: &Arc<Self>, typed: &str) -> Result<(), Failure> {
        let code = link_return::normalize_pasted(typed).ok_or(Failure::BadCode)?;
        self.take_handoff(None, &code)
    }

    /// A handoff code for the pending return link: from the loopback
    /// listener of link `id` (`Some`), or pasted (`None`). It joins the
    /// codes not yet tried (a pasted one first), unless it is known or was
    /// refused already; the listener hands in at most
    /// [`RETURNED_CODES_MAX`]. A new code wakes the poll.
    fn take_handoff(&self, id: Option<&str>, code: &str) -> Result<(), Failure> {
        let link = self
            .load()
            .link
            .filter(|l| l.browser_url.is_some() && id.is_none_or(|id| id == l.id))
            .ok_or(Failure::NoLink)?;
        let pasted = id.is_none();
        let taken = self.change_codes(&link.id, |c| {
            if c.rejected.iter().any(|r| r == code) {
                return Taken::Rejected;
            }
            if c.codes.iter().any(|k| k == code) {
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
        });
        match taken {
            Taken::New => {
                applog::line(match pasted {
                    true => "Plus link: a handoff code was pasted",
                    false => "Plus link: a handoff code came back",
                });
                self.wake.notify_one();
                Ok(())
            }
            Taken::Known => Ok(()),
            Taken::Rejected if pasted => Err(Failure::CodeRejected),
            Taken::Rejected => Ok(()),
            Taken::TooMany => {
                applog::line(
                    "Plus link: another handoff code came back; only a pasted code is taken now",
                );
                Ok(())
            }
        }
    }

    /// The handoff codes of `link` as this run knows them.
    fn codes_of(&self, link: &StoredLink) -> HandoffCodes {
        match &*self.handoff.lock().unwrap_or_else(|e| e.into_inner()) {
            Some((id, codes)) if *id == link.id => codes.clone(),
            _ => link.handoff.clone(),
        }
    }

    /// Change the handoff codes of the return link `id`: in memory at once,
    /// in `plus.json` if it can be saved (a failed save keeps the change
    /// for this run). Changes are made one at a time.
    fn change_codes<T>(&self, id: &str, change: impl FnOnce(&mut HandoffCodes) -> T) -> T {
        let mut slot = self.handoff.lock().unwrap_or_else(|e| e.into_inner());
        let mut codes = match &*slot {
            Some((of, codes)) if of == id => codes.clone(),
            _ => self
                .load()
                .link
                .filter(|l| l.id == id)
                .map(|l| l.handoff)
                .unwrap_or_default(),
        };
        let out = change(&mut codes);
        *slot = Some((id.to_owned(), codes.clone()));
        let saved = self.change_file(|f, _| {
            let pending = f.link.as_mut().filter(|l| l.id == id)?;
            pending.handoff = codes;
            Some(())
        });
        if let Err(e) = saved {
            applog::line(format!(
                "Plus link: keeping the handoff codes failed ({e}); they are used until the helper stops"
            ));
        }
        out
    }

    /// Plus answered pending to a poll with `code`: the code is wrong (a
    /// right one is only given out at approval), so it is not sent again.
    fn reject_code(&self, id: &str, code: &str) {
        self.change_codes(id, |c| {
            c.codes.retain(|k| k != code);
            if !c.rejected.iter().any(|r| r == code) {
                if c.rejected.len() >= REJECTED_CODES_MAX {
                    c.rejected.remove(0);
                }
                c.rejected.push(code.to_owned());
            }
        });
        applog::line("Plus link: Plus did not take a handoff code");
        self.event(json!({"ev": "plus.link", "state": "code_rejected"}));
    }

    /// `plus.link.cancel`: stop polling and forget the link.
    pub fn link_cancel(&self) -> Result<(), Failure> {
        self.update(|f| {
            f.link = None;
        })?;
        self.stop_return(None);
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
        tokio::spawn(async move {
            let approved = plus.poll_link().await;
            plus.poll_done();
            // After the hand-off: a link started meanwhile is polled now.
            if approved {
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

    /// Poll until the stored link ends; whether it was approved.
    async fn poll_link(self: &Arc<Self>) -> bool {
        let mut backoff = Backoff::new();
        loop {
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
                    applog::line(format!("Plus link: {e}"));
                    return false;
                }
            };
            // A lost key ended the link it was started with.
            if self.load().link.is_none() {
                return false;
            }
            // Key 4 only for a return link, the first code not yet tried.
            let handoff = match link.browser_url {
                Some(_) => self.codes_of(&link).codes.first().cloned(),
                None => None,
            };
            let body = wire::link_poll(&key, &id, self.now(), handoff.as_deref());
            let polled = tokio::time::Instant::now();
            // A code that comes back may cut the wait short only after a
            // plain pending answer, never a retry-after or a backoff.
            let mut early = false;
            let wait = match self.call("/v1/link/poll", Some(&body), None).await {
                Ok(answer) => {
                    backoff.reset();
                    match answer.uint(1).unwrap_or(0) {
                        0 => {
                            if let Some(code) = &handoff {
                                self.reject_code(&link.id, code);
                            }
                            early = true;
                            ms(link.poll_ms.max(1))
                        }
                        1 => {
                            let endpoint = answer.fixed::<16>(2).ok();
                            let account = linked_account(&answer);
                            return self
                                .settle_link(&link.id, "approved", endpoint, account)
                                .await;
                        }
                        2 => {
                            self.settle_link(&link.id, "denied", None, None).await;
                            return false;
                        }
                        _ => {
                            self.settle_link(&link.id, "expired", None, None).await;
                            return false;
                        }
                    }
                }
                Err(Failure::Plus(e)) if e.code == "not_found" => {
                    self.settle_link(&link.id, "gone", None, None).await;
                    return false;
                }
                Err(e) if e.is_transient() || matches!(e, Failure::Transport(_)) => e
                    .retry_after()
                    .unwrap_or_else(|| backoff.next())
                    .max(ms(link.poll_ms.max(1))),
                Err(e) => {
                    // A stale or refused poll (clock skew): try again later,
                    // the result stays readable at Plus until it expires.
                    applog::line(format!("Plus link poll: {e}"));
                    backoff.next()
                }
            };
            // A handoff code that came back goes out now, though not
            // faster than the poll interval.
            tokio::select! {
                _ = tokio::time::sleep(wait) => {}
                _ = self.wake.notified(), if early => {
                    tokio::time::sleep_until(polled + ms(link.poll_ms.max(1))).await;
                }
            }
        }
    }

    /// Store the result of the pending link `id`, trying again after a
    /// failed save for as long as `id` is still the pending link (Plus's
    /// answer is not asked for again). Whether it was stored.
    async fn settle_link(
        &self,
        id: &str,
        result: &str,
        endpoint: Option<[u8; 16]>,
        account: Option<String>,
    ) -> bool {
        let mut backoff = Backoff::new();
        loop {
            match self.finish_link(id, result, endpoint, account.as_deref()) {
                Finished::Saved => return true,
                Finished::Superseded => return false,
                Finished::NotSaved => tokio::time::sleep(backoff.next()).await,
            }
        }
    }

    fn finish_link(
        &self,
        id: &str,
        result: &str,
        endpoint: Option<[u8; 16]>,
        account: Option<&str>,
    ) -> Finished {
        let saved = self.change_file_checked(|f, _| {
            if f.link.as_ref().is_none_or(|pending| pending.id != id) {
                return None;
            }
            f.link = None;
            f.link_result = Some(result.to_owned());
            if let Some(id) = endpoint {
                f.endpoint_id = Some(hex(&id));
                f.linked_account = account.map(str::to_owned);
            }
            Some(())
        });
        match saved {
            Ok(Some(())) => {}
            Ok(None) => return Finished::Superseded,
            // Replaced but not made durable: every reader sees the result
            // now, so it is told (a crash that undoes the replacement leaves
            // the link pending, and the next start polls it again).
            Err((e, true)) => applog::line(format!(
                "Plus link: the {result} result is saved but not made durable: {e}"
            )),
            Err((e, false)) => {
                applog::line(format!("Plus link: saving the {result} result failed: {e}"));
                return Finished::NotSaved;
            }
        }
        self.stop_return(Some(id));
        applog::line(format!("Plus link: {result}"));
        let mut event = json!({"ev": "plus.link", "state": result});
        if let (Some(account), Some(_)) = (account, endpoint) {
            event["linked_account"] = json!(account);
        }
        self.event(event);
        Finished::Saved
    }

    // ----- Account ---------------------------------------------------------

    /// `GET /v1/account` and `GET /v1/usage`, cached on disk; then a
    /// `plus.status` event.
    pub async fn refresh(&self) -> Result<Json, Failure> {
        let link = self.link().ok_or(Failure::NotLinked)?;
        let account = self.bearer_as(Some(link), "/v1/account", None).await?;
        let usage = self.bearer_as(Some(link), "/v1/usage", None).await?;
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
        self.update_if(link, |f| {
            f.account = Some(account);
            f.usage = Some(usage);
            f.fetched_at = now;
        })?
        .ok_or(Failure::NotLinked)?;
        let status = self.status();
        let mut event = status.clone();
        event["ev"] = json!("plus.status");
        self.event(event);
        Ok(status)
    }

    async fn refresh_with_retry(&self) -> Result<Json, Failure> {
        let mut backoff = Backoff::new();
        loop {
            match self.refresh().await {
                Err(e) if e.is_transient() => {
                    tokio::time::sleep(e.retry_after().unwrap_or_else(|| backoff.next())).await;
                }
                other => return other,
            }
        }
    }

    /// `plus.unlink`: Plus stops serving this endpoint. Its slots and inbox
    /// go at Plus; grants and pins here are untouched. When Plus says the
    /// endpoint is already unlinked (`unlinked`, to a token request signed
    /// with its key: an earlier try's answer was lost), the unlink is done.
    ///
    /// The request and its answer are bound to the link it began under: a
    /// late answer after a relink clears nothing and says nothing of the
    /// new link.
    pub async fn unlink(&self) -> Result<(), Failure> {
        let link = self.link().ok_or(Failure::NotLinked)?;
        let body = map(vec![(1, Value::Bytes(random_bytes::<16>().to_vec()))]);
        match self
            .bearer_as(Some(link), "/v1/endpoint/unlink", Some(&body))
            .await
        {
            Ok(_) => {}
            Err(Failure::Plus(e)) if e.code == UNLINKED => {
                applog::line("Plus had already unlinked this computer; the link here is cleared");
            }
            Err(e) => return Err(e),
        }
        self.forget(link)
    }

    /// Clear the link `link` here, if it is still the current one.
    fn forget(&self, link: Link) -> Result<(), Failure> {
        let cleared = self.update_if(link, |f| {
            f.endpoint_id = None;
            f.account = None;
            f.usage = None;
            f.link_result = None;
            f.linked_account = None;
            f.lease_requests.clear();
            f.admission_requests.clear();
        })?;
        if cleared.is_none() {
            applog::line("Plus unlink: the link changed meanwhile; the new one is kept");
            return Ok(());
        }
        let mut token = self.token.lock().unwrap_or_else(|e| e.into_inner());
        if token.as_ref().is_some_and(|(_, _, l)| *l == link) {
            *token = None;
        }
        drop(token);
        self.event(json!({"ev": "plus.link", "state": "unlinked"}));
        Ok(())
    }

    /// A path report (`POST /v1/paths/report`, API minor 1). Retried with
    /// the same request id until it lands.
    /// Sent only under `link`, the link the report was counted for.
    pub async fn paths_report(&self, link: Link, report: &PathReport) -> Result<(), Failure> {
        self.bearer_as(Some(link), "/v1/paths/report", Some(&report.encode()))
            .await?;
        Ok(())
    }

    // ----- Relay admission and leases (A.7, A.8) ----------------------------

    /// The fleet (`GET /v1/relays`), with Plus's load hints when it sends
    /// them (an older Plus: every entry normal).
    /// Read under `link` only (see [`Plus::paths_report`]).
    pub async fn relays(
        &self,
        link: Link,
    ) -> Result<Vec<mousse_net_core::plus::FleetEntry>, Failure> {
        let answer = self.bearer_as(Some(link), "/v1/relays", None).await?;
        Ok(mousse_net_core::plus::FleetAnswer::from_answer(&answer)?.relays)
    }

    /// An admission token for `registration`'s handle on `relay_id`. The
    /// request id is stored before sending and reused until a token
    /// arrives, so a retry after a lost answer is the same request.
    pub async fn admission(
        &self,
        relay_id: &[u8; 32],
        registration: &SoftwareKey,
    ) -> Result<AdmissionToken, Failure> {
        let endpoint = self.linked_id()?;
        let key = format!(
            "{}|{}",
            hex(relay_id),
            hex(registration.public_key().as_bytes())
        );
        let request_id = self.stored_request_id(&key, false)?;
        let proof = wire::handle_proof(registration, relay_id, &endpoint);
        let body = map(vec![
            (1, Value::Bytes(request_id.to_vec())),
            (2, Value::Bytes(relay_id.to_vec())),
            (
                3,
                Value::Bytes(registration.public_key().as_bytes().to_vec()),
            ),
            (4, Value::Bytes(proof.as_bytes().to_vec())),
        ]);
        let answer = self.bearer("/v1/relay-admission", Some(&body)).await?;
        let token = AdmissionToken::parse(&answer.bytes(1)?)?;
        if &token.relay_id != relay_id
            || token.handle != wire::handle(relay_id, &registration.public_key())
        {
            return Err(Failure::Bad(
                "admission token for another relay or handle".into(),
            ));
        }
        self.update(|f| {
            f.admission_requests.remove(&key);
        })?;
        Ok(token)
    }

    /// The next block for `handle` and `class` on `relay_id`'s boot
    /// `boot_id`. The request id is stored before sending and reused for
    /// every retry, also after a restart, until the block is kept
    /// ([`Plus::lease_settled`], A.8). Tests; the lease driver uses
    /// [`Plus::lease_with_id`].
    #[cfg(test)]
    pub async fn lease(
        &self,
        relay_id: &[u8; 32],
        boot_id: &[u8; 16],
        handle: &[u8; 32],
        class: Class,
    ) -> Result<Block, Failure> {
        self.lease_with_id(relay_id, boot_id, handle, class)
            .await
            .map(|(block, _)| block)
    }

    /// [`Plus::lease`], with the request id the block was asked with (for
    /// [`Plus::lease_settled`]).
    pub async fn lease_with_id(
        &self,
        relay_id: &[u8; 32],
        boot_id: &[u8; 16],
        handle: &[u8; 32],
        class: Class,
    ) -> Result<(Block, [u8; 16]), Failure> {
        let key = lease_key(relay_id, boot_id, handle, class);
        let request_id = self.stored_request_id(&key, true)?;
        let body = map(vec![
            (1, Value::Bytes(request_id.to_vec())),
            (2, Value::Bytes(relay_id.to_vec())),
            (3, Value::Bytes(boot_id.to_vec())),
            (4, Value::Bytes(handle.to_vec())),
            (5, Value::Uint(class.code())),
        ]);
        let answer = self.bearer("/v1/lease", Some(&body)).await?;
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
        // The request id stays until the block is kept where a restart
        // finds it ([`Plus::lease_settled`]): until then a retry, also after
        // a restart, gets the same block (A.8).
        Ok((block, request_id))
    }

    /// The block asked for with `request_id` for this relay, boot, handle
    /// and class is kept: forget that request id, so the next request
    /// reserves a new block. Another id stored for them now (a newer
    /// request) is left alone. Whether `request_id` is no longer stored;
    /// until it is not, the next request would get that block again.
    pub fn lease_settled(
        &self,
        relay_id: &[u8; 32],
        boot_id: &[u8; 16],
        handle: &[u8; 32],
        class: Class,
        request_id: &[u8; 16],
    ) -> bool {
        let key = lease_key(relay_id, boot_id, handle, class);
        let id = hex(request_id);
        let failed = |e: &dyn std::fmt::Display| {
            applog::line(format!("Plus lease: forgetting a request id failed: {e}"));
            false
        };
        // Read under the lock writes take. A file that cannot be read is
        // not proof the id is gone: it may still be there once it reads.
        let _generation = self.file.lock().unwrap_or_else(|e| e.into_inner());
        let mut file = match self.load_checked() {
            Ok(file) => file,
            Err(e) => return failed(&e),
        };
        if file.lease_requests.get(&key) != Some(&id) {
            // Absent, or a newer request's id: nothing of this one left.
            return true;
        }
        file.lease_requests.remove(&key);
        file.version = 1;
        let bytes = match serde_json::to_vec(&file) {
            Ok(b) => b,
            Err(e) => return failed(&e),
        };
        match self.write_file(&bytes) {
            Ok(()) => true,
            // Not made durable: tried again, and then it finds the id gone.
            Err(e) => failed(&e.error),
        }
    }

    /// The stored request id for `key`, made and stored durably first if
    /// there is none.
    fn stored_request_id(&self, key: &str, lease: bool) -> Result<[u8; 16], Failure> {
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

    /// Whether this endpoint is linked.
    pub fn is_linked(&self) -> bool {
        self.load().endpoint_id.is_some()
    }

    /// A bearer `POST` for the directory and mailbox (E-L3).
    pub async fn post_bearer(&self, path: &str, body: &[u8]) -> Result<Answer, Failure> {
        self.bearer(path, Some(body)).await
    }

    /// An anonymous `POST` (directory reads).
    pub async fn post_anonymous(&self, path: &str, body: &[u8]) -> Result<Answer, Failure> {
        self.call(path, Some(body), None).await
    }

    /// A `POST` with a deposit token.
    pub async fn post_deposit(
        &self,
        path: &str,
        body: &[u8],
        token: &[u8; 32],
    ) -> Result<Answer, Failure> {
        let auth = format!("Deposit {}", base64url(token));
        self.call(path, Some(body), Some(&auth)).await
    }
}

/// The code Plus answers a token request with, signed by an endpoint it
/// unlinked.
const UNLINKED: &str = "unlinked";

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

/// What storing a link's result came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Finished {
    /// Stored, and the app told.
    Saved,
    /// The link is no longer the pending one (cancelled or replaced).
    Superseded,
    /// The file could not be saved: the link is still pending.
    NotSaved,
}

/// Waits that double from `MOUSSE_NET_PLUS_RETRY_FIRST_MS` up to
/// `MOUSSE_NET_PLUS_RETRY_MAX_MS`.
pub struct Backoff {
    next: u64,
}

impl Backoff {
    /// From the first wait.
    pub fn new() -> Self {
        Self {
            next: helper().plus_retry_first_ms(),
        }
    }

    /// The next wait.
    pub fn next(&mut self) -> Duration {
        let wait = self.next;
        self.next = (self.next.saturating_mul(2)).min(helper().plus_retry_max_ms());
        ms(wait)
    }

    /// Back to the first wait.
    pub fn reset(&mut self) {
        self.next = helper().plus_retry_first_ms();
    }
}

impl Default for Backoff {
    fn default() -> Self {
        Self::new()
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
        let mut b = Backoff::new();
        let first = b.next();
        assert_eq!(first, ms(helper().plus_retry_first_ms()));
        assert_eq!(b.next(), first * 2);
        for _ in 0..40 {
            b.next();
        }
        assert_eq!(b.next(), ms(helper().plus_retry_max_ms()));
    }

    /// After the approved link, the first client's poll task refreshes the
    /// account and writes plus.json; a test that reopens the files waits for
    /// that write (its `plus.status` event) so two live clients don't race.
    async fn account_refreshed(mut rx: tokio::sync::mpsc::UnboundedReceiver<Json>) {
        loop {
            let ev = tokio::time::timeout(std::time::Duration::from_secs(20), rx.recv())
                .await
                .expect("plus.status in time")
                .unwrap();
            if ev["ev"] == "plus.status" {
                return;
            }
        }
    }

    /// A report bound to a link is never sent under a later one, nor
    /// with its token, even when the relink is quick; the new link's report
    /// goes through.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_report_of_an_earlier_link_is_not_sent_under_the_next() {
        use crate::plus::tests::{linked, temp_dir};
        let standin = crate::plus::plus_standin::PlusStandIn::start();
        let dir = temp_dir("reportlink");
        let (plus, mut rx) = linked(&standin, &dir).await;
        let first = plus.link().expect("linked");
        assert_eq!(plus.link(), Some(first), "stable while linked");
        let report = PathReport {
            request_id: [9; 32],
            day: "20261213".into(),
            paths: Vec::new(),
            relays: Vec::new(),
        };
        plus.token(false).await.expect("a token for the first link");
        plus.unlink().await.unwrap();
        assert_eq!(plus.link(), None);
        assert_eq!(
            plus.paths_report(first, &report).await,
            Err(Failure::NotLinked)
        );
        // Relink at once on the same client.
        let started = plus.link_start().await.unwrap();
        assert!(standin
            .approve(&super::super::tests::approval(&started))
            .is_some());
        tokio::time::timeout(Duration::from_secs(20), async {
            while let Some(ev) = rx.recv().await {
                if ev["ev"] == "plus.link" && ev["state"] == "approved" {
                    return;
                }
            }
            panic!("events ended before the relink");
        })
        .await
        .expect("relinked in time");
        let second = plus.link().expect("linked again");
        assert_ne!(first, second);
        assert_eq!(
            plus.paths_report(first, &report).await,
            Err(Failure::NotLinked),
            "the earlier link's report stays out of the new link"
        );
        let (_, got) = plus.token(false).await.unwrap();
        assert_eq!(got, second, "tokens are the new link's");
        assert_eq!(
            standin.request_count("/v1/paths/report"),
            0,
            "no earlier-link report reached Plus"
        );
        // Must-fail control: the current link's report is sent and taken.
        assert_eq!(plus.paths_report(second, &report).await, Ok(()));
        assert_eq!(standin.request_count("/v1/paths/report"), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A path report Plus can't decode is refused, even with a good token
    /// (a must-fail control of the stand-in's check).
    #[tokio::test(flavor = "multi_thread")]
    async fn a_malformed_path_report_is_refused() {
        use crate::plus::tests::{linked, temp_dir};
        let standin = crate::plus::plus_standin::PlusStandIn::start();
        let dir = temp_dir("badreport");
        let (plus, _rx) = linked(&standin, &dir).await;
        let bad = map(vec![(1, Value::Bytes(vec![0; 3]))]);
        match plus.post_bearer("/v1/paths/report", &bad).await {
            Err(Failure::Plus(e)) => assert_eq!(e.code, "invalid"),
            other => panic!("accepted: {other:?}"),
        }
        assert_eq!(standin.request_count("/v1/paths/report"), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A late unlink answer for an earlier link (here after a fast relink)
    /// clears nothing and sends no `unlinked` event: the new link stays.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_late_unlink_of_an_earlier_link_keeps_the_new_one() {
        use crate::plus::tests::{linked, temp_dir};
        let standin = crate::plus::plus_standin::PlusStandIn::start();
        let dir = temp_dir("lateunlink");
        let (plus, mut rx) = linked(&standin, &dir).await;
        let first = plus.link().unwrap();
        plus.unlink().await.unwrap();
        let started = plus.link_start().await.unwrap();
        assert!(standin
            .approve(&super::super::tests::approval(&started))
            .is_some());
        tokio::time::timeout(Duration::from_secs(20), async {
            while let Some(ev) = rx.recv().await {
                if ev["ev"] == "plus.link" && ev["state"] == "approved" {
                    return;
                }
            }
            panic!("events ended before the relink");
        })
        .await
        .expect("relinked in time");
        let second = plus.link().unwrap();
        let (_, tagged) = plus.token(false).await.unwrap();
        assert_eq!(tagged, second);
        // The earlier link's unlink finishing now.
        plus.forget(first).unwrap();
        assert_eq!(plus.link(), Some(second));
        assert!(plus.status()["linked"] == true);
        while let Ok(ev) = rx.try_recv() {
            assert_ne!(ev["state"], "unlinked", "no unlink of the new link");
        }
        assert!(
            plus.token.lock().unwrap().is_some(),
            "the new link's token is kept"
        );
        // Control: the same call for the current link does clear it.
        plus.forget(second).unwrap();
        assert_eq!(plus.link(), None);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A link started while the last poll task was still ending (its
    /// approval refresh, say) is polled once that task hands off.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_link_started_while_a_poll_ends_is_still_polled() {
        use crate::plus::tests::{open, temp_dir};
        let standin = crate::plus::plus_standin::PlusStandIn::start();
        let dir = temp_dir("pollhandoff");
        let (plus, mut rx) = open(&standin, &dir);
        // An earlier poll task is still running.
        *plus.polling.lock().unwrap() = (true, false);
        let started = plus.link_start().await.unwrap();
        assert_eq!(*plus.polling.lock().unwrap(), (true, true));
        // A pending answer for an older code cannot consume this one.
        plus.finish_link("obsolete", "denied", None, None);
        assert_eq!(plus.load().link.unwrap().id, started.id);
        assert!(standin
            .approve(&super::super::tests::approval(&started))
            .is_some());
        // That task ends now.
        plus.poll_done();
        tokio::time::timeout(Duration::from_secs(20), async {
            while let Some(ev) = rx.recv().await {
                if ev["ev"] == "plus.link" && ev["state"] == "approved" {
                    return;
                }
            }
            panic!("events ended before the approval");
        })
        .await
        .expect("the new link was polled");
        assert!(plus.is_linked());
        let _ = fs::remove_dir_all(&dir);
    }

    /// A Plus key found lost (its Keychain item gone) unlinks here, is set
    /// aside with its bytes, and the next key is a new one under a new
    /// name, which a later start loads. The endpoint is not touched.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_lost_plus_key_is_set_aside_and_plus_reads_as_not_linked() {
        use crate::plus::tests::{linked, open, temp_dir};
        let standin = crate::plus::plus_standin::PlusStandIn::start();
        let dir = temp_dir("pluslost");
        let (plus, rx) = linked(&standin, &dir).await;
        account_refreshed(rx).await;
        let old = plus.key().unwrap();
        let old_record = fs::read(dir.join("plus-key.json")).unwrap();
        drop(plus);
        // The next start: the key's item is gone.
        let (plus, mut rx) = open(&standin, &dir);
        let lost = NetError::Keystore {
            failure: KeystoreFailure::IdentityLost,
            detail: "no item".into(),
        };
        let fresh = plus.key_from(Some(Err(lost))).unwrap();
        assert_ne!(fresh.public_key(), old.public_key());
        assert!(!plus.is_linked());
        assert_eq!(plus.status()["linked"], false);
        let event = rx.try_recv().unwrap();
        assert_eq!(event, json!({"ev": "plus.link", "state": "unlinked"}));
        let aside: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("plus-key.json.lost-")
            })
            .collect();
        assert_eq!(aside.len(), 1);
        assert_eq!(fs::read(aside[0].path()).unwrap(), old_record);
        // Another kind of failure decides nothing: no new key.
        let locked = NetError::Keystore {
            failure: KeystoreFailure::Locked,
            detail: "locked".into(),
        };
        assert!(plus.key_from(Some(Err(locked))).is_err());
        drop(plus);
        let (again, _rx) = open(&standin, &dir);
        assert_eq!(again.key().unwrap().public_key(), fresh.public_key());
        assert!(again.link_start().await.is_ok());
        let _ = fs::remove_dir_all(&dir);
    }

    /// A start cut short after the lost key was set aside but before the
    /// link was forgotten finishes the unlink on its next start.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_unlink_cut_short_after_the_set_aside_is_finished_next_time() {
        use crate::plus::tests::{linked, open, temp_dir};
        let standin = crate::plus::plus_standin::PlusStandIn::start();
        let dir = temp_dir("pluscut");
        let (plus, rx) = linked(&standin, &dir).await;
        account_refreshed(rx).await;
        let old = plus.key().unwrap();
        drop(plus);
        // The record went aside; plus.json still holds the link.
        IdentityStore::plus_key(&dir).set_aside(1).unwrap();
        let (plus, mut rx) = open(&standin, &dir);
        assert!(plus.is_linked());
        let fresh = plus.key().unwrap();
        assert_ne!(fresh.public_key(), old.public_key());
        assert!(!plus.is_linked());
        assert_eq!(plus.status()["linked"], false);
        let event = rx.try_recv().unwrap();
        assert_eq!(event, json!({"ev": "plus.link", "state": "unlinked"}));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_platform_names_os_and_architecture() {
        let p = platform();
        assert!(!p.is_empty() && p.len() <= 64 && p.contains(' '));
    }
}
