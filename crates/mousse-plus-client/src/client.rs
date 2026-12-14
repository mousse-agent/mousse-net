//! The helper's Plus client (design A.3 to A.8, E-L2): linking with a code
//! the user types in the browser, access tokens, account and usage (cached
//! on disk and shown at once), unlinking, relay admission tokens and lease
//! blocks with request ids stored before they are sent.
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
use mousse_net_io::rng::random_bytes;
use mousse_net_io::store::{hex, unhex, write_atomic};
use mousse_net_io::Clock;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as Json};
use tokio::sync::mpsc;

use super::http::{Origin, Transport, TransportError};
use super::proto::{
    self, map, AdmissionToken, Answer, BadAnswer, Block, Class, PlusError, PlusSigner,
};
use crate::{ms, Log, Settings};

/// The client's file, in the endpoint's folder.
pub const PLUS_FILE: &str = "plus.json";

/// See [`Plus::on_link_change`].
pub type LinkHook = Arc<dyn Fn() + Send + Sync>;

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

    /// Whether this endpoint is no longer linked: never linked, or Plus
    /// refused its credential even after a fresh token (unlinked, or the
    /// account was closed).
    pub fn is_signed_out(&self) -> bool {
        matches!(self, Failure::NotLinked) || matches!(self, Failure::Plus(e) if e.status == 401)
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
            Failure::Local(e) => f.write_str(e),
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
    clock: Arc<dyn Clock>,
    keys: Box<dyn PlusKeyStore>,
    key: Mutex<Option<Arc<dyn PlusSigner>>>,
    settings: Settings,
    log: Log,
    /// The bearer token, with the endpoint it was minted for and its
    /// expiry.
    token: Mutex<Option<([u8; 16], String, u64)>>,
    file: Mutex<()>,
    events: mpsc::UnboundedSender<Json>,
    polling: Mutex<bool>,
    /// Plus could not be reached since this time (Unix seconds).
    outage: Mutex<Option<u64>>,
    /// The account kind a new link declares (account trust, API 1.1).
    link_kind: Mutex<Option<u64>>,
    /// Told before the link changes (approval, unlink, a forgotten link).
    link_hook: Mutex<Option<LinkHook>>,
    /// Every change of the link held (approval, unlink, forgetting) runs
    /// under this lock: the check of which link is held, the hook and the
    /// change, as one step.
    link_mutation: Mutex<()>,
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
    /// nothing from the network.
    #[allow(clippy::too_many_arguments)]
    pub fn open(
        url: Option<&str>,
        dir: &Path,
        clock: Arc<dyn Clock>,
        keys: Box<dyn PlusKeyStore>,
        settings: Settings,
        log: Log,
        events: mpsc::UnboundedSender<Json>,
    ) -> Result<Option<Arc<Self>>, String> {
        let Some(url) = url else {
            return Ok(None);
        };
        let transport = Transport::new(Origin::parse(url)?, &settings)?;
        let plus = Arc::new(Self {
            dir: dir.to_path_buf(),
            transport,
            clock,
            keys,
            key: Mutex::new(None),
            settings,
            log,
            token: Mutex::new(None),
            file: Mutex::new(()),
            events,
            polling: Mutex::new(false),
            outage: Mutex::new(None),
            link_kind: Mutex::new(None),
            link_hook: Mutex::new(None),
            link_mutation: Mutex::new(()),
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
        let mut file = self.load();
        let out = change(&mut file);
        file.version = 1;
        let bytes = serde_json::to_vec(&file).map_err(|e| Failure::Local(e.to_string()))?;
        write_atomic(&self.path(), &bytes).map_err(|e| Failure::Local(e.to_string()))?;
        Ok(out)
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
        match loaded {
            KeyLoad::Key(key) => Ok(key),
            KeyLoad::Failed(e) => Err(e),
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
        }
        .map_err(|e| Failure::Local(format!("Plus key: {e}")))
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
            .map_err(|e| Failure::Local(format!("Plus key: {e}")))
    }

    /// Whoever binds work to the link (account trust) is told before the
    /// link changes: the hook runs while the old link is still the one held,
    /// and the change is made only after it returns.
    pub fn on_link_change(&self, hook: LinkHook) {
        *self.link_hook.lock().unwrap_or_else(|e| e.into_inner()) = Some(hook);
    }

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

    /// Forget the link made with a lost key.
    fn forget_link(&self) -> Result<(), Failure> {
        let _change = self.link_mutation.lock().unwrap_or_else(|e| e.into_inner());
        self.link_changing();
        *self.token.lock().unwrap_or_else(|e| e.into_inner()) = None;
        self.update(|f| {
            f.endpoint_id = None;
            f.link = None;
            f.account = None;
            f.usage = None;
            f.link_result = None;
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
        self.call_at(path, body, auth, 0, Duration::ZERO).await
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
    ) -> Result<Answer, Failure> {
        self.call_gated(path, body, auth, minor, extra, None).await
    }

    /// [`Plus::call_at`] with a transport gate (asked right before the
    /// request is written); a withdrawn request is `NotLinked` and says
    /// nothing about whether Plus can be reached.
    async fn call_gated(
        &self,
        path: &str,
        body: Option<&[u8]>,
        auth: Option<&str>,
        minor: u32,
        extra: Duration,
        gate: Option<crate::http::Gate<'_>>,
    ) -> Result<Answer, Failure> {
        let response = self
            .transport
            .request_gated(path, body, auth, minor, extra, gate)
            .await;
        if matches!(response, Err(TransportError::Withdrawn)) {
            return Err(Failure::NotLinked);
        }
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

    fn linked_id(&self) -> Result<[u8; 16], Failure> {
        let file = self.load();
        let id = file.endpoint_id.ok_or(Failure::NotLinked)?;
        unhex(&id)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| Failure::Local("stored endpoint id".into()))
    }

    /// A bearer token for the linked endpoint; with `only`, for that
    /// endpoint and no other (`NotLinked` once the link has moved on).
    async fn token(&self, fresh: bool, only: Option<[u8; 16]>) -> Result<String, Failure> {
        let now = self.now();
        let linked = self.linked_id()?;
        if only.is_some_and(|e| e != linked) {
            return Err(Failure::NotLinked);
        }
        if !fresh {
            if let Some((ep, t, exp)) = self.token.lock().unwrap_or_else(|e| e.into_inner()).clone()
            {
                if ep == linked && now < exp {
                    return Ok(t);
                }
            }
        }
        // The key first: a lost one unlinks.
        let key = self.key()?;
        let endpoint = linked;
        let nonce = random_bytes::<16>();
        let body =
            proto::token_request(&*key, &endpoint, &self.transport.origin().text, now, &nonce)
                .map_err(|e| Failure::Local(format!("Plus key: {e}")))?;
        let answer = self.call("/v1/token", Some(&body), None).await?;
        let token = answer.text(1)?;
        let expires = answer.uint(2)?;
        *self.token.lock().unwrap_or_else(|e| e.into_inner()) =
            Some((endpoint, token.clone(), expires));
        if only.is_some() && self.linked_id().ok() != Some(endpoint) {
            return Err(Failure::NotLinked);
        }
        Ok(token)
    }

    /// A request with a bearer token; a refused token is renewed once.
    async fn bearer(&self, path: &str, body: Option<&[u8]>) -> Result<Answer, Failure> {
        self.bearer_at(path, body, 0, Duration::ZERO).await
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
    ) -> Result<Answer, Failure> {
        self.bearer_bound(path, body, minor, extra, None).await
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
    ) -> Result<Answer, Failure> {
        let only = bound.map(|(endpoint, _)| endpoint);
        let open = || match bound {
            Some((endpoint, fence)) => self.linked_id().ok() == Some(endpoint) && fence(),
            None => true,
        };
        let still = || {
            if open() {
                Ok(())
            } else {
                Err(Failure::NotLinked)
            }
        };
        // Asked again by the transport once connected, right before the
        // request is written.
        let gate: Option<crate::http::Gate<'_>> = bound.map(|_| &open as _);
        still()?;
        let token = self.token(false, only).await?;
        still()?;
        let auth = format!("Bearer {token}");
        match self
            .call_gated(path, body, Some(&auth), minor, extra, gate)
            .await
        {
            Err(Failure::Plus(e)) if e.status == 401 => {
                still()?;
                let token = self.token(true, only).await?;
                still()?;
                let auth = format!("Bearer {token}");
                self.call_gated(path, body, Some(&auth), minor, extra, gate)
                    .await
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
            })),
            "link_result": file.link_result,
            "account": file.account,
            "usage": file.usage,
            "fetched_at": file.fetched_at,
            "unreachable_since": outage,
        })
    }

    /// `plus.link.start`: ask Plus for a code. The app shows it and opens
    /// the verify URL; the user types the code there. Polling runs in the
    /// background until Plus answers approved, denied, expired or
    /// `not_found`, never stopping at the helper's own copy of the expiry.
    pub async fn link_start(self: &Arc<Self>) -> Result<StoredLink, Failure> {
        let key = self.key()?;
        let mut fields = vec![
            (1, Value::Bytes(key.public_key().as_bytes().to_vec())),
            (2, Value::Text(platform())),
        ];
        let kind = *self.link_kind.lock().unwrap_or_else(|e| e.into_inner());
        let answer = match kind {
            // Account trust: the approval page shows what this device is
            // (docs/account-trust-design.md §4.4). A server without it
            // answers `version`; link as before.
            Some(kind) => {
                let mut with_kind = fields.clone();
                with_kind.push((3, Value::Uint(kind)));
                let body = map(with_kind);
                match self
                    .call_at("/v1/link/start", Some(&body), None, 1, Duration::ZERO)
                    .await
                {
                    Err(e) if e.is_unsupported() => {
                        let body = map(std::mem::take(&mut fields));
                        self.call("/v1/link/start", Some(&body), None).await?
                    }
                    other => other?,
                }
            }
            None => {
                let body = map(fields);
                self.call("/v1/link/start", Some(&body), None).await?
            }
        };
        let link = StoredLink {
            id: hex(&answer.fixed::<16>(1)?),
            user_code: answer.text(2)?,
            verify_url: answer.text(3)?,
            expires_at: answer.uint(4)?,
            poll_ms: answer.uint(5)?,
        };
        self.update(|f| {
            f.link = Some(link.clone());
            f.link_result = None;
        })?;
        self.spawn_poll();
        Ok(link)
    }

    /// Declare this device's account kind on every new link (0 client app,
    /// 1 computer; docs/account-trust-design.md §3).
    pub fn set_link_kind(&self, kind: u64) {
        *self.link_kind.lock().unwrap_or_else(|e| e.into_inner()) = Some(kind);
    }

    /// `plus.link.cancel`: stop polling and forget the link.
    pub fn link_cancel(&self) -> Result<(), Failure> {
        self.update(|f| {
            f.link = None;
        })
    }

    fn spawn_poll(self: &Arc<Self>) {
        {
            let mut polling = self.polling.lock().unwrap_or_else(|e| e.into_inner());
            if *polling {
                return;
            }
            *polling = true;
        }
        let plus = self.clone();
        tokio::spawn(async move {
            plus.poll_link().await;
            *plus.polling.lock().unwrap_or_else(|e| e.into_inner()) = false;
        });
    }

    async fn poll_link(self: &Arc<Self>) {
        let mut backoff = Backoff::new(&self.settings);
        loop {
            let Some(link) = self.load().link else {
                return;
            };
            let Ok(id) = unhex(&link.id).map(|b| <[u8; 16]>::try_from(b.as_slice())) else {
                return;
            };
            let Ok(id) = id else {
                return;
            };
            let key = match self.key() {
                Ok(k) => k,
                Err(e) => {
                    (self.log)(&format!("Plus link: {e}"));
                    return;
                }
            };
            // A lost key ended the link it was started with.
            if self.load().link.is_none() {
                return;
            }
            let body = match proto::link_poll(&*key, &id, self.now()) {
                Ok(body) => body,
                Err(e) => {
                    // A platform key can fail for a moment (a locked keystore):
                    // the link stays pending, so wait and sign again.
                    (self.log)(&format!("Plus link: Plus key: {e}"));
                    tokio::time::sleep(backoff.next()).await;
                    continue;
                }
            };
            let wait = match self.call("/v1/link/poll", Some(&body), None).await {
                Ok(answer) => {
                    backoff.reset();
                    match answer.uint(1).unwrap_or(0) {
                        0 => ms(link.poll_ms.max(1)),
                        1 => {
                            let endpoint = answer.fixed::<16>(2).ok();
                            self.finish_link("approved", endpoint);
                            let plus = self.clone();
                            let _ = plus.refresh().await;
                            return;
                        }
                        2 => return self.finish_link("denied", None),
                        _ => return self.finish_link("expired", None),
                    }
                }
                Err(Failure::Plus(e)) if e.code == "not_found" => {
                    return self.finish_link("gone", None);
                }
                Err(e) if e.is_transient() || matches!(e, Failure::Transport(_)) => e
                    .retry_after()
                    .unwrap_or_else(|| backoff.next())
                    .max(ms(link.poll_ms.max(1))),
                Err(e) => {
                    // A stale or refused poll (clock skew): try again later,
                    // the result stays readable at Plus until it expires.
                    (self.log)(&format!("Plus link poll: {e}"));
                    backoff.next()
                }
            };
            tokio::time::sleep(wait).await;
        }
    }

    fn finish_link(&self, result: &str, endpoint: Option<[u8; 16]>) {
        let _change = self.link_mutation.lock().unwrap_or_else(|e| e.into_inner());
        if endpoint.is_some() {
            self.link_changing();
        }
        let saved = self.update(|f| {
            f.link = None;
            f.link_result = Some(result.to_owned());
            if let Some(id) = endpoint {
                f.endpoint_id = Some(hex(&id));
            }
        });
        if let Err(e) = saved {
            (self.log)(&format!("Plus link: {e}"));
        }
        (self.log)(&format!("Plus link: {result}"));
        self.event(json!({"ev": "plus.link", "state": result}));
    }

    // ----- Account ---------------------------------------------------------

    /// `GET /v1/account` and `GET /v1/usage`, cached on disk; then a
    /// `plus.status` event.
    pub async fn refresh(&self) -> Result<Json, Failure> {
        let account = self.bearer("/v1/account", None).await?;
        let usage = self.bearer("/v1/usage", None).await?;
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
        let mut backoff = Backoff::new(&self.settings);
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
    /// go at Plus; grants and pins here are untouched.
    ///
    /// Bound to the link it started with: sent with that link's bearer,
    /// and here it clears that link only, if it is still the one held when
    /// Plus answers (a newer link approved meanwhile stays, its binding
    /// untouched).
    pub async fn unlink(&self) -> Result<(), Failure> {
        let start = self.linked_id()?;
        let body = map(vec![(1, Value::Bytes(random_bytes::<16>().to_vec()))]);
        let always = || true;
        self.bearer_bound(
            "/v1/endpoint/unlink",
            Some(&body),
            0,
            Duration::ZERO,
            Some((start, &always)),
        )
        .await?;
        let _change = self.link_mutation.lock().unwrap_or_else(|e| e.into_inner());
        if self.linked_id().ok() != Some(start) {
            return Ok(());
        }
        self.link_changing();
        *self.token.lock().unwrap_or_else(|e| e.into_inner()) = None;
        self.update(|f| {
            f.endpoint_id = None;
            f.account = None;
            f.usage = None;
            f.link_result = None;
            f.lease_requests.clear();
            f.admission_requests.clear();
        })?;
        self.event(json!({"ev": "plus.link", "state": "unlinked"}));
        Ok(())
    }

    // ----- Relay admission and leases (A.7, A.8) ----------------------------

    /// The fleet (`GET /v1/relays`): `(identity key, region, endpoints)`.
    pub async fn relays(&self) -> Result<Vec<(Vec<u8>, String, Vec<String>)>, Failure> {
        let answer = self.bearer("/v1/relays", None).await?;
        let mut out = Vec::new();
        for r in answer.maps(1)? {
            let endpoints = r
                .array(3)?
                .into_iter()
                .filter_map(|v| match v {
                    Value::Text(t) => Some(t),
                    _ => None,
                })
                .collect();
            out.push((r.bytes(1)?, r.text(2).unwrap_or_default(), endpoints));
        }
        Ok(out)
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
        let proof = proto::handle_proof(registration, relay_id, &endpoint);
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
            || token.handle != proto::handle(relay_id, &registration.public_key())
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
    /// every retry, also after a restart, until a block arrives (A.8).
    pub async fn lease(
        &self,
        relay_id: &[u8; 32],
        boot_id: &[u8; 16],
        handle: &[u8; 32],
        class: Class,
    ) -> Result<Block, Failure> {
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
        self.update(|f| {
            f.lease_requests.remove(&key);
        })?;
        Ok(block)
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

    /// This endpoint's id as the local link records it, without asking
    /// Plus: `None` when not linked.
    pub fn endpoint_id(&self) -> Option<[u8; 16]> {
        self.linked_id().ok()
    }

    /// Whether this endpoint is linked.
    pub fn is_linked(&self) -> bool {
        self.load().endpoint_id.is_some()
    }

    /// A bearer `POST` for the directory and mailbox (E-L3).
    pub async fn post_bearer(&self, path: &str, body: &[u8]) -> Result<Answer, Failure> {
        self.bearer(path, Some(body)).await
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
        still: &(dyn Fn() -> bool + Sync),
    ) -> Result<Answer, Failure> {
        self.bearer_bound(path, Some(body), 0, Duration::ZERO, Some((endpoint, still)))
            .await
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
        key: SoftwareKey,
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
            KeyLoad::Key(Arc::new(FlakySigner(
                self.key.clone(),
                self.failures.clone(),
            )))
        }
        fn has_set_aside(&self) -> bool {
            false
        }
        fn create(&self, _fresh: bool) -> Result<Arc<dyn PlusSigner>, String> {
            Err("unused".into())
        }
        fn set_aside(&self, _now: u64) -> Result<(), String> {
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
            key: SoftwareKey::generate(&mut mousse_net_io::rng::os_rng()),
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
        )
        .unwrap()
        .unwrap();
        let link = plus.link_start().await.unwrap();
        // The next three signatures fail; the poll goes on after them.
        failures.store(3, Ordering::SeqCst);
        assert!(standin.approve(&link.user_code).is_some());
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
            key: SoftwareKey::generate(&mut mousse_net_io::rng::os_rng()),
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
        )
        .unwrap()
        .unwrap();
        let link = plus.link_start().await.unwrap();
        standin.approve(&link.user_code).unwrap();
        loop {
            let ev = tokio::time::timeout(Duration::from_secs(20), rx.recv())
                .await
                .expect("plus.link in time")
                .unwrap();
            if ev["ev"] == "plus.link" {
                break;
            }
        }
        let me = plus.endpoint_id().unwrap();
        let list = proto::map(vec![]);
        let always = || true;
        // Another endpoint: no token, no request.
        let mut other = me;
        other[0] ^= 1;
        let r = plus
            .post_bearer_for(other, "/v1/dir/list", &list, &always)
            .await;
        assert!(matches!(r, Err(Failure::NotLinked)), "{:?}", r.err());
        assert_eq!(standin.request_count("/v1/token"), 0);
        assert_eq!(standin.request_count("/v1/dir/list"), 0);
        // Its own endpoint: sent.
        plus.post_bearer_for(me, "/v1/dir/list", &list, &always)
            .await
            .unwrap();
        assert_eq!(standin.request_count("/v1/dir/list"), 1);
        // The fence gone before the call: nothing sent.
        let never = || false;
        let r = plus
            .post_bearer_for(me, "/v1/dir/list", &list, &never)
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
        let r = plus.post_bearer_for(me, "/v1/dir/list", &list, &once).await;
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
            key: SoftwareKey::generate(&mut mousse_net_io::rng::os_rng()),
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
        )
        .unwrap()
        .unwrap();
        let seen: Arc<StdMutex<Vec<Option<[u8; 16]>>>> = Arc::default();
        let (s, p) = (seen.clone(), plus.clone());
        plus.on_link_change(Arc::new(move || s.lock().unwrap().push(p.endpoint_id())));
        let link = plus.link_start().await.unwrap();
        standin.approve(&link.user_code).unwrap();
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
            key: SoftwareKey::generate(&mut mousse_net_io::rng::os_rng()),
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
        standin.approve(&link.user_code).unwrap();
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
        let new = standin.approve(&link.user_code).unwrap();
        assert_ne!(new, old);
        approved(&mut rx).await;
        assert_eq!(plus.endpoint_id(), Some(new));
        unlink.await.unwrap().unwrap();
        // The new link stays, and only its approval ended a binding.
        assert_eq!(plus.endpoint_id(), Some(new));
        assert_eq!(*seen.lock().unwrap(), vec![Some(old)]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_platform_names_os_and_architecture() {
        let p = platform();
        assert!(!p.is_empty() && p.len() <= 64 && p.contains(' '));
    }
}
