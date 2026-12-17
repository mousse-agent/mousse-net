//! One Allow for chosen computers (`docs/account-trust-design.md` §16):
//! what this computer keeps for sharing an account phone's Allow with the
//! account's other computers, and the worker that posts it to Plus.
//!
//! - **Outbox.** An Allow with `computers` signs an approval and queues it
//!   here; the worker posts it until Plus answers, with the usual back-off,
//!   so a crash or an offline Plus still delivers it. Each entry is bound
//!   to the Plus link it was signed under and posts only on that link.
//! - **Label.** This computer's name for the account's other devices
//!   (display only, never signed), posted now and after each new link.
//! - **Labels and support.** What the last `account/approvals` answer said:
//!   the other computers' labels, and whether this Plus serves the routes.
//!
//! None of this is trust state: it lives in its own file
//! (`account-shared.json`), never in `account.json`, whose damage rules
//! would otherwise make a lost label or outbox look like lost trust. An
//! unreadable file starts empty (logged): the other computers then keep
//! asking, which fails safe.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mousse_net_io::rng::random_bytes;
use mousse_net_io::store::{hex, unhex, write_atomic};
use mousse_plus_client::Backoff;
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::{Failure, Plus};
use crate::applog;
use crate::engine::Engine;

/// The file, in the endpoint's folder.
pub const SHARED_FILE: &str = "account-shared.json";

const SHARED_VERSION: u32 = 1;

/// How often the worker looks again with nothing to do (a new link needs
/// the label again).
const IDLE: Duration = Duration::from_secs(30);

#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct SharedFile {
    version: u32,
    /// The name this computer shows the account's other devices.
    #[serde(default)]
    label: Option<String>,
    /// The link (endpoint, hex) the label was last posted on.
    #[serde(default)]
    label_posted: Option<String>,
    /// Approvals not yet taken by Plus, oldest first.
    #[serde(default)]
    outbox: Vec<Outgoing>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Outgoing {
    /// The request id (hex, 16 bytes): the same on every retry.
    id: String,
    /// The approval card it answered.
    request: String,
    /// The Plus link (endpoint, hex) it was signed under: posted only there.
    link: String,
    /// The signed approval envelope (hex).
    envelope: String,
}

/// Sharing state, held by [`super::account::Account`].
pub struct Shared {
    path: PathBuf,
    file: Mutex<SharedFile>,
    wake: tokio::sync::Notify,
    /// 0 unknown, 1 served, 2 not served (an older Plus).
    supported: AtomicU64,
    /// The account's computers' labels, by endpoint, from the last answer.
    labels: Mutex<BTreeMap<[u8; 16], String>>,
    /// Approvals the last fetch did not apply (`sharedIgnored`).
    ignored: AtomicU64,
    /// The account binding (host epoch) approvals were last fetched in.
    fetched: Mutex<Option<u64>>,
}

impl Shared {
    /// The sharing state kept in `dir`.
    pub fn load(dir: &Path) -> Self {
        let path = dir.join(SHARED_FILE);
        let file = match std::fs::read(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => {
                applog::line(format!("account sharing: {SHARED_FILE} unreadable: {e}"));
                None
            }
            Ok(bytes) => match serde_json::from_slice::<SharedFile>(&bytes) {
                Ok(f) if f.version == SHARED_VERSION => Some(f),
                Ok(f) => {
                    applog::line(format!(
                        "account sharing: {SHARED_FILE} has format {}; starting empty",
                        f.version
                    ));
                    None
                }
                Err(e) => {
                    applog::line(format!(
                        "account sharing: {SHARED_FILE} malformed ({e}); starting empty"
                    ));
                    None
                }
            },
        };
        Self {
            path,
            file: Mutex::new(file.unwrap_or(SharedFile {
                version: SHARED_VERSION,
                ..SharedFile::default()
            })),
            wake: tokio::sync::Notify::new(),
            supported: AtomicU64::new(0),
            labels: Mutex::new(BTreeMap::new()),
            ignored: AtomicU64::new(0),
            fetched: Mutex::new(None),
        }
    }

    fn file(&self) -> std::sync::MutexGuard<'_, SharedFile> {
        self.file.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Change the file in memory and save it. The change stays in memory
    /// when the save fails (logged): it is not trust state.
    fn change(&self, change: impl FnOnce(&mut SharedFile)) -> Result<(), String> {
        let mut f = self.file();
        change(&mut f);
        let bytes = serde_json::to_vec_pretty(&*f).map_err(|e| e.to_string())?;
        write_atomic(&self.path, &bytes).map_err(|e| {
            applog::line(format!("account sharing: {SHARED_FILE} not saved: {e}"));
            e.to_string()
        })
    }

    /// Queue a signed approval for card `request`, signed under `link`.
    pub fn queue(&self, request: &str, link: [u8; 16], envelope: &[u8]) {
        let entry = Outgoing {
            id: hex(&random_bytes::<16>()),
            request: request.to_owned(),
            link: hex(&link),
            envelope: hex(envelope),
        };
        // Kept in memory even when the save fails: posted while this run
        // lasts.
        let _ = self.change(|f| f.outbox.push(entry));
        self.wake.notify_one();
    }

    /// Set this computer's label (already checked); posted at once.
    pub fn set_label(&self, label: &str) -> Result<(), String> {
        let changed = self.file().label.as_deref() != Some(label);
        let saved = if changed {
            self.change(|f| {
                f.label = Some(label.to_owned());
                f.label_posted = None;
            })
        } else {
            Ok(())
        };
        self.wake.notify_one();
        saved
    }

    /// Whether Plus serves sharing: `None` until known.
    pub fn supported(&self) -> Option<bool> {
        match self.supported.load(Ordering::SeqCst) {
            1 => Some(true),
            2 => Some(false),
            _ => None,
        }
    }

    pub(crate) fn set_supported(&self, on: bool) {
        self.supported
            .store(if on { 1 } else { 2 }, Ordering::SeqCst);
    }

    /// The label of computer `endpoint`, if it set one.
    pub fn label_of(&self, endpoint: &[u8; 16]) -> Option<String> {
        self.labels
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(endpoint)
            .cloned()
    }

    pub(crate) fn set_labels(&self, labels: Vec<([u8; 16], String)>) {
        *self.labels.lock().unwrap_or_else(|e| e.into_inner()) = labels.into_iter().collect();
    }

    /// Approvals the last fetch did not apply.
    pub fn ignored(&self) -> u64 {
        self.ignored.load(Ordering::SeqCst)
    }

    pub(crate) fn set_ignored(&self, n: u64) {
        self.ignored.store(n, Ordering::SeqCst);
    }

    /// Whether approvals were fetched in binding `epoch` yet.
    pub(crate) fn fetched_in(&self, epoch: u64) -> bool {
        *self.fetched.lock().unwrap_or_else(|e| e.into_inner()) == Some(epoch)
    }

    /// Approvals were fetched in binding `epoch`.
    pub(crate) fn note_fetched(&self, epoch: u64) {
        *self.fetched.lock().unwrap_or_else(|e| e.into_inner()) = Some(epoch);
    }
}

/// The posting worker: runs while the helper runs.
pub async fn run(engine: Arc<Engine>, plus: Arc<Plus>, shared: Arc<Shared>) {
    let mut backoff = Backoff::new(&super::settings());
    loop {
        let pause = match post_all(&engine, &plus, &shared).await {
            Ok(()) => {
                backoff.reset();
                IDLE
            }
            Err(e) => {
                applog::line(format!("account sharing: {e}"));
                e.retry_after().unwrap_or_else(|| backoff.next())
            }
        };
        tokio::select! {
            () = shared.wake.notified() => {}
            () = tokio::time::sleep(pause) => {}
        }
    }
}

/// What to do with an entry after Plus answered.
enum Outcome {
    /// Taken (or given up): out of the outbox, with the event.
    Done(Option<String>),
    /// Try again later.
    Retry(Failure),
}

fn outcome(answer: Result<(), Failure>, shared: &Shared) -> Outcome {
    match answer {
        Ok(()) => {
            shared.set_supported(true);
            Outcome::Done(None)
        }
        Err(e) if e.is_unsupported() => {
            shared.set_supported(false);
            Outcome::Done(Some("unsupported".into()))
        }
        // Not linked (or the link moved on), unreachable, busy: kept until
        // Plus answers.
        Err(e) if e.is_transient() || e.is_signed_out() => Outcome::Retry(e),
        Err(e) => Outcome::Done(Some(e.word())),
    }
}

/// Post every approval queued for the link held now, then the label.
async fn post_all(engine: &Engine, plus: &Plus, shared: &Shared) -> Result<(), Failure> {
    let Some(link) = plus.endpoint_id() else {
        return Ok(());
    };
    let link_hex = hex(&link);
    let still = || plus.endpoint_id() == Some(link);
    // An approval signed under another link names that link as its
    // approver: Plus would refuse it from this one.
    let stale: Vec<Outgoing> = {
        let f = shared.file();
        f.outbox
            .iter()
            .filter(|o| o.link != link_hex)
            .cloned()
            .collect()
    };
    if !stale.is_empty() {
        let _ = shared.change(|f| f.outbox.retain(|o| o.link == link_hex));
        for o in stale {
            ended(engine, &o.request, Some("link_moved".into()));
        }
    }
    loop {
        let next = shared.file().outbox.first().cloned();
        let Some(o) = next else { break };
        let (Ok(id), Ok(envelope)) = (unhex(&o.id), unhex(&o.envelope)) else {
            let _ = shared.change(|f| f.outbox.retain(|x| x != &o));
            ended(engine, &o.request, Some("local".into()));
            continue;
        };
        let Ok(id) = <[u8; 16]>::try_from(id.as_slice()) else {
            let _ = shared.change(|f| f.outbox.retain(|x| x != &o));
            ended(engine, &o.request, Some("local".into()));
            continue;
        };
        let answer = plus.account_approval_for(link, &still, id, &envelope).await;
        match outcome(answer, shared) {
            Outcome::Done(error) => {
                let _ = shared.change(|f| f.outbox.retain(|x| x != &o));
                ended(engine, &o.request, error);
            }
            Outcome::Retry(e) => return Err(e),
        }
    }
    let label = {
        let f = shared.file();
        f.label
            .clone()
            .filter(|_| f.label_posted.as_deref() != Some(&link_hex))
    };
    if let Some(label) = label {
        let answer = plus
            .account_label_for(link, &still, random_bytes::<16>(), &label)
            .await;
        match outcome(answer, shared) {
            Outcome::Done(error) => {
                if let Some(e) = error {
                    applog::line(format!("account sharing: label not taken: {e}"));
                }
                let _ = shared.change(|f| f.label_posted = Some(link_hex.clone()));
            }
            Outcome::Retry(e) => return Err(e),
        }
    }
    Ok(())
}

/// `account.shared {request, state, error?}`.
fn ended(engine: &Engine, request: &str, error: Option<String>) {
    let mut ev = json!({
        "ev": "account.shared",
        "request": request,
        "state": if error.is_none() { "sent" } else { "failed" },
    });
    if let Some(e) = error {
        ev["error"] = json!(e);
    }
    engine.event(ev);
}
