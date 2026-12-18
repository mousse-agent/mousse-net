//! One Allow for chosen computers (`docs/account-trust-design.md` §16):
//! what this computer keeps for sharing an account phone's Allow with the
//! account's other computers, and the worker that posts it to Plus.
//!
//! - **Outbox.** An Allow with `computers` signs an approval and keeps it
//!   here *before* the Allow is made on this computer; the worker posts it
//!   until Plus answers, with the usual back-off, so a crash or an offline
//!   Plus still delivers it. Each entry is bound to the Plus link it was
//!   signed under and posts only on that link, and only once this
//!   computer's own Allow of the phone is on record: an entry a crash left
//!   behind before that Allow landed is dropped, never posted.
//! - **Fresh.** Plus takes an approval only near its `issued at`. One kept
//!   longer than [`RESIGN_AFTER`] (a long outage), or one Plus refuses as
//!   `invalid`, is checked again against the installed list and signed
//!   anew (once for `invalid`); it is dropped only when the phone or every
//!   ticked computer has left.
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

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mousse_net_core::account::{
    AccountKind, Approval, EndpointId, Me, SignedApproval, VerifiedList,
};
use mousse_net_core::time::UnixTime;
use mousse_net_io::rng::random_bytes;
use mousse_net_io::store::{hex, unhex, write_atomic};
use mousse_plus_client::Backoff;
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::account::Account;
use super::{Failure, Plus};
use crate::applog;
use crate::engine::Engine;

/// The file, in the endpoint's folder.
pub const SHARED_FILE: &str = "account-shared.json";

const SHARED_VERSION: u32 = 1;

/// How often the worker looks again with nothing to do (a new link needs
/// the label again).
const IDLE: Duration = Duration::from_secs(30);

/// An approval kept longer than this (seconds) is checked again and signed
/// anew before it is posted: half of the 600 s Plus allows around `issued
/// at`, so an outage of any length never makes Plus refuse it.
pub const RESIGN_AFTER: u64 = 300;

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
    /// Already signed anew after Plus refused it as `invalid`: a second
    /// `invalid` gives up.
    #[serde(default)]
    resigned: bool,
    /// The Allow it shares (16 bytes, hex): posted only while this
    /// computer's choice for the phone carries the same intent. Kept
    /// through new request ids and new signatures.
    #[serde(default)]
    intent: Option<String>,
    /// The canonical digest of what this entry may say ([`intent_digest`]:
    /// phone, account, approver, role, ticked computers and the Allow's
    /// intent), hex. The envelope is checked against it before every post
    /// and re-sign, so an entry whose signed body is not the very Allow it
    /// was kept for is dropped, never posted; one kept before the digest
    /// existed (absent) is dropped too. Local only: the signed approval
    /// keeps its closed 8-field map.
    #[serde(default)]
    bound: Option<String>,
}

/// The domain of [`intent_digest`].
const INTENT_DOMAIN: &[u8] = b"mousse-shared-allow-intent-v1";

/// `SHA-256(domain ‖ intent ‖ account ‖ approver ‖ client endpoint ‖ client
/// identity ‖ len(role) ‖ role ‖ count ‖ targets…)`: everything an approval
/// says but its `issued at` (which a re-sign moves), bound to the Allow
/// (`intent`) it shares. Fixed-width fields and length prefixes keep it
/// unambiguous.
pub fn intent_digest(intent: &[u8; 16], a: &Approval) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(INTENT_DOMAIN);
    h.update(intent);
    h.update(a.account.0);
    h.update(a.approver.0);
    h.update(a.client.0);
    h.update(a.client_identity.as_bytes());
    let role = a.role.as_str().as_bytes();
    h.update((role.len() as u32).to_be_bytes());
    h.update(role);
    h.update((a.targets.len() as u32).to_be_bytes());
    for t in &a.targets {
        h.update(t.0);
    }
    h.finalize().into()
}

/// Whether entry `o` still says exactly the Allow it was kept for: its
/// intent and digest are present, and `approval` hashes to that digest.
fn bound_to(o: &Outgoing, approval: &Approval) -> bool {
    let intent = o
        .intent
        .as_deref()
        .and_then(|i| unhex(i).ok())
        .and_then(|b| <[u8; 16]>::try_from(b.as_slice()).ok());
    let bound = o.bound.as_deref().and_then(|b| unhex(b).ok());
    match (intent, bound) {
        (Some(intent), Some(bound)) => bound == intent_digest(&intent, approval),
        _ => false,
    }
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
    /// Outbox entries kept by an Allow still in progress in this run: not
    /// posted until it ends ([`Shared::commit`], [`Shared::abandon`]).
    preparing: Mutex<HashSet<String>>,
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
            preparing: Mutex::new(HashSet::new()),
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

    fn preparing(&self) -> std::sync::MutexGuard<'_, HashSet<String>> {
        self.preparing.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Keep a signed approval for card `request`, signed under `link`,
    /// before the Allow it shares is made here: saved, or nothing is kept
    /// (`Err`, and nothing will be shared). Not posted until
    /// [`Shared::commit`]; [`Shared::abandon`] takes it back.
    pub fn prepare(
        &self,
        request: &str,
        link: [u8; 16],
        envelope: &[u8],
        intent: [u8; 16],
    ) -> Result<String, String> {
        let approval = SignedApproval::own_approval(envelope).map_err(|e| e.to_string())?;
        let id = hex(&random_bytes::<16>());
        let entry = Outgoing {
            id: id.clone(),
            request: request.to_owned(),
            link: hex(&link),
            envelope: hex(envelope),
            resigned: false,
            intent: Some(hex(&intent)),
            bound: Some(hex(&intent_digest(&intent, &approval))),
        };
        if save_fails_for_tests() {
            return Err("save refused (test)".into());
        }
        self.preparing().insert(id.clone());
        let saved = self.change(|f| f.outbox.push(entry));
        if let Err(e) = saved {
            self.preparing().remove(&id);
            let _ = self.change(|f| f.outbox.retain(|o| o.id != id));
            return Err(e);
        }
        crash_for_tests("MOUSSE_HELPER_TEST_ACCOUNT_SHARED_CRASH");
        Ok(id)
    }

    /// The Allow of entry `id` is made: post it.
    pub fn commit(&self, id: &str) {
        self.preparing().remove(id);
        self.wake.notify_one();
    }

    /// The Allow of entry `id` was refused: it goes.
    pub fn abandon(&self, id: &str) {
        let _ = self.change(|f| f.outbox.retain(|o| o.id != id));
        self.preparing().remove(id);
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

    /// `account.status` `sharedAllow`: `supported`, `unsupported` or
    /// `unknown` (not asked yet).
    pub fn support_word(&self) -> &'static str {
        match self.supported() {
            Some(true) => "supported",
            Some(false) => "unsupported",
            None => "unknown",
        }
    }

    /// Whether Plus serves sharing, as just learnt: `true` if that changed
    /// (the caller tells the app with an `account` event).
    pub(crate) fn set_supported(&self, on: bool) -> bool {
        let was = self
            .supported
            .swap(if on { 1 } else { 2 }, Ordering::SeqCst);
        was != if on { 1 } else { 2 }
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
pub async fn run(engine: Arc<Engine>, plus: Arc<Plus>, account: Arc<Account>) {
    let mut backoff = Backoff::new(&super::settings());
    while plus.wait_linked().await {
        let Some(gen) = plus.link_generation() else {
            continue;
        };
        let posted = tokio::select! {
            biased;
            () = plus.link_ended(gen) => continue,
            posted = post_all(&engine, &plus, &account, gen) => posted,
        };
        if plus.link_generation() != Some(gen) {
            continue;
        }
        let pause = match posted {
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
            () = account.shared.wake.notified() => {}
            () = tokio::time::sleep(pause) => {}
            () = plus.link_ended(gen) => {}
        }
    }
}

/// What to do with an entry after Plus answered.
enum Outcome {
    /// Taken (or given up): out of the outbox, with the event.
    Done(Option<String>),
    /// Refused as `invalid` (its `issued at` too far from Plus's clock):
    /// sign it anew, once.
    Stale,
    /// Try again later.
    Retry(Failure),
}

fn outcome(answer: Result<(), Failure>, engine: &Engine, shared: &Shared) -> Outcome {
    match answer {
        Ok(()) => {
            if shared.set_supported(true) {
                engine.event(json!({ "ev": "account" }));
            }
            Outcome::Done(None)
        }
        Err(e) if e.is_unsupported() => {
            if shared.set_supported(false) {
                engine.event(json!({ "ev": "account" }));
            }
            Outcome::Done(Some("unsupported".into()))
        }
        Err(e) if e.is_transient() => Outcome::Retry(e),
        Err(e) if e.word() == "invalid" => Outcome::Stale,
        Err(e) => Outcome::Done(Some(e.word())),
    }
}

/// Whether an approval issued at `issued_at` is to be signed anew before it
/// is posted at `now`: kept past [`RESIGN_AFTER`], or issued ahead of `now`
/// by as much (the wall clock was set back).
pub fn needs_resign(issued_at: UnixTime, now: UnixTime) -> bool {
    now.0.abs_diff(issued_at.0) > RESIGN_AFTER
}

/// `approval` again at `now`, checked against the list installed now: this
/// computer still its approver on that account, the phone still the same
/// client app member, and the ticked computers that are still other
/// computers of the list. `None` when the phone or every ticked computer
/// has left (the approval is dropped).
pub fn renewed(
    approval: &Approval,
    list: &VerifiedList,
    me: &Me,
    now: UnixTime,
) -> Option<Approval> {
    if approval.account != me.account || approval.approver != me.endpoint {
        return None;
    }
    let member = |endpoint: &EndpointId, kind: AccountKind| {
        list.members.iter().find(|m| {
            let s = m.member.statement();
            s.endpoint == *endpoint && s.kind == kind && s.account == me.account
        })
    };
    let phone = member(&approval.client, AccountKind::ClientApp)?;
    if phone.member.statement().identity != approval.client_identity {
        return None;
    }
    let targets: Vec<EndpointId> = approval
        .targets
        .iter()
        .filter(|t| **t != me.endpoint && member(t, AccountKind::Computer).is_some())
        .copied()
        .collect();
    if targets.is_empty() {
        return None;
    }
    Some(Approval {
        targets,
        issued_at: now,
        ..approval.clone()
    })
}

/// What the poster does with one entry before posting it.
enum Ready {
    /// Post it as kept.
    Post(Vec<u8>),
    /// Drop it, with this error.
    Drop(&'static str),
    /// Signed anew, under a new id: posted next.
    Resigned,
    /// Not now: no list is installed to check it against (asked again on
    /// the worker's next turn).
    Wait,
}

/// Check entry `o` before posting: this computer's own Allow of the phone
/// is on record (else a crash came before it: dropped), and an old
/// approval (or one refused as stale, `force`) is signed anew against the
/// installed list.
fn ready(engine: &Engine, account: &Account, o: &Outgoing, force: bool) -> Ready {
    let Some(envelope) = unhex(&o.envelope).ok() else {
        return Ready::Drop("local");
    };
    // Its own: signed by this computer's identity key, naming this link
    // as approver. One damaged or altered on disk is dropped, never posted
    // nor signed anew (a re-sign would make it this computer's word).
    // Must-fail control (tests only): taken as kept, unchecked.
    let checked = if cfg!(mousse_control = "account-shared-resign-unverified") {
        SignedApproval::own_approval(&envelope).map_err(|_| ())
    } else {
        let link = unhex(&o.link)
            .ok()
            .and_then(|b| <[u8; 16]>::try_from(b.as_slice()).ok());
        link.ok_or(())
            .and_then(|link| {
                SignedApproval::own_approval_checked(
                    &envelope,
                    &engine.signer.public_key(),
                    EndpointId(link),
                )
                .map_err(|e| applog::line(format!("account sharing: kept approval dropped: {e}")))
            })
            .and_then(|approval| {
                // And for the account this computer is on now, when known.
                let ours = account
                    .current_view()
                    .is_none_or(|(_, _, me)| me.account == approval.account);
                ours.then_some(approval).ok_or(())
            })
    };
    let Ok(approval) = checked else {
        return Ready::Drop("local");
    };
    // The signed body is the very Allow this entry was kept for (subject,
    // account, approver, role, computers, intent); a legacy entry with no
    // digest is dropped. Must-fail control (tests only): not checked.
    if !cfg!(mousse_control = "account-shared-intent-unchecked") && !bound_to(o, &approval) {
        return Ready::Drop("local");
    }
    // This computer's own Allow of the phone, the very one this entry
    // shares: a later, different Allow of the same phone (another role,
    // other computers or none) never sends an older entry.
    // Must-fail controls (tests only): posted without that Allow on
    // record, or with any Allow of the phone taken for it.
    if !cfg!(mousse_control = "account-shared-unallowed-posted") {
        let intent = o.intent.as_deref().and_then(|i| unhex(i).ok());
        let allowed = engine
            .host
            .account_choice(&approval.client_identity)
            .is_some_and(|c| {
                c.endpoint == approval.client
                    && c.via.is_none()
                    && (cfg!(mousse_control = "account-shared-intent-unchecked")
                        || (intent.is_some() && c.intent.map(|i| i.to_vec()) == intent))
            });
        if !allowed {
            return Ready::Drop("local");
        }
    }
    let now = engine.clock.now();
    if !force && !needs_resign(approval.issued_at, now) {
        return Ready::Post(envelope);
    }
    let Some((_, list, me)) = account.current_view() else {
        return Ready::Wait;
    };
    if approval.account != me.account || approval.approver != me.endpoint {
        return Ready::Drop("local");
    }
    let Some(fresh) = renewed(&approval, &list, &me, now) else {
        return Ready::Drop("not_member");
    };
    let Ok(signed) = SignedApproval::sign(fresh, &*engine.signer) else {
        return Ready::Drop("local");
    };
    let envelope = signed.envelope().to_vec();
    // The renewed body may name fewer computers (those that left): the
    // digest follows it, still bound to the same intent.
    let bound = o
        .intent
        .as_deref()
        .and_then(|i| unhex(i).ok())
        .and_then(|b| <[u8; 16]>::try_from(b.as_slice()).ok())
        .map(|intent| hex(&intent_digest(&intent, signed.approval())));
    // A new body takes a new request id: Plus answers a reused one with
    // what it answered first.
    let renewed = Outgoing {
        id: hex(&random_bytes::<16>()),
        envelope: hex(&envelope),
        resigned: o.resigned || force,
        bound,
        ..o.clone()
    };
    let _ = account.shared.change(|f| {
        if let Some(x) = f.outbox.iter_mut().find(|x| x.id == o.id) {
            *x = renewed;
        }
    });
    Ready::Resigned
}

/// Post every approval queued for the link held now, then the label.
async fn post_all(
    engine: &Engine,
    plus: &Plus,
    account: &Account,
    gen: u64,
) -> Result<(), Failure> {
    let shared = &*account.shared;
    let Some(link) = plus.endpoint_id() else {
        return Ok(());
    };
    let link_hex = hex(&link);
    let still = || plus.link_generation() == Some(gen);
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
    // Each entry at most once a pass (a re-signed one comes back under its
    // new id, and is posted in the same pass).
    let mut seen: HashSet<String> = HashSet::new();
    loop {
        let next = {
            let preparing = shared.preparing();
            shared
                .file()
                .outbox
                .iter()
                .find(|o| !preparing.contains(&o.id) && !seen.contains(&o.id))
                .cloned()
        };
        let Some(o) = next else { break };
        seen.insert(o.id.clone());
        let drop_entry = |error: Option<String>| {
            let _ = shared.change(|f| f.outbox.retain(|x| x.id != o.id));
            ended(engine, &o.request, error);
        };
        let id = unhex(&o.id)
            .ok()
            .and_then(|b| <[u8; 16]>::try_from(b.as_slice()).ok());
        let Some(id) = id else {
            drop_entry(Some("local".into()));
            continue;
        };
        let envelope = match ready(engine, account, &o, false) {
            Ready::Post(envelope) => envelope,
            Ready::Drop(error) => {
                drop_entry(Some(error.into()));
                continue;
            }
            Ready::Resigned | Ready::Wait => continue,
        };
        let answer = plus.account_approval_for(link, &still, id, &envelope).await;
        if !still() {
            return Ok(());
        }
        match outcome(answer, engine, shared) {
            Outcome::Done(error) => drop_entry(error),
            Outcome::Stale if !o.resigned => match ready(engine, account, &o, true) {
                Ready::Drop(error) => drop_entry(Some(error.into())),
                Ready::Post(_) | Ready::Resigned | Ready::Wait => {}
            },
            Outcome::Stale => drop_entry(Some("invalid".into())),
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
        if !still() {
            return Ok(());
        }
        let done = match outcome(answer, engine, shared) {
            Outcome::Done(error) => error,
            Outcome::Stale => Some("invalid".into()),
            Outcome::Retry(e) => return Err(e),
        };
        if let Some(e) = done {
            applog::line(format!("account sharing: label not taken: {e}"));
        }
        // Only the label that was sent counts as posted: one changed
        // meanwhile is posted on the next turn.
        let _ = shared.change(|f| {
            if f.label.as_deref() == Some(label.as_str()) {
                f.label_posted = Some(link_hex.clone());
            }
        });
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

/// Debug builds: keeping an approval fails while the file named by
/// `MOUSSE_HELPER_TEST_ACCOUNT_SHARED_SAVE_FAILS` exists.
fn save_fails_for_tests() -> bool {
    #[cfg(debug_assertions)]
    if let Some(marker) = std::env::var_os("MOUSSE_HELPER_TEST_ACCOUNT_SHARED_SAVE_FAILS") {
        return Path::new(&marker).exists();
    }
    false
}

/// Debug builds: the helper stops dead here while the file named by the
/// variable `var` exists: `MOUSSE_HELPER_TEST_ACCOUNT_SHARED_CRASH` right
/// after an approval is kept (before its Allow),
/// `MOUSSE_HELPER_TEST_ACCOUNT_SHARED_CRASH_AFTER_ALLOW` right after the
/// Allow.
pub(crate) fn crash_for_tests(var: &str) {
    #[cfg(debug_assertions)]
    if let Some(marker) = std::env::var_os(var) {
        if Path::new(&marker).exists() {
            std::process::abort();
        }
    }
    let _ = var;
}

#[cfg(test)]
mod tests {
    use super::*;
    use mousse_net_core::account::{AccountId, ListMember, MemberStatement, Order, SignedMember};
    use mousse_net_core::grants::Role;
    use mousse_net_core::identity::SoftwareKey;
    use mousse_net_io::rng::os_rng;

    const T: u64 = 1_800_000_000;

    struct World {
        keys: Vec<SoftwareKey>,
    }

    impl World {
        fn new() -> Self {
            Self {
                keys: (0..4)
                    .map(|_| SoftwareKey::generate(&mut os_rng()))
                    .collect(),
            }
        }

        /// Member `i` (endpoint `[i + 1; 16]`): 0 is this computer, 1 the
        /// phone, 2 and 3 other computers.
        fn member(&self, i: usize, account: u8) -> SignedMember {
            let k = &self.keys[i];
            let st = MemberStatement {
                account: AccountId([account; 16]),
                endpoint: EndpointId([i as u8 + 1; 16]),
                plus_key: k.public_key(),
                identity: k.public_key(),
                agreement: k.public_key(),
                kind: if i == 1 {
                    AccountKind::ClientApp
                } else {
                    AccountKind::Computer
                },
                issued_at: UnixTime(T),
            };
            SignedMember::sign(st, k).unwrap()
        }

        fn list(&self, members: &[usize]) -> VerifiedList {
            VerifiedList {
                order: Order {
                    epoch: 1,
                    sequence: 1,
                },
                issued_at: UnixTime(T),
                not_after: UnixTime(T + 3_600),
                list_not_after: UnixTime(T + 3_600),
                members: members
                    .iter()
                    .map(|i| ListMember {
                        member: self.member(*i, 5),
                        platform: String::new(),
                    })
                    .collect(),
                members_digest: [0; 32],
            }
        }

        fn me(&self) -> Me {
            let s = self.member(0, 5);
            let s = s.statement();
            Me {
                account: s.account,
                endpoint: s.endpoint,
                identity: s.identity,
                agreement: s.agreement,
                kind: s.kind,
            }
        }

        fn approval(&self) -> Approval {
            Approval {
                account: AccountId([5; 16]),
                approver: EndpointId([1; 16]),
                client: EndpointId([2; 16]),
                client_identity: self.keys[1].public_key(),
                role: Role::new("work").unwrap(),
                targets: vec![EndpointId([3; 16]), EndpointId([4; 16])],
                issued_at: UnixTime(T),
            }
        }
    }

    #[test]
    fn an_approval_kept_past_half_the_plus_window_is_signed_anew() {
        let at = UnixTime(T);
        assert!(!needs_resign(at, UnixTime(T)));
        assert!(!needs_resign(at, UnixTime(T + RESIGN_AFTER)));
        assert!(needs_resign(at, UnixTime(T + RESIGN_AFTER + 1)));
        // An outage longer than Plus's 600 s window.
        assert!(needs_resign(at, UnixTime(T + 3_600)));
        // The wall clock set back past it.
        assert!(needs_resign(at, UnixTime(T - RESIGN_AFTER - 1)));
    }

    #[test]
    fn a_renewed_approval_keeps_only_what_the_installed_list_still_backs() {
        let w = World::new();
        let (me, a) = (w.me(), w.approval());
        let now = UnixTime(T + 3_600);
        // Everyone still listed: the same approval, issued now.
        let fresh = renewed(&a, &w.list(&[0, 1, 2, 3]), &me, now).unwrap();
        assert_eq!(fresh.issued_at, now);
        assert_eq!(
            Approval {
                issued_at: a.issued_at,
                ..fresh.clone()
            },
            a
        );
        // A ticked computer left: the others only.
        let fresh = renewed(&a, &w.list(&[0, 1, 3]), &me, now).unwrap();
        assert_eq!(fresh.targets, vec![EndpointId([4; 16])]);
        // Every ticked computer left, or the phone left: dropped.
        assert!(renewed(&a, &w.list(&[0, 1]), &me, now).is_none());
        assert!(renewed(&a, &w.list(&[0, 2, 3]), &me, now).is_none());
        // The phone's membership now holds another identity: dropped.
        let other = Approval {
            client_identity: w.keys[2].public_key(),
            ..a.clone()
        };
        assert!(renewed(&other, &w.list(&[0, 1, 2, 3]), &me, now).is_none());
        // Signed under another link or account: dropped.
        let moved = Approval {
            approver: EndpointId([9; 16]),
            ..a.clone()
        };
        assert!(renewed(&moved, &w.list(&[0, 1, 2, 3]), &me, now).is_none());
        let elsewhere = Approval {
            account: AccountId([6; 16]),
            ..a.clone()
        };
        assert!(renewed(&elsewhere, &w.list(&[0, 1, 2, 3]), &me, now).is_none());
    }

    fn entry(intent: Option<[u8; 16]>, bound: Option<[u8; 32]>) -> Outgoing {
        Outgoing {
            id: hex(&[0; 16]),
            request: "r".into(),
            link: hex(&[1; 16]),
            envelope: String::new(),
            resigned: false,
            intent: intent.map(|i| hex(&i)),
            bound: bound.map(|b| hex(&b)),
        }
    }

    #[test]
    fn the_intent_digest_binds_every_field_but_the_issue_time() {
        let w = World::new();
        let a = w.approval();
        let intent = [7; 16];
        let d = intent_digest(&intent, &a);
        let later = Approval {
            issued_at: UnixTime(T + 1),
            ..a.clone()
        };
        assert_eq!(intent_digest(&intent, &later), d);
        assert_ne!(intent_digest(&[8; 16], &a), d, "intent");
        let changed = [
            Approval {
                account: AccountId([6; 16]),
                ..a.clone()
            },
            Approval {
                approver: EndpointId([9; 16]),
                ..a.clone()
            },
            Approval {
                client: EndpointId([9; 16]),
                ..a.clone()
            },
            Approval {
                client_identity: w.keys[2].public_key(),
                ..a.clone()
            },
            Approval {
                role: Role::owner(),
                ..a.clone()
            },
            Approval {
                targets: vec![EndpointId([3; 16])],
                ..a.clone()
            },
        ];
        for c in &changed {
            assert_ne!(intent_digest(&intent, c), d, "{c:?}");
        }
    }

    #[test]
    fn only_an_entry_bound_to_its_very_allow_counts() {
        let w = World::new();
        let a = w.approval();
        let intent = [7; 16];
        let d = intent_digest(&intent, &a);
        assert!(bound_to(&entry(Some(intent), Some(d)), &a));
        // Legacy entries (no digest, or no intent) are dropped.
        assert!(!bound_to(&entry(Some(intent), None), &a));
        assert!(!bound_to(&entry(None, Some(d)), &a));
        // A body that says something else (another role) is not its Allow.
        let other = Approval {
            role: Role::owner(),
            ..a.clone()
        };
        assert!(!bound_to(&entry(Some(intent), Some(d)), &other));
        // An older file without the field still reads (and is dropped).
        let old = r#"{"id":"00","request":"r","link":"01","envelope":"","intent":"07"}"#;
        let o: Outgoing = serde_json::from_str(old).unwrap();
        assert!(o.bound.is_none());
    }
}
