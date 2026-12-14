//! The Plus client against the test stand-in (`tests/common/plus_standin.rs`,
//! built from the public contract): stored request ids across a restart,
//! prefetch at the threshold, one current and one pending, bulk paused
//! alone on a failed refill; the directory and mailbox (E-L3).

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use mousse_net_core::identity::SoftwareKey;
use mousse_net_io::keystore::{IdentityStore, KeyStorage};
use mousse_net_io::rng::os_rng;
use mousse_net_io::SystemClock;
use serde_json::Value as Json;
use tokio::sync::mpsc;

use super::lease::{self, Registration, RelayCommand, RelayEvent, StatusEntry};
use super::plus_standin::PlusStandIn;
use super::Plus;
use mousse_net_core::plus::{self as wire, Block, Class};

pub fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "mousse-helper-plus-{tag}-{}-{}",
        std::process::id(),
        mousse_net_io::store::hex(&mousse_net_io::rng::random_bytes::<4>())
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

pub fn open(
    standin: &PlusStandIn,
    dir: &std::path::Path,
) -> (Arc<Plus>, mpsc::UnboundedReceiver<Json>) {
    let (tx, rx) = mpsc::unbounded_channel();
    let plus = Plus::open(
        Some(&standin.url()),
        dir,
        Arc::new(SystemClock::new()),
        KeyStorage::InsecureFile,
        IdentityStore::plus_key(dir),
        "test-endpoint",
        tx,
    )
    .unwrap()
    .unwrap();
    (plus, rx)
}

async fn wait_for_event(rx: &mut mpsc::UnboundedReceiver<Json>, name: &str) -> Json {
    tokio::time::timeout(Duration::from_secs(20), async {
        while let Some(event) = rx.recv().await {
            if event["ev"] == name {
                return event;
            }
        }
        panic!("Plus event channel closed before {name}");
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {name}"))
}

/// What the website approval of `link` goes by: its browser URL for a
/// return link, else its user code.
pub fn approval(link: &super::client::StoredLink) -> String {
    link.browser_url
        .clone()
        .unwrap_or_else(|| link.user_code.clone())
}

/// A client linked to `standin`: the code is approved as a user would.
pub async fn linked(
    standin: &PlusStandIn,
    dir: &std::path::Path,
) -> (Arc<Plus>, mpsc::UnboundedReceiver<Json>) {
    let (plus, mut rx) = open(standin, dir);
    let link = plus.link_start().await.unwrap();
    assert!(standin.approve(&approval(&link)).is_some());
    let event = wait_for_event(&mut rx, "plus.link").await;
    assert_eq!(event["state"], "approved");
    assert!(plus.is_linked());
    (plus, rx)
}

struct Relay {
    reg: Registration,
}

/// A registration funded at the stand-in: the handle's admission token
/// taken and the boot known.
async fn relay(standin: &PlusStandIn, plus: &Plus) -> Relay {
    let relay_id = [7u8; 32];
    let boot_id = [8u8; 16];
    let key = SoftwareKey::generate(&mut os_rng());
    let token = plus.admission(&relay_id, &key).await.unwrap();
    let handle = wire::handle(&relay_id, &key.public_key());
    assert_eq!(token.handle, handle);
    standin.register_boot(relay_id, boot_id);
    Relay {
        reg: Registration {
            relay_id,
            boot_id,
            handle,
        },
    }
}

/// Plus unlinked the endpoint but its answer was lost: the retry finds
/// the endpoint unlinked (no token is issued for it any more) and takes
/// that as the unlink done, so the link here is cleared too.
#[tokio::test(flavor = "multi_thread")]
async fn an_unlink_whose_answer_was_lost_is_finished_by_the_retry() {
    let standin = PlusStandIn::start();
    let dir = temp_dir("unlinklost");
    let (plus, mut rx) = linked(&standin, &dir).await;
    wait_for_event(&mut rx, "plus.status").await;
    standin.lose_next_answer("/v1/endpoint/unlink");
    assert!(plus.unlink().await.is_err(), "the answer was lost");
    assert!(plus.is_linked());
    plus.unlink().await.expect("the retry finishes the unlink");
    assert!(!plus.is_linked());
    let _ = std::fs::remove_dir_all(&dir);
}

/// Plus approved the link but `plus.json` could not be saved: the link
/// stays pending and nothing says approved; once the folder can be
/// written again the poll stores the result and says it, with no restart.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn an_approved_link_whose_save_failed_is_stored_once_it_can_be() {
    use std::os::unix::fs::PermissionsExt;
    let standin = PlusStandIn::start();
    let dir = temp_dir("linksave");
    let (plus, mut rx) = open(&standin, &dir);
    let link = plus.link_start().await.unwrap();
    let mode = |m| std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(m)).unwrap();
    mode(0o555);
    // A privileged user writes anyway: nothing to test then.
    if std::fs::write(dir.join("probe"), b"").is_ok() {
        mode(0o755);
        let _ = std::fs::remove_dir_all(&dir);
        return;
    }
    assert!(standin.approve(&approval(&link)).is_some());
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(!plus.is_linked(), "linked without a saved result");
    while let Ok(event) = rx.try_recv() {
        assert_ne!(
            event["ev"], "plus.link",
            "told before it was saved: {event}"
        );
    }
    mode(0o755);
    let event = wait_for_event(&mut rx, "plus.link").await;
    assert_eq!(event["state"], "approved");
    assert!(plus.is_linked());
    let _ = std::fs::remove_dir_all(&dir);
}

/// Plus approved the link and `plus.json` was replaced, but making it
/// durable failed: readers see the result already, so it is told and the
/// account refreshed, not taken for a poll another link superseded.
#[cfg(debug_assertions)]
#[tokio::test(flavor = "multi_thread")]
async fn an_approved_link_saved_but_not_made_durable_is_told() {
    let standin = PlusStandIn::start();
    let dir = temp_dir("linkinplace");
    let (plus, mut rx) = open(&standin, &dir);
    let link = plus.link_start().await.unwrap();
    std::fs::write(dir.join("plus.json.save-fails"), b"in-place").unwrap();
    assert!(standin.approve(&approval(&link)).is_some());
    let event = wait_for_event(&mut rx, "plus.link").await;
    assert_eq!(event["state"], "approved");
    assert!(plus.is_linked());
    tokio::time::timeout(Duration::from_secs(20), async {
        while standin.request_count("/v1/account") == 0 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the account refreshed after the approval");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Another refusal of the token (here a clock or audience mismatch) is no
/// proof the endpoint is unlinked: the link stays.
#[tokio::test(flavor = "multi_thread")]
async fn an_unlink_refused_for_another_reason_keeps_the_link() {
    let standin = PlusStandIn::start();
    let dir = temp_dir("unlinkkept");
    let (plus, mut rx) = linked(&standin, &dir).await;
    // The account refresh after the link is done (it takes a token too).
    wait_for_event(&mut rx, "plus.status").await;
    standin.fail_next("/v1/endpoint/unlink", "unauthorized", 401, None);
    standin.fail_next("/v1/token", "unauthorized", 401, None);
    assert!(plus.unlink().await.is_err());
    assert!(plus.is_linked());
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lease_retry_after_a_lost_answer_uses_the_same_request_id_across_a_restart() {
    let standin = PlusStandIn::start();
    let dir = temp_dir("leaseretry");
    let (plus, _rx) = linked(&standin, &dir).await;
    let r = relay(&standin, &plus).await;
    standin.lose_next_answer("/v1/lease");
    let lost = plus
        .lease(&r.reg.relay_id, &r.reg.boot_id, &r.reg.handle, Class::Bulk)
        .await;
    assert!(lost.is_err(), "the answer was lost");
    drop(plus);
    // A restart: a new client on the same folder.
    let (again, _rx) = open(&standin, &dir);
    let block = again
        .lease(&r.reg.relay_id, &r.reg.boot_id, &r.reg.handle, Class::Bulk)
        .await
        .unwrap();
    let ids = standin.lease_request_ids();
    assert_eq!(ids.len(), 2);
    assert_eq!(ids[0], ids[1], "a retry must reuse the stored request id");
    assert_eq!(block.sequence, 1, "one block reserved, not two");
    // Not kept yet: asking again still gets that block.
    let (repeat, first_id) = again
        .lease_with_id(&r.reg.relay_id, &r.reg.boot_id, &r.reg.handle, Class::Bulk)
        .await
        .unwrap();
    assert_eq!(repeat.lease_id, block.lease_id, "the id stays until kept");
    assert_eq!(first_id, ids[0]);
    // Kept: the next request is a new one.
    assert!(again.lease_settled(
        &r.reg.relay_id,
        &r.reg.boot_id,
        &r.reg.handle,
        Class::Bulk,
        &first_id
    ));
    let (next, next_id) = again
        .lease_with_id(&r.reg.relay_id, &r.reg.boot_id, &r.reg.handle, Class::Bulk)
        .await
        .unwrap();
    assert_eq!(next.sequence, 2);
    assert_ne!(next_id, first_id);
    // A late clear of the old id (a later run replaying its saved mark)
    // leaves the newer id alone: asking again still gets the newer block.
    assert!(again.lease_settled(
        &r.reg.relay_id,
        &r.reg.boot_id,
        &r.reg.handle,
        Class::Bulk,
        &first_id
    ));
    let (again_next, again_id) = again
        .lease_with_id(&r.reg.relay_id, &r.reg.boot_id, &r.reg.handle, Class::Bulk)
        .await
        .unwrap();
    assert_eq!(again_id, next_id, "a stale clear removed the newer id");
    assert_eq!(again_next.lease_id, next.lease_id);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A `plus.json` that cannot be read or parsed is no proof a request id
/// is gone: forgetting it reports failure and changes nothing, so the
/// driver keeps its mark and tries again; once the file reads, the id is
/// forgotten.
#[tokio::test(flavor = "multi_thread")]
async fn a_request_id_is_not_taken_as_forgotten_from_an_unreadable_file() {
    let standin = PlusStandIn::start();
    let dir = temp_dir("settleread");
    let (plus, mut rx) = linked(&standin, &dir).await;
    // The account refresh after the link writes plus.json too: wait for it
    // to be done before corrupting the file.
    wait_for_event(&mut rx, "plus.status").await;
    let r = relay(&standin, &plus).await;
    let (block, id) = plus
        .lease_with_id(&r.reg.relay_id, &r.reg.boot_id, &r.reg.handle, Class::Bulk)
        .await
        .unwrap();
    let path = dir.join(super::client::PLUS_FILE);
    let good = std::fs::read(&path).unwrap();
    std::fs::write(&path, b"{ not json").unwrap();
    let settle = || {
        plus.lease_settled(
            &r.reg.relay_id,
            &r.reg.boot_id,
            &r.reg.handle,
            Class::Bulk,
            &id,
        )
    };
    assert!(!settle(), "an unparseable file taken as no id");
    assert_eq!(std::fs::read(&path).unwrap(), b"{ not json", "rewritten");
    std::fs::write(&path, &good).unwrap();
    // Still stored: asking again gets the same block.
    let (again, again_id) = plus
        .lease_with_id(&r.reg.relay_id, &r.reg.boot_id, &r.reg.handle, Class::Bulk)
        .await
        .unwrap();
    assert_eq!((again.lease_id, again_id), (block.lease_id, id));
    assert!(settle());
    let (next, next_id) = plus
        .lease_with_id(&r.reg.relay_id, &r.reg.boot_id, &r.reg.handle, Class::Bulk)
        .await
        .unwrap();
    assert_ne!(next_id, id);
    assert_ne!(next.lease_id, block.lease_id);
    let _ = std::fs::remove_dir_all(&dir);
}

fn status(block: &Block, used: u64, state: u8) -> StatusEntry {
    StatusEntry {
        lease_id: block.lease_id,
        class: block.class,
        used,
        bytes: block.bytes,
        state,
    }
}

async fn next_lease(rx: &mut mpsc::UnboundedReceiver<RelayCommand>) -> Block {
    loop {
        match tokio::time::timeout(Duration::from_secs(20), rx.recv())
            .await
            .expect("a LEASE in time")
            .expect("driver running")
        {
            RelayCommand::Lease(env) => return Block::parse(&env).unwrap(),
            RelayCommand::Release(_) => {}
        }
    }
}

async fn no_lease(rx: &mut mpsc::UnboundedReceiver<RelayCommand>, wait: Duration) -> bool {
    match tokio::time::timeout(wait, rx.recv()).await {
        Err(_) => true,
        Ok(Some(RelayCommand::Lease(_))) => false,
        Ok(_) => true,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn blocks_are_fetched_at_the_threshold_with_one_current_and_one_pending() {
    let standin = PlusStandIn::start();
    let dir = temp_dir("prefetch");
    let (plus, _rx) = linked(&standin, &dir).await;
    let r = relay(&standin, &plus).await;
    let (relay_tx, relay_rx) = mpsc::unbounded_channel();
    let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel();
    let (ev_tx, _ev_rx) = mpsc::unbounded_channel();
    tokio::spawn(lease::run(
        plus.clone(),
        r.reg,
        relay_rx,
        cmd_tx,
        ev_tx,
        Arc::new(SystemClock::new()),
    ));
    // At start: one block per class.
    let a = next_lease(&mut cmd_rx).await;
    let b = next_lease(&mut cmd_rx).await;
    let (inter, bulk) = if a.class == Class::Interactive {
        (a, b)
    } else {
        (b, a)
    };
    assert_eq!(bulk.class, Class::Bulk);
    // Below the threshold: nothing more.
    relay_tx
        .send(RelayEvent::Status(vec![status(&bulk, bulk.bytes / 4, 1)]))
        .unwrap();
    assert!(no_lease(&mut cmd_rx, Duration::from_millis(500)).await);
    // At the threshold (50 %): the next bulk block, pending.
    relay_tx
        .send(RelayEvent::Status(vec![status(&bulk, bulk.bytes / 2, 1)]))
        .unwrap();
    let pending = next_lease(&mut cmd_rx).await;
    assert_eq!((pending.class, pending.sequence), (Class::Bulk, 2));
    // With a current and a pending block, no third however much is used.
    relay_tx
        .send(RelayEvent::Status(vec![status(&bulk, bulk.bytes - 1, 1)]))
        .unwrap();
    assert!(no_lease(&mut cmd_rx, Duration::from_millis(500)).await);
    // Interactive was untouched.
    assert_eq!(inter.sequence, 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn bulk_pauses_alone_when_its_refill_fails() {
    let standin = PlusStandIn::start();
    let dir = temp_dir("bulkpause");
    let (plus, _rx) = linked(&standin, &dir).await;
    let r = relay(&standin, &plus).await;
    let (relay_tx, relay_rx) = mpsc::unbounded_channel();
    let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel();
    let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();
    tokio::spawn(lease::run(
        plus.clone(),
        r.reg,
        relay_rx,
        cmd_tx,
        ev_tx,
        Arc::new(SystemClock::new()),
    ));
    let a = next_lease(&mut cmd_rx).await;
    let b = next_lease(&mut cmd_rx).await;
    let bulk = if a.class == Class::Bulk { a } else { b };
    // The allowance is spent: the bulk block runs out and no refill comes.
    standin.set_balance(0, 1 << 30);
    relay_tx
        .send(RelayEvent::Status(vec![status(&bulk, bulk.bytes, 2)]))
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    let mut paused = Vec::new();
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(500), ev_rx.recv()).await {
            Ok(Some(ev)) if ev["ev"] == "plus.relay.paused" => {
                paused.push((
                    ev["class"].as_str().unwrap().to_owned(),
                    ev["paused"] == true,
                ));
                if paused.iter().any(|(c, p)| c == "bulk" && *p) {
                    break;
                }
            }
            Ok(Some(ev)) if ev["ev"] == "plus.relay" => {
                assert_ne!(ev["interactive"]["state"], "paused");
            }
            _ => {}
        }
    }
    assert!(
        paused.contains(&("bulk".to_owned(), true)),
        "bulk shows paused: {paused:?}"
    );
    assert!(
        !paused.iter().any(|(c, _)| c == "interactive"),
        "interactive must not pause: {paused:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// `RELEASE` is asked for, but the kept blocks stay: sending it settles
/// nothing, and no relay here reports them final, so the driver ends after
/// its settle wait with them still stored.
#[tokio::test(flavor = "multi_thread")]
async fn release_all_keeps_the_blocks_until_the_relay_reports_them_final() {
    let standin = PlusStandIn::start();
    let dir = temp_dir("release-kept");
    let (plus, _rx) = linked(&standin, &dir).await;
    let r = relay(&standin, &plus).await;
    let (relay_tx, relay_rx) = mpsc::unbounded_channel();
    let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel();
    let (ev_tx, _ev_rx) = mpsc::unbounded_channel();
    let kept = Arc::new(std::sync::Mutex::new(Vec::<Vec<Vec<u8>>>::new()));
    let sink = kept.clone();
    tokio::spawn(lease::run_funded(
        plus.clone(),
        r.reg,
        true,
        lease::HeldBlocks {
            adopted: Vec::new(),
            unsent: Vec::new(),
            uncertain: Vec::new(),
            settle: Vec::new(),
            keep: Box::new(move |b| {
                sink.lock().unwrap().push(b.envelopes);
                true
            }),
        },
        relay_rx,
        cmd_tx,
        ev_tx,
        Arc::new(SystemClock::new()),
    ));
    let first = next_lease(&mut cmd_rx).await;
    relay_tx.send(RelayEvent::ReleaseAll).unwrap();
    let mut released = Vec::new();
    loop {
        match tokio::time::timeout(Duration::from_secs(20), cmd_rx.recv())
            .await
            .expect("the driver ends")
        {
            Some(RelayCommand::Release(ids)) => released.extend(ids),
            Some(RelayCommand::Lease(_)) => {}
            None => break,
        }
    }
    assert!(
        released.contains(&first.lease_id),
        "RELEASE names the block"
    );
    let last = kept.lock().unwrap().last().cloned().unwrap_or_default();
    assert!(
        last.contains(&first.envelope),
        "the kept blocks were cleared without a final status"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// ----- Link through the browser (return links) -------------------------------

use super::client::{return_lifetime, StoredLink, RETURNED_CODES_MAX};
use super::plus_standin::ReturnLinks;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Wait until `check` holds, or fail after a while.
async fn until(what: &str, mut check: impl FnMut() -> bool) {
    tokio::time::timeout(Duration::from_secs(20), async {
        while !check() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {what}"));
}

/// Wait until nothing listens on `port` (the listener's task is aborted,
/// which closes its socket shortly after).
async fn port_closed(port: u16) -> bool {
    tokio::time::timeout(Duration::from_secs(10), async {
        while tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_ok()
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .is_ok()
}

/// The browser bringing `code` to the listener on `port`, with these
/// extra header lines; whether it got an answer.
async fn hand_in(port: u16, code: &str, headers: &[&str]) -> bool {
    let mut request =
        format!("GET /plus/return?code={code} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n");
    for h in headers {
        request.push_str(h);
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    let mut sock = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    sock.write_all(request.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), sock.read_to_end(&mut out)).await;
    out.starts_with(b"HTTP/1.1 200 OK")
}

/// The Referer the Plus page's navigation carries (`Referrer-Policy:
/// origin`).
fn plus_referer(standin: &PlusStandIn) -> String {
    format!("Referer: {}/", standin.url())
}

/// The return link `link`'s handoff codes as stored.
fn codes(plus: &Plus) -> super::client::HandoffCodes {
    plus.pending_link().map(|l| l.handoff).unwrap_or_default()
}

/// A return link approved on its page with the browser not coming back:
/// its link and the handoff code **Show code** reveals.
async fn approved_waiting(standin: &PlusStandIn, plus: &Arc<Plus>) -> (StoredLink, String) {
    standin.set_browser_returns(false);
    let link = plus.link_start().await.unwrap();
    assert!(standin.approve(&approval(&link)).is_some());
    let code = standin.handoff_code(&link.user_code).unwrap();
    (link, code)
}

/// The start names the loopback listener and a verifier hash; Plus
/// answers a browser URL, opened with the verifier in its fragment; the
/// browser comes back from the Plus page with the handoff code; the poll
/// sends it and the link is approved in the named account. The listener
/// closes then.
#[tokio::test(flavor = "multi_thread")]
async fn a_return_link_is_approved_with_the_code_the_browser_brings_back() {
    let standin = PlusStandIn::start();
    standin.set_account_email("ana@example.com");
    let dir = temp_dir("returnlink");
    let (plus, mut rx) = open(&standin, &dir);
    let link = plus.link_start().await.unwrap();
    let browser = link.browser_url.clone().expect("a return link");
    assert!(browser.starts_with(&format!("{}/link/r/", standin.url())));
    // Key 4 of the start is SHA-256 of the 32-byte verifier in `#v=`.
    let v = browser
        .split_once("#v=")
        .expect("verifier in the fragment")
        .1;
    let v = super::plus_standin::base64url_decode(v).unwrap();
    assert_eq!(v.len(), 32);
    let hash: [u8; 32] = Sha256::digest(&v).into();
    assert_eq!(standin.verifier_hash(&link.user_code), Some(hash));
    let port = plus.return_listener_port().expect("listening");
    assert_eq!(
        standin.return_target(&link.user_code),
        Some(format!("http://127.0.0.1:{port}/plus/return"))
    );
    assert_eq!(plus.status()["link"]["browser_url"], browser.as_str());
    // Without the verifier, the page approves nothing.
    let page = browser.split_once('#').unwrap().0;
    assert!(standin.approve(page).is_none());
    assert!(standin.approve(&format!("{page}#v=AAAA")).is_none());
    assert!(
        standin.approve(&link.user_code).is_none(),
        "the typed code doesn't find it"
    );
    // Polls without a code stay pending.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!plus.is_linked());
    assert_eq!(standin.link_state(&link.user_code), Some((0, 0)));
    assert!(standin.approve(&browser).is_some());
    let event = wait_for_event(&mut rx, "plus.link").await;
    assert_eq!(event["state"], "approved");
    assert_eq!(event["linked_account"], "ana@example.com");
    assert!(plus.is_linked());
    assert_eq!(plus.status()["linked_account"], "ana@example.com");
    assert_eq!(standin.link_state(&link.user_code), Some((1, 0)));
    assert_eq!(plus.return_listener_port(), None);
    assert!(port_closed(port).await, "the listener stops with the link");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The approved answer of a return link may lack the account (it was
/// closed meanwhile): the link is approved all the same, with no account.
#[tokio::test(flavor = "multi_thread")]
async fn a_return_link_approved_without_an_account_is_linked_with_none() {
    let standin = PlusStandIn::start();
    standin.set_omit_account(true);
    let dir = temp_dir("returnnoaccount");
    let (plus, mut rx) = open(&standin, &dir);
    let link = plus.link_start().await.unwrap();
    assert!(link.browser_url.is_some());
    assert!(standin.approve(&approval(&link)).is_some());
    let event = wait_for_event(&mut rx, "plus.link").await;
    assert_eq!(event["state"], "approved");
    assert_eq!(event["linked_account"], Json::Null);
    assert!(plus.is_linked());
    let status = plus.status();
    assert_eq!(status["linked"], true);
    assert_eq!(status["linked_account"], Json::Null);
    let event = wait_for_event(&mut rx, "plus.status").await;
    assert_eq!(event["linked_account"], Json::Null);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Wrong verifiers count at the page, and the fifth denies the link;
/// malformed ones are refused without counting.
#[tokio::test(flavor = "multi_thread")]
async fn five_wrong_verifiers_deny_the_link() {
    let standin = PlusStandIn::start();
    let dir = temp_dir("returnwrongv");
    let (plus, mut rx) = open(&standin, &dir);
    let link = plus.link_start().await.unwrap();
    let browser = link.browser_url.clone().unwrap();
    let page = browser.split_once('#').unwrap().0;
    assert!(standin.approve(&format!("{page}#v=AAAA")).is_none());
    assert!(standin.approve(page).is_none());
    let wrong = format!("{page}#v={}", super::client::base64url(&[7u8; 32]));
    for _ in 0..4 {
        assert!(standin.approve(&wrong).is_none());
    }
    assert_eq!(
        standin.link_state(&link.user_code).unwrap().0,
        0,
        "still pending"
    );
    assert!(standin.approve(&wrong).is_none());
    assert_eq!(standin.link_state(&link.user_code).unwrap().0, 2, "denied");
    assert_eq!(
        wait_for_event(&mut rx, "plus.link").await["state"],
        "denied"
    );
    assert!(
        standin.approve(&browser).is_none(),
        "nothing approves it now"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A page elsewhere navigates to the listener with a code of a link its
/// author approved in their own account: without the Plus page's Referer
/// the code is not used, so nothing is polled with it.
#[tokio::test(flavor = "multi_thread")]
async fn a_code_handed_in_from_another_page_is_not_used() {
    let standin = PlusStandIn::start();
    let dir = temp_dir("returninject");
    let (plus, mut rx) = open(&standin, &dir);
    let (link, code) = approved_waiting(&standin, &plus).await;
    let port = plus.return_listener_port().unwrap();
    for headers in [
        &[][..],
        &["Referer: https://evil.example/"],
        &[
            "Referer: https://evil.example/",
            "Sec-Fetch-Mode: navigate",
            "Sec-Fetch-Dest: document",
        ],
        &["Referer: http://127.0.0.1:1/"],
    ] {
        assert!(hand_in(port, &code, headers).await, "the neutral page");
    }
    // A fetch or an image from the Plus origin is not a navigation.
    let referer = plus_referer(&standin);
    assert!(
        !hand_in(
            port,
            &code,
            &[&referer, "Sec-Fetch-Mode: no-cors", "Sec-Fetch-Dest: image"]
        )
        .await
    );
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(codes(&plus), Default::default(), "no code taken");
    assert_eq!(standin.link_state(&link.user_code), Some((0, 0)));
    assert!(!plus.is_linked());
    // From the Plus page it is used.
    assert!(
        hand_in(
            port,
            &code,
            &[
                &referer,
                "Sec-Fetch-Mode: navigate",
                "Sec-Fetch-Dest: document"
            ]
        )
        .await
    );
    assert_eq!(
        wait_for_event(&mut rx, "plus.link").await["state"],
        "approved"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The browser could not reach the listener: the person pastes the code
/// from **Show code** (either case, with a hyphen) and the link finishes.
#[tokio::test(flavor = "multi_thread")]
async fn a_pasted_handoff_code_finishes_a_return_link() {
    let standin = PlusStandIn::start();
    let dir = temp_dir("returnpaste");
    let (plus, mut rx) = open(&standin, &dir);
    let (_link, code) = approved_waiting(&standin, &plus).await;
    assert!(matches!(
        plus.link_code("not a code"),
        Err(super::Failure::BadCode)
    ));
    let typed = format!("{}-{}", &code[..4], &code[4..]).to_lowercase();
    plus.link_code(&typed).unwrap();
    let event = wait_for_event(&mut rx, "plus.link").await;
    assert_eq!(event["state"], "approved");
    assert!(plus.is_linked());
    // No link waits for a code any more.
    assert!(matches!(plus.link_code(&code), Err(super::Failure::NoLink)));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A wrong code keeps the link pending, says `code_rejected` and is sent
/// once, not on every poll; pasting it again is refused; the right one
/// then finishes the link.
#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_handoff_code_keeps_the_link_pending_and_is_not_sent_again() {
    let standin = PlusStandIn::start();
    let dir = temp_dir("returnwrong");
    let (plus, mut rx) = open(&standin, &dir);
    let (link, code) = approved_waiting(&standin, &plus).await;
    let wrong = if code == "BBBBBBBB" {
        "CCCCCCCC"
    } else {
        "BBBBBBBB"
    };
    plus.link_code(wrong).unwrap();
    assert_eq!(
        wait_for_event(&mut rx, "plus.link").await["state"],
        "code_rejected"
    );
    assert_eq!(standin.link_state(&link.user_code), Some((0, 1)));
    // Many poll intervals later: still pending, still one wrong code.
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(standin.link_state(&link.user_code), Some((0, 1)));
    assert!(!plus.is_linked());
    let kept = codes(&plus);
    assert!(kept.codes.is_empty());
    assert_eq!(kept.rejected, vec![wrong.to_owned()]);
    assert!(matches!(
        plus.link_code(wrong),
        Err(super::Failure::CodeRejected)
    ));
    plus.link_code(&code).unwrap();
    let event = wait_for_event(&mut rx, "plus.link").await;
    assert_eq!(event["state"], "approved");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Codes the listener hands in can't get the link denied: at most two are
/// taken per link, each is tried once, and none replaces a pasted code or
/// one not yet tried.
#[tokio::test(flavor = "multi_thread")]
async fn bogus_codes_from_the_listener_can_not_deny_the_link() {
    let standin = PlusStandIn::start();
    // A long interval, so the queue can be read between polls.
    standin.set_link_poll_ms(2_000);
    let dir = temp_dir("returnbogus");
    let (plus, mut rx) = open(&standin, &dir);
    let (link, code) = approved_waiting(&standin, &plus).await;
    let port = plus.return_listener_port().unwrap();
    let referer = plus_referer(&standin);
    let bogus = [
        "BBBBBBBB", "CCCCCCCC", "DDDDDDDD", "FFFFFFFF", "GGGGGGGG", "HHHHHHHH",
    ];
    let bogus: Vec<&str> = bogus
        .iter()
        .copied()
        .filter(|b| *b != code)
        .take(5)
        .collect();
    // The first poll ran at the start; the next is a while off.
    assert!(hand_in(port, bogus[0], &[&referer]).await);
    plus.link_code(&code).unwrap();
    for b in &bogus[1..] {
        assert!(hand_in(port, b, &[&referer]).await);
    }
    let queued = codes(&plus);
    assert_eq!(queued.returned, RETURNED_CODES_MAX);
    assert_eq!(
        queued.codes,
        vec![code.clone(), bogus[0].to_owned(), bogus[1].to_owned()],
        "the pasted code first, then two from the listener, nothing replaced"
    );
    let event = wait_for_event(&mut rx, "plus.link").await;
    assert_eq!(event["state"], "approved");
    let (state, wrong) = standin.link_state(&link.user_code).unwrap();
    assert_eq!(state, 1);
    assert!(wrong <= RETURNED_CODES_MAX, "{wrong} wrong tries");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The approving account comes back to the page and gets a new code (the
/// old one stops working): the listener's second code finishes the link.
#[tokio::test(flavor = "multi_thread")]
async fn a_reissued_code_from_the_listener_finishes_the_link() {
    let standin = PlusStandIn::start();
    let dir = temp_dir("returnreissue");
    let (plus, mut rx) = open(&standin, &dir);
    let (link, old) = approved_waiting(&standin, &plus).await;
    let new = standin.reissue_code(&link.user_code).unwrap();
    let port = plus.return_listener_port().unwrap();
    let referer = plus_referer(&standin);
    assert!(hand_in(port, &old, &[&referer]).await);
    assert!(hand_in(port, &new, &[&referer]).await);
    let mut states = Vec::new();
    while states.last().map(String::as_str) != Some("approved") {
        let event = wait_for_event(&mut rx, "plus.link").await;
        states.push(event["state"].as_str().unwrap().to_owned());
    }
    assert!(states.len() <= 2, "{states:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A code that comes back while the poll waits out a retry-after does not
/// cut that wait short.
#[tokio::test(flavor = "multi_thread")]
async fn a_code_does_not_cut_a_retry_after_short() {
    let standin = PlusStandIn::start();
    let dir = temp_dir("returnretry");
    let (plus, mut rx) = open(&standin, &dir);
    let (_link, code) = approved_waiting(&standin, &plus).await;
    let before = standin.request_count("/v1/link/poll");
    standin.fail_next("/v1/link/poll", "rate_limited", 429, Some(2));
    // The refused poll, then the code.
    until("the refused poll", || {
        standin.request_count("/v1/link/poll") > before
    })
    .await;
    let refused_at = std::time::Instant::now();
    plus.link_code(&code).unwrap();
    let event = wait_for_event(&mut rx, "plus.link").await;
    assert_eq!(event["state"], "approved");
    assert!(
        refused_at.elapsed() >= Duration::from_millis(1_500),
        "polled {:?} after a 2 s retry-after",
        refused_at.elapsed()
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A handoff code is kept in `plus.json`: a poll that did not receive it
/// (another run on the same folder, as after a restart) sends it.
#[tokio::test(flavor = "multi_thread")]
async fn a_handoff_code_kept_on_disk_is_sent_by_a_later_run() {
    let standin = PlusStandIn::start();
    let dir = temp_dir("returnkept");
    let (first, mut rx) = open(&standin, &dir);
    let (_link, code) = approved_waiting(&standin, &first).await;
    let (second, _rx2) = open(&standin, &dir);
    second.link_code(&code).unwrap();
    let stored = std::fs::read_to_string(dir.join(super::client::PLUS_FILE)).unwrap();
    assert!(stored.contains(&code));
    // The first run's poll reads it from the file.
    let event = wait_for_event(&mut rx, "plus.link").await;
    assert_eq!(event["state"], "approved");
    let _ = std::fs::remove_dir_all(&dir);
}

/// An older Plus answers `invalid` to key 3: the start goes once more
/// without keys 3 and 4 and the link is the typed one; no listener stays.
#[tokio::test(flavor = "multi_thread")]
async fn an_older_plus_refusing_the_return_target_gets_a_typed_start() {
    let standin = PlusStandIn::start();
    standin.set_return_links(ReturnLinks::Refused);
    let dir = temp_dir("returnold");
    let (plus, mut rx) = open(&standin, &dir);
    let link = plus.link_start().await.unwrap();
    assert_eq!(standin.request_count("/v1/link/start"), 2);
    assert_eq!(link.browser_url, None);
    assert_eq!(plus.status()["link"]["browser_url"], Json::Null);
    assert_eq!(plus.return_listener_port(), None);
    assert_eq!(standin.return_target(&link.user_code), None);
    assert_eq!(standin.verifier_hash(&link.user_code), None);
    assert!(matches!(
        plus.link_code("BCDFGHJK"),
        Err(super::Failure::NoLink)
    ));
    assert!(standin.approve(&link.user_code).is_some());
    let event = wait_for_event(&mut rx, "plus.link").await;
    assert_eq!(event["state"], "approved");
    assert_eq!(event["linked_account"], Json::Null);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A Plus that takes key 3 but answers no key 6: the typed flow, after a
/// single start.
#[tokio::test(flavor = "multi_thread")]
async fn no_browser_url_falls_back_to_the_typed_code() {
    let standin = PlusStandIn::start();
    standin.set_return_links(ReturnLinks::NoBrowserUrl);
    let dir = temp_dir("returnnone");
    let (plus, mut rx) = open(&standin, &dir);
    let link = plus.link_start().await.unwrap();
    assert_eq!(standin.request_count("/v1/link/start"), 1);
    assert_eq!(link.browser_url, None);
    assert_eq!(plus.return_listener_port(), None);
    assert!(standin.approve(&link.user_code).is_some());
    assert_eq!(
        wait_for_event(&mut rx, "plus.link").await["state"],
        "approved"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The listener stops when the link ends without approval: cancelled,
/// denied, or replaced by a new start.
#[tokio::test(flavor = "multi_thread")]
async fn the_return_listener_stops_when_the_link_ends() {
    let standin = PlusStandIn::start();
    standin.set_browser_returns(false);
    let dir = temp_dir("returnend");
    let (plus, mut rx) = open(&standin, &dir);

    plus.link_start().await.unwrap();
    let port = plus.return_listener_port().unwrap();
    plus.link_cancel().unwrap();
    assert_eq!(plus.return_listener_port(), None);
    assert!(port_closed(port).await, "cancelled");

    plus.link_start().await.unwrap();
    let first_port = plus.return_listener_port().unwrap();
    plus.link_start().await.unwrap();
    let second_port = plus.return_listener_port().unwrap();
    assert_ne!(first_port, second_port);
    assert!(port_closed(first_port).await, "replaced");

    let pending = plus.pending_link().unwrap();
    standin.deny(&pending.user_code);
    assert_eq!(
        wait_for_event(&mut rx, "plus.link").await["state"],
        "denied"
    );
    until("the listener to be dropped", || {
        plus.return_listener_port().is_none()
    })
    .await;
    assert!(port_closed(second_port).await, "denied");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Two starts at the same time: the listener kept is the one of the link
/// kept.
#[tokio::test(flavor = "multi_thread")]
async fn of_two_starts_at_once_the_kept_link_keeps_its_listener() {
    let standin = PlusStandIn::start();
    standin.set_browser_returns(false);
    let dir = temp_dir("returnrace");
    let (plus, _rx) = open(&standin, &dir);
    for _ in 0..10 {
        let (a, b) = tokio::join!(plus.link_start(), plus.link_start());
        let (a, b) = (a.unwrap(), b.unwrap());
        let kept = plus.pending_link().unwrap();
        assert!(kept.id == a.id || kept.id == b.id);
        let (listening_for, _) = plus.return_listener().expect("a listener");
        assert_eq!(listening_for, kept.id);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// The listener serves until the link's expiry, but at least 15 minutes
/// and at most an hour, whatever this clock says against Plus's.
#[test]
fn the_listener_lifetime_is_bounded_whatever_the_clock() {
    let min = Duration::from_secs(15 * 60);
    let max = Duration::from_secs(3600);
    assert_eq!(return_lifetime(1_000, 2_000), min, "clock ahead of Plus");
    assert_eq!(
        return_lifetime(1_000 + 20 * 60, 1_000),
        Duration::from_secs(20 * 60)
    );
    assert_eq!(return_lifetime(u64::MAX, 0), max, "clock far behind");
}

/// A key 6 the app can't open fails the start: the link is a return link
/// at Plus, which the typed code would not find.
#[tokio::test(flavor = "multi_thread")]
async fn a_browser_url_the_app_cannot_open_fails_the_start() {
    let standin = PlusStandIn::start();
    standin.set_return_links(ReturnLinks::BadBrowserUrl);
    let dir = temp_dir("returnbad");
    let (plus, _rx) = open(&standin, &dir);
    let err = plus.link_start().await.unwrap_err();
    assert_eq!(err.word(), "bad_answer");
    assert!(plus.pending_link().is_none());
    assert_eq!(plus.return_listener_port(), None);
    let _ = std::fs::remove_dir_all(&dir);
}
