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
use super::proto::{self, Block, Class};
use super::Plus;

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
    open_logged(standin, dir, super::log())
}

/// [`open`] with the client's log lines going to `log`.
fn open_logged(
    standin: &PlusStandIn,
    dir: &std::path::Path,
    log: mousse_plus_client::Log,
) -> (Arc<Plus>, mpsc::UnboundedReceiver<Json>) {
    let (tx, rx) = mpsc::unbounded_channel();
    let plus = Plus::open(
        Some(&standin.url()),
        dir,
        Arc::new(SystemClock::new()),
        Box::new(super::keys::HelperPlusKeys::new(
            KeyStorage::InsecureFile,
            IdentityStore::plus_key(dir),
            "test-endpoint",
        )),
        super::settings(),
        log,
        tx,
        mousse_plus_client::system_resolver(),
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
    let handle = proto::handle(&relay_id, &key.public_key());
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
    // The next request is a new one.
    let next = again
        .lease(&r.reg.relay_id, &r.reg.boot_id, &r.reg.handle, Class::Bulk)
        .await
        .unwrap();
    assert_eq!(next.sequence, 2);
    assert_ne!(standin.lease_request_ids()[2], ids[0]);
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

/// `RELEASE` is asked for, but the kept blocks stay: the registration
/// forgets each only once its `RELEASE` is sent, so a crash before that
/// still releases it after the restart.
#[tokio::test(flavor = "multi_thread")]
async fn release_all_leaves_the_kept_blocks_for_the_registration_to_clear_once_sent() {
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
        lease::Funding::Full,
        lease::HeldBlocks {
            adopted: Vec::new(),
            keep: Box::new(move |b| sink.lock().unwrap().push(b)),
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
        "the kept blocks were cleared before the RELEASE was sent"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// After the approved link, the first client's poll task refreshes the
/// account and writes plus.json; a test that reopens the files waits for
/// that write (its `plus.status` event) so two live clients don't race.
async fn account_refreshed(mut rx: mpsc::UnboundedReceiver<Json>) {
    loop {
        let ev = tokio::time::timeout(Duration::from_secs(20), rx.recv())
            .await
            .expect("plus.status in time")
            .unwrap();
        if ev["ev"] == "plus.status" {
            return;
        }
    }
}

/// A Plus key found lost (its Keychain item gone) unlinks here, is set
/// aside with its bytes, and the next key is a new one under a new
/// name, which a later start loads. The endpoint is not touched.
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_plus_key_is_set_aside_and_plus_reads_as_not_linked() {
    use mousse_net_io::keystore::KeystoreFailure;
    use mousse_net_io::NetError;
    use serde_json::json;
    use std::fs;
    let standin = PlusStandIn::start();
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
    let fresh = plus.key_from(super::keys::classify(Err(lost))).unwrap();
    assert_ne!(fresh.public_key(), old.public_key());
    assert!(!plus.is_linked());
    assert_eq!(plus.status()["state"], "unlinked");
    let event = std::iter::from_fn(|| rx.try_recv().ok())
        .find(|e| e["ev"] != "plus.state")
        .unwrap();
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
    assert!(plus.key_from(super::keys::classify(Err(locked))).is_err());
    drop(plus);
    let (again, _rx) = open(&standin, &dir);
    assert_eq!(again.key().unwrap().public_key(), fresh.public_key());
    assert!(again.link_start().await.is_ok());
    let _ = fs::remove_dir_all(&dir);
}

/// `plus.status` names one state: signed out and revoked are both
/// unlinked, a link with an answering Plus is connected.
#[tokio::test(flavor = "multi_thread")]
async fn plus_status_names_unlinked_and_connected() {
    use std::fs;
    let standin = PlusStandIn::start();
    let dir = temp_dir("pluslinkstate");
    let (plus, _rx) = open(&standin, &dir);
    assert_eq!(plus.status()["state"], "unlinked");
    plus.close();
    drop(plus);
    let (plus, _rx) = linked(&standin, &dir).await;
    assert_eq!(plus.status()["state"], "connected");
    plus.close();
    drop(plus);
    // Plus revoked the link while the helper was down.
    let path = dir.join(mousse_plus_client::PLUS_FILE);
    let mut file: Json = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    file["revoked"] = Json::Bool(true);
    fs::write(&path, serde_json::to_vec(&file).unwrap()).unwrap();
    let (plus, _rx) = open(&standin, &dir);
    let status = plus.status();
    assert_eq!(status["state"], "unlinked");
    plus.close();
    let _ = fs::remove_dir_all(&dir);
}

/// A start cut short after the lost key was set aside but before the
/// link was forgotten finishes the unlink on its next start.
#[tokio::test(flavor = "multi_thread")]
async fn an_unlink_cut_short_after_the_set_aside_is_finished_next_time() {
    use serde_json::json;
    let standin = PlusStandIn::start();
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
    assert_eq!(plus.status()["state"], "unlinked");
    let event = std::iter::from_fn(|| rx.try_recv().ok())
        .find(|e| e["ev"] != "plus.state")
        .unwrap();
    assert_eq!(event, json!({"ev": "plus.link", "state": "unlinked"}));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_offline_unlink_persists_the_rotated_key() {
    let mut standin = PlusStandIn::start();
    let dir = temp_dir("plus-offline-unlink");
    let (plus, rx) = linked(&standin, &dir).await;
    account_refreshed(rx).await;
    let old = plus.key().unwrap().public_key();
    standin.stop();

    plus.unlink().await.unwrap();
    assert!(!plus.is_linked());
    assert!(plus.status()["account"].is_null());
    let fresh = plus.key().unwrap().public_key();
    assert_ne!(fresh, old);
    plus.close();

    let (reopened, _rx) = open(&standin, &dir);
    assert!(!reopened.is_linked());
    assert_eq!(reopened.key().unwrap().public_key(), fresh);
    reopened.close();
    std::fs::remove_dir_all(dir).unwrap();
}

// --- Account trust routes (docs/account-trust-design.md §4.4) --------------

mod account {
    use super::*;
    use mousse_net_core::account::{
        verify_list, AccountId, AccountKind, AgreementKey, EndpointId, KeyPin, Me, MemberStatement,
        SignedMember,
    };
    use mousse_net_core::time::UnixTime;

    fn now() -> UnixTime {
        UnixTime(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        )
    }

    /// Link with `kind`, post a statement, and return what verifying needs.
    async fn member(standin: &PlusStandIn, kind: AccountKind) -> (Arc<Plus>, Me, PathBuf) {
        let dir = temp_dir("account");
        let (plus, _rx) = open(standin, &dir);
        plus.set_link_kind(kind.code());
        let link = plus.link_start().await.unwrap();
        let ep = standin.approve(&approval(&link)).unwrap();
        for _ in 0..200 {
            if plus.is_linked() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(plus.is_linked());
        let (account, endpoint) = plus.account_ids().await.unwrap();
        assert_eq!(plus.endpoint_id(), Some(ep));
        assert_eq!(endpoint, ep);
        let identity = SoftwareKey::generate(&mut os_rng());
        let agreement = AgreementKey::generate(&mut os_rng());
        let statement = MemberStatement {
            account: AccountId(account),
            endpoint: EndpointId(ep),
            plus_key: plus.key().unwrap().public_key(),
            identity: identity.public_key(),
            agreement: agreement.public_key(),
            kind,
            issued_at: now(),
        };
        let signed = SignedMember::sign(statement.clone(), &identity).unwrap();
        plus.account_member([7; 16], signed.envelope())
            .await
            .unwrap();
        // The same request again is answered the same.
        plus.account_member([7; 16], signed.envelope())
            .await
            .unwrap();
        let me = Me {
            account: statement.account,
            endpoint: statement.endpoint,
            identity: statement.identity,
            agreement: statement.agreement,
            kind,
        };
        (plus, me, dir)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_phone_and_a_computer_see_each_other_in_a_verified_list() {
        let standin = PlusStandIn::start();
        let (computer, me_c, _d1) = member(&standin, AccountKind::Computer).await;
        let (phone, me_p, _d2) = member(&standin, AccountKind::ClientApp).await;
        let pin = KeyPin::first_use(&computer.account_keys().await.unwrap()).unwrap();
        let list = computer.account_devices(None, 0).await.unwrap();
        let v = verify_list(&list, &pin, &me_c, None, now(), 600).unwrap();
        assert_eq!(v.others(&me_c, AccountKind::ClientApp).count(), 1);
        let list = phone
            .account_devices(Some((v.order.epoch, v.order.sequence)), 1)
            .await
            .unwrap();
        let v = verify_list(&list, &pin, &me_p, None, now(), 600).unwrap();
        assert_eq!(v.others(&me_p, AccountKind::Computer).count(), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_unlinked_endpoint_is_signed_out_and_leaves_the_list() {
        let standin = PlusStandIn::start();
        let (computer, me_c, _d1) = member(&standin, AccountKind::Computer).await;
        let (phone, me_p, _d2) = member(&standin, AccountKind::ClientApp).await;
        standin.unlink_endpoint(me_p.endpoint.0);
        let err = phone.account_devices(None, 0).await.unwrap_err();
        assert!(err.is_signed_out(), "{err:?}");
        let pin = KeyPin::first_use(&computer.account_keys().await.unwrap()).unwrap();
        let list = computer.account_devices(None, 0).await.unwrap();
        let v = verify_list(&list, &pin, &me_c, None, now(), 600).unwrap();
        assert_eq!(v.others(&me_c, AccountKind::ClientApp).count(), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_phone_link_cannot_post_a_computer_statement() {
        let standin = PlusStandIn::start();
        let (phone, me, _d) = member(&standin, AccountKind::ClientApp).await;
        let identity = SoftwareKey::generate(&mut os_rng());
        let statement = MemberStatement {
            account: me.account,
            endpoint: me.endpoint,
            plus_key: phone.key().unwrap().public_key(),
            identity: identity.public_key(),
            agreement: me.agreement,
            kind: AccountKind::Computer,
            issued_at: UnixTime(now().0 + 1),
        };
        let signed = SignedMember::sign(statement, &identity).unwrap();
        let err = phone
            .account_member([8; 16], signed.envelope())
            .await
            .unwrap_err();
        assert_eq!(err.word(), "forbidden");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_older_plus_is_unsupported_and_still_links() {
        let standin = PlusStandIn::start();
        standin.serve_minor(0);
        let dir = temp_dir("account-old");
        let (plus, _rx) = open(&standin, &dir);
        plus.set_link_kind(0);
        let link = plus.link_start().await.unwrap();
        assert!(standin.approve(&approval(&link)).is_some());
        assert!(plus.account_keys().await.unwrap_err().is_unsupported());
    }

    fn order_of(list: &[u8]) -> (u64, u64, [u8; 8]) {
        let env = mousse_net_core::cbor::decode(list).unwrap();
        let mousse_net_core::cbor::Value::Map(m) = env else {
            panic!()
        };
        let mousse_net_core::cbor::Value::Bytes(rec) = &m[0].1 else {
            panic!()
        };
        let mut f = mousse_net_core::cbor::Fields::decode(rec).unwrap();
        let kid = f.fixed::<8>(2).unwrap();
        (f.uint(4).unwrap(), f.uint(5).unwrap(), kid)
    }

    /// Hold a devices request on `plus` with the current order, run
    /// `change` after a moment, and return the answer and how long it took.
    async fn held(
        plus: &Arc<Plus>,
        known: (u64, u64),
        wait: u64,
        change: impl FnOnce(),
    ) -> (Result<Vec<u8>, crate::plus::Failure>, Duration) {
        let p = plus.clone();
        let started = std::time::Instant::now();
        let task = tokio::spawn(async move { p.account_devices(Some(known), wait).await });
        tokio::time::sleep(Duration::from_millis(400)).await;
        change();
        let out = task.await.unwrap();
        (out, started.elapsed())
    }

    /// A device list request Plus holds is one request however long it is
    /// held: the stand-in looks at a held request again every 25 ms, and
    /// must not count each look, or a test that bounds device list requests
    /// measures how long one request was held instead of how many were
    /// sent (an account round held 100 s read as 4000 requests).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_held_request_counts_as_one_request() {
        let standin = PlusStandIn::start();
        let (computer, _, _d1) = member(&standin, AccountKind::Computer).await;
        let list = computer.account_devices(None, 0).await.unwrap();
        let (e, q, _) = order_of(&list);
        let before = standin.request_count("/v1/account/devices");
        // Held to the end of a two-second wait, then answered with the same
        // list: about 80 looks at the stand-in, one request from the client.
        let (out, took) = held(&computer, (e, q), 2, || {}).await;
        let (_, q2, _) = order_of(&out.unwrap());
        assert_eq!(q2, q, "nothing changed while it was held");
        assert!(took >= Duration::from_millis(1500), "held: {took:?}");
        assert_eq!(
            standin.request_count("/v1/account/devices"),
            before + 1,
            "one held request"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_held_request_wakes_when_a_member_is_unlinked() {
        let standin = PlusStandIn::start();
        let (computer, _, _d1) = member(&standin, AccountKind::Computer).await;
        let (_phone, me_p, _d2) = member(&standin, AccountKind::ClientApp).await;
        let list = computer.account_devices(None, 0).await.unwrap();
        let (e, q, _) = order_of(&list);
        let (out, took) = held(&computer, (e, q), 20, || {
            standin.unlink_endpoint(me_p.endpoint.0)
        })
        .await;
        let (_, q2, _) = order_of(&out.unwrap());
        assert!(q2 > q);
        assert!(took < Duration::from_secs(5), "{took:?}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_held_request_is_refused_when_the_account_closes() {
        let standin = PlusStandIn::start();
        let (computer, _, _d1) = member(&standin, AccountKind::Computer).await;
        let list = computer.account_devices(None, 0).await.unwrap();
        let (e, q, _) = order_of(&list);
        let (out, took) = held(&computer, (e, q), 20, || {
            standin.delete_account(super::super::plus_standin::STANDIN_ACCOUNT)
        })
        .await;
        assert!(out.unwrap_err().is_signed_out());
        assert!(took < Duration::from_secs(5), "{took:?}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_rotation_wakes_a_held_request_with_a_list_under_the_new_key() {
        let standin = PlusStandIn::start();
        let (computer, _, _d1) = member(&standin, AccountKind::Computer).await;
        let list = computer.account_devices(None, 0).await.unwrap();
        let (e, q, kid) = order_of(&list);
        let (out, took) = held(&computer, (e, q), 20, || standin.rotate_account_key(0)).await;
        let (_, q2, kid2) = order_of(&out.unwrap());
        assert_eq!(q2, q);
        assert_ne!(kid2, kid);
        assert!(took < Duration::from_secs(5), "{took:?}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_unchanged_list_is_held_until_the_wait_and_served_from_the_cache() {
        let standin = PlusStandIn::start();
        let (computer, _, _d1) = member(&standin, AccountKind::Computer).await;
        let first = computer.account_devices(None, 0).await.unwrap();
        tokio::time::sleep(Duration::from_millis(1_100)).await;
        let (e, q, _) = order_of(&first);
        let started = std::time::Instant::now();
        let again = computer.account_devices(Some((e, q)), 1).await.unwrap();
        assert!(started.elapsed() >= Duration::from_millis(900));
        assert_eq!(again, first, "the cached signed list");
    }
}

/// Plus approved the link but `plus.json` could not be saved: the link
/// stays pending and nothing says approved; once the folder can be
/// written again the same answer is stored and said, with no restart and
/// no new poll.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn an_approved_link_whose_save_failed_is_stored_once_it_can_be() {
    use std::os::unix::fs::PermissionsExt;
    let standin = PlusStandIn::start();
    let dir = temp_dir("linksave");
    let lines: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
    let seen = lines.clone();
    let (plus, mut rx) = open_logged(
        &standin,
        &dir,
        Arc::new(move |line: &str| seen.lock().unwrap().push(line.to_owned())),
    );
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
    // The approved answer came, and saving it failed.
    until("a failed save of the approval", || {
        lines
            .lock()
            .unwrap()
            .iter()
            .any(|l| l.contains("saving the approved result failed"))
    })
    .await;
    assert!(!plus.is_linked(), "linked without a saved result");
    while let Ok(event) = rx.try_recv() {
        assert_ne!(
            event["ev"], "plus.link",
            "told before it was saved: {event}"
        );
    }
    let polls = standin.request_count("/v1/link/poll");
    mode(0o755);
    let event = wait_for_event(&mut rx, "plus.link").await;
    assert_eq!(event["state"], "approved");
    assert!(plus.is_linked());
    // The answer already had was stored: Plus was not asked again.
    assert_eq!(standin.request_count("/v1/link/poll"), polls);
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
    assert_eq!(status["state"], "connected");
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
    standin.fail_next("/v1/link/poll", "rate_limited", 429, Some(2));
    // The 429 itself went out, then the code comes.
    until("the 429", || !standin.failed_at("/v1/link/poll").is_empty()).await;
    let refused_at = standin.failed_at("/v1/link/poll")[0];
    plus.link_code(&code).unwrap();
    let event = wait_for_event(&mut rx, "plus.link").await;
    assert_eq!(event["state"], "approved");
    // The first poll after the 429 waited out its retry-after.
    let next = standin
        .request_times("/v1/link/poll")
        .into_iter()
        .find(|t| *t > refused_at)
        .expect("a poll after the 429");
    assert!(
        next - refused_at >= Duration::from_millis(1_900),
        "polled {:?} after a 2 s retry-after",
        next - refused_at
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A poll answer with no state says nothing about the code it carried:
/// the code is not refused, and the next poll sends it again.
#[tokio::test(flavor = "multi_thread")]
async fn a_poll_answer_without_a_state_keeps_its_code() {
    let standin = PlusStandIn::start();
    let dir = temp_dir("returnnostate");
    let (plus, mut rx) = open(&standin, &dir);
    let (_link, code) = approved_waiting(&standin, &plus).await;
    standin.omit_next_poll_state();
    plus.link_code(&code).unwrap();
    // The first plus.link event is the approval, never code_rejected.
    let event = wait_for_event(&mut rx, "plus.link").await;
    assert_eq!(event["state"], "approved");
    let sent: Vec<String> = standin.poll_codes().into_iter().flatten().collect();
    assert_eq!(sent, vec![code.clone(), code], "the same code, twice");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A poll whose answer never came sends its code again, though another
/// code was pasted meanwhile (that one goes after).
#[tokio::test(flavor = "multi_thread")]
async fn an_unanswered_poll_sends_its_code_again() {
    let standin = PlusStandIn::start();
    let dir = temp_dir("returnunanswered");
    let (plus, mut rx) = open(&standin, &dir);
    let (_link, code) = approved_waiting(&standin, &plus).await;
    let other = if code == "BCDFGHJK" {
        "CDFGHJKL"
    } else {
        "BCDFGHJK"
    };
    // The poll with the code is answered late, and that answer is lost.
    standin.lose_next_approved_poll();
    standin.set_answer_delay_ms("/v1/link/poll", 700);
    plus.link_code(&code).unwrap();
    until("the poll with the code", || {
        standin.poll_codes().contains(&Some(code.clone()))
    })
    .await;
    plus.link_code(other).unwrap();
    let event = wait_for_event(&mut rx, "plus.link").await;
    assert_eq!(event["state"], "approved");
    let sent: Vec<String> = standin.poll_codes().into_iter().flatten().collect();
    assert_eq!(sent[..2], [code.clone(), code], "{sent:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Plus refusing a poll with a code for good (400 `invalid`) refuses that
/// code: it is not sent again, and a code pasted after goes out.
#[tokio::test(flavor = "multi_thread")]
async fn a_code_plus_refuses_for_good_is_dropped() {
    let standin = PlusStandIn::start();
    let dir = temp_dir("returninvalid");
    let (plus, mut rx) = open(&standin, &dir);
    let (_link, code) = approved_waiting(&standin, &plus).await;
    let bad = if code == "BCDFGHJK" {
        "CDFGHJKL"
    } else {
        "BCDFGHJK"
    };
    standin.fail_next_coded_poll("invalid", 400);
    plus.link_code(bad).unwrap();
    until("the poll with the refused code", || {
        standin.poll_codes().contains(&Some(bad.to_owned()))
    })
    .await;
    plus.link_code(&code).unwrap();
    assert_eq!(
        wait_for_event(&mut rx, "plus.link").await["state"],
        "code_rejected"
    );
    assert_eq!(
        wait_for_event(&mut rx, "plus.link").await["state"],
        "approved"
    );
    let sent: Vec<String> = standin.poll_codes().into_iter().flatten().collect();
    assert_eq!(sent.iter().filter(|c| *c == bad).count(), 1, "{sent:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A code whose answers are lost goes out once more, then a code pasted
/// meanwhile goes first: lost answers can't spend the wrong tries on a
/// stale code while another waits.
#[tokio::test(flavor = "multi_thread")]
async fn a_code_unanswered_twice_lets_a_waiting_code_go_first() {
    let standin = PlusStandIn::start();
    let dir = temp_dir("returnstale");
    let (plus, mut rx) = open(&standin, &dir);
    let (_link, code) = approved_waiting(&standin, &plus).await;
    let stale = if code == "BCDFGHJK" {
        "CDFGHJKL"
    } else {
        "BCDFGHJK"
    };
    standin.lose_coded_poll_answers(2);
    plus.link_code(stale).unwrap();
    until("the stale code's first poll", || {
        standin.poll_codes().contains(&Some(stale.to_owned()))
    })
    .await;
    plus.link_code(&code).unwrap();
    assert_eq!(
        wait_for_event(&mut rx, "plus.link").await["state"],
        "approved"
    );
    let sent: Vec<String> = standin.poll_codes().into_iter().flatten().collect();
    assert_eq!(
        sent,
        vec![stale.to_owned(), stale.to_owned(), code],
        "{sent:?}"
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
    // The first run's poll reads it from the file. (Reading the file here
    // would race that poll, which takes the code out once approved.)
    let event = wait_for_event(&mut rx, "plus.link").await;
    assert_eq!(event["state"], "approved");
    let _ = std::fs::remove_dir_all(&dir);
}

/// An older Plus answers `invalid` to keys 4 and 5: the start goes once more
/// without them and the link is the typed one; no listener stays.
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

/// A Plus that takes key 4 but answers no key 6: the typed flow, after a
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
