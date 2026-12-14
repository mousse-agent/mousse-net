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
        super::log(),
        tx,
    )
    .unwrap()
    .unwrap();
    (plus, rx)
}

/// A client linked to `standin`: the code is approved as a user would.
pub async fn linked(
    standin: &PlusStandIn,
    dir: &std::path::Path,
) -> (Arc<Plus>, mpsc::UnboundedReceiver<Json>) {
    let (plus, mut rx) = open(standin, dir);
    let link = plus.link_start().await.unwrap();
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
        true,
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
    assert!(plus.key_from(super::keys::classify(Err(locked))).is_err());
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
    assert_eq!(plus.status()["linked"], false);
    let event = rx.try_recv().unwrap();
    assert_eq!(event, json!({"ev": "plus.link", "state": "unlinked"}));
    let _ = std::fs::remove_dir_all(&dir);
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
        let ep = standin.approve(&link.user_code).unwrap();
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
        assert!(standin.approve(&link.user_code).is_some());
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
