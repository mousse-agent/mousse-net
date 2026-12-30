//! Reclaim of a host pairing directory slot (i451, Plus contract R1c)
//! against the Plus stand-in: a self sign-out reserves an enrolled slot
//! for the account; the next link takes it back with a proof signed by the
//! slot's reclaim key; everything else is refused and nothing revives.
#![cfg(feature = "standin")]

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mousse_net_core::cbor::Value;
use mousse_net_core::dir_reclaim::{content_hash, reclaim_key, Reclaim, ReclaimOp};
use mousse_net_core::identity::{RawSignature, SoftwareKey};
use mousse_net_io::rng::{os_rng, random_bytes};
use mousse_plus_client::dir::Reclaimable;
use mousse_plus_client::proto::{self, PlusSigner};
use mousse_plus_client::standin::PlusStandIn;
use mousse_plus_client::{Failure, KeyLoad, Plus, PlusKeyStore, Replay, Settings};

const SEED: [u8; 32] = [0x5e; 32];
const SLOT: [u8; 32] = [0x51; 32];

struct TestSigner(SoftwareKey);

impl PlusSigner for TestSigner {
    fn public_key(&self) -> mousse_net_core::identity::PublicKey {
        self.0.public_key()
    }
    fn sign_raw(&self, message: &[u8]) -> Result<RawSignature, String> {
        Ok(self.0.sign_raw(message))
    }
}

/// A Plus key store that makes a new key whenever one is asked for (a
/// sign-out rotates the Plus key).
struct TestKeys(Mutex<Option<Arc<dyn PlusSigner>>>);

impl PlusKeyStore for TestKeys {
    fn load(&self) -> KeyLoad {
        match self.0.lock().unwrap().clone() {
            Some(k) => KeyLoad::Key(k),
            None => KeyLoad::None,
        }
    }
    fn has_set_aside(&self) -> bool {
        false
    }
    fn create(&self, _fresh: bool) -> Result<Arc<dyn PlusSigner>, String> {
        let key: Arc<dyn PlusSigner> = Arc::new(TestSigner(SoftwareKey::generate(&mut os_rng())));
        *self.0.lock().unwrap() = Some(key.clone());
        Ok(key)
    }
    fn set_aside(&self, _now: u64) -> Result<(), String> {
        Ok(())
    }
}

fn open(standin: &PlusStandIn, tag: &str) -> (Arc<Plus>, PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "mousse-dir-reclaim-{tag}-{}-{}",
        std::process::id(),
        random_bytes::<4>()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    // The events are not read here.
    std::mem::forget(rx);
    let plus = Plus::open(
        Some(&standin.url()),
        &dir,
        Arc::new(mousse_net_io::SystemClock::new()),
        Box::new(TestKeys(Mutex::new(None))),
        Settings {
            retry_first_ms: 10,
            retry_max_ms: 50,
            ..Settings::default()
        },
        mousse_plus_client::no_log(),
        tx,
        mousse_plus_client::system_resolver(),
    )
    .unwrap()
    .unwrap();
    (plus, dir)
}

/// Link `plus` at the stand-in; returns once linked.
async fn link(standin: &PlusStandIn, plus: &Arc<Plus>) {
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

fn key() -> SoftwareKey {
    reclaim_key(&SEED, &SLOT).unwrap()
}

/// A write of the host pairing slot, enrolling its reclaim key.
async fn write(plus: &Plus, version: u64, sealed: &[u8]) -> Result<proto::Answer, Failure> {
    let public = key().public_key();
    plus.dir_put(
        &SLOT,
        version,
        sealed,
        Some(Reclaimable {
            key: public.as_bytes(),
            proof: None,
        }),
    )
    .await
}

/// Take the slot back with `proof`.
async fn reclaim(plus: &Plus, sealed: &[u8], proof: &[u8]) -> Result<proto::Answer, Failure> {
    let public = key().public_key();
    plus.dir_put(
        &SLOT,
        1,
        sealed,
        Some(Reclaimable {
            key: public.as_bytes(),
            proof: Some(proof),
        }),
    )
    .await
}

/// What a peer reads from the slot, anonymously.
async fn peer_read(plus: &Plus) -> Option<Vec<u8>> {
    let body = proto::map(vec![(1, Value::Bytes(SLOT.to_vec()))]);
    match plus.post_anonymous("/v1/dir/get", &body).await {
        Ok(a) => Some(a.bytes(2).unwrap()),
        Err(e) if e.word() == "not_found" => None,
        Err(e) => panic!("{e}"),
    }
}

/// The proof `who` (now linked) makes with `key` for `op`.
async fn proof_by(
    plus: &Plus,
    key: &SoftwareKey,
    op: ReclaimOp,
    nonce: &[u8],
    sealed: Option<&[u8]>,
) -> Vec<u8> {
    let (account, endpoint) = plus.account_ids().await.unwrap();
    Reclaim {
        slot: SLOT,
        account,
        endpoint,
        op,
        nonce: nonce.to_vec(),
        content: sealed.map(content_hash),
    }
    .sign(key)
}

/// A host linked with its slot written (enrolled), then signed out: the
/// slot is reserved, and the host linked again as a new endpoint.
async fn reserved_host(standin: &PlusStandIn, tag: &str) -> (Arc<Plus>, PathBuf, [u8; 16]) {
    let (plus, dir) = open(standin, tag);
    link(standin, &plus).await;
    let old = plus.endpoint_id().unwrap();
    write(&plus, 1, b"first link").await.unwrap();
    assert_eq!(
        standin.slot_reclaim_key(SLOT),
        Some(*key().public_key().as_bytes())
    );
    plus.unlink().await.unwrap();
    assert_eq!(standin.reserved_slots(), vec![SLOT]);
    link(standin, &plus).await;
    assert_ne!(plus.endpoint_id(), Some(old), "a new endpoint");
    (plus, dir, old)
}

#[tokio::test(flavor = "multi_thread")]
async fn dir_reclaim_a_signed_out_hosts_slot_is_taken_back_and_reserved_again() {
    let standin = PlusStandIn::start();
    let (plus, dir, _) = reserved_host(&standin, "back").await;
    // Reserved: a peer reads nothing, and nobody writes it plainly.
    assert_eq!(peer_read(&plus).await, None);
    let plain = plus.dir_put(&SLOT, 1, b"plain", None).await.unwrap_err();
    assert_eq!(plain.word(), "not_found");
    let r = plus.dir_reserve(&SLOT).await.unwrap().expect("reserved");
    let proof = proof_by(
        &plus,
        &key(),
        ReclaimOp::Put,
        &r.nonce,
        Some(&b"second link"[..]),
    )
    .await;
    reclaim(&plus, b"second link", &proof).await.unwrap();
    assert_eq!(standin.reclaims(), 1);
    assert!(standin.reserved_slots().is_empty());
    assert_eq!(peer_read(&plus).await.as_deref(), Some(&b"second link"[..]));
    // Owned again: ordinary writes go on, and the key is enrolled, so an
    // immediate sign-out reserves it again.
    write(&plus, 2, b"second link, later").await.unwrap();
    assert_eq!(
        standin.slot_reclaim_key(SLOT),
        Some(*key().public_key().as_bytes())
    );
    plus.unlink().await.unwrap();
    assert_eq!(standin.reserved_slots(), vec![SLOT]);
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn dir_reclaim_wrong_proofs_are_refused_and_the_reservation_stays() {
    let standin = PlusStandIn::start();
    let (plus, dir, old) = reserved_host(&standin, "wrong").await;
    let r = plus.dir_reserve(&SLOT).await.unwrap().expect("reserved");
    let (account, endpoint) = plus.account_ids().await.unwrap();
    let sealed: &[u8] = b"second link";
    let record = |f: &dyn Fn(&mut Reclaim)| {
        let mut rec = Reclaim {
            slot: SLOT,
            account,
            endpoint,
            op: ReclaimOp::Put,
            nonce: r.nonce.clone(),
            content: Some(content_hash(sealed)),
        };
        f(&mut rec);
        rec
    };
    let wrongs: Vec<(&str, Vec<u8>)> = vec![
        (
            "another key",
            record(&|_: &mut Reclaim| {}).sign(&reclaim_key(&[0x5f; 32], &SLOT).unwrap()),
        ),
        (
            "another slot",
            record(&|r: &mut Reclaim| r.slot = [0x52; 32]).sign(&key()),
        ),
        (
            "another endpoint",
            record(&|r: &mut Reclaim| r.endpoint = old).sign(&key()),
        ),
        (
            "another account",
            record(&|r: &mut Reclaim| r.account = [0xa2; 16]).sign(&key()),
        ),
        (
            "other contents",
            record(&|r: &mut Reclaim| r.content = Some(content_hash(b"other"))).sign(&key()),
        ),
        (
            "another nonce",
            record(&|r: &mut Reclaim| r.nonce = vec![0x4f; 16]).sign(&key()),
        ),
        (
            "the delete operation",
            record(&|r: &mut Reclaim| {
                r.op = ReclaimOp::Delete;
                r.content = None;
            })
            .sign(&key()),
        ),
    ];
    for (what, proof) in wrongs {
        let e = reclaim(&plus, sealed, &proof).await.unwrap_err();
        assert_eq!(e.word(), "forbidden", "{what}");
        assert_eq!(
            standin.reserved_slots(),
            vec![SLOT],
            "{what}: still reserved"
        );
    }
    // A refused proof uses nothing up: the nonce is the same.
    assert_eq!(plus.dir_reserve(&SLOT).await.unwrap(), Some(r.clone()));
    let good = record(&|_: &mut Reclaim| {}).sign(&key());
    reclaim(&plus, sealed, &good).await.unwrap();
    // The same proof again (a new request): the slot is owned now, and a
    // proof on an owned slot takes nothing.
    let e = reclaim(&plus, sealed, &good).await.unwrap_err();
    assert_eq!(e.word(), "not_found");
    assert_eq!(standin.reclaims(), 1);
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn dir_reclaim_another_account_neither_sees_nor_takes_the_reservation() {
    let standin = PlusStandIn::start();
    let (plus, dir, _) = reserved_host(&standin, "account").await;
    let r = plus.dir_reserve(&SLOT).await.unwrap().expect("reserved");
    let (other, other_dir) = open(&standin, "account-other");
    link(&standin, &other).await;
    standin.set_account(other.endpoint_id().unwrap(), [0xa2; 16]);
    assert_eq!(other.dir_reserve(&SLOT).await.unwrap(), None);
    // Even with a proof signed by the right key and nonce.
    let proof = proof_by(
        &other,
        &key(),
        ReclaimOp::Put,
        &r.nonce,
        Some(&b"taken"[..]),
    )
    .await;
    let e = reclaim(&other, b"taken", &proof).await.unwrap_err();
    assert_eq!(e.word(), "not_found");
    let proof = proof_by(&other, &key(), ReclaimOp::Delete, &r.nonce, None).await;
    let e = other
        .dir_delete(&SLOT, Some(proof.as_slice()))
        .await
        .unwrap_err();
    assert_eq!(e.word(), "not_found");
    assert_eq!(standin.reserved_slots(), vec![SLOT]);
    let _ = std::fs::remove_dir_all(dir);
    let _ = std::fs::remove_dir_all(other_dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn dir_reclaim_a_proven_delete_tombstones_and_a_rejected_one_changes_nothing() {
    let standin = PlusStandIn::start();
    let (plus, dir, _) = reserved_host(&standin, "delete").await;
    let r = plus.dir_reserve(&SLOT).await.unwrap().expect("reserved");
    let wrong = proof_by(&plus, &key(), ReclaimOp::Put, &r.nonce, Some(&b"x"[..])).await;
    let e = plus
        .dir_delete(&SLOT, Some(wrong.as_slice()))
        .await
        .unwrap_err();
    assert_eq!(e.word(), "forbidden");
    plus.dir_delete(&SLOT, None).await.unwrap();
    assert_eq!(
        standin.reserved_slots(),
        vec![SLOT],
        "a delete with no proof changes nothing"
    );
    let proof = proof_by(&plus, &key(), ReclaimOp::Delete, &r.nonce, None).await;
    plus.dir_delete(&SLOT, Some(proof.as_slice()))
        .await
        .unwrap();
    assert!(standin.slot_tombstoned(SLOT));
    assert_eq!(plus.dir_reserve(&SLOT).await.unwrap(), None);
    let e = reclaim(&plus, b"again", &proof).await.unwrap_err();
    assert_eq!(e.word(), "not_found");
    let e = plus.dir_put(&SLOT, 1, b"again", None).await.unwrap_err();
    assert_eq!(e.word(), "not_found");
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn dir_reclaim_removal_close_and_expiry_tombstone_but_only_their_own() {
    // An owner removal of the endpoint that signed out tombstones its
    // reservation; another device's reservation stays.
    let standin = PlusStandIn::start();
    let (plus, dir, old) = reserved_host(&standin, "removal").await;
    let other_slot = [0x53; 32];
    let other_key = reclaim_key(&SEED, &other_slot).unwrap();
    let (second, second_dir) = open(&standin, "removal-second");
    link(&standin, &second).await;
    let public = other_key.public_key();
    second
        .dir_put(
            &other_slot,
            1,
            b"second host",
            Some(Reclaimable {
                key: public.as_bytes(),
                proof: None,
            }),
        )
        .await
        .unwrap();
    second.unlink().await.unwrap();
    assert_eq!(standin.reserved_slots().len(), 2);
    standin.remove_endpoint(old);
    assert!(standin.slot_tombstoned(SLOT));
    assert_eq!(standin.reserved_slots(), vec![other_slot]);
    assert_eq!(plus.dir_reserve(&SLOT).await.unwrap(), None);
    // Expiry tombstones what is left.
    standin.expire_reservations();
    assert!(standin.slot_tombstoned(other_slot));
    assert!(standin.reserved_slots().is_empty());
    let _ = std::fs::remove_dir_all(dir);
    let _ = std::fs::remove_dir_all(second_dir);

    // Closing the account tombstones its reservations.
    let standin = PlusStandIn::start();
    let (plus, dir, _) = reserved_host(&standin, "close").await;
    let (account, _) = plus.account_ids().await.unwrap();
    standin.delete_account(account);
    assert!(standin.slot_tombstoned(SLOT));
    assert!(standin.reserved_slots().is_empty());
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn dir_reclaim_a_removal_racing_a_reclaim_leaves_one_winner() {
    // The new endpoint removed first: its bearer is revoked, the reclaim
    // fails as signed out, and nothing is taken back.
    let standin = PlusStandIn::start();
    let (plus, dir, _) = reserved_host(&standin, "race-removal").await;
    let r = plus.dir_reserve(&SLOT).await.unwrap().expect("reserved");
    let proof = proof_by(&plus, &key(), ReclaimOp::Put, &r.nonce, Some(&b"late"[..])).await;
    standin.remove_endpoint(plus.endpoint_id().unwrap());
    assert!(reclaim(&plus, b"late", &proof).await.is_err());
    assert_eq!(standin.reclaims(), 0);
    assert_eq!(peer_read(&plus).await, None);
    let _ = std::fs::remove_dir_all(dir);

    // The reclaim first: the slot belongs to the new endpoint, and removing
    // that endpoint tombstones it; removing the old one changes nothing.
    let standin = PlusStandIn::start();
    let (plus, dir, old) = reserved_host(&standin, "race-reclaim").await;
    let r = plus.dir_reserve(&SLOT).await.unwrap().expect("reserved");
    let proof = proof_by(&plus, &key(), ReclaimOp::Put, &r.nonce, Some(&b"first"[..])).await;
    reclaim(&plus, b"first", &proof).await.unwrap();
    standin.remove_endpoint(old);
    assert!(!standin.slot_tombstoned(SLOT));
    assert_eq!(peer_read(&plus).await.as_deref(), Some(&b"first"[..]));
    standin.remove_endpoint(plus.endpoint_id().unwrap());
    assert!(standin.slot_tombstoned(SLOT));
    assert_eq!(peer_read(&plus).await, None);
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn dir_reclaim_a_lost_reclaim_answer_is_resent_with_the_same_request_id() {
    let standin = PlusStandIn::start();
    let (plus, dir, _) = reserved_host(&standin, "lost").await;
    let r = plus.dir_reserve(&SLOT).await.unwrap().expect("reserved");
    let proof = proof_by(&plus, &key(), ReclaimOp::Put, &r.nonce, Some(&b"taken"[..])).await;
    let puts = standin.request_count("/v1/dir/put");
    standin.lose_next_answer("/v1/dir/put");
    // The answer is lost; the same request again gets the first answer.
    reclaim(&plus, b"taken", &proof).await.unwrap();
    assert_eq!(standin.request_count("/v1/dir/put"), puts + 2);
    assert_eq!(standin.reclaims(), 1);
    assert_eq!(peer_read(&plus).await.as_deref(), Some(&b"taken"[..]));
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn dir_reclaim_a_new_request_after_a_reclaim_goes_on_as_ordinary_ownership() {
    let standin = PlusStandIn::start();
    let (plus, dir, _) = reserved_host(&standin, "after").await;
    let r = plus.dir_reserve(&SLOT).await.unwrap().expect("reserved");
    let proof = proof_by(&plus, &key(), ReclaimOp::Put, &r.nonce, Some(&b"taken"[..])).await;
    reclaim(&plus, b"taken", &proof).await.unwrap();
    // Another request id at version 1 (both answers lost, say): not_found,
    // and dir/list shows the slot as this endpoint's at version 1.
    assert_eq!(plus.dir_reserve(&SLOT).await.unwrap(), None);
    let e = write(&plus, 1, b"again at one").await.unwrap_err();
    assert_eq!(e.word(), "not_found");
    let listed = plus
        .post_bearer("/v1/dir/list", &proto::map(vec![]), Replay::Safe)
        .await
        .unwrap();
    let version = listed
        .maps(1)
        .unwrap()
        .into_iter()
        .find(|s| s.fixed::<32>(1).ok() == Some(SLOT))
        .and_then(|s| s.opt_uint(2))
        .expect("listed as its own");
    assert_eq!(version, 1);
    write(&plus, 2, b"after the reclaim").await.unwrap();
    assert_eq!(
        peer_read(&plus).await.as_deref(),
        Some(&b"after the reclaim"[..])
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn dir_reclaim_only_an_endpoint_linked_after_the_reservation_gets_its_nonce() {
    let standin = PlusStandIn::start();
    let (plus, dir) = open(&standin, "fresh");
    link(&standin, &plus).await;
    write(&plus, 1, b"first link").await.unwrap();
    // A second endpoint of the account, linked before the sign-out.
    let (early, early_dir) = open(&standin, "fresh-early");
    link(&standin, &early).await;
    plus.unlink().await.unwrap();
    assert_eq!(standin.reserved_slots(), vec![SLOT]);
    assert_eq!(early.dir_reserve(&SLOT).await.unwrap(), None);
    link(&standin, &plus).await;
    assert!(plus.dir_reserve(&SLOT).await.unwrap().is_some());
    let _ = std::fs::remove_dir_all(dir);
    let _ = std::fs::remove_dir_all(early_dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn dir_reclaim_a_plus_without_reclaim_gets_plain_writes_once_an_hour() {
    let standin = PlusStandIn::start();
    standin.set_dir_reclaim(false);
    let (plus, dir) = open(&standin, "old-plus");
    link(&standin, &plus).await;
    // Refused at minor 3, sent once more plainly.
    write(&plus, 1, b"one").await.unwrap();
    assert_eq!(standin.request_count("/v1/dir/put"), 2);
    assert_eq!(standin.slot_reclaim_key(SLOT), None, "nothing enrolled");
    // Remembered for the link: the next write and a reservation look go
    // straight to the plain request, or nowhere.
    write(&plus, 2, b"two").await.unwrap();
    assert_eq!(standin.request_count("/v1/dir/put"), 3);
    assert_eq!(plus.dir_reserve(&SLOT).await.unwrap(), None);
    assert_eq!(standin.request_count("/v1/dir/reserve"), 0);
    // A sign-out tombstones the unenrolled slot, as today.
    plus.unlink().await.unwrap();
    assert!(standin.slot_tombstoned(SLOT));
    let _ = std::fs::remove_dir_all(dir);
}
