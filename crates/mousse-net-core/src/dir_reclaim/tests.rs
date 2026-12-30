#[cfg(target_arch = "wasm32")]
use wasm_bindgen_test::wasm_bindgen_test as test;

use super::*;

const SEED: [u8; 32] = [0x5e; 32];
const SLOT: [u8; 32] = [0x51; 32];
const ACCOUNT: [u8; 16] = [0xa1; 16];
const ENDPOINT: [u8; 16] = [0x01; 16];
const NONCE: [u8; 16] = [0x4e; 16];
const SEALED: &[u8] = b"sealed slot value";

fn put() -> Reclaim {
    Reclaim {
        slot: SLOT,
        account: ACCOUNT,
        endpoint: ENDPOINT,
        op: ReclaimOp::Put,
        nonce: NONCE.to_vec(),
        content: Some(content_hash(SEALED)),
    }
}

fn expect_put() -> Expected<'static> {
    Expected {
        slot: &SLOT,
        account: &ACCOUNT,
        endpoint: &ENDPOINT,
        op: ReclaimOp::Put,
        nonce: &NONCE,
        ciphertext: Some(SEALED),
    }
}

fn key() -> SoftwareKey {
    reclaim_key(&SEED, &SLOT).unwrap()
}

#[test]
fn dir_reclaim_keys_are_one_per_slot_and_seed() {
    let k = key().public_key();
    assert_eq!(reclaim_key(&SEED, &SLOT).unwrap().public_key(), k);
    assert_ne!(reclaim_key(&SEED, &[0x52; 32]).unwrap().public_key(), k);
    assert_ne!(reclaim_key(&[0x5f; 32], &SLOT).unwrap().public_key(), k);
}

#[test]
fn dir_reclaim_a_put_and_a_delete_verify_under_the_slot_key() {
    let proof = put().sign(&key());
    assert_eq!(
        Reclaim::verify(&proof, &key().public_key(), &expect_put()),
        Ok(put())
    );
    let delete = Reclaim {
        op: ReclaimOp::Delete,
        content: None,
        ..put()
    };
    let expected = Expected {
        op: ReclaimOp::Delete,
        ciphertext: None,
        ..expect_put()
    };
    let proof = delete.sign(&key());
    assert_eq!(
        Reclaim::verify(&proof, &key().public_key(), &expected),
        Ok(delete)
    );
}

#[test]
fn dir_reclaim_another_key_or_tampered_bytes_are_refused() {
    let proof = put().sign(&key());
    let other = reclaim_key(&SEED, &[0x52; 32]).unwrap().public_key();
    assert!(matches!(
        Reclaim::verify(&proof, &other, &expect_put()),
        Err(ReclaimError::BadSignature(_))
    ));
    // The same record signed by a key that is not the slot's.
    let forged = put().sign(&reclaim_key(&[0x5f; 32], &SLOT).unwrap());
    assert!(matches!(
        Reclaim::verify(&forged, &key().public_key(), &expect_put()),
        Err(ReclaimError::BadSignature(_))
    ));
    // One byte of the record changed after signing.
    let mut f = Fields::decode(&proof).unwrap();
    let mut record = f.bytes(1).unwrap();
    let signature = f.bytes(2).unwrap();
    let at = record.len() - 1;
    record[at] ^= 1;
    let tampered = cbor::encode(&Value::Map(vec![
        (1, Value::Bytes(record)),
        (2, Value::Bytes(signature)),
    ]));
    assert!(Reclaim::verify(&tampered, &key().public_key(), &expect_put()).is_err());
}

#[test]
fn dir_reclaim_every_bound_field_must_match() {
    let proof = put().sign(&key());
    let k = key().public_key();
    let refused = |e: Expected<'_>| Reclaim::verify(&proof, &k, &e).unwrap_err();
    let other_slot = [0x52; 32];
    let other_account = [0xa2; 16];
    let other_endpoint = [0x02; 16];
    let other_nonce = [0x4f; 16];
    assert_eq!(
        refused(Expected {
            slot: &other_slot,
            ..expect_put()
        }),
        ReclaimError::Slot
    );
    assert_eq!(
        refused(Expected {
            account: &other_account,
            ..expect_put()
        }),
        ReclaimError::Account
    );
    assert_eq!(
        refused(Expected {
            endpoint: &other_endpoint,
            ..expect_put()
        }),
        ReclaimError::Endpoint
    );
    assert_eq!(
        refused(Expected {
            op: ReclaimOp::Delete,
            ciphertext: None,
            ..expect_put()
        }),
        ReclaimError::Op
    );
    assert_eq!(
        refused(Expected {
            nonce: &other_nonce,
            ..expect_put()
        }),
        ReclaimError::Nonce
    );
    assert_eq!(
        refused(Expected {
            ciphertext: Some(&b"other contents"[..]),
            ..expect_put()
        }),
        ReclaimError::Content
    );
}

#[test]
fn dir_reclaim_records_that_do_not_fit_their_operation_are_refused() {
    let k = key();
    let put_without_hash = Reclaim {
        content: None,
        ..put()
    };
    assert_eq!(
        Reclaim::verify(&put_without_hash.sign(&k), &k.public_key(), &expect_put()),
        Err(ReclaimError::Shape)
    );
    let delete_with_hash = Reclaim {
        op: ReclaimOp::Delete,
        ..put()
    };
    assert_eq!(
        Reclaim::decode(&delete_with_hash.to_cbor()),
        Err(ReclaimError::Shape)
    );
    let no_nonce = Reclaim {
        nonce: Vec::new(),
        ..put()
    };
    assert_eq!(
        Reclaim::decode(&no_nonce.to_cbor()),
        Err(ReclaimError::Shape)
    );
    let short_nonce = Reclaim {
        nonce: vec![0x4e; 15],
        ..put()
    };
    assert_eq!(
        Reclaim::decode(&short_nonce.to_cbor()),
        Err(ReclaimError::Shape)
    );
    // Another record kind is not a proof.
    let mut other = cbor::decode(&put().to_cbor()).unwrap();
    if let Value::Map(m) = &mut other {
        m[0].1 = Value::Text("mousse-dir-other-v1".into());
    }
    assert_eq!(
        Reclaim::decode(&cbor::encode(&other)),
        Err(ReclaimError::Domain)
    );
}
