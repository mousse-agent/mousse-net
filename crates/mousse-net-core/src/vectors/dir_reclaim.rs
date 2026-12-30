//! `dir-reclaim.json` (i451, Plus contract R1c): a host pairing slot's
//! reclaim key from a fixed relay seed and slot id, and the put and delete
//! proofs it signs. Plus's contract tests must produce the same bytes from
//! the same inputs (every signature is RFC 6979, so deterministic).

use serde_json::{json, Value as J};

use super::hex;
use crate::dir_reclaim::{
    content_hash, reclaim_key, Reclaim, ReclaimOp, RECLAIM_DOMAIN, RECLAIM_KEY_INFO,
};

const SEED: [u8; 32] = [0x5e; 32];
const SLOT: [u8; 32] = [0x51; 32];
const ACCOUNT: [u8; 16] = [0xa1; 16];
const ENDPOINT: [u8; 16] = [0x01; 16];
const NONCE: [u8; 16] = [0x4e; 16];
const SEALED: &[u8] = b"sealed slot value";

pub fn dir_reclaim_vectors() -> J {
    let key = reclaim_key(&SEED, &SLOT).expect("fixed seed");
    let put = Reclaim {
        slot: SLOT,
        account: ACCOUNT,
        endpoint: ENDPOINT,
        op: ReclaimOp::Put,
        nonce: NONCE.to_vec(),
        content: Some(content_hash(SEALED)),
    };
    let delete = Reclaim {
        op: ReclaimOp::Delete,
        content: None,
        ..put.clone()
    };
    json!({
        "description": "Reclaim of a host pairing directory slot (i451 R1c): the key is derive_key(relay seed, reclaim_key_info, salt = slot id); proofs are {1: record, 2: raw P-256 signature} over canonical CBOR records.",
        "domain": RECLAIM_DOMAIN,
        "reclaim_key_info": RECLAIM_KEY_INFO,
        "inputs": {
            "seed": hex(&SEED),
            "slot": hex(&SLOT),
            "account": hex(&ACCOUNT),
            "endpoint": hex(&ENDPOINT),
            "nonce": hex(&NONCE),
            "ciphertext": hex(SEALED),
        },
        "reclaim_public_key": hex(key.public_key().as_bytes()),
        "put": {
            "content_hash": hex(&content_hash(SEALED)),
            "record": hex(&put.to_cbor()),
            "proof": hex(&put.sign(&key)),
        },
        "delete": {
            "record": hex(&delete.to_cbor()),
            "proof": hex(&delete.sign(&key)),
        },
    })
}
