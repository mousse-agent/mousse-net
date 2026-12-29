//! Checks `spec/vectors/groups.json` through the public API only: the Groups
//! slot and ticket derivations, and Plus's `mousse-plus-fresh-v1` proof as
//! Plus's own vector signs it.
#![cfg(not(target_arch = "wasm32"))]

use mousse_net_core::account::fresh::{verify_fresh, Fresh, CHALLENGE_LEN};
use mousse_net_core::account::{key_id, EndpointId, KeyLink, KeyPin};
use mousse_net_core::groups_slots::{recipient_slot_id, recipient_slot_key, BookKey, TicketSeed};
use mousse_net_core::identity::SoftwareKey;
use mousse_net_core::pairmail::PairSecret;
use mousse_net_core::UnixTime;
use serde_json::Value as J;
use sha2::{Digest, Sha256};

fn load() -> J {
    let path =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/groups.json");
    serde_json::from_str(&std::fs::read_to_string(path).expect("groups.json")).expect("JSON")
}

fn hex(v: &J) -> Vec<u8> {
    let s = v.as_str().expect("hex string");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn fixed<const N: usize>(v: &J) -> [u8; N] {
    hex(v).try_into().expect("length")
}

#[test]
fn recipient_slot_and_book_derivations() {
    let v = load();
    let r = &v["recipient"];
    let pair = PairSecret::from_bytes(fixed(&r["pairSecret"]));
    assert_eq!(recipient_slot_id(&pair).to_vec(), hex(&r["slotId"]));
    assert_eq!(recipient_slot_key(&pair).to_vec(), hex(&r["slotKey"]));

    let b = &v["book"];
    let book = BookKey::from_bytes(fixed(&b["bookKey"]));
    assert_eq!(book.chunk_key().to_vec(), hex(&b["chunkKey"]));
    for c in b["chunks"].as_array().unwrap() {
        let id = book.chunk_id(
            c["generation"].as_u64().unwrap(),
            c["index"].as_u64().unwrap(),
        );
        assert_eq!(id.to_vec(), hex(&c["id"]));
    }
}

#[test]
fn ticket_derivations() {
    for t in load()["tickets"].as_array().unwrap() {
        let seed = TicketSeed::from_bytes(fixed(&t["seed"]));
        let (g, m) = (fixed::<16>(&t["group"]), fixed::<16>(&t["member"]));
        assert_eq!(seed.ticket_id(&g, &m).to_vec(), hex(&t["id"]));
        assert_eq!(seed.ticket_secret(&g, &m).to_vec(), hex(&t["secret"]));
    }
}

#[test]
fn plus_fresh_proof_verifies_and_rebuilds_byte_for_byte() {
    let v = load();
    let f = &v["plusFresh"];
    let key = SoftwareKey::from_secret_bytes(&fixed(&f["signingSecretKey"])).unwrap();
    assert_eq!(
        key.public_key().as_bytes().to_vec(),
        hex(&f["signingPublicKey"])
    );
    assert_eq!(key_id(&key.public_key()).to_vec(), hex(&f["keyId"]));
    let issued = f["issuedAt"].as_u64().unwrap();
    let pin = KeyPin::first_use(&[KeyLink {
        signer: key_id(&key.public_key()),
        generation: 1,
        key: key.public_key(),
        issued_at: UnixTime(issued - 86_400),
        previous_until: UnixTime(issued - 86_400),
    }
    .sign(&key)])
    .unwrap();

    let list = hex(&f["listEnvelope"]);
    let digest: [u8; 32] = Sha256::digest(&list).into();
    assert_eq!(digest.to_vec(), hex(&f["listDigest"]));
    let challenge: [u8; CHALLENGE_LEN] = fixed(&f["challenge"]);
    let endpoint = EndpointId(fixed(&f["endpoint"]));

    // The record Plus signed is the one Net builds from the same fields.
    let record = Fresh {
        key_id: fixed(&f["keyId"]),
        challenge,
        list_digest: digest,
        issued_at: UnixTime(issued),
        endpoint,
    };
    assert_eq!(record.to_cbor(), hex(&f["record"]));

    let envelope = hex(&f["envelope"]);
    assert_eq!(
        verify_fresh(
            &envelope,
            &list,
            &challenge,
            &pin,
            endpoint,
            UnixTime(issued),
            600
        ),
        Ok(UnixTime(issued))
    );
    // Another challenge or endpoint is refused with Plus's own bytes.
    assert!(verify_fresh(
        &envelope,
        &list,
        &[0; CHALLENGE_LEN],
        &pin,
        endpoint,
        UnixTime(issued),
        600
    )
    .is_err());
    assert!(verify_fresh(
        &envelope,
        &list,
        &challenge,
        &pin,
        EndpointId([0; 16]),
        UnixTime(issued),
        600
    )
    .is_err());
}

#[test]
fn a_listed_computer_and_its_binding_verify_for_a_groups_server() {
    use mousse_net_core::account::{verify_list_for_account, AccountId};
    use mousse_net_core::groups_device::{verify_groups_device, GroupsDeviceError};
    use mousse_net_core::identity::PublicKey;

    let v = load();
    let d = &v["groupsDevice"];
    let chain: Vec<Vec<u8>> = d["chain"].as_array().unwrap().iter().map(hex).collect();
    let pin = KeyPin::first_use(&chain).unwrap();
    let account = AccountId(fixed(&d["account"]));
    let now = UnixTime(d["now"].as_u64().unwrap());
    let skew = d["skewSecs"].as_u64().unwrap();
    let list = verify_list_for_account(&hex(&d["listEnvelope"]), &pin, account, None, now, skew)
        .expect("the vector's list verifies");
    let group: [u8; 16] = fixed(&d["group"]);
    let device_key = PublicKey::from_sec1(&hex(&d["deviceKey"])).unwrap();
    let binding = hex(&d["bindingEnvelope"]);
    let got = verify_groups_device(&binding, &list, &group, &device_key).expect("binding verifies");
    assert_eq!(got.endpoint, EndpointId(fixed(&d["endpoint"])));
    assert_eq!(
        got.identity.as_bytes().to_vec(),
        hex(&d["identityPublicKey"])
    );
    // The same binding for another Group or device key is refused.
    assert_eq!(
        verify_groups_device(&binding, &list, &[0; 16], &device_key),
        Err(GroupsDeviceError::Group)
    );
    let other_key = PublicKey::from_sec1(&hex(&d["accountPublicKey"])).unwrap();
    assert_eq!(
        verify_groups_device(&binding, &list, &group, &other_key),
        Err(GroupsDeviceError::DeviceKey)
    );
}
