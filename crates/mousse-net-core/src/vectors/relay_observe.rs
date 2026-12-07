//! `relay-observe.json` (spec `relay.md` section 15): key derivation,
//! probes and responses, datagrams the relay or client must drop, and the
//! version 2 relay messages. The generator derives each value with HKDF
//! and HMAC directly and checks the codec agrees before writing it.

use std::net::SocketAddr;

use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use serde_json::{json, Value as J};
use sha2::Sha256;

use super::hex;
use crate::relay::msg::{Mode, RelayMessage, RELAY_VERSION_2};
use crate::relay::observe::{self, ObserveSecret};

const SECRET: [u8; 32] = [0xa1; 32];
const NONCE: [u8; 16] = [0xb2; 16];

fn tag(key: &[u8], domain: &[u8], body: &[u8]) -> Vec<u8> {
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("any key length");
    m.update(domain);
    m.update(body);
    m.finalize().into_bytes()[..16].to_vec()
}

pub(super) fn relay_observe_vectors() -> J {
    let hk = Hkdf::<Sha256>::new(None, &SECRET);
    let mut id = [0u8; 16];
    let mut mac = [0u8; 32];
    hk.expand(observe::TOKEN_ID_INFO, &mut id).expect("len");
    hk.expand(observe::MAC_KEY_INFO, &mut mac).expect("len");
    let keys = ObserveSecret::from_bytes(SECRET).keys();
    assert_eq!(keys.token_id, id);
    assert_eq!(keys.mac_key.expose(), &mac);

    let probe = observe::build_probe(&keys, &NONCE);
    assert_eq!(
        probe[48..],
        tag(&mac, observe::PROBE_DOMAIN, &probe[..48])[..]
    );

    let sources: [(&str, &str, &str); 3] = [
        ("ipv4", "203.0.113.9:51820", "203.0.113.9:51820"),
        ("ipv6", "[2001:db8:1:2::77]:443", "[2001:db8:1:2::77]:443"),
        (
            "ipv4_mapped",
            "[::ffff:203.0.113.9]:51820",
            "203.0.113.9:51820",
        ),
    ];
    let responses: Vec<J> = sources
        .iter()
        .map(|(name, from, reported)| {
            let from: SocketAddr = from.parse().expect("addr");
            let r = observe::build_response(&keys.mac_key, &NONCE, from);
            assert_eq!(r[48..], tag(&mac, observe::RESPONSE_DOMAIN, &r[..48])[..]);
            assert_eq!(
                observe::verify_response(&keys, &NONCE, &r).map(|a| a.to_string()),
                Ok(reported.to_string())
            );
            json!({"name": name, "source": from.to_string(), "reported": reported, "hex": hex(&r)})
        })
        .collect();

    let flip = |i: usize| {
        let mut p = probe;
        p[i] ^= 0x01;
        hex(&p)
    };
    let mut other_mac = probe;
    let other = ObserveSecret::from_bytes([0xa2; 32]).keys();
    let t = tag(other.mac_key.expose(), observe::PROBE_DOMAIN, &probe[..48]);
    other_mac[48..].copy_from_slice(&t);
    let mut unknown = probe;
    unknown[8..24].copy_from_slice(&other.token_id);
    let t = tag(
        other.mac_key.expose(),
        observe::PROBE_DOMAIN,
        &unknown[..48],
    );
    unknown[48..].copy_from_slice(&t);
    let dropped_probes = vec![
        json!({"why": "short", "hex": hex(&probe[..63])}),
        json!({"why": "truncated_no_mac", "hex": hex(&probe[..48])}),
        json!({"why": "long", "hex": hex(&[&probe[..], &[0]].concat())}),
        json!({"why": "magic", "hex": flip(1)}),
        json!({"why": "version", "hex": flip(4)}),
        json!({"why": "type", "hex": flip(5)}),
        json!({"why": "reserved_6", "hex": flip(6)}),
        json!({"why": "reserved_40", "hex": flip(40)}),
        json!({"why": "bad_mac", "hex": flip(63)}),
        json!({"why": "mac_under_other_key", "hex": hex(&other_mac)}),
        json!({"why": "unknown_token", "hex": hex(&unknown)}),
    ];

    let v4 = observe::build_response(
        &keys.mac_key,
        &NONCE,
        "203.0.113.9:51820".parse().expect("addr"),
    );
    let remac = |mut r: [u8; 64]| {
        let t = tag(&mac, observe::RESPONSE_DOMAIN, &r[..48]);
        r[48..].copy_from_slice(&t);
        hex(&r)
    };
    let with = |i: usize, v: u8| {
        let mut r = v4;
        r[i] = v;
        remac(r)
    };
    let mut bad_mac = v4;
    bad_mac[50] ^= 1;
    let other_nonce = observe::build_response(
        &keys.mac_key,
        &[0xb3; 16],
        "203.0.113.9:51820".parse().expect("addr"),
    );
    let mut mapped_as_v6 = v4;
    mapped_as_v6[24] = 6;
    mapped_as_v6[25..41].copy_from_slice(
        &"::ffff:203.0.113.9"
            .parse::<std::net::Ipv6Addr>()
            .expect("v6")
            .octets(),
    );
    let rejected_responses = vec![
        json!({"why": "short", "error": "malformed", "hex": hex(&v4[..63])}),
        json!({"why": "magic", "error": "malformed", "hex": with(3, 0x4f)}),
        json!({"why": "version", "error": "malformed", "hex": with(4, 2)}),
        json!({"why": "type", "error": "malformed", "hex": with(5, 1)}),
        json!({"why": "family", "error": "malformed", "hex": with(24, 5)}),
        json!({"why": "ipv4_tail_not_zero", "error": "malformed", "hex": with(30, 1)}),
        json!({"why": "reserved_43", "error": "malformed", "hex": with(43, 1)}),
        json!({"why": "ipv4_mapped_as_ipv6", "error": "malformed", "hex": remac(mapped_as_v6)}),
        json!({"why": "bad_mac", "error": "bad_mac", "hex": hex(&bad_mac)}),
        json!({"why": "other_nonce", "error": "wrong_nonce", "hex": hex(&other_nonce)}),
    ];

    let hello = RelayMessage::Hello {
        version: RELAY_VERSION_2,
        nonce: [1; 32],
        boot_id: [0x5b; 16],
        mode: Mode::SelfHosted,
        udp_port: Some(3478),
    };
    let spliced = RelayMessage::Spliced {
        observe: Some(ObserveSecret::from_bytes(SECRET)),
    };
    let plain = RelayMessage::Spliced { observe: None };
    let v1_hello = RelayMessage::Hello {
        version: 1,
        nonce: [1; 32],
        boot_id: [0x5b; 16],
        mode: Mode::SelfHosted,
        udp_port: None,
    };
    let no_port = crate::cbor::encode(&crate::cbor::Value::Map(vec![
        (0, crate::cbor::Value::Uint(1)),
        (1, crate::cbor::Value::Uint(2)),
        (2, crate::cbor::Value::Bytes(vec![1; 32])),
        (3, crate::cbor::Value::Bytes(vec![0x5b; 16])),
        (4, crate::cbor::Value::Uint(0)),
        (5, crate::cbor::Value::Uint(0)),
    ]));
    let short_secret = crate::cbor::encode(&crate::cbor::Value::Map(vec![
        (0, crate::cbor::Value::Uint(11)),
        (1, crate::cbor::Value::Bytes(vec![0xa1; 31])),
    ]));
    for (m, v) in [
        (&hello, 2),
        (&spliced, 2),
        (&plain, 2),
        (&plain, 1),
        (&v1_hello, 1),
    ] {
        assert_eq!(RelayMessage::decode_as(&m.encode(), v).as_ref(), Ok(m));
    }
    let messages = json!({
        "valid": [
            {"version": 2, "name": "RELAY_HELLO", "udp_port": 3478, "hex": hex(&hello.encode())},
            {"version": 2, "name": "SPLICED", "observe_secret": hex(&SECRET), "hex": hex(&spliced.encode())},
            {"version": 2, "name": "SPLICED", "observe_secret": null, "hex": hex(&plain.encode())},
        ],
        "malformed": [
            {"version": 1, "why": "v2 RELAY_HELLO under version 1", "hex": hex(&hello.encode())},
            {"version": 1, "why": "SPLICED key 1 under version 1", "hex": hex(&spliced.encode())},
            {"version": 2, "why": "version 1 RELAY_HELLO under version 2", "hex": hex(&v1_hello.encode())},
            {"version": 2, "why": "UDP port 0", "hex": hex(&no_port)},
            {"version": 2, "why": "observe secret of 31 bytes", "hex": hex(&short_secret)},
        ],
    });
    for m in messages["malformed"].as_array().expect("array") {
        let v = m["version"].as_u64().expect("version");
        let bytes = super::unhex(m["hex"].as_str().expect("hex"));
        assert!(RelayMessage::decode_as(&bytes, v).is_err(), "{}", m["why"]);
    }

    json!({
        "derivation": {
            "observe_secret": hex(&SECRET),
            "token_id": hex(&id),
            "mac_key": hex(&mac),
        },
        "probe": {"nonce": hex(&NONCE), "hex": hex(&probe)},
        "responses": responses,
        "dropped_probes": dropped_probes,
        "rejected_responses": rejected_responses,
        "messages": messages,
    })
}
