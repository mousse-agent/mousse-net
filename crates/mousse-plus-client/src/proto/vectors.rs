//! `spec/vectors/plus.json` (`docs/phase34-design.md` Part A): the
//! `link/start` bodies and the device mark, the records an endpoint signs for Plus (link poll,
//! token request, handle proof), error bodies, the Plus-signed lease block
//! and admission token as the helper reads them, the fleet answer and the
//! node enrolment and sync records, and the Mousse ID profile messages. Keys are fixed and signatures
//! deterministic (RFC 6979), so a re-sign must equal the stored envelope.
//! Each value is checked against the decoders before it is written.
//!
//! `plus_vector_file_is_current` fails if the file differs from what this
//! code produces; run it with `MOUSSE_NET_WRITE_VECTORS=1` to rewrite it.

use std::path::PathBuf;

use serde_json::{json, Value as J};

use crate::client::base64url;
use crate::proto::{
    self as plus, AdmissionToken, Block, ClassCode, EnrollAnswer, FleetAnswer, FleetEntry,
    HandleProof, LinkRecord, NodeEnroll, NodeStats, NodeSync, PlusError, SyncAnswer, TokenRecord,
};
use mousse_net_core::cbor::{FieldError, Value};
use mousse_net_core::identity::SoftwareKey;
use mousse_net_core::relay_hosted::records::{
    self as rh, issuer_key_id, Class, LeaseBlock, RecordError, SignedEnvelope,
};

const T: u64 = 1_790_000_000;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn key(byte: u8) -> SoftwareKey {
    SoftwareKey::from_secret_bytes(&[byte; 32]).expect("valid scalar")
}

fn plus_key() -> SoftwareKey {
    key(0x61)
}
fn registration_key() -> SoftwareKey {
    key(0x62)
}
fn issuer_key() -> SoftwareKey {
    key(0x63)
}
fn report_key() -> SoftwareKey {
    key(0x64)
}
fn identity_key() -> SoftwareKey {
    key(0x65)
}

fn envelope_parts(env: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let e = SignedEnvelope::decode(env).expect("envelope");
    (e.record, e.signature.as_bytes().to_vec())
}

fn signed(name: &str, env: Vec<u8>, fields: J) -> J {
    let (record, sig) = envelope_parts(&env);
    json!({
        "name": name,
        "fields": fields,
        "record": hex(&record),
        "signature": hex(&sig),
        "envelope": hex(&env),
    })
}

fn link() -> J {
    let r = LinkRecord {
        link_id: [0x11; 16],
        issued_at: T,
        handoff: None,
    };
    let env = r.sign(&plus_key()).expect("software key");
    assert_eq!(LinkRecord::open(&env, &plus_key().public_key()), Ok(r));
    assert_eq!(
        env,
        plus::link_poll(&plus_key(), &[0x11; 16], T, None).expect("software key")
    );
    signed(
        "link_poll",
        env,
        json!({"link_id": hex(&[0x11; 16]), "issued_at": T}),
    )
}

/// `link/start` bodies: the typed flow; the same with key 3, the device
/// kind, as sent at API 1.1 (account trust); the same again with key 7,
/// the device mark ([`device_mark`]'s `computer`); and a link through the
/// browser with its return target (key 4) and verifier hash (key 5).
fn link_start() -> J {
    use sha2::{Digest, Sha256};
    let key = plus_key().public_key();
    let target = "http://127.0.0.1:49152/plus/return";
    let verifier = [0x42u8; 32];
    let hash: [u8; 32] = Sha256::digest(verifier).into();
    assert!(plus::return_target_ok(target));
    assert_eq!(plus::loopback_return_target(49152), target);
    let plain = plus::link_start(&key, "Linux x64", None, None, None);
    let kind = plus::link_start(&key, "Linux x64", Some(1), None, None);
    let mark = computer_mark();
    let marked = plus::link_start(&key, "Linux x64", Some(1), None, Some(&mark));
    let returning = plus::link_start(&key, "Linux x64", None, Some((target, &hash)), None);
    json!({
        "typed": {
            "plus_key": hex(key.as_bytes()),
            "platform": "Linux x64",
            "body": hex(&plain),
        },
        "kind": {
            "plus_key": hex(key.as_bytes()),
            "platform": "Linux x64",
            "api": plus::API_VERSION_1_1,
            "kind": 1,
            "body": hex(&kind),
        },
        "mark": {
            "plus_key": hex(key.as_bytes()),
            "platform": "Linux x64",
            "api": plus::API_VERSION_1_1,
            "kind": 1,
            "device_mark": hex(&mark),
            "body": hex(&marked),
        },
        "return": {
            "plus_key": hex(key.as_bytes()),
            "platform": "Linux x64",
            "return_target": target,
            "verifier": hex(&verifier),
            "verifier_hash": hex(&hash),
            "browser_fragment": format!("#v={}", base64url(&verifier)),
            "body": hex(&returning),
        },
    })
}

const MARK_ORIGIN: &str = "https://plus.example.com";
const MARK_MACHINE_ID: &str = "0123456789abcdef0123456789abcdef";
const MARK_USER_ID: &str = "1000";
const MARK_SCOPE: &str = "default:/home/ana/.mousse";
const MARK_ANDROID_ID: &str = "9774d56d682e549c";

fn computer_source() -> Vec<u8> {
    plus::length_prefixed(&[MARK_MACHINE_ID.as_bytes(), MARK_USER_ID.as_bytes()]).expect("short")
}

fn computer_mark() -> [u8; 32] {
    plus::device_mark(MARK_ORIGIN, 1, &computer_source(), MARK_SCOPE.as_bytes()).expect("short")
}

/// One mark: its inputs, the bytes hashed, and the mark.
fn mark_case(kind: u8, source: &[u8], scope: &[u8], fields: J) -> J {
    let mark = plus::device_mark(MARK_ORIGIN, kind, source, scope).expect("short");
    let mut preimage = plus::DEVICE_MARK_DOMAIN.as_bytes().to_vec();
    preimage.extend(plus::length_prefixed(&[MARK_ORIGIN.as_bytes()]).expect("short"));
    preimage.push(kind);
    preimage.extend(plus::length_prefixed(&[source, scope]).expect("short"));
    {
        use sha2::{Digest, Sha256};
        assert_eq!(<[u8; 32]>::from(Sha256::digest(&preimage)), mark);
    }
    let mut case = json!({
        "origin": MARK_ORIGIN,
        "kind": kind,
        "source": hex(source),
        "scope": hex(scope),
        "preimage": hex(&preimage),
        "mark": hex(&mark),
    });
    if let (Some(case), J::Object(fields)) = (case.as_object_mut(), fields) {
        case.extend(fields);
    }
    case
}

/// The device mark (`link/start` key 7): the origin text a configured Plus
/// URL gives, a computer's mark (kind 1: `source` is `lp(machine id) ‖
/// lp(OS user id)`, `scope` the install's), and a phone's (kind 0: `source`
/// its Android id, no scope). `link_start.typed` and `link_start.kind` are
/// what a device with no mark sends; `link_start.mark` carries `computer`.
fn device_mark() -> J {
    use crate::http::Origin;
    let origins: Vec<J> = [
        "https://plus.example.com",
        "https://Plus.Example.COM/",
        "https://plus.example.com:443",
        "https://plus.example.com:8443",
        "https://[2001:DB8::1]:443",
    ]
    .iter()
    .map(|url| json!({"url": url, "origin": Origin::parse(url).expect("url").mark_origin()}))
    .collect();
    assert_eq!(
        Origin::parse("https://Plus.Example.COM:443/")
            .expect("url")
            .mark_origin(),
        MARK_ORIGIN
    );
    let computer = computer_source();
    let phone = MARK_ANDROID_ID.as_bytes();
    let computer = mark_case(
        1,
        &computer,
        MARK_SCOPE.as_bytes(),
        json!({"machine_id": MARK_MACHINE_ID, "user_id": MARK_USER_ID, "scope_text": MARK_SCOPE}),
    );
    assert_eq!(computer["mark"], hex(&computer_mark()));
    json!({
        "domain": plus::DEVICE_MARK_DOMAIN,
        "key": plus::LINK_START_DEVICE_MARK,
        "origins": origins,
        "computer": computer,
        "phone": mark_case(0, phone, b"", json!({"android_id": MARK_ANDROID_ID})),
    })
}

/// A poll for a link whose start returned a browser URL, with the handoff
/// code the browser brought back (key 4).
fn link_handoff() -> J {
    let r = LinkRecord {
        link_id: [0x11; 16],
        issued_at: T,
        handoff: Some("BCDFGHJK".into()),
    };
    let env = r.sign(&plus_key()).expect("software key");
    assert_eq!(LinkRecord::open(&env, &plus_key().public_key()), Ok(r));
    assert_eq!(
        env,
        plus::link_poll(&plus_key(), &[0x11; 16], T, Some("BCDFGHJK")).expect("software key")
    );
    signed(
        "link_poll_handoff",
        env,
        json!({"link_id": hex(&[0x11; 16]), "issued_at": T, "handoff": "BCDFGHJK"}),
    )
}

fn token() -> J {
    let r = TokenRecord {
        endpoint_id: [0x12; 16],
        audience: "https://plus.example".into(),
        issued_at: T,
        nonce: [0x13; 16],
    };
    let env = r.sign(&plus_key()).expect("software key");
    assert_eq!(TokenRecord::open(&env, &plus_key().public_key()), Ok(r));
    signed(
        "token_request",
        env,
        json!({
            "endpoint_id": hex(&[0x12; 16]),
            "audience": "https://plus.example",
            "issued_at": T,
            "nonce": hex(&[0x13; 16]),
        }),
    )
}

fn relay_id() -> [u8; 32] {
    rh::relay_id(&identity_key().public_key())
}

fn handle_proof() -> J {
    let reg = registration_key();
    let p = HandleProof {
        relay_id: relay_id(),
        endpoint_id: [0x12; 16],
    };
    let sig = p.sign(&reg);
    p.verify(&reg.public_key(), &sig).expect("verifies");
    json!({
        "relay_id": hex(&p.relay_id),
        "endpoint_id": hex(&p.endpoint_id),
        "record": hex(&p.encode()),
        "signature": hex(sig.as_bytes()),
        "handle": hex(&plus::handle(&p.relay_id, &reg.public_key())),
    })
}

fn errors() -> J {
    let cases = [
        ("handle_taken", 409u16, None),
        ("internal", 500, Some(30u64)),
    ];
    J::Array(
        cases
            .iter()
            .map(|(code, status, retry)| {
                let e = PlusError {
                    status: *status,
                    code: (*code).into(),
                    retry_after: *retry,
                };
                let body = e.body();
                assert_eq!(PlusError::from_body(*status, &body), e);
                json!({
                    "code": code,
                    "status": status,
                    "retry_after": retry,
                    "transient": e.is_transient(),
                    "body": hex(&body),
                })
            })
            .collect(),
    )
}

fn lease_block() -> J {
    let issuer = issuer_key();
    let b = LeaseBlock {
        issuer_key_id: issuer_key_id(&issuer.public_key()),
        lease_id: [0x21; 16],
        relay_id: relay_id(),
        boot_id: [0x22; 16],
        handle: plus::handle(&relay_id(), &registration_key().public_key()),
        class: Class::Bulk,
        sequence: 1,
        rate_cap: 1 << 40,
        bytes: 1 << 50,
        not_before: T - 60,
        expires_at: T - 60 + plus::BLOCK_MAX_LIFETIME,
        rate_group: [0x23; 16],
    };
    let env = SignedEnvelope::sign(b.encode(), &issuer).encode();
    let keys = rh::IssuerKeys::new([issuer.public_key()]);
    assert_eq!(LeaseBlock::open(&env, &keys), Ok(b.clone()));
    let parsed = Block::parse(&env).expect("block");
    assert_eq!(parsed.record, b);
    signed(
        "lease_block",
        env,
        json!({
            "issuer_key_id": hex(&b.issuer_key_id),
            "lease_id": hex(&b.lease_id),
            "relay_id": hex(&b.relay_id),
            "boot_id": hex(&b.boot_id),
            "handle": hex(&b.handle),
            "class": Class::Bulk.code(),
            "sequence": b.sequence,
            "rate_cap": b.rate_cap,
            "bytes": b.bytes,
            "not_before": b.not_before,
            "expires_at": b.expires_at,
            "rate_group": hex(&b.rate_group),
        }),
    )
}

fn admission() -> J {
    let issuer = issuer_key();
    let t = rh::AdmissionToken {
        issuer_key_id: issuer_key_id(&issuer.public_key()),
        relay_id: relay_id(),
        handle: plus::handle(&relay_id(), &registration_key().public_key()),
        not_before: T - 60,
        not_after: T + 86_400,
    };
    let env = SignedEnvelope::sign(t.encode(), &issuer).encode();
    let parsed = AdmissionToken::parse(&env).expect("token");
    assert_eq!(parsed.record, t);
    signed(
        "admission_token",
        env,
        json!({
            "issuer_key_id": hex(&t.issuer_key_id),
            "relay_id": hex(&t.relay_id),
            "handle": hex(&t.handle),
            "not_before": t.not_before,
            "not_after": t.not_after,
        }),
    )
}

/// `GET /v1/relays`: entries least loaded first, each with keys 1 to 4.
fn fleet() -> J {
    let entry = |byte: u8, load_pct: u8| FleetEntry {
        identity_key: *key(byte).public_key().as_bytes(),
        region: "eu-west".into(),
        endpoints: vec![format!("relay-{byte:02x}.example:443")],
        load_pct,
    };
    let a = FleetAnswer {
        relays: vec![entry(0x65, 0), entry(0x66, 55), entry(0x67, 94)],
    };
    let body = a.encode();
    assert_eq!(FleetAnswer::decode(&body), Ok(a.clone()));
    json!({
        "relays": a.relays.iter().map(|e| json!({
            "identity_key": hex(&e.identity_key),
            "region": e.region,
            "endpoints": e.endpoints,
            "load_pct": e.load_pct,
        })).collect::<Vec<_>>(),
        "body": hex(&body),
    })
}

/// The Mousse ID profile: the answer with and without values (Plus may
/// write "none" as `null` or leave the key out), the update bodies, the
/// avatar answer, the defaults list, and the username rule.
fn profile() -> J {
    let full = plus::Profile {
        username: Some("ada.l-1".into()),
        avatar_url: Some("https://cdn.example/avatars/7f3a.webp".into()),
        revision: 7,
    };
    let full_body = full.encode();
    assert_eq!(plus::Profile::decode(&full_body), Ok(full.clone()));
    let empty = plus::Profile {
        username: None,
        avatar_url: None,
        revision: 1,
    };
    let empty_body = empty.encode();
    // {1: null, 2: null, 3: 1}, as a server may write it.
    let with_nulls = vec![0xa3, 0x01, 0xf6, 0x02, 0xf6, 0x03, 0x01];
    assert_eq!(plus::Profile::decode(&empty_body), Ok(empty.clone()));
    assert_eq!(plus::Profile::decode(&with_nulls), Ok(empty.clone()));
    let update = |username: Option<&str>, avatar: Option<&str>| {
        let u = plus::ProfileUpdate {
            username: username.map(str::to_owned),
            default_avatar: avatar.map(str::to_owned),
        };
        let body = u.encode();
        assert_eq!(plus::ProfileUpdate::decode(&body), Ok(u));
        json!({"username": username, "default_avatar": avatar, "body": hex(&body)})
    };
    let defaults = plus::AvatarDefaults {
        defaults: vec![
            plus::AvatarDefault {
                id: "fox".into(),
                url: "https://cdn.example/avatars/default/fox.png".into(),
            },
            plus::AvatarDefault {
                id: "owl".into(),
                url: "https://cdn.example/avatars/default/owl.png".into(),
            },
        ],
    };
    let defaults_body = defaults.encode();
    assert_eq!(
        plus::AvatarDefaults::decode(&defaults_body),
        Ok(defaults.clone())
    );
    let names = [
        ("ada", true),
        ("ada.l-1_x", true),
        ("abcdefghijklmnopqrstuvwx", true),
        ("ab", false),
        ("abcdefghijklmnopqrstuvwxy", false),
        ("1ada", false),
        ("_ada", false),
        ("Ada", false),
        ("ada lovelace", false),
        ("adé", false),
    ];
    for (name, ok) in names {
        assert_eq!(plus::username_ok(name), ok, "{name}");
    }
    let check = |c: plus::UsernameCheck| {
        let body = c.encode();
        assert_eq!(plus::UsernameCheck::decode(&body), Ok(c.clone()));
        let (available, reason, suggestion) = match &c {
            plus::UsernameCheck::Available => (true, None, None),
            plus::UsernameCheck::Unavailable { reason, suggestion } => {
                (false, Some(reason.clone()), suggestion.clone())
            }
        };
        json!({
            "available": available,
            "reason": reason,
            "suggestion": suggestion,
            "body": hex(&body),
        })
    };
    let checks = json!({
        "path": plus::username_check_path("ada"),
        "answers": [
            check(plus::UsernameCheck::Available),
            check(plus::UsernameCheck::Unavailable {
                reason: "taken".into(),
                suggestion: Some("ada1".into()),
            }),
            check(plus::UsernameCheck::Unavailable {
                reason: "reserved".into(),
                suggestion: None,
            }),
        ],
    });
    json!({
        "answer": {
            "username": full.username,
            "avatar_url": full.avatar_url,
            "revision": full.revision,
            "body": hex(&full_body),
        },
        "answer_empty": {
            "revision": empty.revision,
            "body": hex(&empty_body),
            "body_with_nulls": hex(&with_nulls),
        },
        "updates": [
            update(Some("ada"), None),
            update(None, Some("fox")),
            update(Some("ada"), Some("fox")),
        ],
        "avatar_answer": {
            "url": full.avatar_url,
            "body": hex(&plus::avatar_answer(full.avatar_url.as_deref().unwrap_or_default())),
        },
        "defaults": {
            "defaults": defaults.defaults.iter().map(|d| json!({"id": d.id, "url": d.url})).collect::<Vec<_>>(),
            "body": hex(&defaults_body),
        },
        "username_check": checks,
        "usernames": names.iter().map(|(n, ok)| json!({"username": n, "ok": ok})).collect::<Vec<_>>(),
        "avatar_max_bytes": plus::AVATAR_MAX,
    })
}

fn node() -> J {
    let report = report_key();
    let enroll = NodeEnroll {
        code: "ENROL-7Q2K".into(),
        identity_key: *identity_key().public_key().as_bytes(),
        report_key: *report.public_key().as_bytes(),
        endpoints: vec!["relay-1.example:443".into()],
        build_id: "mousse-relay 0.1.0".into(),
        issued_at: T,
        region: Some("eu-west".into()),
        name: None,
    };
    let enroll_env = enroll.sign(&report);
    assert_eq!(NodeEnroll::open(&enroll_env), Ok(enroll.clone()));
    let enroll_answer = EnrollAnswer {
        relay_id: relay_id(),
        plus_time_ms: T * 1000,
    };
    assert_eq!(
        EnrollAnswer::decode(&enroll_answer.encode()),
        Ok(enroll_answer.clone())
    );
    let sync = NodeSync {
        relay_id: relay_id(),
        issued_at: T,
        stats: NodeStats {
            conns_443: 17,
            udp_observe_on: true,
            nic_tx_bps: Some(1_000_000),
            nic_rx_bps: Some(2_000_000),
            cpu_permille: Some(125),
            mem_used_bytes: 64 << 20,
            fd_used: 90,
            build_sha: "0123abcd".into(),
        },
    };
    let sync_env = sync.sign(&report);
    assert_eq!(
        NodeSync::open(&sync_env, &report.public_key()),
        Ok(sync.clone())
    );
    // A node that has not measured its rates (its first sample) omits
    // keys 3-5 of the stats.
    let unmeasured = NodeSync {
        relay_id: relay_id(),
        issued_at: T + 60,
        stats: NodeStats {
            nic_tx_bps: None,
            nic_rx_bps: None,
            cpu_permille: None,
            ..sync.stats.clone()
        },
    };
    let unmeasured_env = unmeasured.sign(&report);
    assert_eq!(
        NodeSync::open(&unmeasured_env, &report.public_key()),
        Ok(unmeasured.clone())
    );
    // An older Plus sends no issuer generation (key 4).
    let sync_answer = SyncAnswer {
        issuer_keys: vec![*issuer_key().public_key().as_bytes()],
        desired_state: "active".into(),
        plus_time_ms: T * 1000,
        issuer_generation: None,
    };
    assert_eq!(
        SyncAnswer::decode(&sync_answer.encode()),
        Ok(sync_answer.clone())
    );
    let sync_answer_gen = SyncAnswer {
        issuer_generation: Some(7),
        ..sync_answer.clone()
    };
    assert_eq!(
        SyncAnswer::decode(&sync_answer_gen.encode()),
        Ok(sync_answer_gen.clone())
    );
    json!({
        "enroll": signed("node_enroll", enroll_env, json!({
            "code": enroll.code,
            "identity_key": hex(&enroll.identity_key),
            "report_key": hex(&enroll.report_key),
            "endpoints": enroll.endpoints,
            "build_id": enroll.build_id,
            "issued_at": enroll.issued_at,
            "region": enroll.region,
            "name": enroll.name,
        })),
        "enroll_answer": {
            "relay_id": hex(&enroll_answer.relay_id),
            "plus_time_ms": enroll_answer.plus_time_ms,
            "body": hex(&enroll_answer.encode()),
        },
        "sync": signed("node_sync", sync_env, json!({
            "relay_id": hex(&sync.relay_id),
            "issued_at": sync.issued_at,
            "stats": {
                "conns_443": sync.stats.conns_443,
                "udp_observe_on": sync.stats.udp_observe_on,
                "nic_tx_bps": sync.stats.nic_tx_bps,
                "nic_rx_bps": sync.stats.nic_rx_bps,
                "cpu_permille": sync.stats.cpu_permille,
                "mem_used_bytes": sync.stats.mem_used_bytes,
                "fd_used": sync.stats.fd_used,
                "build_sha": sync.stats.build_sha,
            },
        })),
        "sync_unmeasured": signed("node_sync", unmeasured_env, json!({
            "relay_id": hex(&unmeasured.relay_id),
            "issued_at": unmeasured.issued_at,
            "stats": {
                "conns_443": unmeasured.stats.conns_443,
                "udp_observe_on": unmeasured.stats.udp_observe_on,
                "mem_used_bytes": unmeasured.stats.mem_used_bytes,
                "fd_used": unmeasured.stats.fd_used,
                "build_sha": unmeasured.stats.build_sha,
            },
        })),
        "sync_answer": {
            "issuer_keys": sync_answer.issuer_keys.iter().map(|k| hex(k)).collect::<Vec<_>>(),
            "desired_state": sync_answer.desired_state,
            "plus_time_ms": sync_answer.plus_time_ms,
            "body": hex(&sync_answer.encode()),
        },
        "sync_answer_generation": {
            "issuer_keys": sync_answer_gen.issuer_keys.iter().map(|k| hex(k)).collect::<Vec<_>>(),
            "desired_state": sync_answer_gen.desired_state,
            "plus_time_ms": sync_answer_gen.plus_time_ms,
            "issuer_generation": sync_answer_gen.issuer_generation,
            "body": hex(&sync_answer_gen.encode()),
        },
    })
}

fn rejections() -> J {
    let plus_key = plus_key();
    // A token record signed as a link poll.
    let token_env = TokenRecord {
        endpoint_id: [0x12; 16],
        audience: "https://plus.example".into(),
        issued_at: T,
        nonce: [0x13; 16],
    }
    .sign(&plus_key)
    .expect("software key");
    assert_eq!(
        LinkRecord::open(&token_env, &plus_key.public_key()),
        Err(RecordError::Domain)
    );
    // A link record with a number at key 4, which is the handoff code
    // (text) since return links; still malformed.
    let extra = plus::map(vec![
        (1, Value::Text(plus::LINK_DOMAIN.into())),
        (2, Value::Bytes(vec![0x11; 16])),
        (3, Value::Uint(T)),
        (4, Value::Uint(0)),
    ]);
    let extra_env = plus::envelope(&extra, &plus_key).expect("software key");
    assert_eq!(
        LinkRecord::open(&extra_env, &plus_key.public_key()),
        Err(RecordError::Field(FieldError::WrongType(4)))
    );
    // A link record with a key it does not define.
    let unknown = plus::map(vec![
        (1, Value::Text(plus::LINK_DOMAIN.into())),
        (2, Value::Bytes(vec![0x11; 16])),
        (3, Value::Uint(T)),
        (5, Value::Uint(0)),
    ]);
    let unknown_env = plus::envelope(&unknown, &plus_key).expect("software key");
    assert_eq!(
        LinkRecord::open(&unknown_env, &plus_key.public_key()),
        Err(RecordError::Field(FieldError::Unknown(5)))
    );
    // A handoff code with a letter outside the code alphabet.
    let bad_code = plus::map(vec![
        (1, Value::Text(plus::LINK_DOMAIN.into())),
        (2, Value::Bytes(vec![0x11; 16])),
        (3, Value::Uint(T)),
        (4, Value::Text("BCDFGHJA".into())),
    ]);
    let bad_code_env = plus::envelope(&bad_code, &plus_key).expect("software key");
    assert_eq!(
        LinkRecord::open(&bad_code_env, &plus_key.public_key()),
        Err(RecordError::Field(FieldError::Invalid(4)))
    );
    // A link poll signed by another key.
    let wrong = LinkRecord {
        link_id: [0x11; 16],
        issued_at: T,
        handoff: None,
    }
    .sign(&key(0x66))
    .expect("software key");
    assert!(matches!(
        LinkRecord::open(&wrong, &plus_key.public_key()),
        Err(RecordError::Signature(_))
    ));
    // A lease block over the fixed lifetime.
    let issuer = issuer_key();
    let long = LeaseBlock {
        issuer_key_id: issuer_key_id(&issuer.public_key()),
        lease_id: [0x21; 16],
        relay_id: relay_id(),
        boot_id: [0x22; 16],
        handle: [0x24; 32],
        class: Class::Interactive,
        sequence: 1,
        rate_cap: 1 << 20,
        bytes: 1 << 20,
        not_before: T,
        expires_at: T + plus::BLOCK_MAX_LIFETIME + 1,
        rate_group: [0x23; 16],
    };
    let long_env = SignedEnvelope::sign(long.encode(), &issuer).encode();
    assert!(Block::parse(&long_env).is_err());
    // A token request with a key the record does not define.
    let token_extra = plus::map(vec![
        (1, Value::Text(plus::TOKEN_DOMAIN.into())),
        (2, Value::Bytes(vec![0x12; 16])),
        (3, Value::Text("https://plus.example".into())),
        (4, Value::Uint(T)),
        (5, Value::Bytes(vec![0x13; 16])),
        (6, Value::Uint(0)),
    ]);
    let token_extra_env = plus::envelope(&token_extra, &plus_key).expect("software key");
    assert_eq!(
        TokenRecord::open(&token_extra_env, &plus_key.public_key()),
        Err(RecordError::Field(FieldError::Unknown(6)))
    );
    // A start with a device mark but no kind: Plus answers `invalid`.
    let mark_alone = plus::link_start(
        &plus_key.public_key(),
        "Linux x64",
        None,
        None,
        Some(&computer_mark()),
    );
    json!([
        {"name": "link_start_mark_without_kind", "kind": "link_start", "body": hex(&mark_alone), "error": "invalid"},
        {"name": "link_poll_with_token_domain", "kind": "link_poll", "envelope": hex(&token_env), "error": "domain"},
        {"name": "link_poll_handoff_wrong_type", "kind": "link_poll", "envelope": hex(&extra_env), "error": "malformed"},
        {"name": "link_poll_wrong_key", "kind": "link_poll", "envelope": hex(&wrong), "error": "signature"},
        {"name": "link_poll_undefined_key", "kind": "link_poll", "envelope": hex(&unknown_env), "error": "malformed"},
        {"name": "link_poll_handoff_outside_alphabet", "kind": "link_poll", "envelope": hex(&bad_code_env), "error": "malformed"},
        {"name": "token_request_undefined_key", "kind": "token_request", "envelope": hex(&token_extra_env), "error": "malformed"},
        {"name": "lease_block_too_long", "kind": "lease_block", "envelope": hex(&long_env), "error": "out_of_bounds"},
    ])
}

/// The other request bodies an endpoint sends: unlink, relay admission,
/// lease, account member, account devices, account approval, account
/// approvals and account label. Each is checked against the
/// map written out key by key.
fn requests() -> J {
    let b = |v: &[u8]| Value::Bytes(v.to_vec());
    let request_id = [0x31; 16];
    let reg = registration_key();
    let relay = relay_id();
    let proof = plus::handle_proof(&reg, &relay, &[0x12; 16]);
    let handle = plus::handle(&relay, &reg.public_key());

    let unlink = plus::unlink_request(&request_id);
    assert_eq!(unlink, plus::map(vec![(1, b(&request_id))]));
    let admission = plus::admission_request(&request_id, &relay, &reg.public_key(), &proof);
    assert_eq!(
        admission,
        plus::map(vec![
            (1, b(&request_id)),
            (2, b(&relay)),
            (3, b(reg.public_key().as_bytes())),
            (4, b(proof.as_bytes())),
        ])
    );
    let lease = plus::lease_request(&request_id, &relay, &[0x22; 16], &handle, Class::Bulk);
    assert_eq!(
        lease,
        plus::map(vec![
            (1, b(&request_id)),
            (2, b(&relay)),
            (3, b(&[0x22; 16])),
            (4, b(&handle)),
            (5, Value::Uint(1)),
        ])
    );
    let statement = [0x41; 40];
    let member = plus::member_request(&request_id, &statement);
    assert_eq!(
        member,
        plus::map(vec![(1, b(&request_id)), (2, b(&statement))])
    );
    let devices_first = plus::devices_request(None, 0);
    assert_eq!(devices_first, plus::map(vec![]));
    let devices_wait = plus::devices_request(Some((3, 17)), 50);
    assert_eq!(
        devices_wait,
        plus::map(vec![
            (1, Value::Uint(3)),
            (2, Value::Uint(17)),
            (3, Value::Uint(50)),
        ])
    );
    let approval = [0x51; 40];
    let approval_body = plus::approval_request(&request_id, &approval);
    assert_eq!(
        approval_body,
        plus::map(vec![(1, b(&request_id)), (2, b(&approval))])
    );
    let approvals = plus::approvals_request();
    assert_eq!(approvals, plus::map(vec![]));
    let label = plus::label_request(&request_id, "Studio Mac");
    assert_eq!(
        label,
        plus::map(vec![
            (1, b(&request_id)),
            (2, Value::Text("Studio Mac".into())),
        ])
    );
    json!({
        "unlink": {"request_id": hex(&request_id), "body": hex(&unlink)},
        "relay_admission": {
            "request_id": hex(&request_id),
            "relay_id": hex(&relay),
            "registration_key": hex(reg.public_key().as_bytes()),
            "endpoint_id": hex(&[0x12; 16]),
            "handle_proof": hex(proof.as_bytes()),
            "body": hex(&admission),
        },
        "lease": {
            "request_id": hex(&request_id),
            "relay_id": hex(&relay),
            "boot_id": hex(&[0x22; 16]),
            "handle": hex(&handle),
            "class": Class::Bulk.code(),
            "body": hex(&lease),
        },
        "account_member": {
            "api": plus::API_VERSION_1_1,
            "request_id": hex(&request_id),
            "statement": hex(&statement),
            "body": hex(&member),
        },
        "account_devices": [
            {"api": plus::API_VERSION_1_1, "known": null, "wait_secs": 0, "body": hex(&devices_first)},
            {"api": plus::API_VERSION_1_1, "known": [3, 17], "wait_secs": 50, "body": hex(&devices_wait)},
        ],
        "account_approval": {
            "api": plus::API_VERSION_1_1,
            "request_id": hex(&request_id),
            "approval": hex(&approval),
            "body": hex(&approval_body),
        },
        "account_approvals": {"api": plus::API_VERSION_1_1, "body": hex(&approvals)},
        "account_label": {
            "api": plus::API_VERSION_1_1,
            "request_id": hex(&request_id),
            "label": "Studio Mac",
            "body": hex(&label),
        },
    })
}

fn plus_vectors() -> J {
    json!({
        "keys": {
            "plus": hex(plus_key().public_key().as_bytes()),
            "registration": hex(registration_key().public_key().as_bytes()),
            "issuer": hex(issuer_key().public_key().as_bytes()),
            "report": hex(report_key().public_key().as_bytes()),
            "relay_identity": hex(identity_key().public_key().as_bytes()),
        },
        "relay_id": hex(&relay_id()),
        "link_start": link_start(),
        "device_mark": device_mark(),
        "link_poll": link(),
        "link_poll_handoff": link_handoff(),
        "token_request": token(),
        "requests": requests(),
        "handle_proof": handle_proof(),
        "errors": errors(),
        "lease_block": lease_block(),
        "admission_token": admission(),
        "fleet": fleet(),
        "node": node(),
        "profile": profile(),
        "rejections": rejections(),
    })
}

fn vector_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/plus.json")
}

#[test]
fn plus_vector_file_is_current() {
    let text = serde_json::to_string_pretty(&plus_vectors()).expect("json") + "\n";
    if std::env::var_os("MOUSSE_NET_WRITE_VECTORS").is_some() {
        std::fs::write(vector_path(), &text).expect("write");
    }
    let checked_in = std::fs::read_to_string(vector_path()).ok();
    assert!(
        checked_in.as_deref() == Some(text.as_str()),
        "spec/vectors/plus.json differs from the generator; rerun with MOUSSE_NET_WRITE_VECTORS=1 and review the diff"
    );
}

#[test]
fn plus_vector_generation_is_deterministic() {
    assert_eq!(
        serde_json::to_string(&plus_vectors()).expect("json"),
        serde_json::to_string(&plus_vectors()).expect("json")
    );
}
