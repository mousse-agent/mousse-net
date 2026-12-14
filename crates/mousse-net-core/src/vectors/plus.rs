//! `plus.json` (`docs/phase34-design.md` Part A): the records an endpoint
//! signs for Plus (link poll, token request, handle proof), error bodies,
//! the Plus-signed lease block and admission token as the helper reads
//! them, the path report (API minor 1) and the node enrolment and sync
//! records. Keys are fixed and signatures deterministic (RFC 6979), so a
//! re-sign must equal the stored envelope. Each value is checked against
//! the decoders before it is written.

use serde_json::{json, Value as J};

use super::hex;
use crate::cbor::{FieldError, Value};
use crate::identity::SoftwareKey;
use crate::plus::{
    self, AdmissionToken, Block, EnrollAnswer, FleetAnswer, FleetEntry, FleetLoad, HandleProof,
    LinkRecord, NodeEnroll, NodeStats, NodeSync, PathKind, PathReport, PathStat, PlusError,
    RelayRtt, SyncAnswer, TokenRecord,
};
use crate::relay_hosted::records::{
    self as rh, issuer_key_id, Class, LeaseBlock, RecordError, SignedEnvelope,
};

const T: u64 = 1_790_000_000;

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
    let env = r.sign(&plus_key());
    assert_eq!(LinkRecord::open(&env, &plus_key().public_key()), Ok(r));
    assert_eq!(env, plus::link_poll(&plus_key(), &[0x11; 16], T, None));
    signed(
        "link_poll",
        env,
        json!({"link_id": hex(&[0x11; 16]), "issued_at": T}),
    )
}

/// `link/start` bodies: the typed flow, and a link through the browser
/// with its return target (key 4) and verifier hash (key 5). Key 3 is the
/// device kind of API 1.1 and absent here.
fn link_start() -> J {
    use sha2::{Digest, Sha256};
    let key = plus_key().public_key();
    let target = "http://127.0.0.1:49152/plus/return";
    let verifier = [0x42u8; 32];
    let hash: [u8; 32] = Sha256::digest(verifier).into();
    let plain = plus::link_start(&key, "Linux x64", None);
    let returning = plus::link_start(&key, "Linux x64", Some((target, &hash)));
    json!({
        "typed": {
            "plus_key": hex(key.as_bytes()),
            "platform": "Linux x64",
            "body": hex(&plain),
        },
        "return": {
            "plus_key": hex(key.as_bytes()),
            "platform": "Linux x64",
            "return_target": target,
            "verifier": hex(&verifier),
            "verifier_hash": hex(&hash),
            "browser_fragment": format!("#v={}", crate::base64url::encode(&verifier)),
            "body": hex(&returning),
        },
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
    let env = r.sign(&plus_key());
    assert_eq!(LinkRecord::open(&env, &plus_key().public_key()), Ok(r));
    assert_eq!(
        env,
        plus::link_poll(&plus_key(), &[0x11; 16], T, Some("BCDFGHJK"))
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
    let env = r.sign(&plus_key());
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
        ("internal", 503, Some(30u64)),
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

fn path_report() -> J {
    let r = PathReport {
        request_id: [0x31; 32],
        day: "20260921".into(),
        paths: vec![
            PathStat {
                kind: PathKind::HostedRelay.name().into(),
                sessions: 4,
                bytes_up: 123_456,
                bytes_down: 654_321,
                causes: vec![("refused".into(), 1), ("timeout".into(), 2)],
                connect_p50_ms: 41,
                connect_p95_ms: 120,
            },
            PathStat {
                kind: PathKind::DirectQuic.name().into(),
                sessions: 2,
                bytes_up: 10,
                bytes_down: 20,
                causes: vec![],
                connect_p50_ms: 15,
                connect_p95_ms: 18,
            },
        ],
        relays: vec![RelayRtt {
            relay_id: relay_id(),
            rtt_ms_median: 23,
            samples: 3,
        }],
    };
    let body = r.encode();
    assert_eq!(PathReport::decode(&body), Ok(r.clone()));
    json!({
        "request_id": hex(&r.request_id),
        "day": r.day,
        "paths": r.paths.iter().map(|p| json!({
            "kind": p.kind,
            "sessions": p.sessions,
            "bytes_up": p.bytes_up,
            "bytes_down": p.bytes_down,
            "causes": p.causes.iter().map(|(c, n)| json!([c, n])).collect::<Vec<_>>(),
            "connect_p50_ms": p.connect_p50_ms,
            "connect_p95_ms": p.connect_p95_ms,
        })).collect::<Vec<_>>(),
        "relays": r.relays.iter().map(|x| json!({
            "relay_id": hex(&x.relay_id),
            "rtt_ms_median": x.rtt_ms_median,
            "samples": x.samples,
        })).collect::<Vec<_>>(),
        "body": hex(&body),
    })
}

/// `GET /v1/relays`: one entry per load level, the full one with "move
/// off" for this caller. A normal entry has keys 1 to 3 only.
fn fleet() -> J {
    let entry = |byte: u8, load: FleetLoad, rehome: bool| FleetEntry {
        identity_key: *key(byte).public_key().as_bytes(),
        region: "eu-west".into(),
        endpoints: vec![format!("relay-{byte:02x}.example:443")],
        load,
        rehome,
    };
    let a = FleetAnswer {
        relays: vec![
            entry(0x65, FleetLoad::Normal, false),
            entry(0x66, FleetLoad::Busy, false),
            entry(0x67, FleetLoad::Full, true),
        ],
    };
    let body = a.encode();
    assert_eq!(FleetAnswer::decode(&body), Ok(a.clone()));
    json!({
        "relays": a.relays.iter().map(|e| json!({
            "identity_key": hex(&e.identity_key),
            "region": e.region,
            "endpoints": e.endpoints,
            "load": e.load.code(),
            "rehome": e.rehome,
        })).collect::<Vec<_>>(),
        "body": hex(&body),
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
    .sign(&plus_key);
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
    let extra_env = plus::envelope(&extra, &plus_key);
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
    let unknown_env = plus::envelope(&unknown, &plus_key);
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
    let bad_code_env = plus::envelope(&bad_code, &plus_key);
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
    .sign(&key(0x66));
    assert!(matches!(
        LinkRecord::open(&wrong, &plus_key.public_key()),
        Err(RecordError::Signature(_))
    ));
    // A path report with a bad day and one with unsorted causes.
    let bad_day = plus::map(vec![
        (1, Value::Bytes(vec![0x31; 32])),
        (2, Value::Text("2026-09-21".into())),
        (3, Value::Array(vec![])),
        (4, Value::Array(vec![])),
    ]);
    assert_eq!(PathReport::decode(&bad_day), Err(FieldError::Invalid(2)));
    let cause = |c: &str, n: u64| Value::Map(vec![(1, Value::Text(c.into())), (2, Value::Uint(n))]);
    let unsorted = plus::map(vec![
        (1, Value::Bytes(vec![0x31; 32])),
        (2, Value::Text("20260921".into())),
        (
            3,
            Value::Array(vec![Value::Map(vec![
                (1, Value::Text("lan".into())),
                (2, Value::Uint(1)),
                (3, Value::Uint(0)),
                (4, Value::Uint(0)),
                (
                    5,
                    Value::Array(vec![cause("timeout", 1), cause("refused", 1)]),
                ),
                (6, Value::Uint(0)),
                (7, Value::Uint(0)),
            ])]),
        ),
        (4, Value::Array(vec![])),
    ]);
    assert_eq!(PathReport::decode(&unsorted), Err(FieldError::Invalid(3)));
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
    json!([
        {"name": "link_poll_with_token_domain", "kind": "link_poll", "envelope": hex(&token_env), "error": "domain"},
        {"name": "link_poll_unknown_key", "kind": "link_poll", "envelope": hex(&extra_env), "error": "malformed"},
        {"name": "link_poll_wrong_key", "kind": "link_poll", "envelope": hex(&wrong), "error": "signature"},
        {"name": "link_poll_undefined_key", "kind": "link_poll", "envelope": hex(&unknown_env), "error": "malformed"},
        {"name": "link_poll_handoff_outside_alphabet", "kind": "link_poll", "envelope": hex(&bad_code_env), "error": "malformed"},
        {"name": "path_report_bad_day", "kind": "path_report", "body": hex(&bad_day), "error": "malformed"},
        {"name": "path_report_unsorted_causes", "kind": "path_report", "body": hex(&unsorted), "error": "malformed"},
        {"name": "lease_block_too_long", "kind": "lease_block", "envelope": hex(&long_env), "error": "out_of_bounds"},
    ])
}

pub(super) fn plus_vectors() -> J {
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
        "link_poll": link(),
        "link_poll_handoff": link_handoff(),
        "token_request": token(),
        "handle_proof": handle_proof(),
        "errors": errors(),
        "lease_block": lease_block(),
        "admission_token": admission(),
        "path_report": path_report(),
        "fleet": fleet(),
        "node": node(),
        "rejections": rejections(),
    })
}
