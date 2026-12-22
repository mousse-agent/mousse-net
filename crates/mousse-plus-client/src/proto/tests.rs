use super::*;
use mousse_net_core::cbor::Fields;

fn key(seed: u8) -> SoftwareKey {
    SoftwareKey::from_secret_bytes(&[seed; 32]).expect("fixed key")
}

#[test]
fn signed_records_carry_their_domain_and_verify_under_the_plus_key() {
    let plus = key(1);
    let env = link_poll(&plus, &[3; 16], 1_800_000_000, None).unwrap();
    let mut f = Fields::decode(&env).unwrap();
    let record = f.bytes(1).unwrap();
    let sig = RawSignature::from_slice(&f.bytes(2).unwrap()).unwrap();
    f.finish().unwrap();
    plus.public_key().verify(&record, &sig).unwrap();
    let mut r = Fields::decode(&record).unwrap();
    assert_eq!(r.text(1).unwrap(), LINK_DOMAIN);
    assert_eq!(r.fixed::<16>(2).unwrap(), [3; 16]);
    assert_eq!(r.uint(3).unwrap(), 1_800_000_000);
    r.finish().unwrap();
    let link = LinkRecord::open(&env, &plus.public_key()).unwrap();
    assert_eq!(link.link_id, [3; 16]);
    assert!(LinkRecord::open(&env, &key(2).public_key()).is_err());

    let env = token_request(&plus, &[4; 16], "https://plus.example", 7, &[5; 16]).unwrap();
    let mut f = Fields::decode(&env).unwrap();
    let mut r = Fields::decode(&f.bytes(1).unwrap()).unwrap();
    assert_eq!(r.text(1).unwrap(), TOKEN_DOMAIN);
    assert_eq!(r.text(3).unwrap(), "https://plus.example");
    assert_eq!(r.fixed::<16>(5).unwrap(), [5; 16]);
    let t = TokenRecord::open(&env, &plus.public_key()).unwrap();
    assert_eq!(t.audience, "https://plus.example");
    assert_eq!(t.issued_at, 7);
    // A link record is not a token record.
    assert_eq!(
        TokenRecord::open(
            &link_poll(&plus, &[3; 16], 1, None).unwrap(),
            &plus.public_key()
        ),
        Err(RecordError::Domain)
    );
}

#[test]
fn a_link_start_puts_the_return_target_at_key_4_and_its_hash_at_key_5() {
    let plus = key(1);
    let target = "http://127.0.0.1:4000/plus/return";
    let body = link_start(
        &plus.public_key(),
        "Linux x64",
        None,
        Some((target, &[9; 32])),
        None,
    );
    let mut f = Fields::decode(&body).unwrap();
    assert_eq!(f.bytes(1).unwrap(), plus.public_key().as_bytes().to_vec());
    assert_eq!(f.text(2).unwrap(), "Linux x64");
    assert!(f.optional(LINK_START_KIND).is_none(), "no device kind");
    assert_eq!(f.text(LINK_START_RETURN_TARGET).unwrap(), target);
    assert_eq!(f.fixed::<32>(LINK_START_VERIFIER_HASH).unwrap(), [9; 32]);
    f.finish().unwrap();
    let plain = link_start(&plus.public_key(), "Linux x64", None, None, None);
    let mut f = Fields::decode(&plain).unwrap();
    f.bytes(1).unwrap();
    f.text(2).unwrap();
    f.finish().unwrap();
    assert_eq!(
        (
            LINK_START_KIND,
            LINK_START_RETURN_TARGET,
            LINK_START_VERIFIER_HASH
        ),
        (3, 4, 5)
    );
}

#[test]
fn a_link_start_puts_the_device_mark_at_key_7_as_32_bytes() {
    let plus = key(1);
    let body = link_start(
        &plus.public_key(),
        "Linux x64",
        Some(1),
        Some(("http://127.0.0.1:4000/plus/return", &[9; 32])),
        Some(&[7; 32]),
    );
    let mut f = Fields::decode(&body).unwrap();
    f.bytes(1).unwrap();
    f.text(2).unwrap();
    assert_eq!(f.uint(LINK_START_KIND).unwrap(), 1);
    f.text(LINK_START_RETURN_TARGET).unwrap();
    f.fixed::<32>(LINK_START_VERIFIER_HASH).unwrap();
    assert_eq!(f.fixed::<32>(LINK_START_DEVICE_MARK).unwrap(), [7; 32]);
    f.finish().unwrap();
    assert_eq!(LINK_START_DEVICE_MARK, 7);
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// The mark's bytes, worked out apart from the code: SHA-256 of the domain,
/// the length-prefixed origin, the kind byte, and the length-prefixed source
/// and scope.
#[test]
fn the_device_mark_hashes_origin_kind_source_and_scope() {
    let origin = "https://plus.example.com";
    // A computer: lp(machine id) ‖ lp(uid), and its install's scope.
    let source =
        length_prefixed(&[b"0123456789abcdef0123456789abcdef".as_slice(), b"1000"]).unwrap();
    assert_eq!(
        source,
        unhex("0000002030313233343536373839616263646566303132333435363738396162636465660000000431303030")
    );
    let computer = device_mark(origin, 1, &source, b"default:/home/ana/.mousse").unwrap();
    assert_eq!(
        computer.to_vec(),
        unhex("60bf2825535f29feb85dcc2b6b9305571a08868f391fd326a9acfd872885b922")
    );
    // A phone: its Android id, no scope.
    let phone = device_mark(origin, 0, b"9774d56d682e549c", b"").unwrap();
    assert_eq!(
        phone.to_vec(),
        unhex("5d1df3663ba098fb89d967dd5af971b175fe4d943b78f3bd41e91c318ffde9a4")
    );
    // Each input changes the mark: the kind, the origin, and where the
    // source ends and the scope begins.
    let marks = [
        computer,
        device_mark(origin, 0, &source, b"default:/home/ana/.mousse").unwrap(),
        device_mark(
            "https://plus.example.net",
            1,
            &source,
            b"default:/home/ana/.mousse",
        )
        .unwrap(),
        device_mark(origin, 1, &source, b"default:/home/ana/.mousse-dev").unwrap(),
        device_mark(origin, 0, b"ab", b"c").unwrap(),
        device_mark(origin, 0, b"a", b"bc").unwrap(),
    ];
    for (i, a) in marks.iter().enumerate() {
        for b in &marks[i + 1..] {
            assert_ne!(a, b);
        }
    }
}

#[test]
fn a_link_poll_carries_a_handoff_code_only_from_the_code_alphabet() {
    let plus = key(1);
    let env = link_poll(&plus, &[3; 16], 9, Some("BCDFGHJK")).unwrap();
    let link = LinkRecord::open(&env, &plus.public_key()).unwrap();
    assert_eq!(link.handoff.as_deref(), Some("BCDFGHJK"));
    let mut f = Fields::decode(&env).unwrap();
    let mut r = Fields::decode(&f.bytes(1).unwrap()).unwrap();
    r.text(1).unwrap();
    r.fixed::<16>(2).unwrap();
    r.uint(3).unwrap();
    assert_eq!(r.text(4).unwrap(), "BCDFGHJK");
    r.finish().unwrap();
    // Without key 4 the record is the one from before.
    let plain = LinkRecord::open(
        &link_poll(&plus, &[3; 16], 9, None).unwrap(),
        &plus.public_key(),
    );
    assert_eq!(plain.unwrap().handoff, None);
    for bad in ["bcdfghjk", "BCDFGHJ", "BCDFGHJKL", "BCDF-GHJ", "ABCDEFGH"] {
        let env = link_poll(&plus, &[3; 16], 9, Some(bad)).unwrap();
        assert_eq!(
            LinkRecord::open(&env, &plus.public_key()),
            Err(RecordError::Field(FieldError::Invalid(4))),
            "{bad}"
        );
    }
    assert!(is_link_code("ZXWVTSRQ"));
    assert!(!is_link_code("ZXWV-TSRQ"));
}

#[test]
fn handle_proofs_verify_only_for_their_relay_and_endpoint() {
    let reg = key(3);
    let proof = handle_proof(&reg, &[1; 32], &[2; 16]);
    let p = HandleProof {
        relay_id: [1; 32],
        endpoint_id: [2; 16],
    };
    p.verify(&reg.public_key(), &proof).unwrap();
    let other = HandleProof {
        relay_id: [1; 32],
        endpoint_id: [9; 16],
    };
    assert!(other.verify(&reg.public_key(), &proof).is_err());
    assert_eq!(
        handle(&[1; 32], &reg.public_key()),
        mousse_net_core::relay_hosted::records::handle(&[1; 32], &reg.public_key())
    );
}

#[test]
fn answers_ignore_unknown_keys_and_errors_keep_the_status() {
    let body = map(vec![(1, Value::Uint(2)), (99, Value::Text("later".into()))]);
    let a = Answer::decode(&body).unwrap();
    assert_eq!(a.uint(1).unwrap(), 2);
    let e = PlusError::from_body(
        429,
        &map(vec![
            (1, Value::Text("rate_limited".into())),
            (2, Value::Uint(3)),
        ]),
    );
    assert_eq!(e.retry_after, Some(3));
    assert!(e.is_transient());
    assert_eq!(PlusError::from_body(429, &e.body()), e);
    let unknown = PlusError::from_body(503, b"not cbor");
    assert!(unknown.code.is_empty() && unknown.is_transient());
    assert!(
        !PlusError::from_body(402, &map(vec![(1, Value::Text("not_plus".into()))])).is_transient()
    );
}

fn block_record(rate: u64, bytes: u64, nb: u64, exp: u64) -> Vec<u8> {
    let record = map(vec![
        (1, Value::Text(LEASE_DOMAIN.into())),
        (2, Value::Bytes(vec![1; 8])),
        (3, Value::Bytes(vec![2; 16])),
        (4, Value::Bytes(vec![3; 32])),
        (5, Value::Bytes(vec![4; 16])),
        (6, Value::Bytes(vec![5; 32])),
        (7, Value::Uint(1)),
        (8, Value::Uint(1)),
        (9, Value::Uint(rate)),
        (10, Value::Uint(bytes)),
        (11, Value::Uint(nb)),
        (12, Value::Uint(exp)),
        (13, Value::Bytes(vec![6; 16])),
    ]);
    envelope(&record, &key(4)).unwrap()
}

#[test]
fn blocks_outside_the_fixed_bounds_are_refused() {
    let env = block_record(65_536, 1 << 20, 10, 10 + 3600);
    let ok = Block::parse(&env).unwrap();
    assert_eq!(ok.class, Class::Bulk);
    assert_eq!(ok.bytes, 1 << 20);
    assert_eq!(ok.envelope, env);
    assert!(Block::parse(&block_record(65_535, 1 << 20, 10, 3610)).is_err());
    assert!(Block::parse(&block_record(
        65_536,
        1 << 20,
        10,
        10 + BLOCK_MAX_LIFETIME + 1
    ))
    .is_err());
}

#[test]
fn classes_keep_their_wire_values_and_names() {
    for c in mousse_net_core::relay_hosted::records::CLASSES {
        assert_eq!(Class::from_code(c.code()), Some(c));
    }
    assert_eq!(Class::Interactive.code(), 0);
    assert_eq!(Class::Bulk.name(), "bulk");
    assert_eq!(Class::from_code(2), None);
}

pub(crate) fn sample_enroll(report: &SoftwareKey) -> NodeEnroll {
    NodeEnroll {
        code: "ENROL-1234".into(),
        identity_key: *key(5).public_key().as_bytes(),
        report_key: *report.public_key().as_bytes(),
        endpoints: vec!["relay1.example:443".into()],
        build_id: "mousse-relay 0.1".into(),
        issued_at: 1_800_000_000,
        region: Some("eu-west".into()),
        name: None,
    }
}

#[test]
fn node_records_verify_under_the_report_key() {
    let report = key(6);
    let enroll = sample_enroll(&report);
    let body = enroll.sign(&report);
    assert_eq!(NodeEnroll::open(&body).unwrap(), enroll);
    // Signed by another key than the one it names.
    assert!(NodeEnroll::open(&enroll.sign(&key(7))).is_err());

    let sync = NodeSync {
        relay_id: [9; 32],
        issued_at: 5,
        stats: NodeStats {
            conns_443: 12,
            udp_observe_on: true,
            build_sha: "abc".into(),
            ..NodeStats::default()
        },
    };
    let body = sync.sign(&report);
    assert_eq!(NodeSync::peek_relay_id(&body), Some([9; 32]));
    assert_eq!(NodeSync::open(&body, &report.public_key()).unwrap(), sync);
    assert!(NodeSync::open(&body, &key(7).public_key()).is_err());

    let a = SyncAnswer {
        issuer_keys: vec![*key(8).public_key().as_bytes()],
        desired_state: "active".into(),
        plus_time_ms: 1,
        issuer_generation: None,
    };
    assert_eq!(SyncAnswer::decode(&a.encode()).unwrap(), a);
    let e = EnrollAnswer {
        relay_id: [1; 32],
        plus_time_ms: 2,
    };
    assert_eq!(EnrollAnswer::decode(&e.encode()).unwrap(), e);
}

fn fleet_entry(byte: u8, load_pct: u8) -> FleetEntry {
    FleetEntry {
        identity_key: *key(byte).public_key().as_bytes(),
        region: "eu-west".into(),
        endpoints: vec![format!("relay-{byte}.example:443")],
        load_pct,
    }
}

#[test]
fn fleet_answers_always_carry_load() {
    let a = FleetAnswer {
        relays: vec![fleet_entry(1, 0), fleet_entry(2, 40), fleet_entry(3, 100)],
    };
    let body = a.encode();
    assert_eq!(FleetAnswer::decode(&body).unwrap(), a);
    let raw = Answer::decode(&body).unwrap().maps(1).unwrap();
    assert_eq!(raw[0].opt_uint(4), Some(0));
    assert_eq!(raw[2].opt_uint(4), Some(100));
    assert_eq!(raw[0].opt_uint(5), None);
}

#[test]
fn fleet_entries_accept_old_and_new_plus_formats_and_skip_bad_entries() {
    let k = *key(5).public_key().as_bytes();
    let k2 = *key(6).public_key().as_bytes();
    let make = |entries: Vec<Value>| map(vec![(1, Value::Array(entries))]);
    let entry = |key_bytes: &[u8], region: Option<&str>, extra: Vec<(u64, Value)>| {
        let mut m = vec![(1, Value::Bytes(key_bytes.to_vec()))];
        if let Some(r) = region {
            m.push((2, Value::Text(r.into())));
        }
        m.push((3, Value::Array(vec![Value::Text("r.example:443".into())])));
        m.extend(extra);
        Value::Map(m)
    };
    // Old Plus fe4306d Normal relay: keys 1, 2, 3 only (no key 4).
    let old_normal = FleetAnswer::decode(&make(vec![entry(&k, Some("us-east"), vec![])]))
        .unwrap()
        .relays;
    assert_eq!(old_normal.len(), 1);
    assert_eq!(old_normal[0].load_pct, 0);
    assert_eq!(old_normal[0].region, "us-east");
    // Old Plus fe4306d Busy/Full relay: key 4 = 1 or 2, key 5 = 1 (rehome).
    for level in [1u64, 2] {
        let old_loaded = FleetAnswer::decode(&make(vec![entry(
            &k,
            Some("eu-west"),
            vec![(4, Value::Uint(level)), (5, Value::Uint(1))],
        )]))
        .unwrap()
        .relays;
        assert_eq!(old_loaded.len(), 1);
        assert_eq!(old_loaded[0].load_pct, level as u8);
    }
    // New Plus load_pct passes through.
    assert_eq!(
        FleetAnswer::decode(&make(vec![entry(
            &k,
            Some("ap-south"),
            vec![(4, Value::Uint(42))],
        )]))
        .unwrap()
        .relays[0]
            .load_pct,
        42
    );
    // Out-of-range or wrong-typed key 4 defaults to 0 instead of failing the fleet.
    for bad_load in [Value::Uint(101), Value::Text("busy".into())] {
        let parsed =
            FleetAnswer::decode(&make(vec![entry(&k, Some("us-east"), vec![(4, bad_load)])]))
                .unwrap()
                .relays;
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].load_pct, 0);
    }
    // Missing region defaults to empty string.
    let no_region = FleetAnswer::decode(&make(vec![entry(&k, None, vec![])]))
        .unwrap()
        .relays;
    assert_eq!(no_region.len(), 1);
    assert_eq!(no_region[0].region, "");
    // Short key, missing endpoints, or non-map entries are skipped without dropping good entries.
    let mixed = FleetAnswer::decode(&make(vec![
        Value::Map(vec![
            (1, Value::Bytes(vec![4; 33])),
            (2, Value::Text("x".into())),
            (3, Value::Array(vec![])),
            (4, Value::Uint(0)),
        ]),
        Value::Map(vec![(1, Value::Bytes(k.to_vec()))]),
        Value::Text("junk".into()),
        entry(&k2, Some("sg"), vec![]),
    ]))
    .unwrap()
    .relays;
    assert_eq!(mixed.len(), 1);
    assert_eq!(mixed[0].identity_key, k2);
    assert_eq!(mixed[0].load_pct, 0);
}

#[test]
fn current_production_relays_contract_decodes_and_stays_strict_on_outer_and_signed_fields() {
    // Raw CBOR bytes captured from the pre-rewrite GET /v1/relays format that
    // production Plus (fe4306d) currently serves: Normal without key 4, Busy
    // with key 4 = 1, Full with key 4 = 2 and key 5 = 1.
    const CONTRACT_RELAYS: &[u8] =
        include_bytes!("../../../../spec/contract/plus-current/relays-v1.cbor");

    let fleet = FleetAnswer::decode(CONTRACT_RELAYS).expect("current production /v1/relays");
    assert_eq!(fleet.relays.len(), 3);
    assert_eq!(fleet.relays[0].region, "eu-west");
    assert_eq!(fleet.relays[0].endpoints, vec!["relay-65.example:443"]);
    assert_eq!(fleet.relays[0].load_pct, 0);
    assert_eq!(fleet.relays[1].endpoints, vec!["relay-66.example:443"]);
    assert_eq!(fleet.relays[1].load_pct, 1);
    assert_eq!(fleet.relays[2].endpoints, vec!["relay-67.example:443"]);
    assert_eq!(fleet.relays[2].load_pct, 2);
    for relay in &fleet.relays {
        assert!(
            RelayEndpoint::parse(&relay.endpoints[0]).is_some(),
            "endpoint must stay dialable: {}",
            relay.endpoints[0]
        );
        assert_eq!(relay.identity_key.len(), PUBLIC_KEY_LEN);
    }

    // Open answers still reject malformed outer CBOR or a missing fleet array.
    assert!(FleetAnswer::decode(&CONTRACT_RELAYS[..CONTRACT_RELAYS.len() - 1]).is_err());
    assert!(FleetAnswer::decode(&map(vec![(2, Value::Array(vec![]))])).is_err());
    assert!(FleetAnswer::decode(&cbor::encode(&Value::Text("not a map".into()))).is_err());

    // Signed records stay strict: a tampered field fails verification.
    let plus = key(1);
    let env = link_poll(&plus, &[3; 16], 1_800_000_000, None).unwrap();
    let mut f = Fields::decode(&env).unwrap();
    let mut record = f.bytes(1).unwrap();
    let sig = f.bytes(2).unwrap();
    f.finish().unwrap();
    *record.last_mut().unwrap() ^= 0x01;
    let tampered = cbor::encode(&Value::Map(vec![
        (1, Value::Bytes(record)),
        (2, Value::Bytes(sig)),
    ]));
    assert!(LinkRecord::open(&tampered, &plus.public_key()).is_err());
}

fn stats(tx: Option<u64>, rx: Option<u64>, cpu: Option<u64>) -> NodeStats {
    NodeStats {
        conns_443: 3,
        udp_observe_on: true,
        nic_tx_bps: tx,
        nic_rx_bps: rx,
        cpu_permille: cpu,
        mem_used_bytes: 1 << 20,
        fd_used: 40,
        build_sha: "abc".into(),
    }
}

/// The record of a sync with these stats, as bytes.
fn sync_record(stats: NodeStats) -> Vec<u8> {
    NodeSync {
        relay_id: [9; 32],
        issued_at: 5,
        stats,
    }
    .encode()
}

#[test]
fn node_stats_rates_round_trip_with_and_without_their_keys() {
    for s in [
        stats(Some(1_000), Some(2_000), Some(125)),
        stats(None, None, None),
        stats(Some(0), None, Some(990)),
    ] {
        let rec = sync_record(s.clone());
        assert_eq!(NodeSync::decode(&rec).unwrap().stats, s);
    }
    // None omits the key; Some(0) is a measured zero and is sent.
    assert!(
        sync_record(stats(None, None, None)).len()
            < sync_record(stats(Some(0), Some(0), Some(0))).len()
    );
}

#[test]
fn an_old_node_s_stats_still_decode() {
    // Every key present, as nodes before the optional rates send them.
    let old = map(vec![
        (1, Value::Text(NODE_SYNC_DOMAIN.into())),
        (2, bytes(&[9; 32])),
        (3, Value::Uint(5)),
        (
            4,
            Value::Map(vec![
                (1, Value::Uint(3)),
                (2, Value::Uint(1)),
                (3, Value::Uint(1_000)),
                (4, Value::Uint(2_000)),
                (5, Value::Uint(125)),
                (6, Value::Uint(1 << 20)),
                (7, Value::Uint(40)),
                (8, Value::Text("abc".into())),
            ]),
        ),
    ]);
    assert_eq!(
        NodeSync::decode(&old).unwrap().stats,
        stats(Some(1_000), Some(2_000), Some(125))
    );
    assert_eq!(
        old,
        sync_record(stats(Some(1_000), Some(2_000), Some(125))),
        "same bytes"
    );
    // A rate of the wrong type is refused, not read as missing.
    let bad = map(vec![
        (1, Value::Text(NODE_SYNC_DOMAIN.into())),
        (2, bytes(&[9; 32])),
        (3, Value::Uint(5)),
        (
            4,
            Value::Map(vec![
                (1, Value::Uint(3)),
                (2, Value::Uint(1)),
                (3, Value::Text("fast".into())),
                (6, Value::Uint(1 << 20)),
                (7, Value::Uint(40)),
                (8, Value::Text("abc".into())),
            ]),
        ),
    ]);
    assert!(NodeSync::decode(&bad).is_err());
}

#[test]
fn sync_answer_issuer_generation_is_optional() {
    let base = SyncAnswer {
        issuer_keys: vec![*key(8).public_key().as_bytes()],
        desired_state: "active".into(),
        plus_time_ms: 1_790_000_000_000,
        issuer_generation: None,
    };
    let with = SyncAnswer {
        issuer_generation: Some(42),
        ..base.clone()
    };
    assert_eq!(SyncAnswer::decode(&base.encode()).unwrap(), base);
    assert_eq!(SyncAnswer::decode(&with.encode()).unwrap(), with);
    // An older Plus: keys 1-3 only, the same bytes as `base`.
    let old = map(vec![
        (
            1,
            Value::Array(vec![Value::Bytes(key(8).public_key().as_bytes().to_vec())]),
        ),
        (2, Value::Text("active".into())),
        (3, Value::Uint(1_790_000_000_000)),
    ]);
    assert_eq!(old, base.encode());
    assert_eq!(SyncAnswer::decode(&old).unwrap().issuer_generation, None);
    let bad = map(vec![
        (
            1,
            Value::Array(vec![Value::Bytes(key(8).public_key().as_bytes().to_vec())]),
        ),
        (2, Value::Text("active".into())),
        (3, Value::Uint(1)),
        (4, Value::Text("seven".into())),
    ]);
    assert!(SyncAnswer::decode(&bad).is_err());
}

#[test]
fn sync_answer_refuses_issuer_keys_off_the_curve() {
    let good = key(8).public_key().as_bytes().to_vec();
    let body = |k: Vec<u8>| {
        map(vec![
            (
                1,
                Value::Array(vec![Value::Bytes(good.clone()), Value::Bytes(k)]),
            ),
            (2, Value::Text("active".into())),
            (3, Value::Uint(1)),
        ])
    };
    assert!(SyncAnswer::decode(&body(good.clone())).is_ok());
    // 65 bytes with the uncompressed tag, but not a point.
    let mut off = vec![4; 65];
    off[64] ^= 1;
    assert!(SyncAnswer::decode(&body(off)).is_err());
    assert!(SyncAnswer::decode(&body(vec![0; 65])).is_err());
}

#[test]
fn unknown_error_codes_fall_back_to_the_http_status() {
    let e = |status: u16, code: &str| PlusError {
        status,
        code: code.into(),
        retry_after: None,
    };
    assert!(e(503, "new_code").is_transient());
    assert!(e(429, "new_code").is_transient());
    assert!(!e(400, "new_code").is_transient());
    assert!(!e(409, "new_code").is_transient());
    // Known codes keep their meaning whatever the status.
    assert!(e(409, "unknown_boot").is_transient());
    assert!(!e(500, "invalid").is_transient());
    assert!(!e(503, "handle_taken").is_transient());
    assert!(e(503, "").is_transient());
    assert!(!e(404, "").is_transient());
}

#[test]
fn block_expiry_must_follow_not_before() {
    let sign = |nb: u64, exp: u64| block_record(BLOCK_FLOOR, BLOCK_FLOOR, nb, exp);
    assert!(Block::parse(&sign(100, 100)).is_err());
    assert!(Block::parse(&sign(100, 99)).is_err());
    assert!(Block::parse(&sign(100, 101)).is_ok());
    assert!(Block::parse(&sign(100, 100 + BLOCK_MAX_LIFETIME)).is_ok());
    assert!(Block::parse(&sign(100, 101 + BLOCK_MAX_LIFETIME)).is_err());
}

#[test]
fn node_enroll_endpoints_must_be_host_port() {
    let report = key(6);
    let with = |endpoints: Vec<&str>| {
        let mut e = sample_enroll(&report);
        e.endpoints = endpoints.into_iter().map(String::from).collect();
        e
    };
    for ok in [
        vec!["relay1.example:443"],
        vec!["192.0.2.1:8443", "[2001:db8::1]:443"],
    ] {
        let e = with(ok);
        assert_eq!(NodeEnroll::open(&e.sign(&report)).unwrap(), e);
    }
    for bad in [
        vec!["relay1.example"],
        vec!["relay1.example:0"],
        vec!["relay1.example:99999"],
        vec!["https://relay1.example:443"],
        vec!["relay1.example:443", "no port"],
    ] {
        let e = with(bad.clone());
        assert!(
            matches!(
                NodeEnroll::open(&e.sign(&report)),
                Err(RecordError::Field(FieldError::Invalid(5)))
            ),
            "{bad:?}"
        );
    }
}

#[test]
fn node_enroll_keeps_its_bytes_and_hides_the_code() {
    let report = key(6);
    let enroll = sample_enroll(&report);
    // The signed body is the generic envelope over the same record.
    assert_eq!(
        enroll.sign(&report),
        envelope(&enroll.encode(), &report).unwrap()
    );
    let shown = format!("{enroll:?}");
    assert!(!shown.contains("ENROL-1234"), "{shown}");
    assert!(shown.contains("<redacted>") && shown.contains("relay1.example:443"));
    // Envelope shape errors match the generic envelope decoder.
    let extra = map(vec![
        (1, bytes(&enroll.encode())),
        (2, bytes(&[0; 64])),
        (3, Value::Uint(0)),
    ]);
    assert!(matches!(
        NodeEnroll::open(&extra),
        Err(RecordError::Field(FieldError::Unknown(3)))
    ));
    assert!(NodeEnroll::open(&map(vec![(2, bytes(&[0; 64]))])).is_err());
    assert!(NodeEnroll::open(b"\xff").is_err());
}

#[test]
fn node_enroll_wipe_clears_text_and_bytes() {
    let mut v = Value::Map(vec![
        (2, Value::Text("ENROL-1234".into())),
        (3, Value::Array(vec![Value::Bytes(vec![7; 4])])),
    ]);
    cbor::scrub(&mut v);
    let Value::Map(entries) = &v else { panic!() };
    assert_eq!(entries[0].1, Value::Text(String::new()));
    assert_eq!(entries[1].1, Value::Array(vec![Value::Bytes(vec![])]));
}

#[test]
fn debug_output_hides_tokens_and_handoff_codes() {
    let answer = Answer::decode(&map(vec![
        (1, Value::Text("secret-bearer-token".into())),
        (2, Value::Uint(900)),
    ]))
    .unwrap();
    let shown = format!("{answer:?}");
    assert!(!shown.contains("secret-bearer-token"), "{shown}");
    assert!(shown.contains("[1, 2]"), "{shown}");
    let record = LinkRecord {
        link_id: [3; 16],
        issued_at: 9,
        handoff: Some("BCDFGHJK".into()),
    };
    let shown = format!("{record:?}");
    assert!(!shown.contains("BCDFGHJK"), "{shown}");
    assert!(shown.contains("HandoffCode(..)"), "{shown}");
}
