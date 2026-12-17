//! `account.json` (`docs/account-trust-design.md` §4.7): the account trust
//! records, routes' bodies, pair material and refusals, from fixed keys.
//! Plus's contract tests must produce the same bytes from the same inputs
//! (every signature is RFC 6979, so deterministic).

use serde_json::{json, Value as J};

use super::{hex, DAY, T};
use crate::account::{
    caller_key, key_id, pair_secret, verify_approval, verify_list, AccountId, AccountKind,
    AgreementKey, Approval, DeviceList, EndpointId, KeyLink, KeyPin, Last, ListError, ListMember,
    Me, MemberStatement, Order, SignedApproval, SignedMember, ACCOUNT_KEY_CHAIN_MAX,
    ACCOUNT_KEY_DOMAIN, ACCOUNT_LIST_MAX_LIFETIME_SECS, ACCOUNT_MEMBERS_MAX, APPROVAL_DOMAIN,
    APPROVAL_TARGETS_MAX, DEVICES_DOMAIN, MEMBER_DOMAIN,
};
use crate::cbor::{self, Value};
use crate::grants::Role;
use crate::identity::SoftwareKey;
use crate::time::UnixTime;

const SKEW: u64 = 600;
const ACCOUNT: AccountId = AccountId([0xa1; 16]);
const OTHER_ACCOUNT: AccountId = AccountId([0xa2; 16]);
const COMPUTER_ENDPOINT: EndpointId = EndpointId([0x01; 16]);
const PHONE_ENDPOINT: EndpointId = EndpointId([0x02; 16]);
const SECOND_COMPUTER_ENDPOINT: EndpointId = EndpointId([0x04; 16]);
const REQUEST_ID: [u8; 16] = [0x99; 16];

fn soft(b: u8) -> SoftwareKey {
    SoftwareKey::from_secret_bytes(&[b; 32]).expect("fixed key")
}

fn agreement(b: u8) -> AgreementKey {
    AgreementKey::from_secret_bytes(&[b; 32]).expect("fixed key")
}

struct Device {
    name: &'static str,
    identity: SoftwareKey,
    plus: SoftwareKey,
    agreement: AgreementKey,
    signed: SignedMember,
    platform: &'static str,
}

impl Device {
    fn new(
        name: &'static str,
        seed: u8,
        account: AccountId,
        endpoint: EndpointId,
        kind: AccountKind,
        platform: &'static str,
    ) -> Self {
        let identity = soft(seed);
        let plus = soft(seed + 1);
        let agreement = agreement(seed + 2);
        let statement = MemberStatement {
            account,
            endpoint,
            plus_key: plus.public_key(),
            identity: identity.public_key(),
            agreement: agreement.public_key(),
            kind,
            issued_at: UnixTime(T - 3600),
        };
        let signed = SignedMember::sign(statement, &identity).expect("own key");
        Self {
            name,
            identity,
            plus,
            agreement,
            signed,
            platform,
        }
    }

    fn me(&self) -> Me {
        let s = self.signed.statement();
        Me {
            account: s.account,
            endpoint: s.endpoint,
            identity: s.identity,
            agreement: s.agreement,
            kind: s.kind,
        }
    }

    fn listed(&self) -> ListMember {
        ListMember {
            member: self.signed.clone(),
            platform: self.platform.into(),
        }
    }

    fn json(&self) -> J {
        let s = self.signed.statement();
        json!({
            "name": self.name,
            "identity_secret": hex(&*self.identity.secret_bytes()),
            "plus_secret": hex(&*self.plus.secret_bytes()),
            "agreement_secret": hex(&*self.agreement.secret_bytes()),
            "statement": {
                "account": hex(&s.account.0),
                "endpoint": hex(&s.endpoint.0),
                "plus_key": hex(s.plus_key.as_bytes()),
                "identity": hex(s.identity.as_bytes()),
                "agreement": hex(s.agreement.as_bytes()),
                "kind": s.kind.code(),
                "issued_at": s.issued_at.0,
            },
            "record": hex(&s.to_cbor()),
            "envelope": hex(self.signed.envelope()),
            "platform": self.platform,
        })
    }
}

fn link_json(link: &KeyLink, envelope: &[u8]) -> J {
    json!({
        "signer": hex(&link.signer),
        "generation": link.generation,
        "key": hex(link.key.as_bytes()),
        "issued_at": link.issued_at.0,
        "previous_until": link.previous_until.0,
        "record": hex(&link.to_cbor()),
        "envelope": hex(envelope),
    })
}

fn list_json(list: &DeviceList, envelope: &[u8]) -> J {
    json!({
        "key_id": hex(&list.key_id),
        "account": hex(&list.account.0),
        "epoch": list.order.epoch,
        "sequence": list.order.sequence,
        "issued_at": list.issued_at.0,
        "not_after": list.not_after.0,
        "members": list.members.iter().map(|m| hex(m.member.envelope())).collect::<Vec<_>>(),
        "platforms": list.members.iter().map(|m| m.platform.clone()).collect::<Vec<_>>(),
        "record": hex(&list.to_cbor()),
        "envelope": hex(envelope),
    })
}

fn error_name(e: ListError) -> String {
    let debug = format!("{e:?}");
    debug.split('(').next().unwrap_or_default().to_owned()
}

pub(super) fn account_vectors() -> J {
    let key1 = soft(0x31);
    let key2 = soft(0x32);
    let thief = soft(0x35);
    let computer = Device::new(
        "computer",
        0x10,
        ACCOUNT,
        COMPUTER_ENDPOINT,
        AccountKind::Computer,
        "macOS arm64",
    );
    let phone = Device::new(
        "phone",
        0x20,
        ACCOUNT,
        PHONE_ENDPOINT,
        AccountKind::ClientApp,
        "Android",
    );

    // The key chain: generation 1 self-signed, generation 2 signed by 1.
    let link1 = KeyLink {
        signer: key_id(&key1.public_key()),
        generation: 1,
        key: key1.public_key(),
        issued_at: UnixTime(T - 30 * DAY),
        previous_until: UnixTime(T - 30 * DAY),
    };
    let link2 = KeyLink {
        signer: key_id(&key1.public_key()),
        generation: 2,
        key: key2.public_key(),
        issued_at: UnixTime(T - DAY),
        previous_until: UnixTime(T),
    };
    let env1 = link1.sign(&key1);
    let env2 = link2.sign(&key1);
    let chain = vec![env1.clone(), env2.clone()];
    let pin = KeyPin::first_use(&chain).expect("good chain");
    let keys_answer = cbor::encode(&Value::Map(vec![(
        1,
        Value::Array(chain.iter().map(|e| Value::Bytes(e.clone())).collect()),
    )]));

    // The device list, signed by generation 2.
    let list = DeviceList {
        key_id: key_id(&key2.public_key()),
        account: ACCOUNT,
        order: Order {
            epoch: 1_790_000_000_000_000,
            sequence: 7,
        },
        issued_at: UnixTime(T),
        not_after: UnixTime(T + DAY),
        members: vec![computer.listed(), phone.listed()],
    };
    let list_env = list.sign(&key2);
    let now = UnixTime(T + 60);
    let verified =
        verify_list(&list_env, &pin, &computer.me(), None, now, SKEW).expect("good list");
    let devices_answer = cbor::encode(&Value::Map(vec![(1, Value::Bytes(list_env.clone()))]));

    // Pair material for the phone and the computer.
    let pair = pair_secret(
        &computer.agreement,
        phone.signed.statement(),
        computer.signed.statement(),
    )
    .expect("client and computer");
    let caller = caller_key(&pair);

    // Request bodies.
    let member_request = cbor::encode(&Value::Map(vec![
        (1, Value::Bytes(REQUEST_ID.to_vec())),
        (2, Value::Bytes(phone.signed.envelope().to_vec())),
    ]));
    let devices_request = cbor::encode(&Value::Map(vec![
        (1, Value::Uint(list.order.epoch)),
        (2, Value::Uint(6)),
        (3, Value::Uint(50)),
    ]));

    // Refusals: each list is checked by the computer at `now` with no last
    // list unless one is given.
    let mut refusals = Vec::new();
    let mut refuse = |name: &str, env: Vec<u8>, last: Option<Last>, at: UnixTime| {
        let err = verify_list(&env, &pin, &computer.me(), last.as_ref(), at, SKEW)
            .expect_err("a refusal vector must be refused");
        refusals.push(json!({
            "name": name,
            "envelope": hex(&env),
            "now": at.0,
            "last": last.map(|l| json!({
                "epoch": l.order.epoch,
                "sequence": l.order.sequence,
                "members_digest": hex(&l.members_digest),
                "not_after": l.not_after.0,
            })),
            "error": error_name(err),
            "drops_access": err.drops_access(),
        }));
    };
    let with = |f: &dyn Fn(&mut DeviceList)| {
        let mut l = list.clone();
        f(&mut l);
        l
    };
    refuse(
        "signed_by_unpinned_key",
        with(&|l| l.key_id = key_id(&thief.public_key())).sign(&thief),
        None,
        now,
    );
    refuse("forged_signature", list.sign(&thief), None, now);
    refuse(
        "previous_key_after_its_time",
        with(&|l| l.key_id = key_id(&key1.public_key())).sign(&key1),
        None,
        UnixTime(T),
    );
    refuse("expired", list_env.clone(), None, UnixTime(T + DAY));
    refuse(
        "issued_in_the_future",
        list_env.clone(),
        None,
        UnixTime(T - SKEW - 1),
    );
    refuse(
        "lifetime_too_long",
        with(&|l| l.not_after = UnixTime(T + ACCOUNT_LIST_MAX_LIFETIME_SECS + 1)).sign(&key2),
        None,
        now,
    );
    refuse(
        "other_account",
        with(&|l| l.account = OTHER_ACCOUNT).sign(&key2),
        None,
        now,
    );
    refuse(
        "older_order",
        with(&|l| l.order.sequence = 6).sign(&key2),
        Some(verified.last()),
        now,
    );
    refuse(
        "same_order_other_members",
        with(&|l| l.members = vec![computer.listed()]).sign(&key2),
        Some(verified.last()),
        now,
    );
    refuse(
        "members_out_of_order",
        with(&|l| l.members.reverse()).sign(&key2),
        None,
        now,
    );
    refuse(
        "does_not_name_this_device",
        with(&|l| l.members = vec![phone.listed()]).sign(&key2),
        None,
        now,
    );
    refuse(
        "zero_epoch",
        with(&|l| l.order.epoch = 0).sign(&key2),
        None,
        now,
    );
    refuse(
        "zero_sequence",
        with(&|l| l.order.sequence = 0).sign(&key2),
        None,
        now,
    );
    refuse(
        "same_order_earlier_not_after",
        with(&|l| l.not_after = UnixTime(T + DAY - 1)).sign(&key2),
        Some(verified.last()),
        now,
    );
    // A member statement signed by a key other than its own identity key.
    let forged_member = {
        let record = phone.signed.statement().to_cbor();
        let sig = thief.sign_raw(&record);
        cbor::encode(&Value::Map(vec![
            (1, Value::Bytes(record)),
            (2, Value::Bytes(sig.as_bytes().to_vec())),
        ]))
    };
    let unsigned_member = {
        let mut members = vec![(1u64, Value::Bytes(computer.signed.envelope().to_vec()))];
        members.push((2, Value::Text(computer.platform.into())));
        let rec = cbor::encode(&Value::Map(vec![
            (1, Value::Text(DEVICES_DOMAIN.into())),
            (2, Value::Bytes(list.key_id.to_vec())),
            (3, Value::Bytes(ACCOUNT.0.to_vec())),
            (4, Value::Uint(list.order.epoch)),
            (5, Value::Uint(list.order.sequence)),
            (6, Value::Uint(list.issued_at.0)),
            (7, Value::Uint(list.not_after.0)),
            (
                8,
                Value::Array(vec![
                    Value::Map(members),
                    Value::Map(vec![
                        (1, Value::Bytes(forged_member)),
                        (2, Value::Text(phone.platform.into())),
                    ]),
                ]),
            ),
        ]));
        let sig = key2.sign_raw(&rec);
        cbor::encode(&Value::Map(vec![
            (1, Value::Bytes(rec)),
            (2, Value::Bytes(sig.as_bytes().to_vec())),
        ]))
    };
    refuse("unsigned_member", unsigned_member, None, now);
    let stranger = Device::new(
        "stranger",
        0x40,
        OTHER_ACCOUNT,
        EndpointId([0x03; 16]),
        AccountKind::ClientApp,
        "iOS",
    );
    refuse(
        "member_of_another_account",
        with(&|l| l.members.push(stranger.listed())).sign(&key2),
        None,
        now,
    );

    let approval = approval_vectors(&computer, &phone, &key2, &pin, &list);

    json!({
        "description": "Account trust (docs/account-trust-design.md §4, §16): member statements, the account key chain, a device list, request and answer bodies, pair material, list refusals and an approval for other computers with its refusals. Signatures are ECDSA P-256 / SHA-256, raw r‖s, RFC 6979.",
        "constants": {
            "member_domain": MEMBER_DOMAIN,
            "devices_domain": DEVICES_DOMAIN,
            "account_key_domain": ACCOUNT_KEY_DOMAIN,
            "approval_domain": APPROVAL_DOMAIN,
            "approval_targets_max": APPROVAL_TARGETS_MAX,
            "list_max_lifetime_secs": ACCOUNT_LIST_MAX_LIFETIME_SECS,
            "members_max": ACCOUNT_MEMBERS_MAX,
            "key_chain_max": ACCOUNT_KEY_CHAIN_MAX,
            "clock_skew_secs": SKEW,
        },
        "account": hex(&ACCOUNT.0),
        "members": [computer.json(), phone.json()],
        "key_chain": {
            "key_secrets": [hex(&*key1.secret_bytes()), hex(&*key2.secret_bytes())],
            "links": [link_json(&link1, &env1), link_json(&link2, &env2)],
            "keys_answer": hex(&keys_answer),
            "pin": {
                "generation": pin.generation,
                "key": hex(pin.key.as_bytes()),
                "previous_key": pin.previous.map(|(k, _)| hex(k.as_bytes())),
                "previous_until": pin.previous.map(|(_, t)| t.0),
            },
        },
        "device_list": {
            "list": list_json(&list, &list_env),
            "devices_answer": hex(&devices_answer),
            "verified_by": "computer",
            "now": now.0,
            "members_digest": hex(&verified.members_digest),
        },
        "requests": {
            "account_member": hex(&member_request),
            "account_devices": hex(&devices_request),
        },
        "pair": {
            "client": "phone",
            "computer": "computer",
            "pair_secret": hex(pair.as_bytes()),
            "pair_secret_slot_id": hex(&pair.slot_id()),
            "slot_key": hex(&*pair.slot_key()),
            "caller_secret": hex(&*caller.secret_bytes()),
            "caller_public": hex(caller.public_key().as_bytes()),
            "caller_fingerprint": hex(&caller.public_key().fingerprint()),
        },
        "list_refusals": refusals,
        "chain_refusals": chain_refusals(&key1, &key2, &thief, &pin),
        "approval": approval,
    })
}

/// The approval of §16: the computer approves the phone for a second
/// computer, which verifies it against a list naming all three. Then the
/// three routes' bodies, and records every endpoint must refuse.
fn approval_vectors(
    computer: &Device,
    phone: &Device,
    key2: &SoftwareKey,
    pin: &KeyPin,
    list: &DeviceList,
) -> J {
    let second = Device::new(
        "second_computer",
        0x50,
        ACCOUNT,
        SECOND_COMPUTER_ENDPOINT,
        AccountKind::Computer,
        "Windows x64",
    );
    let mut three = list.clone();
    three.members = vec![computer.listed(), phone.listed(), second.listed()];
    let three_env = three.sign(key2);
    let now = UnixTime(T + 60);
    let installed = verify_list(&three_env, pin, &second.me(), None, now, SKEW).expect("good list");

    let p = phone.signed.statement();
    let approval = Approval {
        account: ACCOUNT,
        approver: COMPUTER_ENDPOINT,
        client: p.endpoint,
        client_identity: p.identity,
        role: Role::new("work").expect("valid role"),
        targets: vec![SECOND_COMPUTER_ENDPOINT],
        issued_at: UnixTime(T + 30),
    };
    let signed = SignedApproval::sign(approval.clone(), &computer.identity).expect("valid");
    let back = verify_approval(signed.envelope(), &installed, &second.me(), now, SKEW)
        .expect("the second computer accepts it");
    assert_eq!(back, approval);

    let approval_request = cbor::encode(&Value::Map(vec![
        (1, Value::Bytes(REQUEST_ID.to_vec())),
        (2, Value::Bytes(signed.envelope().to_vec())),
    ]));
    let empty = cbor::encode(&Value::Map(vec![]));
    let label = "Studio Mac";
    let approvals_answer = cbor::encode(&Value::Map(vec![
        (
            1,
            Value::Array(vec![Value::Bytes(signed.envelope().to_vec())]),
        ),
        (
            2,
            Value::Array(vec![Value::Map(vec![
                (1, Value::Bytes(COMPUTER_ENDPOINT.0.to_vec())),
                (2, Value::Text(label.into())),
            ])]),
        ),
    ]));
    let label_request = cbor::encode(&Value::Map(vec![
        (1, Value::Bytes(REQUEST_ID.to_vec())),
        (2, Value::Text(label.into())),
    ]));

    // Refusals: records signed by the approving computer's own key that
    // Approval::decode (and so every endpoint) must refuse.
    type Patch<'a> = &'a dyn Fn(&mut Vec<(u64, Value)>);
    let record = |patch: Patch<'_>| {
        let Value::Map(mut entries) = cbor::decode(&approval.to_cbor()).expect("canonical") else {
            unreachable!("a record is a map")
        };
        patch(&mut entries);
        cbor::encode(&Value::Map(entries))
    };
    let ids =
        |ids: &[[u8; 16]]| Value::Array(ids.iter().map(|i| Value::Bytes(i.to_vec())).collect());
    let cases: Vec<(&str, Vec<u8>)> = vec![
        (
            "targets_not_ascending",
            record(&|e| e[6].1 = ids(&[[0x06; 16], [0x05; 16]])),
        ),
        (
            "approver_in_targets",
            record(&|e| e[6].1 = ids(&[COMPUTER_ENDPOINT.0, SECOND_COMPUTER_ENDPOINT.0])),
        ),
        ("zero_targets", record(&|e| e[6].1 = ids(&[]))),
        (
            "too_many_targets",
            record(&|e| {
                let many: Vec<[u8; 16]> = (0..=APPROVAL_TARGETS_MAX as u8)
                    .map(|i| [0x80 + i; 16])
                    .collect();
                e[6].1 = ids(&many);
            }),
        ),
        (
            "bad_role",
            record(&|e| e[5].1 = Value::Text("Owner".into())),
        ),
        ("extra_key", record(&|e| e.push((9, Value::Uint(0))))),
    ];
    let refusals: Vec<J> = cases
        .into_iter()
        .map(|(name, rec)| {
            let err = Approval::decode(&rec).expect_err("an approval refusal must be refused");
            let sig = computer.identity.sign_raw(&rec);
            let env = cbor::encode(&Value::Map(vec![
                (1, Value::Bytes(rec.clone())),
                (2, Value::Bytes(sig.as_bytes().to_vec())),
            ]));
            json!({
                "name": name,
                "record": hex(&rec),
                "envelope": hex(&env),
                "error": format!("{err:?}"),
            })
        })
        .collect();

    json!({
        "approver": "computer",
        "verified_by": second.json(),
        "list_envelope": hex(&three_env),
        "now": now.0,
        "approval": {
            "account": hex(&approval.account.0),
            "approver": hex(&approval.approver.0),
            "client": hex(&approval.client.0),
            "client_identity": hex(approval.client_identity.as_bytes()),
            "role": approval.role.as_str(),
            "targets": approval.targets.iter().map(|t| hex(&t.0)).collect::<Vec<_>>(),
            "issued_at": approval.issued_at.0,
        },
        "record": hex(&approval.to_cbor()),
        "envelope": hex(signed.envelope()),
        "requests": {
            "account_approval": hex(&approval_request),
            "account_approvals": hex(&empty),
            "account_label": hex(&label_request),
        },
        "answers": {
            "account_approval": hex(&empty),
            "account_approvals": hex(&approvals_answer),
            "account_label": hex(&empty),
        },
        "label": label,
        "refusals": refusals,
    })
}

/// Chain refusals: each `chain` is checked with [`KeyPin::advance`] from
/// the vectors' pin (generation 2).
fn chain_refusals(key1: &SoftwareKey, key2: &SoftwareKey, thief: &SoftwareKey, pin: &KeyPin) -> J {
    let genesis = |k: &SoftwareKey| {
        KeyLink {
            signer: key_id(&k.public_key()),
            generation: 1,
            key: k.public_key(),
            issued_at: UnixTime(T - 30 * DAY),
            previous_until: UnixTime(T - 30 * DAY),
        }
        .sign(k)
    };
    let link = |signer: &SoftwareKey, named: &SoftwareKey, key: &SoftwareKey, generation: u64| {
        KeyLink {
            signer: key_id(&named.public_key()),
            generation,
            key: key.public_key(),
            issued_at: UnixTime(T),
            previous_until: UnixTime(T),
        }
        .sign(signer)
    };
    let cases: Vec<(&str, Vec<Vec<u8>>)> = vec![
        (
            // Generation 3 names generation 2 as signer, but the thief signed it.
            "forged_rotation",
            vec![
                genesis(key1),
                link(key1, key1, key2, 2),
                link(thief, key2, thief, 3),
            ],
        ),
        // A new root after a lost key, shorter than the pinned chain.
        ("new_shorter_root", vec![genesis(thief)]),
    ];
    J::Array(
        cases
            .into_iter()
            .map(|(name, chain)| {
                let err = pin
                    .advance(&chain)
                    .expect_err("a chain refusal must be refused");
                let debug = format!("{err:?}");
                json!({
                    "name": name,
                    "chain": chain.iter().map(|e| hex(e)).collect::<Vec<_>>(),
                    "error": debug.split('(').next().unwrap_or_default(),
                })
            })
            .collect(),
    )
}
