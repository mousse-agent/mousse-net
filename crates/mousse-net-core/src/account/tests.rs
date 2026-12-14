#[cfg(target_arch = "wasm32")]
use wasm_bindgen_test::wasm_bindgen_test as test;

use super::*;

const T: u64 = 1_790_000_000;
const DAY: u64 = 86_400;
const SKEW: u64 = 600;

fn soft(b: u8) -> SoftwareKey {
    SoftwareKey::from_secret_bytes(&[b; 32]).unwrap()
}

fn agreement(b: u8) -> AgreementKey {
    AgreementKey::from_secret_bytes(&[b; 32]).unwrap()
}

/// One device: its identity, Plus and agreement keys and statement.
struct Device {
    identity: SoftwareKey,
    agreement: AgreementKey,
    signed: SignedMember,
}

impl Device {
    fn new(seed: u8, account: AccountId, endpoint: u8, kind: AccountKind) -> Self {
        let identity = soft(seed);
        let agreement = agreement(seed.wrapping_add(1));
        let statement = MemberStatement {
            account,
            endpoint: EndpointId([endpoint; ID_LEN]),
            plus_key: soft(seed.wrapping_add(2)).public_key(),
            identity: identity.public_key(),
            agreement: agreement.public_key(),
            kind,
            issued_at: UnixTime(T),
        };
        let signed = SignedMember::sign(statement, &identity).unwrap();
        Self {
            identity,
            agreement,
            signed,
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
            platform: "macOS arm64".into(),
        }
    }
}

const ACCOUNT: AccountId = AccountId([0xa1; ID_LEN]);
const OTHER_ACCOUNT: AccountId = AccountId([0xa2; ID_LEN]);

fn computer() -> Device {
    Device::new(0x10, ACCOUNT, 0x01, AccountKind::Computer)
}

fn phone() -> Device {
    Device::new(0x20, ACCOUNT, 0x02, AccountKind::ClientApp)
}

fn genesis(key: &SoftwareKey) -> Vec<u8> {
    let link = KeyLink {
        signer: key_id(&key.public_key()),
        generation: 1,
        key: key.public_key(),
        issued_at: UnixTime(T - DAY),
        previous_until: UnixTime(T - DAY),
    };
    link.sign(key)
}

fn rotate(prev: &SoftwareKey, next: &SoftwareKey, generation: u64, until: u64) -> Vec<u8> {
    KeyLink {
        signer: key_id(&prev.public_key()),
        generation,
        key: next.public_key(),
        issued_at: UnixTime(T),
        previous_until: UnixTime(until),
    }
    .sign(prev)
}

fn pin_of(key: &SoftwareKey) -> KeyPin {
    KeyPin::first_use(&[genesis(key)]).unwrap()
}

fn list(key: &SoftwareKey, members: Vec<ListMember>, order: (u64, u64)) -> DeviceList {
    let mut members = members;
    members.sort_by_key(|m| m.member.statement().endpoint);
    DeviceList {
        key_id: key_id(&key.public_key()),
        account: ACCOUNT,
        order: Order {
            epoch: order.0,
            sequence: order.1,
        },
        issued_at: UnixTime(T),
        not_after: UnixTime(T + DAY),
        members,
    }
}

fn check(
    bytes: &[u8],
    pin: &KeyPin,
    me: &Me,
    last: Option<&Last>,
) -> Result<VerifiedList, ListError> {
    verify_list(bytes, pin, me, last, UnixTime(T + 60), SKEW)
}

// --- Member statements -----------------------------------------------------

#[test]
fn a_member_statement_round_trips_and_checks_its_own_signature() {
    let d = phone();
    let back = SignedMember::decode(d.signed.envelope()).unwrap();
    assert_eq!(back, d.signed);
    assert_eq!(
        MemberStatement::decode(&d.signed.statement().to_cbor()).unwrap(),
        *d.signed.statement()
    );
}

#[test]
fn only_the_statements_identity_key_may_sign_it() {
    let d = phone();
    let other = soft(0x77);
    assert_eq!(
        SignedMember::sign(d.signed.statement().clone(), &other).unwrap_err(),
        MemberSignError::WrongSigner
    );
}

#[test]
fn a_member_statement_signed_by_another_key_is_refused() {
    // Control `account-member-unsigned` makes this pass a forged statement.
    let d = phone();
    let record = d.signed.statement().to_cbor();
    let forged = envelope(&record, &soft(0x77).sign_raw(&record));
    assert!(matches!(
        SignedMember::decode(&forged),
        Err(AccountError::BadSignature(_))
    ));
}

#[test]
fn a_member_statement_with_an_unknown_kind_or_extra_key_is_refused() {
    let d = phone();
    let s = d.signed.statement();
    let mut map = vec![
        (1, Value::Text(MEMBER_DOMAIN.into())),
        (2, Value::Bytes(s.account.0.to_vec())),
        (3, Value::Bytes(s.endpoint.0.to_vec())),
        (4, Value::Bytes(s.plus_key.as_bytes().to_vec())),
        (5, Value::Bytes(s.identity.as_bytes().to_vec())),
        (6, Value::Bytes(s.agreement.as_bytes().to_vec())),
        (7, Value::Uint(2)),
        (8, Value::Uint(T)),
    ];
    assert_eq!(
        MemberStatement::decode(&cbor::encode(&Value::Map(map.clone()))),
        Err(AccountError::BadKind)
    );
    map[6].1 = Value::Uint(0);
    map.push((9, Value::Uint(1)));
    assert!(matches!(
        MemberStatement::decode(&cbor::encode(&Value::Map(map))),
        Err(AccountError::Format(FieldError::Unknown(9)))
    ));
}

// --- Key chain ---------------------------------------------------------------

#[test]
fn first_use_pins_the_newest_link_and_keeps_the_previous_key_until_its_time() {
    let (k1, k2) = (soft(0x31), soft(0x32));
    let chain = [genesis(&k1), rotate(&k1, &k2, 2, T + DAY)];
    let pin = KeyPin::first_use(&chain).unwrap();
    assert_eq!(pin.generation, 2);
    assert_eq!(pin.key, k2.public_key());
    let old = key_id(&k1.public_key());
    assert_eq!(
        pin.key_for(&old, UnixTime(T)),
        Some((&k1.public_key(), Some(UnixTime(T + DAY))))
    );
    assert_eq!(pin.key_for(&old, UnixTime(T + DAY)), None);
    assert_eq!(KeyPin::decode(&pin.to_cbor()).unwrap(), pin);
}

#[test]
fn a_rotation_counts_only_when_the_pinned_key_signed_it() {
    // Control `account-unchained-key` makes the forged rotation count.
    let (k1, k2, thief) = (soft(0x31), soft(0x32), soft(0x33));
    let pin = pin_of(&k1);
    let good = pin
        .advance(&[genesis(&k1), rotate(&k1, &k2, 2, T)])
        .unwrap();
    assert_eq!(good.key, k2.public_key());

    // Names k1 as its signer, but the thief signed it.
    let link = KeyLink {
        signer: key_id(&k1.public_key()),
        generation: 2,
        key: thief.public_key(),
        issued_at: UnixTime(T),
        previous_until: UnixTime(T),
    };
    let forged = link.sign(&thief);
    assert!(matches!(
        pin.advance(&[genesis(&k1), forged]),
        Err(ChainError::Link(1, AccountError::BadSignature(_)))
    ));
}

#[test]
fn a_new_chain_is_key_changed_and_a_shorter_one_changes_nothing() {
    let (k1, k2, other) = (soft(0x31), soft(0x32), soft(0x34));
    let pin = KeyPin::first_use(&[genesis(&k1), rotate(&k1, &k2, 2, T)]).unwrap();
    // A new root, even one shorter than the pinned chain, is a new chain.
    assert_eq!(pin.advance(&[genesis(&other)]), Err(ChainError::KeyChanged));
    assert_eq!(
        pin.advance(&[genesis(&other), rotate(&other, &soft(0x36), 2, T)]),
        Err(ChainError::KeyChanged)
    );
    assert_eq!(pin.advance(&[genesis(&k1)]), Ok(pin.clone()));
}

#[test]
fn chain_links_must_be_consecutive_and_self_signed_at_the_start() {
    let (k1, k2) = (soft(0x31), soft(0x32));
    assert_eq!(KeyPin::first_use(&[]), Err(ChainError::Empty));
    assert_eq!(
        KeyPin::first_use(&[rotate(&k1, &k2, 2, T)]),
        Err(ChainError::Generation(0))
    );
    assert_eq!(
        KeyPin::first_use(&[genesis(&k1), rotate(&k1, &k2, 3, T)]),
        Err(ChainError::Generation(1))
    );
    assert_eq!(
        KeyPin::first_use(&[genesis(&k1), rotate(&k2, &k2, 2, T)]),
        Err(ChainError::Signer(1))
    );
    assert_eq!(
        KeyPin::first_use(&[genesis(&k1), rotate(&k1, &k2, 2, T - 1)]),
        Err(ChainError::PreviousUntil(1))
    );
    let long: Vec<Vec<u8>> = (0..=ACCOUNT_KEY_CHAIN_MAX).map(|_| genesis(&k1)).collect();
    assert_eq!(KeyPin::first_use(&long), Err(ChainError::TooLong));
}

// --- Device lists ------------------------------------------------------------

#[test]
fn a_fresh_list_that_names_this_device_verifies() {
    let (key, c, p) = (soft(0x31), computer(), phone());
    let bytes = list(&key, vec![p.listed(), c.listed()], (5, 9)).sign(&key);
    let v = check(&bytes, &pin_of(&key), &c.me(), None).unwrap();
    assert_eq!(
        v.order,
        Order {
            epoch: 5,
            sequence: 9
        }
    );
    assert_eq!(v.not_after, UnixTime(T + DAY));
    let me = c.me();
    let clients: Vec<_> = v.others(&me, AccountKind::ClientApp).collect();
    assert_eq!(clients, vec![p.signed.statement()]);
    assert_eq!(v.others(&me, AccountKind::Computer).count(), 0);
}

#[test]
fn a_list_not_signed_by_the_pinned_key_is_refused() {
    // Control `account-any-signer` makes the forged list pass.
    let (key, thief, c) = (soft(0x31), soft(0x35), computer());
    let mut l = list(&thief, vec![c.listed()], (1, 1));
    assert_eq!(
        check(&l.sign(&thief), &pin_of(&key), &c.me(), None),
        Err(ListError::UnknownKey)
    );
    l.key_id = key_id(&key.public_key());
    assert_eq!(
        check(&l.sign(&thief), &pin_of(&key), &c.me(), None),
        Err(ListError::BadSignature)
    );
}

#[test]
fn a_list_for_another_account_drops_access() {
    // Control `account-foreign-account` makes it pass.
    let key = soft(0x31);
    let c = Device::new(0x10, OTHER_ACCOUNT, 0x01, AccountKind::Computer);
    let mut l = list(&key, vec![c.listed()], (1, 1));
    l.account = OTHER_ACCOUNT;
    let err = check(&l.sign(&key), &pin_of(&key), &computer().me(), None).unwrap_err();
    assert_eq!(err, ListError::OtherAccount);
    assert!(err.drops_access());
}

#[test]
fn a_list_that_does_not_name_this_device_as_it_is_drops_access() {
    // Control `account-skip-self` makes these pass.
    let (key, c, p) = (soft(0x31), computer(), phone());
    let bytes = list(&key, vec![p.listed()], (1, 1)).sign(&key);
    let err = check(&bytes, &pin_of(&key), &c.me(), None).unwrap_err();
    assert!(matches!(err, ListError::NotMember(_)), "{err:?}");
    assert!(err.drops_access());

    // Named, but with another agreement key than this device holds.
    let bytes = list(&key, vec![p.listed(), c.listed()], (1, 1)).sign(&key);
    let mut me = c.me();
    me.agreement = agreement(0x55).public_key();
    assert!(matches!(
        check(&bytes, &pin_of(&key), &me, None),
        Err(ListError::NotMember(_))
    ));
}

#[test]
fn an_older_list_is_ignored_and_a_contradicting_one_drops_access() {
    // Control `account-old-order` makes both pass.
    let (key, c, p) = (soft(0x31), computer(), phone());
    let pin = pin_of(&key);
    let now = check(
        &list(&key, vec![p.listed(), c.listed()], (2, 1)).sign(&key),
        &pin,
        &c.me(),
        None,
    )
    .unwrap();
    let replay = list(&key, vec![p.listed(), c.listed()], (1, 7)).sign(&key);
    assert_eq!(
        check(&replay, &pin, &c.me(), Some(&now.last())),
        Err(ListError::Stale)
    );
    let same_order = list(&key, vec![c.listed()], (2, 1)).sign(&key);
    let err = check(&same_order, &pin, &c.me(), Some(&now.last())).unwrap_err();
    assert_eq!(err, ListError::Inconsistent);
    assert!(err.drops_access());
    // The same members at the same order only extend the expiry.
    let refresh = list(&key, vec![p.listed(), c.listed()], (2, 1)).sign(&key);
    assert!(check(&refresh, &pin, &c.me(), Some(&now.last())).is_ok());
}

#[test]
fn list_times_are_checked() {
    let (key, c) = (soft(0x31), computer());
    let pin = pin_of(&key);
    let l = list(&key, vec![c.listed()], (1, 1));
    let bytes = l.sign(&key);
    let at = |now: u64| verify_list(&bytes, &pin, &c.me(), None, UnixTime(now), SKEW);
    assert_eq!(at(T + DAY).unwrap_err(), ListError::Expired);
    assert_eq!(at(T - SKEW - 1).unwrap_err(), ListError::NotYetValid);
    assert!(at(T - SKEW).is_ok());
    let mut long = l.clone();
    long.not_after = UnixTime(T + ACCOUNT_LIST_MAX_LIFETIME_SECS + 1);
    assert_eq!(
        check(&long.sign(&key), &pin, &c.me(), None),
        Err(ListError::Lifetime)
    );
    let mut empty = l;
    empty.not_after = UnixTime(T);
    assert_eq!(
        check(&empty.sign(&key), &pin, &c.me(), None),
        Err(ListError::Lifetime)
    );
}

#[test]
fn members_must_be_signed_ordered_unique_and_on_this_account() {
    let (key, c, p) = (soft(0x31), computer(), phone());
    let pin = pin_of(&key);

    let mut l = list(&key, vec![p.listed(), c.listed()], (1, 1));
    l.members.swap(0, 1);
    assert_eq!(
        check(&l.sign(&key), &pin, &c.me(), None),
        Err(ListError::Duplicate)
    );

    // A second endpoint with the phone's identity key.
    let mut twin = Device::new(0x20, ACCOUNT, 0x03, AccountKind::ClientApp);
    twin.signed = SignedMember::sign(
        MemberStatement {
            endpoint: EndpointId([0x03; ID_LEN]),
            ..p.signed.statement().clone()
        },
        &p.identity,
    )
    .unwrap();
    let l = list(&key, vec![p.listed(), c.listed(), twin.listed()], (1, 1));
    assert_eq!(
        check(&l.sign(&key), &pin, &c.me(), None),
        Err(ListError::Duplicate)
    );

    let stranger = Device::new(0x40, OTHER_ACCOUNT, 0x04, AccountKind::ClientApp);
    let l = list(&key, vec![c.listed(), stranger.listed()], (1, 1));
    assert_eq!(
        check(&l.sign(&key), &pin, &c.me(), None),
        Err(ListError::MemberAccount(1))
    );

    let mut bad = p.listed();
    bad.platform = String::new();
    let l = list(&key, vec![bad, c.listed()], (1, 1));
    assert!(matches!(
        check(&l.sign(&key), &pin, &c.me(), None),
        Err(ListError::Member(_, AccountError::BadPlatform))
    ));

    let many: Vec<ListMember> = (0..=ACCOUNT_MEMBERS_MAX as u8)
        .map(|i| Device::new(0x80 + i, ACCOUNT, i, AccountKind::ClientApp).listed())
        .collect();
    let l = list(&key, many, (1, 1));
    assert_eq!(
        check(&l.sign(&key), &pin, &c.me(), None),
        Err(ListError::TooMany)
    );
}

#[test]
fn a_list_signed_by_the_previous_key_counts_until_its_time() {
    let (k1, k2, c) = (soft(0x31), soft(0x32), computer());
    let pin = KeyPin::first_use(&[genesis(&k1), rotate(&k1, &k2, 2, T + 3600)]).unwrap();
    let bytes = list(&k1, vec![c.listed()], (1, 1)).sign(&k1);
    assert!(verify_list(&bytes, &pin, &c.me(), None, UnixTime(T + 60), SKEW).is_ok());
    assert_eq!(
        verify_list(&bytes, &pin, &c.me(), None, UnixTime(T + 3600), SKEW),
        Err(ListError::UnknownKey)
    );
}

// --- Pair material -----------------------------------------------------------

#[test]
fn both_sides_derive_the_same_pair_secret_and_caller_key() {
    let (c, p) = (computer(), phone());
    let (cs, ps) = (c.signed.statement(), p.signed.statement());
    let on_computer = pair_secret(&c.agreement, ps, cs).unwrap();
    let on_phone = pair_secret(&p.agreement, ps, cs).unwrap();
    assert_eq!(on_computer.slot_id(), on_phone.slot_id());
    assert_eq!(
        caller_key(&on_computer).public_key(),
        caller_key(&on_phone).public_key()
    );
}

#[test]
fn each_computer_gets_its_own_caller_key() {
    // Control `account-shared-caller-key` gives one key for every pair.
    let (c, p) = (computer(), phone());
    let c2 = Device::new(0x50, ACCOUNT, 0x05, AccountKind::Computer);
    let a =
        caller_key(&pair_secret(&p.agreement, p.signed.statement(), c.signed.statement()).unwrap());
    let b = caller_key(
        &pair_secret(&p.agreement, p.signed.statement(), c2.signed.statement()).unwrap(),
    );
    assert_ne!(a.public_key(), b.public_key());
}

#[test]
fn pair_material_needs_a_client_and_a_computer_on_one_account_and_our_key() {
    let (c, p) = (computer(), phone());
    let (cs, ps) = (c.signed.statement(), p.signed.statement());
    assert_eq!(
        pair_secret(&c.agreement, cs, ps).unwrap_err(),
        PairError::WrongKinds
    );
    let stranger = Device::new(0x40, OTHER_ACCOUNT, 0x04, AccountKind::ClientApp);
    assert_eq!(
        pair_secret(&c.agreement, stranger.signed.statement(), cs).unwrap_err(),
        PairError::OtherAccount
    );
    assert_eq!(
        pair_secret(&agreement(0x66), ps, cs).unwrap_err(),
        PairError::NotOurs
    );
    // A new link of the phone (a new endpoint id) is a new pair.
    let mut relinked = ps.clone();
    relinked.endpoint = EndpointId([0x09; ID_LEN]);
    assert_ne!(
        pair_secret(&c.agreement, ps, cs).unwrap().slot_id(),
        pair_secret(&c.agreement, &relinked, cs).unwrap().slot_id()
    );
    // The account id salts it: the same keys on another account differ.
    let mut ps2 = ps.clone();
    let mut cs2 = cs.clone();
    ps2.account = OTHER_ACCOUNT;
    cs2.account = OTHER_ACCOUNT;
    assert_ne!(
        pair_secret(&c.agreement, ps, cs).unwrap().slot_id(),
        pair_secret(&c.agreement, &ps2, &cs2).unwrap().slot_id()
    );
}

#[test]
fn a_zero_epoch_or_sequence_is_refused() {
    let (key, c) = (soft(0x31), computer());
    for order in [(0, 1), (1, 0)] {
        let bytes = list(&key, vec![c.listed()], order).sign(&key);
        assert!(
            matches!(
                check(&bytes, &pin_of(&key), &c.me(), None),
                Err(ListError::Format(_))
            ),
            "{order:?}"
        );
    }
}

#[test]
fn a_same_order_list_cannot_move_expiry_backward() {
    let (key, c) = (soft(0x31), computer());
    let pin = pin_of(&key);
    let l = list(&key, vec![c.listed()], (3, 4));
    let v = check(&l.sign(&key), &pin, &c.me(), None).unwrap();
    let mut earlier = l.clone();
    earlier.not_after = UnixTime(T + DAY - 1);
    assert_eq!(
        check(&earlier.sign(&key), &pin, &c.me(), Some(&v.last())),
        Err(ListError::Stale)
    );
    // The same list again is fine.
    assert!(check(&l.sign(&key), &pin, &c.me(), Some(&v.last())).is_ok());
}

#[test]
fn grants_from_the_previous_key_end_at_its_previous_until() {
    let (k1, k2, c) = (soft(0x31), soft(0x32), computer());
    let pin = KeyPin::first_use(&[genesis(&k1), rotate(&k1, &k2, 2, T + 3600)]).unwrap();
    let old = check(
        &list(&k1, vec![c.listed()], (1, 1)).sign(&k1),
        &pin,
        &c.me(),
        None,
    )
    .unwrap();
    assert_eq!(old.not_after, UnixTime(T + 3600));
    assert_eq!(old.last().not_after, UnixTime(T + DAY));
    let new = check(
        &list(&k2, vec![c.listed()], (1, 2)).sign(&k2),
        &pin,
        &c.me(),
        None,
    )
    .unwrap();
    assert_eq!(new.not_after, UnixTime(T + DAY));
}

#[test]
fn a_list_without_this_device_still_moves_the_checkpoint() {
    // After order 8 leaves this computer out, order 7 must not count again.
    let (key, c, p) = (soft(0x31), computer(), phone());
    let pin = pin_of(&key);
    let v7 = check(
        &list(&key, vec![p.listed(), c.listed()], (1, 7)).sign(&key),
        &pin,
        &c.me(),
        None,
    )
    .unwrap();
    let err = check(
        &list(&key, vec![p.listed()], (1, 8)).sign(&key),
        &pin,
        &c.me(),
        Some(&v7.last()),
    )
    .unwrap_err();
    let ListError::NotMember(checkpoint) = err else {
        panic!("{err:?}");
    };
    assert_eq!(
        checkpoint.order,
        Order {
            epoch: 1,
            sequence: 8
        }
    );
    let replay = list(&key, vec![p.listed(), c.listed()], (1, 7)).sign(&key);
    assert_eq!(
        check(&replay, &pin, &c.me(), Some(&checkpoint)),
        Err(ListError::Stale)
    );
}

#[test]
fn lists_live_at_most_a_day() {
    assert_eq!(ACCOUNT_LIST_MAX_LIFETIME_SECS, 86_400);
}
