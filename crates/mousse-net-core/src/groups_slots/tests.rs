#[cfg(target_arch = "wasm32")]
use wasm_bindgen_test::wasm_bindgen_test as test;

use super::*;
use crate::account::{pair_secret, AccountKind, AgreementKey, MemberStatement};
use crate::identity::SoftwareKey;
use crate::time::UnixTime;

const ACCOUNT: AccountId = AccountId([0xa1; ID_LEN]);

struct Computer {
    agreement: AgreementKey,
    statement: MemberStatement,
}

impl Computer {
    fn new(seed: u8) -> Self {
        let identity = SoftwareKey::from_secret_bytes(&[seed; 32]).unwrap();
        let agreement = AgreementKey::from_secret_bytes(&[seed.wrapping_add(1); 32]).unwrap();
        let statement = MemberStatement {
            account: ACCOUNT,
            endpoint: EndpointId([seed; ID_LEN]),
            plus_key: SoftwareKey::from_secret_bytes(&[seed.wrapping_add(2); 32])
                .unwrap()
                .public_key(),
            identity: identity.public_key(),
            agreement: agreement.public_key(),
            kind: AccountKind::Computer,
            issued_at: UnixTime(1_790_000_000),
        };
        Self {
            agreement,
            statement,
        }
    }

    fn party(&self) -> Party {
        Party {
            endpoint: self.statement.endpoint,
            identity: self.statement.identity,
        }
    }
}

/// The pair secret of the direction in which `writer` calls `reader`, as
/// each side derives it.
fn pair(writer: &Computer, reader: &Computer, as_reader: bool) -> PairSecret {
    let own = if as_reader {
        &reader.agreement
    } else {
        &writer.agreement
    };
    pair_secret(own, &writer.statement, &reader.statement).unwrap()
}

fn entry(n: u32) -> Entry {
    Entry {
        group: format!("group-{n}").into_bytes(),
        member: format!("member-{n}").into_bytes(),
        descriptor: vec![0xd0; 190], // about 250 bytes per entry, as §6 sizes it
        tag_key: Zeroizing::new(vec![n as u8; 32]),
    }
}

fn recipient(w: &Computer, r: &Computer, sequence: u64) -> Recipient {
    Recipient {
        account: ACCOUNT,
        writer: w.party(),
        reader: r.party(),
        sequence,
        book_key: BookKey::from_bytes([7; 32]),
        generation: 3,
        chunk_count: 2,
        ticket_seed: TicketSeed::from_bytes([9; 32]),
    }
}

fn check(w: &Computer, r: &Computer, seen: Option<u64>) -> RecipientCheck {
    RecipientCheck {
        account: ACCOUNT,
        writer: w.party(),
        reader: r.party(),
        seen,
    }
}

#[test]
fn both_sides_derive_the_same_slot_and_directions_differ() {
    let (w, r) = (Computer::new(0x10), Computer::new(0x20));
    let at_writer = pair(&w, &r, false);
    let at_reader = pair(&w, &r, true);
    assert_eq!(recipient_slot_id(&at_writer), recipient_slot_id(&at_reader));
    assert_eq!(
        *recipient_slot_key(&at_writer),
        *recipient_slot_key(&at_reader)
    );
    // The reverse direction (R calling W) is another pair: another slot.
    let reverse = pair(&r, &w, false);
    assert_ne!(recipient_slot_id(&at_writer), recipient_slot_id(&reverse));
    assert_ne!(
        *recipient_slot_key(&at_writer),
        *recipient_slot_key(&reverse)
    );
}

#[test]
fn every_info_gives_its_own_value() {
    let p = pair(&Computer::new(0x10), &Computer::new(0x20), false);
    let book = BookKey::from_bytes(*p.expand(b"any"));
    let seed = TicketSeed::from_bytes(*book.as_bytes());
    let mut values = vec![
        recipient_slot_id(&p),
        *recipient_slot_key(&p),
        p.slot_id(),
        *p.slot_key(),
        *p.mail_key(),
        *p.deposit_token(),
        book.chunk_id(0, 0),
        book.chunk_id(0, 1),
        book.chunk_id(1, 0),
        *book.chunk_key(),
        *seed.ticket_secret(b"g", b"m").unwrap(),
        *seed.ticket_secret(b"g", b"m2").unwrap(),
    ];
    let mut id = [0u8; 32];
    id[..16].copy_from_slice(&seed.ticket_id(b"g", b"m").unwrap());
    values.push(id);
    for (i, a) in values.iter().enumerate() {
        for b in &values[i + 1..] {
            assert_ne!(a, b);
        }
    }
}

#[test]
fn ticket_inputs_are_length_prefixed() {
    let seed = TicketSeed::from_bytes([3; 32]);
    // "ab" ‖ "c" and "a" ‖ "bc" concatenate alike; the ids must not.
    assert_ne!(
        seed.ticket_id(b"ab", b"c").unwrap(),
        seed.ticket_id(b"a", b"bc").unwrap()
    );
    assert_eq!(
        seed.ticket_id(b"g", b"m").unwrap(),
        seed.ticket_id(b"g", b"m").unwrap()
    );
    assert_ne!(
        seed.ticket_id(b"g", b"m").unwrap(),
        TicketSeed::from_bytes([4; 32])
            .ticket_id(b"g", b"m")
            .unwrap()
    );
    assert_eq!(
        seed.ticket_id(&vec![0; 65_536], b"m"),
        Err(TicketError::TooLong)
    );
}

#[test]
fn derivations_follow_hkdf_sha256_with_an_empty_salt() {
    let book = BookKey::from_bytes([5; 32]);
    let hk = Hkdf::<Sha256>::new(Some(&[0u8; 32]), &[5u8; 32]);
    let mut info = BOOK_ID_INFO.to_vec();
    info.extend_from_slice(&2u64.to_be_bytes());
    info.extend_from_slice(&1u64.to_be_bytes());
    let mut expected = [0u8; 32];
    hk.expand(&info, &mut expected).unwrap();
    assert_eq!(book.chunk_id(2, 1), expected);
}

#[test]
fn a_recipient_slot_opens_for_its_reader_from_its_writer() {
    let (w, r) = (Computer::new(0x10), Computer::new(0x20));
    let key = recipient_slot_key(&pair(&w, &r, false));
    let sealed = recipient(&w, &r, 5).seal(&key, [1; 24]);
    assert!(sealed.len() <= SLOT_VALUE_MAX);
    let read_key = recipient_slot_key(&pair(&w, &r, true));
    let got = Recipient::open(&read_key, &sealed, &check(&w, &r, None)).unwrap();
    assert_eq!(got, recipient(&w, &r, 5));
    // The same sequence again is the same state, not a replay.
    assert!(Recipient::open(&read_key, &sealed, &check(&w, &r, Some(5))).is_ok());
}

#[test]
fn a_recipient_slot_with_wrong_bindings_is_refused() {
    let (w, r, x) = (
        Computer::new(0x10),
        Computer::new(0x20),
        Computer::new(0x30),
    );
    let key = *recipient_slot_key(&pair(&w, &r, false));
    let open =
        |rec: &Recipient, c: &RecipientCheck| Recipient::open(&key, &rec.seal(&key, [1; 24]), c);

    // Sealed for another reader.
    assert_eq!(
        open(&recipient(&w, &x, 1), &check(&w, &r, None)),
        Err(SlotError::Reader)
    );
    // From an unexpected writer.
    assert_eq!(
        open(&recipient(&x, &r, 1), &check(&w, &r, None)),
        Err(SlotError::Writer)
    );
    // Written by the reader itself.
    assert_eq!(
        open(&recipient(&r, &w, 1), &check(&w, &r, None)),
        Err(SlotError::OwnSlot)
    );
    // A lower sequence than already seen.
    assert_eq!(
        open(&recipient(&w, &r, 4), &check(&w, &r, Some(5))),
        Err(SlotError::Stale)
    );
    // Another account.
    let mut other = recipient(&w, &r, 1);
    other.account = AccountId([0xa2; ID_LEN]);
    assert_eq!(open(&other, &check(&w, &r, None)), Err(SlotError::Account));
    // Another key: the reverse direction, or nothing in common.
    let reverse = *recipient_slot_key(&pair(&r, &w, false));
    let sealed = recipient(&w, &r, 1).seal(&reverse, [1; 24]);
    assert_eq!(
        Recipient::open(&key, &sealed, &check(&w, &r, None)),
        Err(SlotError::Seal(SealError::Open))
    );
}

#[test]
fn slots_of_other_kinds_do_not_parse_as_each_other() {
    let (w, r) = (Computer::new(0x10), Computer::new(0x20));
    let p = pair(&w, &r, false);
    // A directory (manifest) slot of the same pair does not open under the
    // Groups key, and a Groups slot does not open under the directory key.
    let manifest = pairmail::seal(
        &p.slot_key(),
        [2; 24],
        &pairmail::slot_plaintext(b"m", &[0; 32]),
    );
    assert_eq!(
        Recipient::open(&recipient_slot_key(&p), &manifest, &check(&w, &r, None)),
        Err(SlotError::Seal(SealError::Open))
    );
    let groups = recipient(&w, &r, 1).seal(&recipient_slot_key(&p), [2; 24]);
    assert_eq!(pairmail::open(&p.slot_key(), &groups), Err(SealError::Open));

    // Even under one key, a chunk is not a recipient slot and the reverse.
    let key = [8u8; 32];
    let chunk = pack_book(&w.party(), 3, vec![entry(1)]).unwrap().remove(0);
    let as_recipient = Recipient::open(&key, &chunk.seal(&key, [3; 24]), &check(&w, &r, None));
    assert!(matches!(
        as_recipient,
        Err(SlotError::Format(_) | SlotError::Purpose)
    ));
    let mut rec = recipient(&w, &r, 1);
    rec.book_key = BookKey::from_bytes([0; 32]);
    let as_chunk = Chunk::open(
        &rec,
        0,
        &recipient(&w, &r, 1).seal(&rec.book_key.chunk_key(), [3; 24]),
    );
    assert!(matches!(
        as_chunk,
        Err(SlotError::Format(_) | SlotError::Purpose)
    ));
}

#[test]
fn a_record_with_another_purpose_or_version_is_refused() {
    let (w, r) = (Computer::new(0x10), Computer::new(0x20));
    let key = [8u8; 32];
    let mut value = recipient(&w, &r, 1).to_value();
    let Value::Map(fields) = &mut value else {
        unreachable!()
    };
    fields[0].1 = Value::Text(BOOK_PURPOSE.into());
    let sealed = pairmail::seal(&key, [4; 24], &cbor::encode(&value));
    assert_eq!(
        Recipient::open(&key, &sealed, &check(&w, &r, None)),
        Err(SlotError::Purpose)
    );

    let mut value = recipient(&w, &r, 1).to_value();
    let Value::Map(fields) = &mut value else {
        unreachable!()
    };
    fields[1].1 = Value::Uint(2);
    let sealed = pairmail::seal(&key, [4; 24], &cbor::encode(&value));
    assert_eq!(
        Recipient::open(&key, &sealed, &check(&w, &r, None)),
        Err(SlotError::Version)
    );

    let mut value = recipient(&w, &r, 1).to_value();
    let Value::Map(fields) = &mut value else {
        unreachable!()
    };
    fields.push((13, Value::Uint(0)));
    let sealed = pairmail::seal(&key, [4; 24], &cbor::encode(&value));
    assert_eq!(
        Recipient::open(&key, &sealed, &check(&w, &r, None)),
        Err(SlotError::Format(FieldError::Unknown(13)))
    );
    let mut value = recipient(&w, &r, 1).to_value();
    let Value::Map(fields) = &mut value else {
        unreachable!()
    };
    fields.truncate(11);
    let sealed = pairmail::seal(&key, [4; 24], &cbor::encode(&value));
    assert_eq!(
        Recipient::open(&key, &sealed, &check(&w, &r, None)),
        Err(SlotError::Format(FieldError::Missing(12)))
    );
}

#[test]
fn a_chunk_must_match_the_recipient_slot_that_points_to_it() {
    let (w, r, x) = (
        Computer::new(0x10),
        Computer::new(0x20),
        Computer::new(0x30),
    );
    let rec = recipient(&w, &r, 1);
    let key = rec.book_key.chunk_key();
    let good = Chunk {
        writer: w.party(),
        generation: 3,
        index: 1,
        count: 2,
        entries: vec![entry(1)],
    };
    assert_eq!(
        Chunk::open(&rec, 1, &good.seal(&key, [5; 24])).unwrap(),
        good
    );
    let bad = |f: &dyn Fn(&mut Chunk), index| {
        let mut c = good.clone();
        f(&mut c);
        Chunk::open(&rec, index, &c.seal(&key, [5; 24]))
    };
    assert_eq!(bad(&|c| c.writer = x.party(), 1), Err(SlotError::Writer));
    assert_eq!(bad(&|c| c.generation = 2, 1), Err(SlotError::Generation));
    assert_eq!(bad(&|c| c.count = 3, 1), Err(SlotError::Count));
    assert_eq!(bad(&|_| {}, 0), Err(SlotError::Index));
    assert_eq!(bad(&|c| c.index = 2, 2), Err(SlotError::Index));
    // A chunk of another book (another key) does not open.
    let other = BookKey::from_bytes([6; 32]).chunk_key();
    assert_eq!(
        Chunk::open(&rec, 1, &good.seal(&other, [5; 24])),
        Err(SlotError::Seal(SealError::Open))
    );
}

#[test]
fn a_book_of_any_size_packs_into_full_slots_and_reads_back_whole() {
    let w = Computer::new(0x10);
    for n in [0u32, 1, 16, 3_000] {
        let entries: Vec<Entry> = (0..n).map(entry).collect();
        let chunks = pack_book(&w.party(), 7, entries.clone()).unwrap();
        if n == 0 {
            assert!(chunks.is_empty());
            continue;
        }
        if n >= 16 {
            assert!(chunks.len() > 1, "{n} entries in one chunk");
        }
        let mut rec = recipient(&w, &Computer::new(0x20), 1);
        rec.generation = 7;
        rec.chunk_count = chunks.len() as u64;
        let key = rec.book_key.chunk_key();
        let mut read = Vec::new();
        for (i, c) in chunks.iter().enumerate() {
            let sealed = c.seal(&key, [6; 24]);
            assert!(
                sealed.len() <= SLOT_VALUE_MAX,
                "chunk {i} is {} bytes",
                sealed.len()
            );
            read.extend(Chunk::open(&rec, i as u64, &sealed).unwrap().entries);
        }
        assert_eq!(read, entries);
    }
}

#[test]
fn an_entry_too_large_for_one_slot_is_refused_not_split() {
    let w = Computer::new(0x10);
    let mut big = entry(1);
    big.descriptor = vec![0; SLOT_VALUE_MAX];
    assert_eq!(
        pack_book(&w.party(), 1, vec![entry(0), big]),
        Err(PackError::EntryTooLarge(1))
    );
}

#[test]
fn the_seal_overhead_is_exact_at_the_slot_limit() {
    let sealed = pairmail::seal(&[1; 32], [0; 24], &vec![0; CHUNK_PLAINTEXT_MAX]);
    assert_eq!(sealed.len(), SLOT_VALUE_MAX);
}
