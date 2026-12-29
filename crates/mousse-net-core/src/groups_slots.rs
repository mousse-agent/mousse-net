//! Groups slots: the sealed Plus directory slots that carry Groups offers
//! between computers of one account (Spaces `docs/groups-account-devices.md`
//! §6, "The Groups slot contract").
//!
//! Each writer W keeps one **recipient slot** per reader R and one **book**
//! of chunks that all its readers share.
//!
//! | Info | Input | Use |
//! |---|---|---|
//! | `mousse-groups-recipient-v1` | account pair secret, W calling R | recipient slot id (32) |
//! | `mousse-groups-recipient-key-v1` | the same | recipient slot key (32) |
//! | `mousse-groups-book-v1` ‖ g ‖ i | book key | chunk `i` of generation `g`: id (32) |
//! | `mousse-groups-book-key-v1` | book key | chunk key (32) |
//! | `spaces/ticket-id/v1` ‖ group ‖ member | ticket seed | ticket id (first 16 bytes) |
//! | `spaces/ticket/v1` ‖ group ‖ member | ticket seed | ticket secret (32) |
//!
//! All with HKDF-SHA256 and an empty salt, like [`crate::pairmail`]. `g` and
//! `i` are 8-byte big-endian; `group` and `member` are the 16-byte Spaces
//! ids, so their concatenation is unambiguous. Every info differs from the others and from the
//! directory, mail and caller infos, so no slot of one kind opens as
//! another.
//!
//! Sealing has no associated data, so the sealed bytes carry the bindings:
//! a reader refuses a recipient slot that does not name it as reader and
//! the expected writer, one it wrote itself, one with a lower sequence than
//! it has seen, and a chunk whose purpose, writer, generation, index or
//! count differs from the recipient slot that pointed to it.
//!
//! A book is one byte stream, the canonical CBOR array of its entries, cut
//! into fragments that each fill one Plus slot once sealed ([`pack_book`]);
//! a reader joins the fragments of a whole generation before decoding
//! ([`read_book`]). Nothing caps how many entries a book holds or how large
//! one entry is. The descriptor and tag key of an entry are opaque here:
//! their meaning belongs to the Groups client.

use std::fmt;

use hkdf::Hkdf;
use rand_core::CryptoRng;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::account::{AccountId, EndpointId, ID_LEN};
use crate::cbor::{self, CborError, FieldError, Value};
use crate::identity::{IdentityPublicKey, PUBLIC_KEY_LEN};
use crate::pairmail::{self, PairSecret, SealError, NONCE_LEN};

/// Purpose of a recipient slot (key 1).
pub const RECIPIENT_PURPOSE: &str = "groups-recipient";
/// Purpose of a book chunk (key 1).
pub const BOOK_PURPOSE: &str = "groups-book";
/// The record version both kinds carry (key 2).
pub const VERSION: u64 = 1;
/// The largest sealed value one Plus directory slot holds.
pub const SLOT_VALUE_MAX: usize = 4096;
/// What [`pairmail::seal`] adds to a plaintext of up to [`SLOT_VALUE_MAX`]
/// bytes: the map and key heads, the nonce with its head, the ciphertext
/// head and the Poly1305 tag.
pub const SEAL_OVERHEAD: usize = 1 + 1 + 2 + NONCE_LEN + 1 + 3 + 16;
/// The largest chunk plaintext that still fits one slot once sealed.
pub const CHUNK_PLAINTEXT_MAX: usize = SLOT_VALUE_MAX - SEAL_OVERHEAD;

const RECIPIENT_ID_INFO: &[u8] = b"mousse-groups-recipient-v1";
const RECIPIENT_KEY_INFO: &[u8] = b"mousse-groups-recipient-key-v1";
const BOOK_ID_INFO: &[u8] = b"mousse-groups-book-v1";
const BOOK_KEY_INFO: &[u8] = b"mousse-groups-book-key-v1";
const TICKET_ID_INFO: &[u8] = b"spaces/ticket-id/v1";
const TICKET_INFO: &[u8] = b"spaces/ticket/v1";

/// Length of a ticket id.
pub const TICKET_ID_LEN: usize = 16;

fn expand(secret: &[u8; 32], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(None, secret);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(info, out.as_mut_slice())
        .expect("32 bytes is a valid HKDF output length");
    out
}

/// The id of W's recipient slot for R. `pair` is the account pair secret of
/// the direction in which W is the calling computer
/// ([`crate::account::pair_secret`] with W as `client`).
pub fn recipient_slot_id(pair: &PairSecret) -> [u8; 32] {
    *pair.expand(RECIPIENT_ID_INFO)
}

/// The key that seals W's recipient slot for R.
pub fn recipient_slot_key(pair: &PairSecret) -> Zeroizing<[u8; 32]> {
    pair.expand(RECIPIENT_KEY_INFO)
}

macro_rules! secret32 {
    ($name:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, PartialEq, Eq)]
        pub struct $name(Zeroizing<[u8; 32]>);

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "(…)"))
            }
        }

        impl $name {
            /// Wrap 32 secret bytes.
            pub fn from_bytes(bytes: [u8; 32]) -> Self {
                Self(Zeroizing::new(bytes))
            }

            /// 32 fresh random bytes.
            pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> Self {
                let mut out = Zeroizing::new([0u8; 32]);
                rng.fill_bytes(out.as_mut_slice());
                Self(out)
            }

            /// The raw secret, for storing.
            pub fn as_bytes(&self) -> &[u8; 32] {
                &self.0
            }
        }
    };
}

secret32!(
    BookKey,
    "The key of one generation of a writer's book. Zeroized on drop."
);
secret32!(
    TicketSeed,
    "A writer's ticket seed for one reader alone. Zeroized on drop."
);

impl BookKey {
    /// The id of chunk `index` of `generation`.
    pub fn chunk_id(&self, generation: u64, index: u64) -> [u8; 32] {
        let mut info = Vec::with_capacity(BOOK_ID_INFO.len() + 16);
        info.extend_from_slice(BOOK_ID_INFO);
        info.extend_from_slice(&generation.to_be_bytes());
        info.extend_from_slice(&index.to_be_bytes());
        *expand(&self.0, &info)
    }

    /// The key that seals every chunk of this book.
    pub fn chunk_key(&self) -> Zeroizing<[u8; 32]> {
        expand(&self.0, BOOK_KEY_INFO)
    }
}

fn ticket_info(prefix: &[u8], group: &[u8; ID_LEN], member: &[u8; ID_LEN]) -> Vec<u8> {
    let mut info = Vec::with_capacity(prefix.len() + 2 * ID_LEN);
    info.extend_from_slice(prefix);
    info.extend_from_slice(group);
    info.extend_from_slice(member);
    info
}

impl TicketSeed {
    /// The id of the writer's ticket for this reader in `(group, member)`.
    pub fn ticket_id(&self, group: &[u8; ID_LEN], member: &[u8; ID_LEN]) -> [u8; TICKET_ID_LEN] {
        let full = expand(&self.0, &ticket_info(TICKET_ID_INFO, group, member));
        let mut id = [0u8; TICKET_ID_LEN];
        id.copy_from_slice(&full[..TICKET_ID_LEN]);
        id
    }

    /// The secret of that ticket.
    pub fn ticket_secret(
        &self,
        group: &[u8; ID_LEN],
        member: &[u8; ID_LEN],
    ) -> Zeroizing<[u8; 32]> {
        expand(&self.0, &ticket_info(TICKET_INFO, group, member))
    }
}

/// One computer of the account, as a Groups slot names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Party {
    /// Its Plus endpoint.
    pub endpoint: EndpointId,
    /// Its identity key.
    pub identity: IdentityPublicKey,
}

/// The contents of W's recipient slot for R.
///
/// CBOR keys: 1 purpose, 2 version, 3 account, 4 writer endpoint, 5 writer
/// identity, 6 reader endpoint, 7 reader identity, 8 sequence, 9 book key,
/// 10 book generation, 11 chunk count, 12 ticket seed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recipient {
    /// The account both computers are on.
    pub account: AccountId,
    /// W.
    pub writer: Party,
    /// R.
    pub reader: Party,
    /// Raised by W on every rewrite of this slot.
    pub sequence: u64,
    /// The key of the book's current generation.
    pub book_key: BookKey,
    /// The book's current generation.
    pub generation: u64,
    /// How many chunks that generation has.
    pub chunk_count: u64,
    /// The seed of W's tickets for R.
    pub ticket_seed: TicketSeed,
}

/// What a reader expects of a recipient slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecipientCheck {
    /// The reader's account.
    pub account: AccountId,
    /// The writer whose slot this is, from the reader's verified list.
    pub writer: Party,
    /// The reader itself.
    pub reader: Party,
    /// The highest sequence already accepted from this writer, if any.
    pub seen: Option<u64>,
}

/// The contents of one chunk of a book.
///
/// CBOR keys: 1 purpose, 2 version, 3 writer endpoint, 4 writer identity,
/// 5 generation, 6 index, 7 count, 8 fragment of the book stream. The
/// stream is the array of entries, each `{1: group, 2: member, 3:
/// descriptor, 4: tag key}`.
#[derive(Clone, PartialEq, Eq)]
pub struct Chunk {
    /// W.
    pub writer: Party,
    /// The book generation.
    pub generation: u64,
    /// This chunk's index, below `count`.
    pub index: u64,
    /// How many chunks the generation has.
    pub count: u64,
    /// Its part of the book stream (holds tag keys: secret).
    pub fragment: Zeroizing<Vec<u8>>,
}

/// One membership a writer offers its readers.
#[derive(Clone, PartialEq, Eq)]
pub struct Entry {
    /// The Group's 16-byte id.
    pub group: [u8; ID_LEN],
    /// The member's 16-byte id.
    pub member: [u8; ID_LEN],
    /// How to reach the Group, opaque here.
    pub descriptor: Vec<u8>,
    /// The member's tag key, opaque and secret.
    pub tag_key: Zeroizing<Vec<u8>>,
}

// Chunks and entries hold tag keys: their Debug output never shows them.
impl fmt::Debug for Chunk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Chunk")
            .field("writer", &self.writer)
            .field("generation", &self.generation)
            .field("index", &self.index)
            .field("count", &self.count)
            .field("fragment", &format_args!("({} bytes)", self.fragment.len()))
            .finish()
    }
}

impl fmt::Debug for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Entry")
            .field("group", &self.group)
            .field("member", &self.member)
            .field(
                "descriptor",
                &format_args!("({} bytes)", self.descriptor.len()),
            )
            .field("tag_key", &format_args!("…"))
            .finish()
    }
}

/// Why a Groups slot was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotError {
    /// Not a sealed value, or it does not open under this key.
    Seal(SealError),
    /// Opened, but not a record of this kind.
    Format(FieldError),
    /// Another purpose: a slot of another kind.
    Purpose,
    /// A version this build does not read.
    Version,
    /// Another account.
    Account,
    /// Not the expected writer.
    Writer,
    /// Not addressed to this reader.
    Reader,
    /// Written by the reader itself.
    OwnSlot,
    /// A lower sequence than this reader has seen from the writer.
    Stale,
    /// A chunk of another generation.
    Generation,
    /// A chunk at another index, or an index not below the count.
    Index,
    /// A chunk count that differs from the recipient slot's.
    Count,
}

impl fmt::Display for SlotError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SlotError::Seal(e) => write!(f, "groups slot: {e}"),
            SlotError::Format(e) => write!(f, "groups slot is malformed: {e:?}"),
            SlotError::Purpose => f.write_str("groups slot has another purpose"),
            SlotError::Version => f.write_str("groups slot has an unknown version"),
            SlotError::Account => f.write_str("groups slot is for another account"),
            SlotError::Writer => f.write_str("groups slot is from an unexpected writer"),
            SlotError::Reader => f.write_str("groups slot is for another reader"),
            SlotError::OwnSlot => f.write_str("groups slot was written by this computer"),
            SlotError::Stale => f.write_str("groups slot is older than one already read"),
            SlotError::Generation => f.write_str("groups chunk is of another generation"),
            SlotError::Index => f.write_str("groups chunk is at another index"),
            SlotError::Count => f.write_str("groups chunk count differs"),
        }
    }
}

impl std::error::Error for SlotError {}

impl From<FieldError> for SlotError {
    fn from(e: FieldError) -> Self {
        SlotError::Format(e)
    }
}

/// Owns a decoded tree that may hold secrets and wipes it on drop, on
/// success and on every error.
struct Scrubbed(Value);

impl Drop for Scrubbed {
    fn drop(&mut self) {
        cbor::scrub(&mut self.0);
    }
}

/// Borrowing field access over a map with exactly the keys `1..=last`.
struct Rec<'a>(&'a [(u64, Value)]);

impl<'a> Rec<'a> {
    fn new(value: &'a Value, last: u64) -> Result<Self, FieldError> {
        let Value::Map(entries) = value else {
            return Err(FieldError::NotAMap);
        };
        // Keys ascend (the decoder checks), so `1..=last` is exact when each
        // entry's key is its position.
        for (i, (k, _)) in entries.iter().enumerate() {
            let want = i as u64 + 1;
            if *k != want {
                return Err(if *k > last {
                    FieldError::Unknown(*k)
                } else {
                    FieldError::Missing(want)
                });
            }
        }
        if (entries.len() as u64) < last {
            return Err(FieldError::Missing(entries.len() as u64 + 1));
        }
        if (entries.len() as u64) > last {
            return Err(FieldError::Unknown(last + 1));
        }
        Ok(Self(entries))
    }

    fn get(&self, key: u64) -> &'a Value {
        &self.0[key as usize - 1].1
    }

    fn uint(&self, key: u64) -> Result<u64, FieldError> {
        match self.get(key) {
            Value::Uint(n) => Ok(*n),
            _ => Err(FieldError::WrongType(key)),
        }
    }

    fn bytes(&self, key: u64) -> Result<&'a [u8], FieldError> {
        match self.get(key) {
            Value::Bytes(b) => Ok(b),
            _ => Err(FieldError::WrongType(key)),
        }
    }

    fn fixed<const N: usize>(&self, key: u64) -> Result<[u8; N], FieldError> {
        self.bytes(key)?
            .try_into()
            .map_err(|_| FieldError::Invalid(key))
    }

    fn text(&self, key: u64) -> Result<&'a str, FieldError> {
        match self.get(key) {
            Value::Text(t) => Ok(t),
            _ => Err(FieldError::WrongType(key)),
        }
    }

    fn identity(&self, key: u64) -> Result<IdentityPublicKey, FieldError> {
        let raw = self.fixed::<PUBLIC_KEY_LEN>(key)?;
        IdentityPublicKey::from_sec1(&raw).map_err(|_| FieldError::Invalid(key))
    }

    fn party(&self, endpoint: u64, identity: u64) -> Result<Party, FieldError> {
        Ok(Party {
            endpoint: EndpointId(self.fixed::<ID_LEN>(endpoint)?),
            identity: self.identity(identity)?,
        })
    }
}

fn open_tree(key: &[u8; 32], sealed: &[u8]) -> Result<Scrubbed, SlotError> {
    let plain = pairmail::open(key, sealed).map_err(SlotError::Seal)?;
    cbor::decode_secret(&plain)
        .map(Scrubbed)
        .map_err(|e: CborError| SlotError::Format(FieldError::Cbor(e)))
}

fn check_head(rec: &Rec<'_>, purpose: &str) -> Result<(), SlotError> {
    if rec.text(1)? != purpose {
        return Err(SlotError::Purpose);
    }
    if rec.uint(2)? != VERSION {
        return Err(SlotError::Version);
    }
    Ok(())
}

fn seal_secret(key: &[u8; 32], nonce: [u8; NONCE_LEN], value: &Value) -> Vec<u8> {
    let plain = Zeroizing::new(cbor::encode_secret(value));
    pairmail::seal(key, nonce, &plain)
}

impl Recipient {
    fn to_value(&self) -> Value {
        Value::Map(vec![
            (1, Value::Text(RECIPIENT_PURPOSE.to_owned())),
            (2, Value::Uint(VERSION)),
            (3, Value::Bytes(self.account.0.to_vec())),
            (4, Value::Bytes(self.writer.endpoint.0.to_vec())),
            (5, Value::Bytes(self.writer.identity.as_bytes().to_vec())),
            (6, Value::Bytes(self.reader.endpoint.0.to_vec())),
            (7, Value::Bytes(self.reader.identity.as_bytes().to_vec())),
            (8, Value::Uint(self.sequence)),
            (9, Value::Bytes(self.book_key.as_bytes().to_vec())),
            (10, Value::Uint(self.generation)),
            (11, Value::Uint(self.chunk_count)),
            (12, Value::Bytes(self.ticket_seed.as_bytes().to_vec())),
        ])
    }

    /// Seal for the slot under `key` ([`recipient_slot_key`]) with `nonce`
    /// (24 fresh random bytes).
    pub fn seal(&self, key: &[u8; 32], nonce: [u8; NONCE_LEN]) -> Vec<u8> {
        let value = Scrubbed(self.to_value());
        seal_secret(key, nonce, &value.0)
    }

    /// Open a recipient slot and check it against what the reader expects.
    pub fn open(key: &[u8; 32], sealed: &[u8], check: &RecipientCheck) -> Result<Self, SlotError> {
        let tree = open_tree(key, sealed)?;
        let rec = Rec::new(&tree.0, 12)?;
        check_head(&rec, RECIPIENT_PURPOSE)?;
        let account = AccountId(rec.fixed::<ID_LEN>(3)?);
        let writer = rec.party(4, 5)?;
        let reader = rec.party(6, 7)?;
        let sequence = rec.uint(8)?;
        let book_key = BookKey::from_bytes(rec.fixed::<32>(9)?);
        let generation = rec.uint(10)?;
        let chunk_count = rec.uint(11)?;
        let ticket_seed = TicketSeed::from_bytes(rec.fixed::<32>(12)?);
        if cfg!(mousse_control = "groups-slot-unbound") {
            // Must-fail control (tests only): skip the sender and recipient
            // bindings.
        } else {
            if account != check.account {
                return Err(SlotError::Account);
            }
            if writer.identity == check.reader.identity || writer.endpoint == check.reader.endpoint
            {
                return Err(SlotError::OwnSlot);
            }
            if writer != check.writer {
                return Err(SlotError::Writer);
            }
            if reader != check.reader {
                return Err(SlotError::Reader);
            }
        }
        if check.seen.is_some_and(|seen| sequence < seen) {
            return Err(SlotError::Stale);
        }
        Ok(Self {
            account,
            writer,
            reader,
            sequence,
            book_key,
            generation,
            chunk_count,
            ticket_seed,
        })
    }
}

fn entry_value(e: &Entry) -> Value {
    Value::Map(vec![
        (1, Value::Bytes(e.group.to_vec())),
        (2, Value::Bytes(e.member.to_vec())),
        (3, Value::Bytes(e.descriptor.clone())),
        (4, Value::Bytes(e.tag_key.to_vec())),
    ])
}

fn chunk_value(writer: &Party, generation: u64, index: u64, count: u64, fragment: &[u8]) -> Value {
    Value::Map(vec![
        (1, Value::Text(BOOK_PURPOSE.to_owned())),
        (2, Value::Uint(VERSION)),
        (3, Value::Bytes(writer.endpoint.0.to_vec())),
        (4, Value::Bytes(writer.identity.as_bytes().to_vec())),
        (5, Value::Uint(generation)),
        (6, Value::Uint(index)),
        (7, Value::Uint(count)),
        (8, Value::Bytes(fragment.to_vec())),
    ])
}

impl Chunk {
    /// Seal under the book's `key` ([`BookKey::chunk_key`]) with `nonce`.
    pub fn seal(&self, key: &[u8; 32], nonce: [u8; NONCE_LEN]) -> Vec<u8> {
        let value = Scrubbed(chunk_value(
            &self.writer,
            self.generation,
            self.index,
            self.count,
            &self.fragment,
        ));
        seal_secret(key, nonce, &value.0)
    }

    /// Open chunk `index` of the book `recipient` points to.
    pub fn open(recipient: &Recipient, index: u64, sealed: &[u8]) -> Result<Self, SlotError> {
        let tree = open_tree(&recipient.book_key.chunk_key(), sealed)?;
        let rec = Rec::new(&tree.0, 8)?;
        check_head(&rec, BOOK_PURPOSE)?;
        let writer = rec.party(3, 4)?;
        let generation = rec.uint(5)?;
        let at = rec.uint(6)?;
        let count = rec.uint(7)?;
        if writer != recipient.writer {
            return Err(SlotError::Writer);
        }
        if generation != recipient.generation {
            return Err(SlotError::Generation);
        }
        if count != recipient.chunk_count {
            return Err(SlotError::Count);
        }
        if at != index || at >= count {
            return Err(SlotError::Index);
        }
        let fragment = Zeroizing::new(rec.bytes(8)?.to_vec());
        Ok(Self {
            writer,
            generation,
            index: at,
            count,
            fragment,
        })
    }
}

/// Cut `entries` into the chunks of one generation, each filling one slot
/// once sealed. There is no cap on how many entries a book has or how large
/// one is: an entry larger than a slot spans chunks. An empty book has no
/// chunks.
pub fn pack_book(writer: &Party, generation: u64, entries: &[Entry]) -> Vec<Chunk> {
    if entries.is_empty() {
        return Vec::new();
    }
    let stream = Scrubbed(Value::Array(entries.iter().map(entry_value).collect()));
    let bytes = Zeroizing::new(cbor::encode_secret(&stream.0));
    // Size the header with index and count at their widest encoding, and the
    // fragment's byte-string head at its widest for a slot (3 bytes), so the
    // final values never make a chunk larger.
    let header = cbor::encode(&chunk_value(writer, generation, u64::MAX, u64::MAX, &[])).len();
    let fragment_max = CHUNK_PLAINTEXT_MAX - (header - 1) - 3;
    let pieces: Vec<&[u8]> = bytes.chunks(fragment_max).collect();
    let count = pieces.len() as u64;
    pieces
        .into_iter()
        .enumerate()
        .map(|(i, piece)| Chunk {
            writer: *writer,
            generation,
            index: i as u64,
            count,
            fragment: Zeroizing::new(piece.to_vec()),
        })
        .collect()
}

/// Open every chunk of the generation `recipient` points to, given in index
/// order, and decode the book. The caller passes all `chunk_count` chunks;
/// a missing one is a book still being written, read again later.
pub fn read_book(recipient: &Recipient, sealed: &[Vec<u8>]) -> Result<Vec<Entry>, SlotError> {
    if sealed.len() as u64 != recipient.chunk_count {
        return Err(SlotError::Count);
    }
    if sealed.is_empty() {
        return Ok(Vec::new());
    }
    let mut stream = Zeroizing::new(Vec::new());
    for (i, s) in sealed.iter().enumerate() {
        let chunk = Chunk::open(recipient, i as u64, s)?;
        stream.extend_from_slice(&chunk.fragment);
    }
    let tree = cbor::decode_secret(&stream)
        .map(Scrubbed)
        .map_err(|e| SlotError::Format(FieldError::Cbor(e)))?;
    let Value::Array(items) = &tree.0 else {
        return Err(SlotError::Format(FieldError::WrongType(8)));
    };
    let mut entries = Vec::with_capacity(items.len());
    for item in items {
        let e = Rec::new(item, 4).map_err(|_| FieldError::Invalid(8))?;
        let id = |k| e.fixed::<ID_LEN>(k).map_err(|_| FieldError::Invalid(8));
        let bytes = |k| {
            e.bytes(k)
                .map(<[u8]>::to_vec)
                .map_err(|_| FieldError::Invalid(8))
        };
        entries.push(Entry {
            group: id(1)?,
            member: id(2)?,
            descriptor: bytes(3)?,
            tag_key: Zeroizing::new(bytes(4)?),
        });
    }
    Ok(entries)
}

#[cfg(test)]
mod tests;
