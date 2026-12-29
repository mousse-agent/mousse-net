//! Groups slots on this computer (mousse-spaces
//! `docs/groups-account-devices.md` §6): the writer that offers this
//! computer's Groups memberships to the other computers of its account, and
//! the reader of what they offer it. The records and derivations are
//! `mousse_net_core::groups_slots`; this module decides what to write, in
//! which order, and to whom.
//!
//! - **Eligibility.** Only kind-1 computers on the list this helper
//!   verified online from Plus in this run, not blocked here and other than
//!   this one, are written to or read ([`View::new`]). The caller refuses
//!   the op (`list_expired`) when there is no such list.
//! - **Write order.** Every chunk of a new generation, then the recipient
//!   slots that point to it (sequence + 1), then the old chunks are deleted.
//!   A reader sees either the old book or the new one, whole.
//! - **Idempotent.** The same entries for the same readers write nothing
//!   and answer the same ticket ids and secrets. `issued` raises only the
//!   named readers' sequences (same book, same generation).
//! - **Rotation.** A reader that left the list: a new generation under a
//!   new book key, and its recipient slot is deleted.
//! - **Storage failure.** `quota` while writing chunks deletes what this
//!   attempt wrote and keeps the previous generation whole. Nothing here
//!   retries on a timer: the caller decides (one scheduled retry after
//!   `rate_limited`, never a loop).
//! - **At rest.** The writer's state (ticket seeds, book keys, sequences and
//!   directory versions) and the highest sequence read per writer are kept
//!   in one file sealed under a key the caller derives from the relay seed
//!   and the Plus link, so a new link opens nothing of the old one: new
//!   seeds, new tickets. The book entries a reader read stay in memory only.
//! - **Secrets.** Seeds, book keys, ticket secrets and tag keys never reach
//!   an error, a log line or `Debug` output.
//!
//! Seam for Plus change events: the `dir` change event (one per writer and
//! reader, replayed on subscribe) is not wired yet. When it is, its
//! handler calls [`read`] with that writer alone; nothing else changes.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};

use mousse_net_core::account::{
    pair_secret, AccountId, AccountKind, AgreementKey, EndpointId, MemberStatement, ID_LEN,
};
use mousse_net_core::cbor::{self, Value};
use mousse_net_core::groups_slots::{
    pack_book, read_book, recipient_slot_id, recipient_slot_key, BookKey, Entry, Party, Recipient,
    RecipientCheck, SlotError, TicketSeed, TICKET_ID_LEN,
};
use mousse_net_core::identity::IdentityPublicKey;
use mousse_net_core::pairmail::{self, PairSecret};
use mousse_net_io::rng::{os_rng, random_bytes};
use mousse_net_io::store::write_atomic;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// The sealed state file, in the endpoint's folder.
pub const FILE: &str = "groups-slots.bin";
/// The state file's format.
const FORMAT: u64 = 2;

/// Why a Groups slot op failed. No variant carries a secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GroupsError {
    /// Plus could not store a slot (`409 quota`): a storage failure, not a
    /// limit. The previous generation is kept whole.
    Quota,
    /// Plus asked to wait this many seconds (`429 rate_limited`).
    RateLimited(u64),
    /// No usable answer from Plus.
    Unavailable,
    /// The Plus link moved on: nothing more is sent or saved for it.
    Moved,
    /// The state file could not be written.
    Store,
}

impl GroupsError {
    /// The op's error word.
    pub fn word(&self) -> &'static str {
        match self {
            GroupsError::Quota => "quota",
            GroupsError::RateLimited(_) => "rate_limited",
            GroupsError::Unavailable => "unavailable",
            GroupsError::Moved => "link_moved",
            GroupsError::Store => "store_failed",
        }
    }
}

impl fmt::Display for GroupsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GroupsError::Quota => f.write_str("Plus couldn't store your Groups list"),
            GroupsError::RateLimited(s) => write!(f, "Plus asked to wait {s} s"),
            GroupsError::Unavailable => f.write_str("Plus is not reachable"),
            GroupsError::Moved => f.write_str("the Plus link moved on"),
            GroupsError::Store => f.write_str("the Groups state could not be saved"),
        }
    }
}

/// The answer to one directory write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Put {
    Stored,
    /// The version is not the next one: the slot exists already.
    Conflict,
}

/// Plus's directory, as the writer and reader use it.
pub(crate) trait Dir {
    /// A slot's sealed value; `None` when Plus has no such slot.
    async fn get(&self, slot: &[u8; 32]) -> Result<Option<Vec<u8>>, GroupsError>;
    /// Write a slot this computer owns at `version`.
    async fn put(&self, slot: &[u8; 32], version: u64, sealed: &[u8]) -> Result<Put, GroupsError>;
    /// The version Plus holds for a slot this computer owns (0: none).
    async fn version(&self, slot: &[u8; 32]) -> Result<u64, GroupsError>;
    /// Delete a slot this computer owns (none there: done).
    async fn delete(&self, slot: &[u8; 32]) -> Result<(), GroupsError>;
}

/// Plus's directory for one link: writes go out with that link's bearer
/// only while `still` holds; reads are anonymous, and an answer that
/// arrives after the link moved on counts for nothing.
pub(crate) struct PlusDir<'a> {
    pub plus: &'a super::Plus,
    pub link: [u8; ID_LEN],
    pub still: &'a (dyn Fn() -> bool + Sync),
}

fn plus_error(e: super::Failure) -> GroupsError {
    match e {
        super::Failure::Plus(e) if e.code == "quota" => GroupsError::Quota,
        super::Failure::Plus(e) if e.code == "rate_limited" => {
            GroupsError::RateLimited(e.retry_after.unwrap_or(60).max(1))
        }
        super::Failure::NotLinked => GroupsError::Moved,
        _ => GroupsError::Unavailable,
    }
}

impl PlusDir<'_> {
    fn holds(&self) -> Result<(), GroupsError> {
        if (self.still)() {
            Ok(())
        } else {
            Err(GroupsError::Moved)
        }
    }

    async fn post(
        &self,
        path: &str,
        body: &[u8],
        replay: mousse_plus_client::Replay,
    ) -> Result<super::proto::Answer, super::Failure> {
        self.plus
            .post_bearer_for(self.link, path, body, replay, self.still)
            .await
    }
}

impl Dir for PlusDir<'_> {
    async fn get(&self, slot: &[u8; 32]) -> Result<Option<Vec<u8>>, GroupsError> {
        self.holds()?;
        let body = super::proto::map(vec![(1, Value::Bytes(slot.to_vec()))]);
        let got = self.plus.post_anonymous("/v1/dir/get", &body).await;
        self.holds()?;
        match got {
            Ok(a) => a.bytes(2).map(Some).map_err(|_| GroupsError::Unavailable),
            Err(super::Failure::Plus(e)) if e.code == "not_found" => Ok(None),
            Err(e) => Err(plus_error(e)),
        }
    }

    async fn put(&self, slot: &[u8; 32], version: u64, sealed: &[u8]) -> Result<Put, GroupsError> {
        let body = super::proto::map(vec![
            (1, Value::Bytes(random_bytes::<16>().to_vec())),
            (2, Value::Bytes(slot.to_vec())),
            (3, Value::Uint(version)),
            (4, Value::Bytes(sealed.to_vec())),
        ]);
        match self
            .post("/v1/dir/put", &body, mousse_plus_client::Replay::Never)
            .await
        {
            Ok(_) => Ok(Put::Stored),
            Err(super::Failure::Plus(e)) if e.code == "conflict" => Ok(Put::Conflict),
            Err(e) => Err(plus_error(e)),
        }
    }

    async fn version(&self, slot: &[u8; 32]) -> Result<u64, GroupsError> {
        let listed = self
            .post(
                "/v1/dir/list",
                &super::proto::map(vec![]),
                mousse_plus_client::Replay::Safe,
            )
            .await
            .map_err(plus_error)?;
        Ok(listed
            .maps(1)
            .map_err(|_| GroupsError::Unavailable)?
            .into_iter()
            .find(|s| s.fixed::<32>(1).ok() == Some(*slot))
            .and_then(|s| s.opt_uint(2))
            .unwrap_or(0))
    }

    async fn delete(&self, slot: &[u8; 32]) -> Result<(), GroupsError> {
        let body = super::proto::map(vec![(1, Value::Bytes(slot.to_vec()))]);
        self.post("/v1/dir/delete", &body, mousse_plus_client::Replay::Never)
            .await
            .map(|_| ())
            .map_err(plus_error)
    }
}

/// The first 16 bytes of SHA-256 of the account id, hex: the `account` the
/// ops answer with, which names the account without giving its id.
pub fn account_tag(account: &AccountId) -> String {
    mousse_net_io::store::hex(&Sha256::digest(account.0)[..16])
}

/// What one op works under: this computer, and the computers it writes to
/// and reads from.
#[derive(Clone, Debug)]
pub struct View {
    pub account: AccountId,
    /// This computer's statement on the list.
    pub me: MemberStatement,
    /// The other kind-1 computers on the list that are not blocked here.
    pub computers: Vec<MemberStatement>,
    /// The other kind-1 computers on the list that are blocked here: their
    /// recipient slots are cleared, never written with offers.
    pub blocked: Vec<MemberStatement>,
}

/// Why there is no view to write to or read from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoView {
    /// The list is past its `not after`: it authorizes nothing new.
    Expired,
    /// The list does not name this computer.
    NotListed,
}

impl View {
    /// The view of a verified list's `members` for the computer `me`, while
    /// `now <= not_after` (wall clock, seconds). Client apps, this computer
    /// and every blocked computer are left out.
    pub fn new(
        account: AccountId,
        members: &[MemberStatement],
        me: EndpointId,
        blocked: &dyn Fn(&IdentityPublicKey) -> bool,
        (not_after, now): (u64, u64),
    ) -> Result<Self, NoView> {
        if now > not_after && !cfg!(mousse_control = "groups-list-past-expiry") {
            return Err(NoView::Expired);
        }
        let own = members
            .iter()
            .find(|m| m.endpoint == me)
            .ok_or(NoView::NotListed)?
            .clone();
        let (computers, blocked) = members
            .iter()
            .filter(|m| m.account == account && m.kind == AccountKind::Computer)
            .filter(|m| m.endpoint != own.endpoint && m.identity != own.identity)
            .cloned()
            .partition(|m| {
                cfg!(mousse_control = "groups-slots-ineligible") || !blocked(&m.identity)
            });
        Ok(Self {
            account,
            me: own,
            computers,
            blocked,
        })
    }

    fn me_party(&self) -> Party {
        party(&self.me)
    }
}

fn party(m: &MemberStatement) -> Party {
    Party {
        endpoint: m.endpoint,
        identity: m.identity,
    }
}

/// One generation of this computer's book.
#[derive(Clone)]
struct Gen {
    generation: u64,
    key: BookKey,
    count: u64,
    /// SHA-256 of the canonical entries it holds.
    digest: [u8; 32],
}

impl Gen {
    fn chunk_ids(&self) -> impl Iterator<Item = [u8; 32]> + '_ {
        (0..self.count).map(|i| self.key.chunk_id(self.generation, i))
    }
}

/// One reader's recipient slot, as written.
#[derive(Clone)]
struct Reader {
    party: Party,
    slot: [u8; 32],
    seed: TicketSeed,
    sequence: u64,
    /// The directory version Plus holds (0: never written).
    version: u64,
    /// The generation the slot points to (0: never written).
    generation: u64,
}

/// A reader blocked here: its recipient slot is kept (Plus never serves a
/// deleted slot id again, so deleting it would shut it out for good once
/// unblocked) but holds an empty book under a key and seed it never had.
#[derive(Clone)]
struct Parked {
    reader: Reader,
    /// The empty record is written.
    cleared: bool,
}

/// What is kept at rest for one Plus link.
#[derive(Clone, Default)]
pub struct State {
    last_generation: u64,
    current: Option<Gen>,
    /// Older generations some recipient slot still points to.
    previous: Vec<Gen>,
    /// A generation whose chunks may be partly written.
    pending: Option<Gen>,
    readers: Vec<Reader>,
    /// Slots to delete: old chunks, and the recipient slots of readers that
    /// left.
    stale: Vec<[u8; 32]>,
    /// The highest sequence fully read per writer endpoint.
    seen: BTreeMap<[u8; ID_LEN], u64>,
    /// Readers blocked here.
    parked: Vec<Parked>,
    /// The next recipient slot sequence, for every reader of this writer:
    /// it only rises, across readers that leave and come back, so a reader
    /// that keeps the highest sequence it saw never refuses a new slot.
    next_sequence: u64,
    /// The entries last published (sorted), so the helper can rotate the
    /// book itself when a reader leaves or is blocked.
    entries: Vec<Entry>,
}

impl State {
    /// The state of a writer with nothing saved (first use, or its file
    /// lost): sequences start at the wall clock in milliseconds, above any
    /// it could have used before (one per write, each at least a
    /// millisecond apart from its creation is far more than it writes).
    pub fn fresh() -> Self {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64);
        Self {
            next_sequence: now,
            ..Self::default()
        }
    }
}

impl fmt::Debug for State {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("State")
            .field("generation", &self.current.as_ref().map(|g| g.generation))
            .field("readers", &self.readers.len())
            .field("stale", &self.stale.len())
            .finish_non_exhaustive()
    }
}

/// One ticket a writer issued to a reader.
#[derive(Clone)]
pub struct Ticket {
    pub group: [u8; ID_LEN],
    pub member: [u8; ID_LEN],
    pub id: [u8; TICKET_ID_LEN],
    pub secret: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for Ticket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Ticket(…)")
    }
}

fn ticket(seed: &TicketSeed, e: &Entry) -> Ticket {
    Ticket {
        group: e.group,
        member: e.member,
        id: seed.ticket_id(&e.group, &e.member),
        secret: seed.ticket_secret(&e.group, &e.member),
    }
}

/// What `groups.slots.publish` answers.
#[derive(Debug)]
pub struct Published {
    pub generation: u64,
    pub readers: Vec<(Party, Vec<Ticket>)>,
}

/// Where a writer's book stands for this reader.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadState {
    /// The recipient slot and the whole book it points to were read.
    Ok,
    /// Part of it is missing or refused (a write in progress): what was
    /// read before is kept, and the next read resumes.
    Incomplete,
    /// No recipient slot for this computer.
    None,
}

impl ReadState {
    pub fn word(self) -> &'static str {
        match self {
            ReadState::Ok => "ok",
            ReadState::Incomplete => "incomplete",
            ReadState::None => "none",
        }
    }
}

/// One writer's offers, as read.
#[derive(Debug)]
pub struct WriterRead {
    pub writer: Party,
    pub state: ReadState,
    pub sequence: Option<u64>,
    pub generation: Option<u64>,
    pub entries: Vec<(Entry, Ticket)>,
}

/// One read pass: what was read, and whether saving the highest sequence
/// read failed (the results stand; the next pass saves it).
#[derive(Debug)]
pub struct ReadPass {
    pub writers: Vec<WriterRead>,
    pub save_failed: bool,
}

/// A writer's book as last read whole, in memory only.
#[derive(Clone)]
pub struct Cached {
    generation: u64,
    sequence: u64,
    seed: TicketSeed,
    entries: Vec<Entry>,
}

fn sort(entries: &mut [Entry]) {
    entries.sort_by_key(|e| (e.group, e.member));
}

fn digest(entries: &[Entry]) -> [u8; 32] {
    let mut tree = Value::Array(
        entries
            .iter()
            .map(|e| {
                Value::Array(vec![
                    Value::Bytes(e.group.to_vec()),
                    Value::Bytes(e.member.to_vec()),
                    Value::Bytes(e.descriptor.clone()),
                    Value::Bytes(e.tag_key.to_vec()),
                ])
            })
            .collect(),
    );
    let bytes = Zeroizing::new(cbor::encode_secret(&tree));
    cbor::scrub(&mut tree);
    Sha256::digest(&*bytes).into()
}

type Save<'a> = &'a mut (dyn FnMut(&State) -> Result<(), GroupsError> + Send);

/// Publish `entries` (this computer's full set) to every computer of
/// `view`, raising only the sequence of the readers in `issued`.
pub(crate) async fn publish<D: Dir>(
    dir: &D,
    view: &View,
    agreement: &AgreementKey,
    state: &mut State,
    save: Save<'_>,
    mut entries: Vec<Entry>,
    issued: &[EndpointId],
) -> Result<Published, GroupsError> {
    sort(&mut entries);
    let digest = digest(&entries);
    // A generation an earlier attempt left half written (a crash): its
    // chunks go.
    if let Some(p) = state.pending.take() {
        state.stale.extend(p.chunk_ids());
        save(state)?;
    }
    let wanted: Vec<Party> = view.computers.iter().map(party).collect();
    let removed = state.readers.iter().any(|r| !wanted.contains(&r.party));
    let changed = state.current.as_ref().is_none_or(|c| c.digest != digest);
    if changed || removed {
        write_generation(dir, view, state, save, &entries, digest, &wanted).await?;
    }
    state.entries = entries.clone();
    let current = state.current.clone().ok_or(GroupsError::Unavailable)?;
    for m in &view.computers {
        let pair = pair_secret(agreement, &view.me, m).map_err(|_| GroupsError::Unavailable)?;
        let at = reader_index(state, party(m), &pair);
        let r = &state.readers[at];
        if r.version > 0 && r.generation == current.generation && !issued.contains(&m.endpoint) {
            continue;
        }
        let mut r = r.clone();
        write_recipient(dir, view, &pair, &mut r, &current, &mut state.next_sequence).await?;
        state.readers[at] = r;
        save(state)?;
    }
    // Readers blocked here: their slots cleared (once); readers that left
    // the list altogether: their slots deleted.
    let blocked: Vec<Party> = view.blocked.iter().map(party).collect();
    let (stay, left): (Vec<Parked>, Vec<Parked>) = std::mem::take(&mut state.parked)
        .into_iter()
        .partition(|p| blocked.contains(&p.reader.party));
    state.parked = stay;
    if !left.is_empty() {
        state.stale.extend(left.iter().map(|p| p.reader.slot));
        save(state)?;
    }
    for at in 0..state.parked.len() {
        if state.parked[at].cleared {
            continue;
        }
        let party = state.parked[at].reader.party;
        let m = view
            .blocked
            .iter()
            .find(|m| self::party(m) == party)
            .ok_or(GroupsError::Unavailable)?;
        let pair = pair_secret(agreement, &view.me, m).map_err(|_| GroupsError::Unavailable)?;
        let mut r = state.parked[at].reader.clone();
        r.seed = TicketSeed::generate(&mut os_rng());
        let empty = Gen {
            generation: 0,
            key: BookKey::generate(&mut os_rng()),
            count: 0,
            digest: [0; 32],
        };
        write_recipient(dir, view, &pair, &mut r, &empty, &mut state.next_sequence).await?;
        state.parked[at] = Parked {
            reader: r,
            cleared: true,
        };
        save(state)?;
    }
    // Generations no recipient slot points to any more: their chunks go.
    let pointed: BTreeSet<u64> = state.readers.iter().map(|r| r.generation).collect();
    let mut stale = Vec::new();
    state.previous.retain(|g| {
        let keep = pointed.contains(&g.generation);
        if !keep {
            stale.extend(g.chunk_ids());
        }
        keep
    });
    if !stale.is_empty() {
        state.stale.extend(stale);
        save(state)?;
    }
    delete_stale(dir, state, save).await;
    Ok(Published {
        generation: current.generation,
        readers: state
            .readers
            .iter()
            .map(|r| {
                (
                    r.party,
                    entries.iter().map(|e| ticket(&r.seed, e)).collect(),
                )
            })
            .collect(),
    })
}

/// The online-verified list or the blocks here changed: when a reader left
/// or is blocked, rotate the book from the entries last published, with
/// publish's order and error rules. `Ok(false)`: nothing to do.
pub(crate) async fn rotate<D: Dir>(
    dir: &D,
    view: &View,
    agreement: &AgreementKey,
    state: &mut State,
    save: Save<'_>,
) -> Result<bool, GroupsError> {
    if state.current.is_none() {
        return Ok(false);
    }
    let wanted: Vec<Party> = view.computers.iter().map(party).collect();
    let blocked: Vec<Party> = view.blocked.iter().map(party).collect();
    let reader_left = state.readers.iter().any(|r| !wanted.contains(&r.party));
    let parked_changed = state
        .parked
        .iter()
        .any(|p| !p.cleared || !blocked.contains(&p.reader.party));
    if !reader_left && !parked_changed {
        return Ok(false);
    }
    let entries = state.entries.clone();
    publish(dir, view, agreement, state, save, entries, &[]).await?;
    Ok(true)
}

/// The index of `party`'s reader record, made (with a fresh seed) if new.
fn reader_index(state: &mut State, party: Party, pair: &PairSecret) -> usize {
    let slot = recipient_slot_id(pair);
    if let Some(at) = state.readers.iter().position(|r| r.party == party) {
        if state.readers[at].slot != slot {
            // Another agreement key for the same computer: a new slot.
            let old = std::mem::replace(&mut state.readers[at].slot, slot);
            state.stale.push(old);
            state.readers[at].version = 0;
            state.readers[at].generation = 0;
        }
        return at;
    }
    if let Some(at) = state.parked.iter().position(|p| p.reader.party == party) {
        // Unblocked: its slot is written again (same slot, next version),
        // with a seed of its own it never had while blocked.
        let mut r = state.parked.remove(at).reader;
        r.seed = TicketSeed::generate(&mut os_rng());
        r.generation = 0;
        state.readers.push(r);
        return state.readers.len() - 1;
    }
    state.readers.push(Reader {
        party,
        slot,
        seed: TicketSeed::generate(&mut os_rng()),
        sequence: 0,
        version: 0,
        generation: 0,
    });
    state.readers.len() - 1
}

/// Write every chunk of a new generation under a new book key. Only once
/// all are stored is it current; readers that left are dropped then, and
/// their slots marked for deletion. On a failure what this attempt wrote
/// is deleted and the previous generation stays as it was.
async fn write_generation<D: Dir>(
    dir: &D,
    view: &View,
    state: &mut State,
    save: Save<'_>,
    entries: &[Entry],
    digest: [u8; 32],
    wanted: &[Party],
) -> Result<(), GroupsError> {
    let generation = state.last_generation + 1;
    let key = BookKey::generate(&mut os_rng());
    let chunks = pack_book(&view.me_party(), generation, entries);
    let gen = Gen {
        generation,
        key,
        count: chunks.len() as u64,
        digest,
    };
    state.last_generation = generation;
    // Recorded first: a crash leaves chunks that the next attempt deletes.
    state.pending = Some(gen.clone());
    save(state)?;
    let chunk_key = gen.key.chunk_key();
    for (written, c) in chunks.iter().enumerate() {
        let id = gen.key.chunk_id(generation, c.index);
        let sealed = c.seal(&chunk_key, random_bytes::<{ pairmail::NONCE_LEN }>());
        // A conflict on a chunk id derived from a fresh secret key is a
        // write of this attempt whose answer was lost: stored.
        if let Err(e) = dir.put(&id, 1, &sealed).await {
            // The chunk that failed may be stored too.
            if let Some(p) = state.pending.take() {
                state.stale.extend(p.chunk_ids().take(written + 1));
            }
            let _ = save(state);
            if e != GroupsError::Moved {
                delete_stale(dir, state, save).await;
            }
            return Err(e);
        }
    }
    state.pending = None;
    if let Some(old) = state.current.replace(gen) {
        state.previous.push(old);
    }
    let (keep, gone): (Vec<Reader>, Vec<Reader>) = std::mem::take(&mut state.readers)
        .into_iter()
        .partition(|r| wanted.contains(&r.party));
    state.readers = keep;
    let blocked: Vec<Party> = view.blocked.iter().map(party).collect();
    for r in gone {
        if blocked.contains(&r.party) {
            // Cleared in the recipient phase, never deleted.
            state.parked.push(Parked {
                reader: r,
                cleared: false,
            });
        } else {
            state.stale.push(r.slot);
        }
    }
    save(state)
}

/// Write `reader`'s recipient slot pointing to `gen`, its sequence one
/// higher. A conflict (an answer lost, or state lost) reads the version
/// and sequence Plus holds and writes past both.
async fn write_recipient<D: Dir>(
    dir: &D,
    view: &View,
    pair: &PairSecret,
    reader: &mut Reader,
    gen: &Gen,
    next_sequence: &mut u64,
) -> Result<(), GroupsError> {
    let key = recipient_slot_key(pair);
    let mut sequence = (reader.sequence + 1).max(*next_sequence);
    let mut version = reader.version + 1;
    let seal = |sequence: u64| {
        Recipient {
            account: view.account,
            writer: view.me_party(),
            reader: reader.party,
            sequence,
            book_key: gen.key.clone(),
            generation: gen.generation,
            chunk_count: gen.count,
            ticket_seed: reader.seed.clone(),
        }
        .seal(&key, random_bytes::<{ pairmail::NONCE_LEN }>())
    };
    if dir.put(&reader.slot, version, &seal(sequence)).await? == Put::Conflict {
        version = dir.version(&reader.slot).await? + 1;
        if let Some(old) = dir.get(&reader.slot).await? {
            let check = RecipientCheck {
                account: view.account,
                writer: view.me_party(),
                reader: reader.party,
                seen: None,
            };
            if let Ok(r) = Recipient::open(&key, &old, &check) {
                sequence = sequence.max(r.sequence + 1);
            }
        }
        if dir.put(&reader.slot, version, &seal(sequence)).await? == Put::Conflict {
            return Err(GroupsError::Unavailable);
        }
    }
    reader.sequence = sequence;
    reader.version = version;
    reader.generation = gen.generation;
    *next_sequence = sequence + 1;
    Ok(())
}

/// Delete what is marked stale, one at a time, each forgotten once Plus
/// answered. The first failure stops this pass; the rest waits for the
/// next publish (no timer).
async fn delete_stale<D: Dir>(dir: &D, state: &mut State, save: Save<'_>) {
    while let Some(slot) = state.stale.first().copied() {
        if dir.delete(&slot).await.is_err() {
            return;
        }
        state.stale.retain(|s| *s != slot);
        if save(state).is_err() {
            return;
        }
    }
}

/// Read the books of `view`'s computers (only those in `only`, when
/// given). Chunks are fetched only when a writer's generation or sequence
/// changed since its book was last read whole; the highest sequence read
/// per writer is kept, and never moves back.
pub(crate) async fn read<D: Dir>(
    dir: &D,
    view: &View,
    agreement: &AgreementKey,
    state: &mut State,
    cache: &mut BTreeMap<[u8; ID_LEN], Cached>,
    save: Save<'_>,
    only: Option<&[EndpointId]>,
) -> Result<ReadPass, GroupsError> {
    let mut out = Vec::new();
    let mut save_failed = false;
    for w in &view.computers {
        if only.is_some_and(|o| !o.contains(&w.endpoint)) {
            continue;
        }
        let writer = party(w);
        let pair = pair_secret(agreement, w, &view.me).map_err(|_| GroupsError::Unavailable)?;
        let Some(sealed) = dir.get(&recipient_slot_id(&pair)).await? else {
            cache.remove(&w.endpoint.0);
            out.push(WriterRead {
                writer,
                state: ReadState::None,
                sequence: None,
                generation: None,
                entries: Vec::new(),
            });
            continue;
        };
        let check = RecipientCheck {
            account: view.account,
            writer,
            reader: view.me_party(),
            seen: state.seen.get(&w.endpoint.0).copied(),
        };
        let held = cache.get(&w.endpoint.0).cloned();
        let incomplete = |why: Option<SlotError>, slot: Option<&Recipient>| {
            if let Some(why) = why {
                note(format!("groups slots: a writer's slot was refused: {why}"));
            }
            WriterRead {
                writer,
                state: ReadState::Incomplete,
                sequence: held
                    .as_ref()
                    .map(|c| c.sequence)
                    .or(slot.map(|r| r.sequence)),
                generation: held
                    .as_ref()
                    .map(|c| c.generation)
                    .or(slot.map(|r| r.generation)),
                entries: held.as_ref().map(entries_of).unwrap_or_default(),
            }
        };
        let rec = match Recipient::open(&recipient_slot_key(&pair), &sealed, &check) {
            Ok(rec) => rec,
            Err(why) => {
                out.push(incomplete(Some(why), None));
                continue;
            }
        };
        if let Some(c) = held
            .as_ref()
            .filter(|c| c.generation == rec.generation && c.sequence == rec.sequence)
        {
            out.push(WriterRead {
                writer,
                state: ReadState::Ok,
                sequence: Some(c.sequence),
                generation: Some(c.generation),
                entries: entries_of(c),
            });
            continue;
        }
        let mut chunks = Vec::with_capacity(rec.chunk_count.min(1024) as usize);
        for i in 0..rec.chunk_count {
            match dir.get(&rec.book_key.chunk_id(rec.generation, i)).await? {
                Some(c) => chunks.push(c),
                None => break,
            }
        }
        let book = if chunks.len() as u64 == rec.chunk_count {
            read_book(&rec, &chunks)
        } else {
            Err(SlotError::Count)
        };
        let entries = match book {
            Ok(entries) => entries,
            // A chunk missing (a write in progress) or refused: resume on
            // the next read, from the old sequence.
            Err(SlotError::Count) => {
                out.push(incomplete(None, Some(&rec)));
                continue;
            }
            Err(why) => {
                out.push(incomplete(Some(why), Some(&rec)));
                continue;
            }
        };
        let c = Cached {
            generation: rec.generation,
            sequence: rec.sequence,
            seed: rec.ticket_seed.clone(),
            entries,
        };
        state.seen.insert(w.endpoint.0, rec.sequence);
        match save(state) {
            Ok(()) => {}
            Err(GroupsError::Moved) => return Err(GroupsError::Moved),
            // What was read stays an answer; the mark is saved next time.
            Err(_) => save_failed = true,
        }
        out.push(WriterRead {
            writer,
            state: ReadState::Ok,
            sequence: Some(c.sequence),
            generation: Some(c.generation),
            entries: entries_of(&c),
        });
        cache.insert(w.endpoint.0, c);
    }
    Ok(ReadPass {
        writers: out,
        save_failed,
    })
}

fn entries_of(c: &Cached) -> Vec<(Entry, Ticket)> {
    let mut seen = BTreeSet::new();
    c.entries
        .iter()
        // Deduplicated by (group, member).
        .filter(|e| seen.insert((e.group, e.member)))
        .map(|e| (e.clone(), ticket(&c.seed, e)))
        .collect()
}

// ----- At rest ------------------------------------------------------------

fn gen_value(g: &Gen) -> Value {
    Value::Map(vec![
        (1, Value::Uint(g.generation)),
        (2, Value::Bytes(g.key.as_bytes().to_vec())),
        (3, Value::Uint(g.count)),
        (4, Value::Bytes(g.digest.to_vec())),
    ])
}

fn state_value(s: &State) -> Value {
    let opt = |g: &Option<Gen>| Value::Array(g.iter().map(gen_value).collect());
    Value::Map(vec![
        (1, Value::Uint(FORMAT)),
        (2, Value::Uint(s.last_generation)),
        (3, opt(&s.current)),
        (4, Value::Array(s.previous.iter().map(gen_value).collect())),
        (5, opt(&s.pending)),
        (
            6,
            Value::Array(s.readers.iter().map(reader_value).collect()),
        ),
        (
            7,
            Value::Array(s.stale.iter().map(|x| Value::Bytes(x.to_vec())).collect()),
        ),
        (
            8,
            Value::Array(
                s.seen
                    .iter()
                    .map(|(w, n)| Value::Array(vec![Value::Bytes(w.to_vec()), Value::Uint(*n)]))
                    .collect(),
            ),
        ),
        (
            9,
            Value::Array(
                s.parked
                    .iter()
                    .map(|p| {
                        Value::Array(vec![reader_value(&p.reader), Value::Uint(p.cleared.into())])
                    })
                    .collect(),
            ),
        ),
        (10, Value::Uint(s.next_sequence)),
        (
            11,
            Value::Array(
                s.entries
                    .iter()
                    .map(|e| {
                        Value::Array(vec![
                            Value::Bytes(e.group.to_vec()),
                            Value::Bytes(e.member.to_vec()),
                            Value::Bytes(e.descriptor.clone()),
                            Value::Bytes(e.tag_key.to_vec()),
                        ])
                    })
                    .collect(),
            ),
        ),
    ])
}

fn reader_value(r: &Reader) -> Value {
    Value::Map(vec![
        (1, Value::Bytes(r.party.endpoint.0.to_vec())),
        (2, Value::Bytes(r.party.identity.as_bytes().to_vec())),
        (3, Value::Bytes(r.slot.to_vec())),
        (4, Value::Bytes(r.seed.as_bytes().to_vec())),
        (5, Value::Uint(r.sequence)),
        (6, Value::Uint(r.version)),
        (7, Value::Uint(r.generation)),
    ])
}

fn reader_of(r: &Value) -> Option<Reader> {
    let identity = IdentityPublicKey::from_sec1(&fixed::<65>(field(r, 2))?).ok()?;
    Some(Reader {
        party: Party {
            endpoint: EndpointId(fixed(field(r, 1))?),
            identity,
        },
        slot: fixed(field(r, 3))?,
        seed: TicketSeed::from_bytes(fixed(field(r, 4))?),
        sequence: uint(field(r, 5))?,
        version: uint(field(r, 6))?,
        generation: uint(field(r, 7))?,
    })
}

fn field(v: &Value, key: u64) -> Option<&Value> {
    match v {
        Value::Map(m) => m.iter().find(|(k, _)| *k == key).map(|(_, v)| v),
        _ => None,
    }
}

fn uint(v: Option<&Value>) -> Option<u64> {
    match v? {
        Value::Uint(n) => Some(*n),
        _ => None,
    }
}

fn fixed<const N: usize>(v: Option<&Value>) -> Option<[u8; N]> {
    match v? {
        Value::Bytes(b) => b.as_slice().try_into().ok(),
        _ => None,
    }
}

fn array(v: Option<&Value>) -> Option<&[Value]> {
    match v? {
        Value::Array(a) => Some(a),
        _ => None,
    }
}

fn gen_of(v: &Value) -> Option<Gen> {
    Some(Gen {
        generation: uint(field(v, 1))?,
        key: BookKey::from_bytes(fixed(field(v, 2))?),
        count: uint(field(v, 3))?,
        digest: fixed(field(v, 4))?,
    })
}

fn state_of(v: &Value) -> Option<State> {
    if uint(field(v, 1))? != FORMAT {
        return None;
    }
    let one = |k| -> Option<Option<Gen>> {
        match array(field(v, k))? {
            [] => Some(None),
            [g] => Some(Some(gen_of(g)?)),
            _ => None,
        }
    };
    let readers = array(field(v, 6))?
        .iter()
        .map(reader_of)
        .collect::<Option<Vec<_>>>()?;
    let parked = array(field(v, 9))?
        .iter()
        .map(|p| match p {
            Value::Array(p) if p.len() == 2 => Some(Parked {
                reader: reader_of(&p[0])?,
                cleared: uint(p.get(1))? == 1,
            }),
            _ => None,
        })
        .collect::<Option<Vec<_>>>()?;
    let entries = array(field(v, 11))?
        .iter()
        .map(|e| match e {
            Value::Array(e) if e.len() == 4 => Some(Entry {
                group: fixed(e.first())?,
                member: fixed(e.get(1))?,
                descriptor: match e.get(2)? {
                    Value::Bytes(b) => b.clone(),
                    _ => return None,
                },
                tag_key: match e.get(3)? {
                    Value::Bytes(b) => Zeroizing::new(b.clone()),
                    _ => return None,
                },
            }),
            _ => None,
        })
        .collect::<Option<Vec<_>>>()?;
    let seen = array(field(v, 8))?
        .iter()
        .map(|p| match p {
            Value::Array(p) if p.len() == 2 => Some((fixed(p.first())?, uint(p.get(1))?)),
            _ => None,
        })
        .collect::<Option<BTreeMap<_, _>>>()?;
    Some(State {
        last_generation: uint(field(v, 2))?,
        current: one(3)?,
        previous: array(field(v, 4))?
            .iter()
            .map(gen_of)
            .collect::<Option<Vec<_>>>()?,
        pending: one(5)?,
        readers,
        stale: array(field(v, 7))?
            .iter()
            .map(|x| fixed(Some(x)))
            .collect::<Option<Vec<_>>>()?,
        seen,
        parked,
        next_sequence: uint(field(v, 10))?,
        entries,
    })
}

/// The state sealed under `key` (XChaCha20-Poly1305, a fresh nonce).
fn seal_state(key: &[u8; 32], state: &State) -> Vec<u8> {
    let mut tree = state_value(state);
    let plain = Zeroizing::new(cbor::encode_secret(&tree));
    cbor::scrub(&mut tree);
    pairmail::seal(key, random_bytes::<{ pairmail::NONCE_LEN }>(), &plain)
}

/// The state in `sealed`, if it opens under `key` and reads whole.
fn open_state(key: &[u8; 32], sealed: &[u8]) -> Option<State> {
    let plain = pairmail::open(key, sealed).ok()?;
    let mut tree = cbor::decode_secret(&plain).ok()?;
    let state = state_of(&tree);
    cbor::scrub(&mut tree);
    state
}

/// The state file of one endpoint.
pub struct Store {
    path: PathBuf,
}

impl Store {
    pub fn in_dir(dir: &Path) -> Self {
        Self {
            path: dir.join(FILE),
        }
    }

    /// The state kept for the link whose key is `key`: empty when there is
    /// none, or it belongs to another link (it does not open).
    pub fn load(&self, key: &[u8; 32]) -> State {
        match std::fs::read(&self.path) {
            Ok(sealed) => open_state(key, &sealed).unwrap_or_else(|| {
                note(
                    "groups slots: the saved state is another link's or unreadable; starting over",
                );
                State::fresh()
            }),
            Err(_) => State::fresh(),
        }
    }

    pub fn save(&self, key: &[u8; 32], state: &State) -> Result<(), GroupsError> {
        write_atomic(&self.path, &seal_state(key, state)).map_err(|e| {
            note(format!("groups slots: state not saved: {e}"));
            GroupsError::Store
        })
    }

    /// Forget everything (a new link, an unlink).
    pub fn forget(&self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// The Groups slot state of one endpoint, for the ops: one op at a time,
/// each bound to one Plus link.
pub struct Slots {
    store: Store,
    inner: tokio::sync::Mutex<Inner>,
    /// Raised by every [`Slots::forget`], under this lock, which every save
    /// takes too: an op that began before it saves nothing and answers
    /// `link_moved`, and the next op starts from nothing.
    epoch: std::sync::Mutex<u64>,
    /// The one retry scheduled after `rate_limited`, if any: a new publish
    /// or a new link cancels it.
    retry: std::sync::Mutex<Option<tokio::task::AbortHandle>>,
}

#[derive(Default)]
struct Inner {
    /// The forget epoch this state was loaded in.
    epoch: u64,
    link: Option<[u8; ID_LEN]>,
    state: State,
    cache: BTreeMap<[u8; ID_LEN], Cached>,
}

/// What every op runs under: the directory, the view of the list, this
/// computer's agreement key, the link (endpoint) and its sealing key, and
/// whether the link still holds.
pub(crate) struct Run<'a, D: Dir + Sync> {
    pub dir: &'a D,
    pub view: &'a View,
    pub agreement: &'a AgreementKey,
    pub link: [u8; ID_LEN],
    pub key: &'a [u8; 32],
    pub still: &'a (dyn Fn() -> bool + Sync),
}

impl Slots {
    pub fn in_dir(dir: &Path) -> Self {
        Self {
            store: Store::in_dir(dir),
            inner: tokio::sync::Mutex::new(Inner::default()),
            epoch: std::sync::Mutex::new(0),
            retry: std::sync::Mutex::new(None),
        }
    }

    /// A new link or an unlink: the saved state, what was read and any
    /// scheduled retry go. An op in flight saves nothing more (its link no
    /// longer holds).
    pub fn forget(&self) {
        self.cancel_retry();
        let mut epoch = self.epoch.lock().unwrap_or_else(|e| e.into_inner());
        *epoch += 1;
        self.store.forget();
    }

    fn epoch(&self) -> u64 {
        *self.epoch.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Writers that left the list: what was read of them (their pending
    /// offers) goes from memory.
    pub async fn drop_writers(&self, gone: &[[u8; ID_LEN]]) {
        let mut inner = self.inner.lock().await;
        for w in gone {
            inner.cache.remove(w);
        }
    }

    /// After `rate_limited`: run `job` once, `after` from now. A newer
    /// retry, [`Slots::cancel_retry`] or a new link cancels one not run yet;
    /// nothing here repeats it.
    pub fn retry_once(
        &self,
        after: std::time::Duration,
        job: impl std::future::Future<Output = ()> + Send + 'static,
    ) {
        let handle = tokio::spawn(async move {
            tokio::time::sleep(after).await;
            job.await;
        })
        .abort_handle();
        let old = self
            .retry
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .replace(handle);
        if let Some(old) = old {
            old.abort();
        }
    }

    /// A newer publish: a retry not run yet is not needed.
    pub fn cancel_retry(&self) {
        if let Some(r) = self.retry.lock().unwrap_or_else(|e| e.into_inner()).take() {
            r.abort();
        }
    }

    /// The state of `run`'s link, loaded once per link.
    async fn lock<D: Dir + Sync>(&self, run: &Run<'_, D>) -> tokio::sync::MutexGuard<'_, Inner> {
        let mut inner = self.inner.lock().await;
        let epoch = self.epoch();
        if inner.link != Some(run.link) || inner.epoch != epoch {
            *inner = Inner {
                epoch,
                link: Some(run.link),
                state: self.store.load(run.key),
                cache: BTreeMap::new(),
            };
        }
        inner
    }

    /// Saves for `run`'s link while it holds.
    fn saver<'a, D: Dir + Sync>(
        &'a self,
        run: &'a Run<'_, D>,
        began: u64,
    ) -> impl FnMut(&State) -> Result<(), GroupsError> + Send + 'a {
        move |s: &State| {
            let epoch = self.epoch.lock().unwrap_or_else(|e| e.into_inner());
            if *epoch == began && (run.still)() {
                self.store.save(run.key, s)
            } else {
                Err(GroupsError::Moved)
            }
        }
    }

    /// An op's answer, unless a forget came while it ran: then `link_moved`
    /// and the state is read again (from nothing) by the next op.
    fn settle<T>(&self, inner: &mut Inner, out: Result<T, GroupsError>) -> Result<T, GroupsError> {
        if self.epoch() != inner.epoch {
            *inner = Inner::default();
            return Err(GroupsError::Moved);
        }
        if out.is_err() {
            // Read again from what was saved.
            inner.link = None;
        }
        out
    }

    pub(crate) async fn publish<D: Dir + Sync>(
        &self,
        run: &Run<'_, D>,
        entries: Vec<Entry>,
        issued: &[EndpointId],
    ) -> Result<Published, GroupsError> {
        let mut inner = self.lock(run).await;
        let mut save = self.saver(run, inner.epoch);
        let out = publish(
            run.dir,
            run.view,
            run.agreement,
            &mut inner.state,
            &mut save,
            entries,
            issued,
        )
        .await;
        self.settle(&mut inner, out)
    }

    /// [`rotate`] for `run`'s link.
    pub(crate) async fn rotate<D: Dir + Sync>(
        &self,
        run: &Run<'_, D>,
    ) -> Result<bool, GroupsError> {
        let mut inner = self.lock(run).await;
        let mut save = self.saver(run, inner.epoch);
        let out = rotate(
            run.dir,
            run.view,
            run.agreement,
            &mut inner.state,
            &mut save,
        )
        .await;
        self.settle(&mut inner, out)
    }

    pub(crate) async fn read<D: Dir + Sync>(
        &self,
        run: &Run<'_, D>,
        only: Option<&[EndpointId]>,
    ) -> Result<ReadPass, GroupsError> {
        let mut inner = self.lock(run).await;
        let mut save = self.saver(run, inner.epoch);
        let Inner { state, cache, .. } = &mut *inner;
        let out = read(
            run.dir,
            run.view,
            run.agreement,
            state,
            cache,
            &mut save,
            only,
        )
        .await;
        self.settle(&mut inner, out)
    }
}

/// One log line of this module (kept for the secrecy test).
fn note(line: impl AsRef<str>) {
    #[cfg(test)]
    tests::LINES.with(|l| l.borrow_mut().push(line.as_ref().to_owned()));
    crate::applog::line(line);
}

#[cfg(test)]
#[path = "groups_slots_tests.rs"]
mod tests;
