//! Groups slots against a Plus directory stand-in that keeps Plus's rules
//! for slots (owner-only writes, versions one apart, a deleted id never
//! served again, `quota` and `rate_limited` answers).

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use mousse_net_core::account::{AccountKind, AgreementKey, MemberStatement};
use mousse_net_core::identity::SoftwareKey;
use mousse_net_core::time::UnixTime;
use mousse_net_io::store::hex;

use super::*;

thread_local! {
    /// This module's log lines, for the secrecy test.
    pub static LINES: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

const ACCOUNT: AccountId = AccountId([0xa1; ID_LEN]);
const NOW: u64 = 1_790_000_000;
const NOT_AFTER: u64 = NOW + 3600;

struct Slot {
    owner: [u8; ID_LEN],
    version: u64,
    sealed: Vec<u8>,
}

#[derive(Default)]
struct Shelf {
    slots: BTreeMap<[u8; 32], Slot>,
    deleted: BTreeSet<[u8; 32]>,
    /// Slots one endpoint may own (none: no cap).
    quota: Option<usize>,
    /// The next write is answered `429` with this wait.
    rate_limit_next: Option<u64>,
    /// Every request, in order: (op, endpoint, slot).
    log: Vec<(&'static str, [u8; ID_LEN], [u8; 32])>,
}

/// One endpoint's view of the shared directory.
#[derive(Clone)]
struct MemDir {
    shelf: Arc<Mutex<Shelf>>,
    me: [u8; ID_LEN],
}

impl Dir for MemDir {
    async fn get(&self, slot: &[u8; 32]) -> Result<Option<Vec<u8>>, GroupsError> {
        let mut s = self.shelf.lock().unwrap();
        s.log.push(("get", self.me, *slot));
        Ok(s.slots.get(slot).map(|x| x.sealed.clone()))
    }

    async fn put(&self, slot: &[u8; 32], version: u64, sealed: &[u8]) -> Result<Put, GroupsError> {
        let mut s = self.shelf.lock().unwrap();
        s.log.push(("put", self.me, *slot));
        if let Some(wait) = s.rate_limit_next.take() {
            return Err(GroupsError::RateLimited(wait));
        }
        assert!(sealed.len() <= mousse_net_core::groups_slots::SLOT_VALUE_MAX);
        if s.deleted.contains(slot) {
            return Err(GroupsError::Unavailable);
        }
        let owned = s.slots.values().filter(|x| x.owner == self.me).count();
        let full = s.quota.is_some_and(|q| owned >= q);
        match s.slots.get_mut(slot) {
            Some(x) if x.owner != self.me => Err(GroupsError::Unavailable),
            Some(x) if version != x.version + 1 => Ok(Put::Conflict),
            Some(x) => {
                x.version = version;
                x.sealed = sealed.to_vec();
                Ok(Put::Stored)
            }
            None if version != 1 => Ok(Put::Conflict),
            None if full => Err(GroupsError::Quota),
            None => {
                s.slots.insert(
                    *slot,
                    Slot {
                        owner: self.me,
                        version,
                        sealed: sealed.to_vec(),
                    },
                );
                Ok(Put::Stored)
            }
        }
    }

    async fn version(&self, slot: &[u8; 32]) -> Result<u64, GroupsError> {
        let s = self.shelf.lock().unwrap();
        Ok(s.slots
            .get(slot)
            .filter(|x| x.owner == self.me)
            .map_or(0, |x| x.version))
    }

    async fn delete(&self, slot: &[u8; 32]) -> Result<(), GroupsError> {
        let mut s = self.shelf.lock().unwrap();
        s.log.push(("delete", self.me, *slot));
        if s.slots.get(slot).is_some_and(|x| x.owner == self.me) {
            s.slots.remove(slot);
            s.deleted.insert(*slot);
        }
        Ok(())
    }
}

struct Computer {
    agreement: AgreementKey,
    statement: MemberStatement,
}

impl Computer {
    fn new(seed: u8) -> Self {
        Self::of_kind(seed, AccountKind::Computer)
    }

    fn of_kind(seed: u8, kind: AccountKind) -> Self {
        let identity = SoftwareKey::from_secret_bytes(&[seed; 32]).unwrap();
        let agreement = AgreementKey::from_secret_bytes(&[seed.wrapping_add(1); 32]).unwrap();
        Self {
            statement: MemberStatement {
                account: ACCOUNT,
                endpoint: EndpointId([seed; ID_LEN]),
                plus_key: identity.public_key(),
                identity: identity.public_key(),
                agreement: agreement.public_key(),
                kind,
                issued_at: UnixTime(NOW),
            },
            agreement,
        }
    }

    fn endpoint(&self) -> EndpointId {
        self.statement.endpoint
    }
}

/// An account of computers A, B, C (and D, blocked by everyone here), a
/// phone, and a computer E on another list, over one directory.
struct World {
    shelf: Arc<Mutex<Shelf>>,
    a: Computer,
    b: Computer,
    c: Computer,
    d: Computer,
    e: Computer,
    phone: Computer,
}

impl World {
    fn new() -> Self {
        Self {
            shelf: Arc::default(),
            a: Computer::new(10),
            b: Computer::new(20),
            c: Computer::new(30),
            d: Computer::new(40),
            e: Computer::new(50),
            phone: Computer::of_kind(60, AccountKind::ClientApp),
        }
    }

    fn list(&self) -> Vec<MemberStatement> {
        [&self.a, &self.b, &self.c, &self.d, &self.phone]
            .iter()
            .map(|c| c.statement.clone())
            .collect()
    }

    fn dir(&self, c: &Computer) -> MemDir {
        MemDir {
            shelf: self.shelf.clone(),
            me: c.endpoint().0,
        }
    }

    /// `c`'s view of `list`, with D blocked.
    fn view_of(&self, c: &Computer, list: &[MemberStatement]) -> View {
        let d = self.d.statement.identity;
        View::new(
            ACCOUNT,
            list,
            c.endpoint(),
            &|id| *id == d,
            (NOT_AFTER, NOW),
        )
        .unwrap()
    }

    fn view(&self, c: &Computer) -> View {
        self.view_of(c, &self.list())
    }

    fn requests(&self) -> usize {
        self.shelf.lock().unwrap().log.len()
    }

    fn writes_since(&self, from: usize) -> Vec<(&'static str, [u8; 32])> {
        self.shelf.lock().unwrap().log[from..]
            .iter()
            .filter(|(op, _, _)| *op != "get")
            .map(|(op, _, s)| (*op, *s))
            .collect()
    }

    /// The recipient slot `w` writes for `r`.
    fn recipient(&self, w: &Computer, r: &Computer) -> [u8; 32] {
        recipient_slot_id(&pair_secret(&w.agreement, &w.statement, &r.statement).unwrap())
    }

    fn sealed(&self, slot: &[u8; 32]) -> Option<Vec<u8>> {
        self.shelf
            .lock()
            .unwrap()
            .slots
            .get(slot)
            .map(|x| x.sealed.clone())
    }
}

/// One computer's state, at rest in memory.
#[derive(Default)]
struct Side {
    state: State,
    cache: BTreeMap<[u8; ID_LEN], Cached>,
    saves: usize,
}

impl Side {
    async fn publish(
        &mut self,
        w: &World,
        c: &Computer,
        view: &View,
        entries: Vec<Entry>,
        issued: &[EndpointId],
    ) -> Result<Published, GroupsError> {
        let saves = &mut self.saves;
        let mut save = |_: &State| {
            *saves += 1;
            Ok(())
        };
        publish(
            &w.dir(c),
            view,
            &c.agreement,
            &mut self.state,
            &mut save,
            entries,
            issued,
        )
        .await
    }

    async fn read(&mut self, w: &World, c: &Computer) -> Vec<WriterRead> {
        let mut save = |_: &State| Ok(());
        read(
            &w.dir(c),
            &w.view(c),
            &c.agreement,
            &mut self.state,
            &mut self.cache,
            &mut save,
            None,
        )
        .await
        .unwrap()
        .writers
    }

    /// [`Side::read`] with `c`'s view of `list`, blocking `blocked`.
    async fn read_of(
        &mut self,
        w: &World,
        c: &Computer,
        list: &[MemberStatement],
    ) -> Vec<WriterRead> {
        let mut save = |_: &State| Ok(());
        let view = View::new(ACCOUNT, list, c.endpoint(), &|_| false, (NOT_AFTER, NOW)).unwrap();
        read(
            &w.dir(c),
            &view,
            &c.agreement,
            &mut self.state,
            &mut self.cache,
            &mut save,
            None,
        )
        .await
        .unwrap()
        .writers
    }
}

fn id16(tag: u8, n: u32) -> [u8; ID_LEN] {
    let mut out = [tag; ID_LEN];
    out[..4].copy_from_slice(&n.to_be_bytes());
    out
}

fn entry(n: u32, descriptor_len: usize) -> Entry {
    Entry {
        group: id16(0x11, n),
        member: id16(0x22, n),
        descriptor: vec![n as u8; descriptor_len],
        tag_key: Zeroizing::new(vec![0x5a ^ n as u8; 32]),
    }
}

fn entries(n: u32) -> Vec<Entry> {
    (0..n).map(|i| entry(i, 120)).collect()
}

fn tickets_for(p: &Published, r: &Computer) -> Vec<([u8; 16], [u8; 32])> {
    p.readers
        .iter()
        .find(|(party, _)| party.endpoint == r.endpoint())
        .unwrap()
        .1
        .iter()
        .map(|t| (t.id, *t.secret))
        .collect()
}

fn from<'a>(reads: &'a [WriterRead], w: &Computer) -> &'a WriterRead {
    reads
        .iter()
        .find(|r| r.writer.endpoint == w.endpoint())
        .unwrap()
}

fn read_tickets(r: &WriterRead) -> Vec<([u8; 16], [u8; 32])> {
    r.entries.iter().map(|(_, t)| (t.id, *t.secret)).collect()
}

#[tokio::test]
async fn groups_slots_a_reader_reads_the_book_and_derives_the_writers_tickets() {
    let w = World::new();
    let mut a = Side::default();
    let p = a
        .publish(&w, &w.a, &w.view(&w.a), entries(3), &[])
        .await
        .unwrap();
    assert_eq!(p.generation, 1);
    let readers: Vec<EndpointId> = p.readers.iter().map(|(x, _)| x.endpoint).collect();
    assert_eq!(readers, vec![w.b.endpoint(), w.c.endpoint()]);

    let mut b = Side::default();
    let reads = b.read(&w, &w.b).await;
    let got = from(&reads, &w.a);
    assert_eq!(got.state, ReadState::Ok);
    assert_eq!(got.generation, Some(1));
    assert_eq!(got.entries.len(), 3);
    assert_eq!(read_tickets(got), tickets_for(&p, &w.b));
    // Each reader has its own seed: C's tickets are not B's.
    assert_ne!(tickets_for(&p, &w.b), tickets_for(&p, &w.c));
}

#[tokio::test]
async fn groups_slots_the_same_entries_again_write_nothing_and_keep_the_tickets() {
    let w = World::new();
    let mut a = Side::default();
    let view = w.view(&w.a);
    let first = a.publish(&w, &w.a, &view, entries(4), &[]).await.unwrap();
    let before = w.requests();
    // Order does not matter.
    let mut again = entries(4);
    again.reverse();
    let second = a.publish(&w, &w.a, &view, again, &[]).await.unwrap();
    assert_eq!(w.requests(), before, "nothing sent");
    assert_eq!(second.generation, first.generation);
    assert_eq!(tickets_for(&first, &w.b), tickets_for(&second, &w.b));
}

#[tokio::test]
async fn groups_slots_issued_raises_only_that_readers_sequence() {
    let w = World::new();
    let mut a = Side::default();
    let view = w.view(&w.a);
    let first = a.publish(&w, &w.a, &view, entries(2), &[]).await.unwrap();
    let mut b = Side::default();
    let before_read = b.read(&w, &w.b).await;
    let seq = from(&before_read, &w.a).sequence.unwrap();

    let at = w.requests();
    let p = a
        .publish(&w, &w.a, &view, entries(2), &[w.b.endpoint()])
        .await
        .unwrap();
    assert_eq!(
        w.writes_since(at),
        vec![("put", w.recipient(&w.a, &w.b))],
        "one write: B's recipient slot"
    );
    assert_eq!(p.generation, first.generation);
    assert_eq!(tickets_for(&p, &w.b), tickets_for(&first, &w.b));
    let reads = b.read(&w, &w.b).await;
    let got = from(&reads, &w.a);
    assert_eq!(got.state, ReadState::Ok);
    // The writer's sequence counter is shared by all its readers: it rose.
    assert!(got.sequence.unwrap() > seq);
    assert_eq!(got.generation, Some(first.generation));
}

#[tokio::test]
async fn groups_slots_a_reader_that_left_rotates_the_book_and_loses_its_slot() {
    let w = World::new();
    let mut a = Side::default();
    a.publish(&w, &w.a, &w.view(&w.a), entries(20), &[])
        .await
        .unwrap();
    let old_chunks: Vec<[u8; 32]> = a.state.current.as_ref().unwrap().chunk_ids().collect();
    let old_key = a.state.current.as_ref().unwrap().key.clone();
    let c_slot = w.recipient(&w.a, &w.c);
    assert!(w.sealed(&c_slot).is_some());

    // C leaves the list.
    let list: Vec<MemberStatement> = w
        .list()
        .into_iter()
        .filter(|m| m.endpoint != w.c.endpoint())
        .collect();
    let p = a
        .publish(&w, &w.a, &w.view_of(&w.a, &list), entries(20), &[])
        .await
        .unwrap();
    assert_eq!(p.generation, 2);
    assert_ne!(
        a.state.current.as_ref().unwrap().key,
        old_key,
        "a new book key"
    );
    assert!(w.sealed(&c_slot).is_none(), "C's recipient slot is deleted");
    for id in &old_chunks {
        assert!(
            w.sealed(id).is_none(),
            "the old generation's chunks are deleted"
        );
    }
    assert!(a.state.stale.is_empty());
    assert!(a.state.previous.is_empty());
    let mut b = Side::default();
    let reads = b.read(&w, &w.b).await;
    assert_eq!(from(&reads, &w.a).state, ReadState::Ok);
    assert_eq!(from(&reads, &w.a).generation, Some(2));
}

#[tokio::test]
async fn groups_slots_blocked_and_unlisted_computers_are_never_written_to_or_read() {
    let w = World::new();
    let mut a = Side::default();
    let p = a
        .publish(&w, &w.a, &w.view(&w.a), entries(2), &[w.d.endpoint()])
        .await
        .unwrap();
    assert!(p.readers.iter().all(|(r, _)| r.endpoint != w.d.endpoint()));
    let writes: Vec<[u8; 32]> = w.writes_since(0).into_iter().map(|(_, s)| s).collect();
    for other in [&w.d, &w.e] {
        let slot = w.recipient(&w.a, other);
        assert!(
            !writes.contains(&slot),
            "no slot for a blocked or unlisted computer"
        );
    }

    // D (which blocks nobody) and E (on its own list) write for B.
    let mut d = Side::default();
    d.publish(&w, &w.d, &w.view_of(&w.d, &w.list()), entries(1), &[])
        .await
        .unwrap();
    let mut e_list = w.list();
    e_list.push(w.e.statement.clone());
    let mut e = Side::default();
    e.publish(
        &w,
        &w.e,
        &View::new(
            ACCOUNT,
            &e_list,
            w.e.endpoint(),
            &|_| false,
            (NOT_AFTER, NOW),
        )
        .unwrap(),
        entries(1),
        &[],
    )
    .await
    .unwrap();
    let d_slot = w.recipient(&w.d, &w.b);
    let e_slot = w.recipient(&w.e, &w.b);
    assert!(w.sealed(&d_slot).is_some() && w.sealed(&e_slot).is_some());

    let at = w.requests();
    let mut b = Side::default();
    let reads = b.read(&w, &w.b).await;
    let writers: Vec<EndpointId> = reads.iter().map(|r| r.writer.endpoint).collect();
    assert_eq!(writers, vec![w.a.endpoint(), w.c.endpoint()]);
    let asked: Vec<[u8; 32]> = w.shelf.lock().unwrap().log[at..]
        .iter()
        .map(|(_, _, s)| *s)
        .collect();
    assert!(!asked.contains(&d_slot) && !asked.contains(&e_slot));
}

#[test]
fn groups_slots_an_expired_list_gives_no_view_so_nothing_is_written_or_read() {
    let w = World::new();
    let view = View::new(
        ACCOUNT,
        &w.list(),
        w.a.endpoint(),
        &|_| false,
        (NOT_AFTER, NOT_AFTER + 1),
    );
    assert_eq!(view.unwrap_err(), NoView::Expired);
    // At `not after` itself the list still counts.
    assert!(View::new(
        ACCOUNT,
        &w.list(),
        w.a.endpoint(),
        &|_| false,
        (NOT_AFTER, NOT_AFTER)
    )
    .is_ok());
    let off = View::new(
        ACCOUNT,
        &w.list(),
        w.e.endpoint(),
        &|_| false,
        (NOT_AFTER, NOW),
    );
    assert_eq!(off.unwrap_err(), NoView::NotListed);
}

#[tokio::test]
async fn groups_slots_quota_keeps_the_previous_generation_whole() {
    let w = World::new();
    let mut a = Side::default();
    let view = w.view(&w.a);
    let first = a.publish(&w, &w.a, &view, entries(60), &[]).await.unwrap();
    let count = a.state.current.as_ref().unwrap().count as usize;
    assert!(count > 2);
    let before: BTreeMap<[u8; 32], Vec<u8>> = w
        .shelf
        .lock()
        .unwrap()
        .slots
        .iter()
        .map(|(k, v)| (*k, v.sealed.clone()))
        .collect();
    let mut b = Side::default();
    b.read(&w, &w.b).await;

    // Room for two more slots: the new book needs more.
    w.shelf.lock().unwrap().quota = Some(before.len() + 2);
    let e = a
        .publish(&w, &w.a, &view, entries(61), &[])
        .await
        .unwrap_err();
    assert_eq!(e, GroupsError::Quota);
    let after: BTreeMap<[u8; 32], Vec<u8>> = w
        .shelf
        .lock()
        .unwrap()
        .slots
        .iter()
        .map(|(k, v)| (*k, v.sealed.clone()))
        .collect();
    assert_eq!(
        after, before,
        "nothing partial is left, nothing old is touched"
    );
    assert_eq!(
        a.state.current.as_ref().unwrap().generation,
        first.generation
    );
    let reads = b.read(&w, &w.b).await;
    let got = from(&reads, &w.a);
    assert_eq!(got.state, ReadState::Ok);
    assert_eq!(got.entries.len(), 60);

    // Once Plus stores again, the next publish goes through.
    w.shelf.lock().unwrap().quota = None;
    let p = a.publish(&w, &w.a, &view, entries(61), &[]).await.unwrap();
    assert!(p.generation > first.generation);
}

#[tokio::test]
async fn groups_slots_rate_limited_is_answered_with_its_wait_and_nothing_more_is_sent() {
    let w = World::new();
    let mut a = Side::default();
    w.shelf.lock().unwrap().rate_limit_next = Some(7);
    let e = a
        .publish(&w, &w.a, &w.view(&w.a), entries(3), &[])
        .await
        .unwrap_err();
    assert_eq!(e, GroupsError::RateLimited(7));
    let puts = w
        .shelf
        .lock()
        .unwrap()
        .log
        .iter()
        .filter(|(op, _, _)| *op == "put")
        .count();
    assert_eq!(puts, 1, "no loop: one write, refused");
}

#[tokio::test(start_paused = true)]
async fn groups_slots_one_retry_is_scheduled_and_a_newer_one_replaces_it() {
    let slots = Slots::in_dir(&std::env::temp_dir());
    let ran = Arc::new(AtomicUsize::new(0));
    for _ in 0..2 {
        let ran = ran.clone();
        slots.retry_once(std::time::Duration::from_secs(5), async move {
            ran.fetch_add(1, Ordering::SeqCst);
        });
    }
    tokio::time::sleep(std::time::Duration::from_secs(4)).await;
    assert_eq!(ran.load(Ordering::SeqCst), 0, "not before the wait");
    tokio::time::sleep(std::time::Duration::from_secs(60)).await;
    assert_eq!(ran.load(Ordering::SeqCst), 1, "once, the newer one");
}

#[tokio::test]
async fn groups_slots_thousands_of_entries_and_one_spanning_chunks_read_whole() {
    let w = World::new();
    let mut a = Side::default();
    let mut book = entries(3000);
    book.push(entry(9_999, 20_000));
    let p = a.publish(&w, &w.a, &w.view(&w.a), book, &[]).await.unwrap();
    assert!(a.state.current.as_ref().unwrap().count > 100);
    let mut b = Side::default();
    let reads = b.read(&w, &w.b).await;
    let got = from(&reads, &w.a);
    assert_eq!(got.state, ReadState::Ok);
    assert_eq!(got.entries.len(), 3001);
    let big = got
        .entries
        .iter()
        .find(|(e, _)| e.descriptor.len() == 20_000)
        .unwrap();
    assert_eq!(big.0.descriptor, vec![(9_999u32) as u8; 20_000]);
    assert_eq!(read_tickets(got), tickets_for(&p, &w.b));
}

#[tokio::test]
async fn groups_slots_a_missing_chunk_reads_incomplete_and_resumes() {
    let w = World::new();
    let mut a = Side::default();
    let view = w.view(&w.a);
    a.publish(&w, &w.a, &view, entries(40), &[]).await.unwrap();
    let mut b = Side::default();
    b.read(&w, &w.b).await;
    // A new generation whose second chunk is not there yet.
    a.publish(&w, &w.a, &view, entries(41), &[]).await.unwrap();
    let gen = a.state.current.clone().unwrap();
    let missing = gen.key.chunk_id(gen.generation, 1);
    let held = w.shelf.lock().unwrap().slots.remove(&missing).unwrap();

    let reads = b.read(&w, &w.b).await;
    let got = from(&reads, &w.a);
    assert_eq!(got.state, ReadState::Incomplete);
    assert_eq!(got.entries.len(), 40, "what was read before is kept");
    let seen = b.state.seen[&w.a.endpoint().0];

    w.shelf.lock().unwrap().slots.insert(missing, held);
    let reads = b.read(&w, &w.b).await;
    let got = from(&reads, &w.a);
    assert_eq!(got.state, ReadState::Ok);
    assert_eq!(got.entries.len(), 41);
    assert!(b.state.seen[&w.a.endpoint().0] > seen);
}

#[tokio::test]
async fn groups_slots_an_older_recipient_slot_replayed_is_refused() {
    let w = World::new();
    let mut a = Side::default();
    let view = w.view(&w.a);
    a.publish(&w, &w.a, &view, entries(2), &[]).await.unwrap();
    let slot = w.recipient(&w.a, &w.b);
    let old = w.sealed(&slot).unwrap();
    a.publish(&w, &w.a, &view, entries(3), &[]).await.unwrap();
    let mut b = Side::default();
    assert_eq!(from(&b.read(&w, &w.b).await, &w.a).entries.len(), 3);
    // Plus serves the old slot again.
    w.shelf.lock().unwrap().slots.get_mut(&slot).unwrap().sealed = old;
    let reads = b.read(&w, &w.b).await;
    let got = from(&reads, &w.a);
    assert_eq!(got.state, ReadState::Incomplete);
    assert_eq!(got.entries.len(), 3, "the newer book is kept");
}

#[tokio::test]
async fn groups_slots_unchanged_slots_fetch_no_chunks() {
    let w = World::new();
    let mut a = Side::default();
    a.publish(&w, &w.a, &w.view(&w.a), entries(40), &[])
        .await
        .unwrap();
    let mut b = Side::default();
    b.read(&w, &w.b).await;
    let at = w.requests();
    let reads = b.read(&w, &w.b).await;
    assert_eq!(from(&reads, &w.a).state, ReadState::Ok);
    // One get per writer's recipient slot (A and C), no chunk.
    assert_eq!(w.requests() - at, 2);
}

#[tokio::test]
async fn groups_slots_a_link_that_moves_mid_publish_sends_and_saves_no_more() {
    let w = World::new();
    let dir = temp_dir("moved");
    let slots = Slots::in_dir(&dir);
    let held = AtomicBool::new(true);
    let still = || held.load(Ordering::SeqCst);
    let view = w.view(&w.a);
    // The link moves after the second write.
    let mem = Counting {
        inner: w.dir(&w.a),
        writes: AtomicUsize::new(0),
        flip_after: 2,
        held: &held,
    };
    let run = Run {
        dir: &mem,
        view: &view,
        agreement: &w.a.agreement,
        link: [1; ID_LEN],
        key: &[7; 32],
        still: &still,
    };
    let e = slots.publish(&run, entries(60), &[]).await.unwrap_err();
    assert_eq!(e, GroupsError::Moved);
    assert_eq!(
        mem.writes.load(Ordering::SeqCst),
        2,
        "nothing after the move"
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// A directory whose link moves after `flip_after` writes: like
/// [`PlusDir`], nothing is sent once it no longer holds.
struct Counting<'a> {
    inner: MemDir,
    writes: AtomicUsize,
    flip_after: usize,
    held: &'a AtomicBool,
}

impl Counting<'_> {
    fn gate(&self) -> Result<(), GroupsError> {
        if !self.held.load(Ordering::SeqCst) {
            return Err(GroupsError::Moved);
        }
        if self.writes.fetch_add(1, Ordering::SeqCst) + 1 >= self.flip_after {
            self.held.store(false, Ordering::SeqCst);
        }
        Ok(())
    }
}

impl Dir for Counting<'_> {
    async fn get(&self, slot: &[u8; 32]) -> Result<Option<Vec<u8>>, GroupsError> {
        self.inner.get(slot).await
    }
    async fn put(&self, slot: &[u8; 32], v: u64, s: &[u8]) -> Result<Put, GroupsError> {
        self.gate()?;
        self.inner.put(slot, v, s).await
    }
    async fn version(&self, slot: &[u8; 32]) -> Result<u64, GroupsError> {
        self.inner.version(slot).await
    }
    async fn delete(&self, slot: &[u8; 32]) -> Result<(), GroupsError> {
        self.gate()?;
        self.inner.delete(slot).await
    }
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "mousse-groups-slots-{tag}-{}-{}",
        std::process::id(),
        hex(&random_bytes::<4>())
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[tokio::test]
async fn groups_slots_seeds_survive_a_restart_and_a_new_link_gets_new_ones() {
    let w = World::new();
    let dir = temp_dir("restart");
    let still = || true;
    let view = w.view(&w.a);
    let mem = w.dir(&w.a);
    let run = |link: [u8; ID_LEN], key: &'static [u8; 32]| Run {
        dir: &mem,
        view: &view,
        agreement: &w.a.agreement,
        link,
        key,
        still: &still,
    };
    let first = Slots::in_dir(&dir)
        .publish(&run([1; ID_LEN], &[7; 32]), entries(3), &[])
        .await
        .unwrap();
    // A restart: the same link reads its sealed state back.
    let at = w.requests();
    let again = Slots::in_dir(&dir)
        .publish(&run([1; ID_LEN], &[7; 32]), entries(3), &[])
        .await
        .unwrap();
    assert_eq!(w.requests(), at, "nothing written after a restart");
    assert_eq!(tickets_for(&first, &w.b), tickets_for(&again, &w.b));
    // The file holds no secret in the clear.
    let file = std::fs::read(dir.join(FILE)).unwrap();
    for (_, secret) in tickets_for(&first, &w.b) {
        assert!(!file.windows(32).any(|x| x == secret));
    }
    // Another link (another sealing key) opens nothing of the old state.
    let fresh = Store::in_dir(&dir).load(&[8; 32]);
    assert!(fresh.readers.is_empty() && fresh.current.is_none());
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn groups_slots_secrets_never_reach_errors_logs_or_debug() {
    LINES.with(|l| l.borrow_mut().clear());
    let w = World::new();
    let mut a = Side::default();
    let view = w.view(&w.a);
    let p = a.publish(&w, &w.a, &view, entries(5), &[]).await.unwrap();
    let mut secrets: Vec<Vec<u8>> = Vec::new();
    for (_, tickets) in &p.readers {
        secrets.extend(tickets.iter().map(|t| t.secret.to_vec()));
    }
    let g = a.state.current.clone().unwrap();
    secrets.push(g.key.as_bytes().to_vec());
    secrets.extend(a.state.readers.iter().map(|r| r.seed.as_bytes().to_vec()));
    secrets.extend(entries(5).iter().map(|e| e.tag_key.to_vec()));

    // A successful read, with its entries, formatted whole.
    let mut ok_reader = Side::default();
    let ok_reads = ok_reader.read(&w, &w.b).await;
    assert_eq!(from(&ok_reads, &w.a).entries.len(), 5);
    // Errors of every kind, and the log lines they and refusals leave.
    let mut texts = vec![
        format!("{p:?}"),
        format!("{:?}", a.state),
        format!("{ok_reads:?}"),
        format!("{:?}", ok_reader.state),
    ];
    w.shelf.lock().unwrap().quota = Some(0);
    let e = a
        .publish(&w, &w.a, &view, entries(6), &[])
        .await
        .unwrap_err();
    texts.push(format!("{e} {e:?} {}", e.word()));
    w.shelf.lock().unwrap().quota = None;
    w.shelf.lock().unwrap().rate_limit_next = Some(3);
    let e = a
        .publish(&w, &w.a, &view, entries(7), &[])
        .await
        .unwrap_err();
    texts.push(format!("{e} {e:?}"));
    // A recipient slot that does not open, and a state that cannot be saved.
    let slot = w.recipient(&w.a, &w.b);
    w.shelf.lock().unwrap().slots.get_mut(&slot).unwrap().sealed[30] ^= 1;
    let mut b = Side::default();
    let reads = b.read(&w, &w.b).await;
    texts.push(format!("{reads:?}"));
    // A file where the folder should be.
    let dir = temp_dir("unsaved");
    std::fs::write(dir.join("file"), b"").unwrap();
    let bad = Store {
        path: dir.join("file").join(FILE),
    };
    let e = bad.save(&[1; 32], &a.state).unwrap_err();
    texts.push(format!("{e} {e:?}"));
    let _ = std::fs::remove_dir_all(dir);
    LINES.with(|l| texts.extend(l.borrow().iter().cloned()));
    assert!(texts.len() > 6);
    let all = texts.join("\n");
    for s in &secrets {
        for form in [hex(s), super::super::spaces::b64(s), format!("{s:?}")] {
            assert!(
                !all.contains(&form),
                "a secret reached an error, log line or Debug"
            );
        }
    }
}

/// The directory over the wire: Plus's own stand-in (`dir/put`, `dir/get`,
/// `dir/delete`, its slot allowance and its `429`).
#[tokio::test]
async fn groups_slots_publish_and_read_over_the_plus_stand_in() {
    let standin = super::super::plus_standin::PlusStandIn::start();
    let folder = super::super::tests::temp_dir("groups-wire");
    let (plus, _events) = super::super::tests::linked(&standin, &folder).await;
    let link = plus.endpoint_id().unwrap();
    let still = || plus.endpoint_id() == Some(link);
    let dir = PlusDir {
        plus: &plus,
        link,
        still: &still,
    };
    let w = World::new();
    let view = w.view(&w.a);
    let slots = Slots::in_dir(&folder);
    let run = Run {
        dir: &dir,
        view: &view,
        agreement: &w.a.agreement,
        link,
        key: &[3; 32],
        still: &still,
    };
    let p = slots.publish(&run, entries(3), &[]).await.unwrap();
    let read_b = || async {
        let (mut state, mut cache) = (State::default(), BTreeMap::new());
        let mut save = |_: &State| Ok(());
        let view = w.view(&w.b);
        read(
            &dir,
            &view,
            &w.b.agreement,
            &mut state,
            &mut cache,
            &mut save,
            None,
        )
        .await
        .unwrap()
        .writers
    };
    let reads = read_b().await;
    assert_eq!(from(&reads, &w.a).state, ReadState::Ok);
    assert_eq!(read_tickets(from(&reads, &w.a)), tickets_for(&p, &w.b));
    assert_eq!(from(&reads, &w.c).state, ReadState::None, "C wrote nothing");

    standin.rate_limit_next("/v1/dir/put", Some(9), 9);
    let e = slots.publish(&run, entries(4), &[]).await.unwrap_err();
    assert_eq!(e, GroupsError::RateLimited(9));

    // A book larger than the stand-in's slot allowance per endpoint.
    let e = slots.publish(&run, entries(2000), &[]).await.unwrap_err();
    assert_eq!(e, GroupsError::Quota);
    let reads = read_b().await;
    assert_eq!(from(&reads, &w.a).state, ReadState::Ok);
    assert_eq!(from(&reads, &w.a).entries.len(), 3, "the old book is whole");
    let _ = std::fs::remove_dir_all(folder);
}

/// `c`'s view of the whole list with `blocked` blocked here.
fn view_blocking(w: &World, c: &Computer, blocked: &[&Computer]) -> View {
    let ids: Vec<_> = blocked.iter().map(|b| b.statement.identity).collect();
    View::new(
        ACCOUNT,
        &w.list(),
        c.endpoint(),
        &|id| ids.contains(id),
        (NOT_AFTER, NOW),
    )
    .unwrap()
}

#[tokio::test]
async fn groups_slots_a_reader_blocked_then_unblocked_reads_the_new_seed_and_offers() {
    let w = World::new();
    let mut a = Side::default();
    let first = a
        .publish(&w, &w.a, &w.view(&w.a), entries(3), &[])
        .await
        .unwrap();
    let mut b = Side::default();
    let before = b.read_of(&w, &w.b, &w.list()).await;
    assert_eq!(read_tickets(from(&before, &w.a)), tickets_for(&first, &w.b));

    // A blocks B: a new book, and B's slot cleared but kept.
    let blocked = a
        .publish(&w, &w.a, &view_blocking(&w, &w.a, &[&w.b]), entries(3), &[])
        .await
        .unwrap();
    assert!(blocked
        .readers
        .iter()
        .all(|(r, _)| r.endpoint != w.b.endpoint()));
    assert!(
        w.sealed(&w.recipient(&w.a, &w.b)).is_some(),
        "kept, not deleted"
    );
    let cleared = b.read_of(&w, &w.b, &w.list()).await;
    assert_eq!(from(&cleared, &w.a).state, ReadState::Ok);
    assert!(
        from(&cleared, &w.a).entries.is_empty(),
        "no offers while blocked"
    );

    // Unblocked: B reads A's offers again, under a new seed, never refused
    // as older than what it saw.
    let again = a
        .publish(&w, &w.a, &w.view(&w.a), entries(3), &[])
        .await
        .unwrap();
    let after = b.read_of(&w, &w.b, &w.list()).await;
    let got = from(&after, &w.a);
    assert_eq!(got.state, ReadState::Ok);
    assert_eq!(got.entries.len(), 3);
    assert_eq!(read_tickets(got), tickets_for(&again, &w.b));
    assert_ne!(
        tickets_for(&again, &w.b),
        tickets_for(&first, &w.b),
        "a new seed"
    );
}

#[tokio::test]
async fn groups_slots_a_writer_that_lost_its_state_writes_above_every_old_sequence() {
    let w = World::new();
    let dir = temp_dir("lost");
    let still = || true;
    let view = w.view(&w.a);
    let mem = w.dir(&w.a);
    let run = Run {
        dir: &mem,
        view: &view,
        agreement: &w.a.agreement,
        link: [1; ID_LEN],
        key: &[7; 32],
        still: &still,
    };
    Slots::in_dir(&dir)
        .publish(&run, entries(2), &[])
        .await
        .unwrap();
    let mut b = Side::default();
    let seen = from(&b.read(&w, &w.b).await, &w.a).sequence.unwrap();
    // The state file is lost: the next state starts at the wall clock.
    std::fs::remove_file(dir.join(FILE)).unwrap();
    assert!(State::fresh().next_sequence > seen);
    Slots::in_dir(&dir)
        .publish(&run, entries(5), &[])
        .await
        .unwrap();
    let reads = b.read(&w, &w.b).await;
    let got = from(&reads, &w.a);
    assert_eq!(got.state, ReadState::Ok, "not refused as older");
    assert_eq!(got.entries.len(), 5);
    assert!(got.sequence.unwrap() > seen);
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn groups_slots_the_helper_rotates_on_its_own_when_a_reader_leaves_or_is_blocked() {
    let w = World::new();
    let mut a = Side::default();
    a.publish(&w, &w.a, &w.view(&w.a), entries(30), &[])
        .await
        .unwrap();
    let old = a.state.current.clone().unwrap();
    let mut save = |_: &State| Ok(());
    // Nothing changed: nothing written.
    let at = w.requests();
    assert!(!rotate(
        &w.dir(&w.a),
        &w.view(&w.a),
        &w.a.agreement,
        &mut a.state,
        &mut save
    )
    .await
    .unwrap());
    assert_eq!(w.requests(), at);

    // C leaves the list: a new generation under a new key, C's slot gone.
    let list: Vec<MemberStatement> = w
        .list()
        .into_iter()
        .filter(|m| m.endpoint != w.c.endpoint())
        .collect();
    let view = w.view_of(&w.a, &list);
    assert!(
        rotate(&w.dir(&w.a), &view, &w.a.agreement, &mut a.state, &mut save)
            .await
            .unwrap()
    );
    let new = a.state.current.clone().unwrap();
    assert_eq!(new.generation, old.generation + 1);
    assert!(w.sealed(&w.recipient(&w.a, &w.c)).is_none());
    // The old book key opens none of the new chunks.
    let chunk = w.sealed(&new.key.chunk_id(new.generation, 0)).unwrap();
    assert!(pairmail::open(&old.key.chunk_key(), &chunk).is_err());
    assert!(pairmail::open(&new.key.chunk_key(), &chunk).is_ok());
    // B still reads the whole book.
    let mut b = Side::default();
    let reads = b.read_of(&w, &w.b, &list).await;
    assert_eq!(from(&reads, &w.a).entries.len(), 30);

    // B blocked here: rotated again, B's slot cleared.
    let b_id = w.b.statement.identity;
    let view = View::new(
        ACCOUNT,
        &list,
        w.a.endpoint(),
        &|id| *id == b_id,
        (NOT_AFTER, NOW),
    )
    .unwrap();
    assert!(
        rotate(&w.dir(&w.a), &view, &w.a.agreement, &mut a.state, &mut save)
            .await
            .unwrap()
    );
    assert_eq!(
        a.state.current.as_ref().unwrap().generation,
        new.generation + 1
    );
    let reads = b.read_of(&w, &w.b, &list).await;
    assert!(from(&reads, &w.a).entries.is_empty());
    // Once cleared, nothing more to do.
    assert!(
        !rotate(&w.dir(&w.a), &view, &w.a.agreement, &mut a.state, &mut save)
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn groups_slots_forget_during_an_op_discards_its_result_and_saves_nothing() {
    let w = World::new();
    let dir = temp_dir("forget");
    let slots = Slots::in_dir(&dir);
    let still = || true;
    let view = w.view(&w.a);
    let mem = Forgetting {
        inner: w.dir(&w.a),
        slots: &slots,
        writes: AtomicUsize::new(0),
    };
    let run = Run {
        dir: &mem,
        view: &view,
        agreement: &w.a.agreement,
        link: [1; ID_LEN],
        key: &[7; 32],
        still: &still,
    };
    let e = slots.publish(&run, entries(3), &[]).await.unwrap_err();
    assert_eq!(e, GroupsError::Moved, "the op's result is discarded");
    assert!(!dir.join(FILE).exists(), "nothing saved after the forget");
    // The next op starts from nothing (a new seed for B).
    let plain = w.dir(&w.a);
    let run = Run {
        dir: &plain,
        view: &view,
        agreement: &w.a.agreement,
        link: [1; ID_LEN],
        key: &[7; 32],
        still: &still,
    };
    let p = slots.publish(&run, entries(3), &[]).await.unwrap();
    assert_eq!(p.readers.len(), 2);
    let _ = std::fs::remove_dir_all(dir);
}

/// A directory that forgets the slots' state at its second write, as a new
/// link would while the op is in flight.
struct Forgetting<'a> {
    inner: MemDir,
    slots: &'a Slots,
    writes: AtomicUsize,
}

impl Dir for Forgetting<'_> {
    async fn get(&self, slot: &[u8; 32]) -> Result<Option<Vec<u8>>, GroupsError> {
        self.inner.get(slot).await
    }
    async fn put(&self, slot: &[u8; 32], v: u64, s: &[u8]) -> Result<Put, GroupsError> {
        if self.writes.fetch_add(1, Ordering::SeqCst) == 1 {
            self.slots.forget();
        }
        self.inner.put(slot, v, s).await
    }
    async fn version(&self, slot: &[u8; 32]) -> Result<u64, GroupsError> {
        self.inner.version(slot).await
    }
    async fn delete(&self, slot: &[u8; 32]) -> Result<(), GroupsError> {
        self.inner.delete(slot).await
    }
}

#[tokio::test]
async fn groups_slots_a_failed_save_keeps_what_was_read() {
    let w = World::new();
    let mut a = Side::default();
    a.publish(&w, &w.a, &w.view(&w.a), entries(4), &[])
        .await
        .unwrap();
    let (mut state, mut cache) = (State::default(), BTreeMap::new());
    let mut save = |_: &State| Err(GroupsError::Store);
    let pass = read(
        &w.dir(&w.b),
        &w.view(&w.b),
        &w.b.agreement,
        &mut state,
        &mut cache,
        &mut save,
        None,
    )
    .await
    .unwrap();
    assert!(pass.save_failed);
    assert_eq!(from(&pass.writers, &w.a).entries.len(), 4);
    // A link that moved still drops the pass.
    let mut moved = |_: &State| Err(GroupsError::Moved);
    let (mut state, mut cache) = (State::default(), BTreeMap::new());
    let e = read(
        &w.dir(&w.b),
        &w.view(&w.b),
        &w.b.agreement,
        &mut state,
        &mut cache,
        &mut moved,
        None,
    )
    .await
    .unwrap_err();
    assert_eq!(e, GroupsError::Moved);
}
