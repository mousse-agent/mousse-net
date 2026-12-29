//! When to read which writer's Groups slots, from Plus's account event
//! stream (`dir` frames, mousse-plus#260 draft): a state machine with no
//! I/O and no clock. The caller (`app::groups_ops`) feeds it the stream's
//! connects and frames and the list's changes, reads the writers it names,
//! and reports each read back.
//!
//! - A `dir` frame `{seq, writer}` for a writer on the online-verified
//!   list whose value differs from the last one seen (lower included) asks
//!   for a read of that writer. Writers off the list are ignored.
//! - Each stream opens with a replay of every writer's value, ended by a
//!   marker (`{1: "dir", 2: 0}`, sent even with no writer frame). On the
//!   marker every listed writer's replayed value (0 when no frame came for
//!   it) is compared with the last one seen, and read when they differ. A
//!   value that fell to 0 (the writer's slots are gone) is read, which
//!   shows `none`, and its last value is forgotten.
//! - The first connect of this helper run reads every listed writer once
//!   (a restart: nothing seen yet). If no `dir` frame of any kind comes by
//!   the time a connect settles (an older Plus), every listed writer is
//!   read once; silence never counts as "no change". A marker after that
//!   reads only writers whose value differs.
//! - A failed read (Plus error, incomplete book) keeps that writer dirty:
//!   it is read again on its next frame, the next connect, or the next
//!   list change. Nothing here repeats on a timer.
//! - A writer that leaves the list is forgotten (its last value and dirty
//!   mark), and the caller drops what was read of it.
//! - A new link or account starts a new watch (the caller's job), so
//!   nothing of the old one carries over.

use std::collections::{BTreeMap, BTreeSet};

/// A writer's endpoint.
pub type Writer = [u8; 16];

/// The reading state for one Plus link.
#[derive(Debug, Default)]
pub struct DirWatch {
    /// The last `dir` value seen per writer.
    last: BTreeMap<Writer, u64>,
    /// Writers to read again: changed, and not read whole since.
    dirty: BTreeSet<Writer>,
    /// The first connect of this watch has been seen.
    started: bool,
    /// The stream is up.
    connected: bool,
    /// On this connect: a `dir` frame came; every writer was read.
    saw_dir: bool,
    read_all: bool,
    /// The values replayed on this connect.
    replayed: BTreeMap<Writer, u64>,
    /// The listed writers as last taken in whole (a read of all, or a list
    /// change): a writer listed since is read when the list changes.
    known: BTreeSet<Writer>,
    /// The last `dir` value of writers not (yet) on the list.
    unlisted: BTreeMap<Writer, u64>,
}

impl DirWatch {
    pub fn new() -> Self {
        Self::default()
    }

    /// The stream is dialing: a new connect begins.
    pub fn connecting(&mut self) {
        self.connected = false;
        self.saw_dir = false;
        self.read_all = false;
        self.replayed.clear();
    }

    /// The stream dropped: the next `connected` is a new connect, whether
    /// or not `connecting` comes first.
    pub fn disconnected(&mut self) {
        self.connecting();
    }

    /// Whether the stream is up.
    pub fn is_connected(&self) -> bool {
        self.connected
    }

    /// The stream is up (repeated `connected` states on one connect ask
    /// nothing). The first connect of the watch reads every listed writer;
    /// a later one reads what is still dirty. The caller then lets the
    /// connect settle and calls [`DirWatch::settled`].
    pub fn connected(&mut self, listed: &BTreeSet<Writer>) -> Vec<Writer> {
        if self.connected {
            return Vec::new();
        }
        self.connected = true;
        if !self.started && !listed.is_empty() {
            return self.all(listed);
        }
        self.retry(listed)
    }

    /// The connect settled: with no `dir` frame on it (an older Plus),
    /// every listed writer is read once.
    pub fn settled(&mut self, listed: &BTreeSet<Writer>) -> Vec<Writer> {
        if !self.connected || self.saw_dir || self.read_all {
            return Vec::new();
        }
        self.all(listed)
    }

    /// A `dir` frame: the writer to read, if any.
    pub fn dir(&mut self, writer: Writer, seq: u64, listed: &BTreeSet<Writer>) -> Option<Writer> {
        self.saw_dir = true;
        if !listed.contains(&writer) {
            // Kept for when it is listed (it is read then anyway).
            self.unlisted.insert(writer, seq);
            return None;
        }
        self.replayed.insert(writer, seq);
        if self.last.insert(writer, seq) != Some(seq) {
            self.dirty.insert(writer);
        }
        self.dirty.contains(&writer).then_some(writer)
    }

    /// The end of the opening replay: every listed writer whose replayed
    /// value (0 without a frame) differs from the last one seen is read,
    /// with every writer still dirty. On the first connect of the watch,
    /// every listed writer.
    pub fn replay_end(&mut self, listed: &BTreeSet<Writer>) -> Vec<Writer> {
        self.saw_dir = true;
        if !self.started && !listed.is_empty() {
            return self.all(listed);
        }
        for w in listed {
            let replayed = self.replayed.get(w).copied().unwrap_or(0);
            let last = self.last.get(w).copied().unwrap_or(0);
            if replayed == last {
                continue;
            }
            if replayed == 0 {
                // Its slots are gone: read once (`none`), then nothing kept.
                self.last.remove(w);
            } else {
                self.last.insert(*w, replayed);
            }
            self.dirty.insert(*w);
        }
        self.retry(listed)
    }

    /// The online-verified list changed (or went): writers that left are
    /// forgotten and returned in `.1`; writers newly listed, and dirty ones
    /// still listed, are read (`.0`). A list that arrives after the first
    /// connect is all new: every writer is read.
    pub fn list_changed(&mut self, listed: &BTreeSet<Writer>) -> (Vec<Writer>, Vec<Writer>) {
        let newly: Vec<Writer> = listed.difference(&self.known).copied().collect();
        for w in &newly {
            if let Some(seq) = self.unlisted.remove(w) {
                self.last.insert(*w, seq);
            }
            self.dirty.insert(*w);
        }
        if !newly.is_empty() && newly.len() == listed.len() {
            // Every listed writer is read: as a first connect would.
            self.started = true;
            self.read_all = true;
        }
        self.known = listed.clone();
        let gone: Vec<Writer> = self
            .last
            .keys()
            .chain(self.dirty.iter())
            .filter(|w| !listed.contains(*w))
            .copied()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        for w in &gone {
            self.last.remove(w);
            self.dirty.remove(w);
        }
        (self.retry(listed), gone)
    }

    /// Frames were lost on the way (the signal queue overflowed): every
    /// listed writer is read once.
    pub fn lagged(&mut self, listed: &BTreeSet<Writer>) -> Vec<Writer> {
        self.all(listed)
    }

    /// A read of `writer` ended: whole (`ok`), or to be read again on its
    /// next trigger.
    pub fn done(&mut self, writer: Writer, ok: bool) {
        if ok {
            self.dirty.remove(&writer);
        }
    }

    /// The writers still to read, for the one retry after `rate_limited`.
    pub fn retry(&self, listed: &BTreeSet<Writer>) -> Vec<Writer> {
        self.dirty.intersection(listed).copied().collect()
    }

    /// The last `dir` value seen for `writer`.
    pub fn seq(&self, writer: &Writer) -> Option<u64> {
        self.last.get(writer).copied()
    }

    /// Read every listed writer. With none listed (no list verified yet)
    /// nothing counts as read: the list's arrival reads them.
    fn all(&mut self, listed: &BTreeSet<Writer>) -> Vec<Writer> {
        if listed.is_empty() {
            return Vec::new();
        }
        self.started = true;
        self.read_all = true;
        self.known = listed.clone();
        self.dirty.extend(listed.iter().copied());
        listed.iter().copied().collect()
    }
}

/// `groups.slots.changed`: only the writer, its `dir` value (`null` when
/// none came), the account tag and the link. No Group or member id,
/// descriptor, ticket or tag data.
pub fn changed_event(
    writer: &Writer,
    seq: Option<u64>,
    account: &str,
    link: Option<u64>,
) -> serde_json::Value {
    serde_json::json!({
        "ev": "groups.slots.changed",
        "writer": mousse_net_io::store::hex(writer),
        "seq": seq,
        "account": account,
        "link": link,
    })
}

#[cfg(test)]
#[path = "groups_dir_tests.rs"]
mod tests;
