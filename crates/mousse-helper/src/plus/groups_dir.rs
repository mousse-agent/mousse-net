//! When to read which writer's Groups slots, from Plus's account event
//! stream (`dir` frames, mousse-plus#260 draft): a state machine with no
//! I/O and no clock. The caller (`app::groups_ops`) feeds it the stream's
//! connects and frames and the list's changes, reads the writers it names,
//! and reports each read back.
//!
//! - A `dir` frame `{seq, writer}` for a writer on the online-verified
//!   list whose value differs from the last one seen (lower included) asks
//!   for a read of that writer. Writers off the list are ignored.
//! - The first connect of this helper run reads every listed writer once
//!   (a restart: nothing seen yet). On a later connect, if no `dir` frame
//!   came by the time it settles (an older Plus), every listed writer is
//!   read once; silence never counts as "no change".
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
    }

    /// The stream dropped.
    pub fn disconnected(&mut self) {
        self.connected = false;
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
        if !self.started {
            self.started = true;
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
        if !listed.contains(&writer) {
            return None;
        }
        self.saw_dir = true;
        if self.last.insert(writer, seq) != Some(seq) {
            self.dirty.insert(writer);
        }
        self.dirty.contains(&writer).then_some(writer)
    }

    /// The online-verified list changed (or went): writers that left are
    /// forgotten and returned in `.1`; dirty ones still listed are read
    /// again (`.0`).
    pub fn list_changed(&mut self, listed: &BTreeSet<Writer>) -> (Vec<Writer>, Vec<Writer>) {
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

    fn all(&mut self, listed: &BTreeSet<Writer>) -> Vec<Writer> {
        self.read_all = true;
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
