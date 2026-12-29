//! When Groups slots are read, from the stream's connects and `dir`
//! frames and the list's changes.

use super::*;

const A: Writer = [0xa; 16];
const B: Writer = [0xb; 16];
const C: Writer = [0xc; 16];

fn listed(ws: &[Writer]) -> BTreeSet<Writer> {
    ws.iter().copied().collect()
}

/// A watch past its first connect, with every writer read whole.
fn settled_watch(l: &BTreeSet<Writer>) -> DirWatch {
    let mut w = DirWatch::new();
    w.connecting();
    for x in w.connected(l) {
        w.done(x, true);
    }
    w
}

#[test]
fn groups_slots_a_restart_reads_every_listed_writer_once() {
    let l = listed(&[A, B]);
    let mut w = DirWatch::new();
    w.connecting();
    assert_eq!(w.connected(&l), vec![A, B]);
    // More `connected` states on the same connect ask nothing.
    assert!(w.connected(&l).is_empty());
    // Already read on this connect: settling reads nothing more.
    assert!(w.settled(&l).is_empty());
}

#[test]
fn groups_slots_an_older_plus_reads_every_writer_once_per_connect_and_never_without_one() {
    let l = listed(&[A, B]);
    let mut w = settled_watch(&l);
    // No `dir` frame came on this connect.
    assert!(
        w.settled(&l).is_empty(),
        "already read all on the first connect"
    );
    w.disconnected();
    assert!(w.settled(&l).is_empty(), "no connect: no read");
    w.connecting();
    assert!(w.connected(&l).is_empty(), "nothing dirty");
    assert_eq!(w.settled(&l), vec![A, B], "one read of every writer");
    for x in [A, B] {
        w.done(x, true);
    }
    assert!(w.settled(&l).is_empty(), "once per connect");
}

#[test]
fn groups_slots_dir_frames_read_only_the_writers_that_changed() {
    let l = listed(&[A, B]);
    let mut w = settled_watch(&l);
    w.connecting();
    assert!(w.connected(&l).is_empty());
    assert_eq!(w.dir(A, 3, &l), Some(A));
    w.done(A, true);
    assert_eq!(w.dir(A, 3, &l), None, "the same value: no read");
    assert!(w.settled(&l).is_empty(), "frames came: no read of all");
    // A lower value is a change too (a Plus restore).
    assert_eq!(w.dir(A, 1, &l), Some(A));
}

#[test]
fn groups_slots_a_missed_frame_is_caught_up_on_reconnect() {
    let l = listed(&[A, B]);
    let mut w = settled_watch(&l);
    w.connecting();
    w.connected(&l);
    assert_eq!(w.dir(B, 2, &l), Some(B));
    w.done(B, true);
    // The frame B 3 is lost with the connection; Plus replays the newest
    // value on the next subscribe.
    w.disconnected();
    w.connecting();
    w.connected(&l);
    assert_eq!(w.dir(A, 0, &l), Some(A), "first value seen for A");
    w.done(A, true);
    assert_eq!(w.dir(B, 3, &l), Some(B), "the replayed value differs");
}

#[test]
fn groups_slots_a_failed_read_is_retried_on_the_next_trigger() {
    let l = listed(&[A, B]);
    let mut w = settled_watch(&l);
    w.connecting();
    w.connected(&l);
    assert_eq!(w.dir(A, 5, &l), Some(A));
    w.done(A, false);
    // The next frame for A, even at the same value.
    assert_eq!(w.dir(A, 5, &l), Some(A));
    w.done(A, false);
    // The next list change.
    assert_eq!(w.list_changed(&l).0, vec![A]);
    // The next connect.
    w.disconnected();
    w.connecting();
    assert_eq!(w.connected(&l), vec![A]);
    w.done(A, true);
    assert!(w.retry(&l).is_empty());
    assert_eq!(w.dir(A, 5, &l), None, "read whole: done");
}

#[test]
fn groups_slots_a_writer_that_leaves_the_list_is_forgotten_and_never_read() {
    let l = listed(&[A, B]);
    let mut w = settled_watch(&l);
    w.connecting();
    w.connected(&l);
    assert_eq!(w.dir(B, 4, &l), Some(B));
    w.done(B, false);
    let without_b = listed(&[A]);
    let (read, gone) = w.list_changed(&without_b);
    assert!(read.is_empty());
    assert_eq!(gone, vec![B]);
    assert_eq!(w.seq(&B), None, "its last value is forgotten");
    assert_eq!(w.dir(B, 5, &without_b), None, "off the list: never read");
    assert_eq!(w.dir(C, 1, &without_b), None);
    w.disconnected();
    w.connecting();
    assert!(!w.connected(&without_b).contains(&B));
    assert!(!w.settled(&without_b).contains(&B));
}

#[test]
fn groups_slots_nothing_is_read_without_a_frame_a_connect_or_a_list_change() {
    let l = listed(&[A, B]);
    let mut w = settled_watch(&l);
    w.connecting();
    w.connected(&l);
    w.dir(A, 1, &l);
    w.done(A, true);
    // Nothing dirty: whatever is asked for retries reads nothing, and the
    // watch has no clock of its own.
    assert!(w.retry(&l).is_empty());
    assert!(w.list_changed(&l).0.is_empty());
    assert!(w.settled(&l).is_empty());
}

#[test]
fn groups_slots_a_new_link_starts_a_new_watch() {
    let l = listed(&[A]);
    let mut w = settled_watch(&l);
    w.connecting();
    w.connected(&l);
    w.dir(A, 9, &l);
    // Our own unlink or another account: the caller starts over, so the
    // next connect reads every writer again and nothing old counts.
    let mut w = DirWatch::new();
    assert_eq!(w.seq(&A), None);
    w.connecting();
    assert_eq!(w.connected(&l), vec![A]);
}

#[test]
fn groups_slots_changed_events_carry_no_group_or_secret_data() {
    let v = changed_event(&A, Some(3), "abcd", Some(2));
    let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, vec!["account", "ev", "link", "seq", "writer"]);
    assert_eq!(v["writer"], mousse_net_io::store::hex(&A));
    assert_eq!(v["ev"], "groups.slots.changed");
}
