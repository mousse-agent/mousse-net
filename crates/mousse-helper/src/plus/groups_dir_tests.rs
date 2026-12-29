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

/// A watch past its first connect that has seen `values` (all read whole).
fn watch_with(l: &BTreeSet<Writer>, values: &[(Writer, u64)]) -> DirWatch {
    let mut w = settled_watch(l);
    for (x, seq) in values {
        if let Some(x) = w.dir(*x, *seq, l) {
            w.done(x, true);
        }
    }
    w.disconnected();
    w
}

#[test]
fn groups_slots_a_marker_with_no_writer_frames_reads_writers_whose_slots_went() {
    let l = listed(&[A, B]);
    let mut w = watch_with(&l, &[(A, 4)]);
    w.connecting();
    assert!(w.connected(&l).is_empty());
    // Nothing replayed: A's slots are gone (0), B had none (0 = 0).
    assert_eq!(w.replay_end(&l), vec![A]);
    w.done(A, true);
    assert_eq!(w.seq(&A), None, "its state is dropped");
    assert!(w.settled(&l).is_empty(), "the marker cancels the fallback");
}

#[test]
fn groups_slots_a_marker_after_replay_frames_reads_only_the_changed_writers() {
    let l = listed(&[A, B, C]);
    let mut w = watch_with(&l, &[(A, 2), (B, 5), (C, 1)]);
    w.connecting();
    assert!(w.connected(&l).is_empty());
    assert_eq!(w.dir(A, 2, &l), None, "A unchanged");
    assert_eq!(w.dir(B, 6, &l), Some(B), "B changed: read at once");
    w.done(B, true);
    // C sent no frame: it fell to 0.
    assert_eq!(w.replay_end(&l), vec![C]);
}

#[test]
fn groups_slots_a_new_plus_reads_only_changed_writers_per_connect() {
    let l = listed(&[A, B]);
    let mut w = watch_with(&l, &[(A, 1), (B, 1)]);
    w.connecting();
    assert!(w.connected(&l).is_empty());
    assert_eq!(w.dir(A, 1, &l), None);
    assert_eq!(w.dir(B, 1, &l), None);
    assert!(w.replay_end(&l).is_empty(), "nothing changed: nothing read");
    assert!(w.settled(&l).is_empty());
}

#[test]
fn groups_slots_an_older_plus_falls_back_to_reading_every_writer() {
    let l = listed(&[A, B]);
    let mut w = watch_with(&l, &[(A, 1)]);
    w.connecting();
    assert!(w.connected(&l).is_empty());
    // No `dir` frame of any kind within the settle wait.
    assert_eq!(w.settled(&l), vec![A, B]);
}

#[test]
fn groups_slots_a_late_marker_after_the_fallback_reads_nothing_twice() {
    let l = listed(&[A, B]);
    let mut w = watch_with(&l, &[(A, 3)]);
    w.connecting();
    w.connected(&l);
    for x in w.settled(&l) {
        w.done(x, true);
    }
    // The replay comes late, with A unchanged and B never written.
    assert_eq!(w.dir(A, 3, &l), None);
    assert!(w.replay_end(&l).is_empty(), "no second read");
}

#[test]
fn groups_slots_a_restart_marker_reads_every_listed_writer_once() {
    let l = listed(&[A, B]);
    let mut w = DirWatch::new();
    w.connecting();
    // The replay can end before the first `groups` frame.
    assert_eq!(w.replay_end(&l), vec![A, B]);
    for x in [A, B] {
        w.done(x, true);
    }
    assert!(
        w.connected(&l).is_empty(),
        "read once, not again on connect"
    );
}

#[test]
fn groups_slots_a_list_that_arrives_after_the_first_connect_reads_every_writer() {
    let none = listed(&[]);
    let mut w = DirWatch::new();
    w.connecting();
    assert!(w.connected(&none).is_empty(), "no list yet: nothing read");
    assert!(w.settled(&none).is_empty());
    assert!(w.replay_end(&none).is_empty());
    let l = listed(&[A, B]);
    assert_eq!(w.list_changed(&l).0, vec![A, B]);
    for x in [A, B] {
        w.done(x, true);
    }
    // Read once: the settle of this connect reads nothing more.
    assert!(w.settled(&l).is_empty());
}

#[test]
fn groups_slots_a_writer_that_wrote_before_it_was_listed_is_read_when_it_joins() {
    let l = listed(&[A, B]);
    let mut w = settled_watch(&l);
    w.connecting();
    w.connected(&l);
    assert_eq!(w.dir(C, 4, &l), None, "not listed yet");
    let with_c = listed(&[A, B, C]);
    assert_eq!(w.list_changed(&with_c).0, vec![C]);
    assert_eq!(w.seq(&C), Some(4), "its value was kept");
    w.done(C, true);
    assert_eq!(w.dir(C, 4, &with_c), None, "the same value: no second read");
}

#[test]
fn groups_slots_a_writer_added_to_the_list_is_read() {
    let l = listed(&[A]);
    let mut w = settled_watch(&l);
    let more = listed(&[A, B]);
    assert_eq!(w.list_changed(&more).0, vec![B]);
    w.done(B, true);
    assert!(w.list_changed(&more).0.is_empty(), "read once");
}

#[test]
fn groups_slots_disconnected_then_connected_is_a_new_connect() {
    let l = listed(&[A, B]);
    let mut w = settled_watch(&l);
    w.connecting();
    w.connected(&l);
    assert_eq!(w.dir(A, 1, &l), Some(A));
    w.done(A, true);
    // Dropped, then up again with no `connecting` in between.
    w.disconnected();
    assert!(w.connected(&l).is_empty());
    assert_eq!(w.settled(&l), vec![A, B], "no frame on this connect yet");
}

#[test]
fn groups_slots_an_older_plus_gets_one_read_per_connect_and_no_more() {
    let l = listed(&[A, B]);
    let mut w = settled_watch(&l);
    for _ in 0..3 {
        w.connecting();
        assert!(w.connected(&l).is_empty());
        let reads = w.settled(&l);
        assert_eq!(reads, vec![A, B], "one read of every writer");
        for x in reads {
            w.done(x, true);
        }
        assert!(w.settled(&l).is_empty(), "no repeat on the same connect");
        assert!(w.retry(&l).is_empty());
        w.disconnected();
    }
}

#[test]
fn groups_slots_an_empty_replay_reads_nothing_unchanged() {
    let l = listed(&[A, B]);
    let mut w = settled_watch(&l);
    w.connecting();
    assert!(w.connected(&l).is_empty());
    assert!(
        w.replay_end(&l).is_empty(),
        "nothing ever written, nothing read"
    );
    assert!(w.settled(&l).is_empty(), "the marker came: no fallback");
}
