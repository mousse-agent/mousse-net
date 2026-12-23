//! The end of a pairing reaches the other device, and nothing old blocks
//! pairing again (`crates/mousse-helper/src/app/ending.rs`).
//!
//! Every test runs two real helpers, each with its own profile and sockets,
//! restarts them in the middle, and ends by reading what both sides list.

mod common;
#[path = "common/computer.rs"]
mod computer;

use std::path::Path;
use std::time::Duration;

use common::*;
use computer::*;
use serde_json::{json, Value};

fn list(at: &mut Computer) -> Value {
    at.app.call("peers.list", json!({}))
}

/// `at` lists no device, and has let none in.
fn lists_nothing(at: &mut Computer) -> bool {
    let grants = at.app.call("grants.list", json!({}));
    list(at)["peers"] == json!([]) && grants["grants"] == json!([])
}

/// What `at` still has to tell, by device.
fn still_to_tell(at: &mut Computer) -> Vec<String> {
    let list = list(at)["ended"].clone();
    let all = list.as_array().unwrap().iter();
    all.map(|e| e["identity"].as_str().unwrap().to_owned())
        .collect()
}

fn unpair(at: &mut Computer, other: &str) -> Value {
    let done = at.app.call("peer.unpair", json!({"identity": other}));
    assert_eq!(done["unpaired"], true, "{done}");
    done
}

fn block(at: &mut Computer, other: &str) -> Value {
    let done = json!({"identity": other, "block": true});
    let done = at.app.call("peer.unpair", done);
    assert_eq!(done["unpaired"], true, "{done}");
    done
}

/// Pair both ways, and check that each lists the other once and calls it.
fn pair_again(a: &mut Computer, b: &mut Computer) {
    pair_apps(&mut a.app, &mut b.app);
    pair_apps(&mut b.app, &mut a.app);
    one_entry_each(a, b);
}

fn one_entry_each(a: &mut Computer, b: &mut Computer) {
    both_connected(a, b);
    let (a_id, b_id) = (a.id(), b.id());
    for (at, other) in [(a, b_id), (b, a_id)] {
        let row = at.only(&other);
        assert_eq!(row["paired"], true, "{row}");
        assert_eq!(row["blocked"], false, "{row}");
        assert_eq!(still_to_tell(at), Vec::<String>::new());
    }
}

/// Journey: remove a device on one side while the two are connected. It is
/// gone on both sides at once, also after both start again. They pair again
/// straight away, and each lists the other once, also after a restart.
#[test]
fn a_removal_is_gone_on_both_sides_and_pairing_again_works_at_once() {
    let (mut a, mut b) = pair("gone");
    let (a_id, b_id) = (a.id(), b.id());
    both_connected(&mut a, &mut b);
    let done = unpair(&mut a, &b_id);
    // Control `end-not-told`.
    assert_eq!(done["state"], "done", "{done}");
    let heard = b.app.event("peer.ended", |m| m["identity"] == a_id);
    assert_eq!(heard["by"], "device", "{heard}");
    assert_eq!(heard["name"], "hostA", "{heard}");
    for restarted in [false, true] {
        if restarted {
            a.restart();
            b.restart();
        }
        assert!(lists_nothing(&mut a) && lists_nothing(&mut b));
        assert_eq!(still_to_tell(&mut a), Vec::<String>::new());
        assert_eq!(still_to_tell(&mut b), Vec::<String>::new());
    }
    pair_again(&mut a, &mut b);
    a.restart();
    b.restart();
    one_entry_each(&mut a, &mut b);
}

/// Journey: remove a device that is switched off, and start this computer
/// again. The device is not listed any more, only named as still to be
/// told; it drops this computer once it is back. They pair again.
#[test]
fn a_device_that_was_off_drops_the_pairing_once_it_is_back() {
    let (mut a, mut b) = pair("off");
    let (a_id, b_id) = (a.id(), b.id());
    both_connected(&mut a, &mut b);
    b.app.kill();
    let done = unpair(&mut a, &b_id);
    assert_eq!(done["state"], "waiting", "{done}");
    assert!(lists_nothing(&mut a));
    a.restart();
    assert!(lists_nothing(&mut a));
    // Control `end-not-kept`.
    let left = list(&mut a)["ended"].clone();
    assert_eq!(left[0]["identity"], b_id, "{left}");
    assert_eq!(left[0]["name"], "peerB", "{left}");

    b.restart();
    until("B drops A", || lists_nothing(&mut b));
    until("A has nothing to tell", || still_to_tell(&mut a).is_empty());
    a.restart();
    b.restart();
    assert!(lists_nothing(&mut a) && lists_nothing(&mut b));
    assert!(peer_of(&mut b.app, &a_id).is_null());
    pair_again(&mut a, &mut b);
}

/// Journey: this computer never could call the device, which was switched
/// off when it was removed. The device hears it when it calls, after both
/// started again.
#[test]
fn a_device_this_computer_cannot_call_hears_it_when_it_calls() {
    let mut a = Computer::new("callsin", "hostA");
    let mut b = Computer::new("callsin", "peerB");
    pair_apps(&mut a.app, &mut b.app);
    let (a_id, b_id) = (a.id(), b.id());
    until("B calls A", || b.connected_to(&a_id));
    b.app.kill();
    assert_eq!(unpair(&mut a, &b_id)["state"], "waiting");
    a.restart();
    b.restart();
    until("B drops A", || lists_nothing(&mut b));
    let heard = b.app.event("peer.ended", |m| m["identity"] == a_id);
    assert_eq!(heard["by"], "device", "{heard}");
    // Control `removed-not-kept`.
    assert_eq!(heard["why"], "not_paired", "{heard}");
    until("A has nothing to tell", || still_to_tell(&mut a).is_empty());
    assert!(lists_nothing(&mut a));
}

/// Journey: a device was removed and blocked while it was off, one way as
/// every new pairing is, and this computer started again. It cannot call the
/// device, which hears of the end when it calls.
#[test]
fn a_blocked_device_hears_that_its_pairing_ended() {
    let mut a = Computer::new("blkoff", "hostA");
    let mut b = Computer::new("blkoff", "peerB");
    pair_apps(&mut a.app, &mut b.app);
    let (a_id, b_id) = (a.id(), b.id());
    until("B calls A", || b.connected_to(&a_id));
    b.app.kill();
    assert_eq!(block(&mut a, &b_id)["state"], "waiting");
    a.restart();
    b.restart();
    until("B drops A", || lists_nothing(&mut b));
    until("A has nothing to tell", || still_to_tell(&mut a).is_empty());
    assert!(lists_nothing(&mut a));
}

/// Journey: a device is blocked that never was paired here, though it has
/// this computer on its list. It hears only that it may not come in, keeps
/// its entry, also after a restart of either, and says so.
#[test]
fn a_device_that_is_only_blocked_hears_of_no_end() {
    let mut a = Computer::new("blkonly", "hostA");
    let mut b = Computer::new("blkonly", "peerB");
    let (a_id, b_id) = (a.id(), b.id());
    let add = json!({"identity": a_id, "name": "hostA", "routes": [a.route()]});
    b.app.call("peer.add", add);
    let blocked = json!({"identity": b_id, "block": true});
    assert_eq!(a.app.call("peer.unpair", blocked)["unpaired"], false);
    for _ in 0..2 {
        a.restart();
        b.restart();
        let failed = b.app.event("dial.failed", |m| m["identity"] == a_id);
        assert_eq!(failed["why"], "not_authorized", "{failed}");
        assert_eq!(b.only(&a_id)["paired"], true);
        assert!(b.app.events("peer.ended").is_empty());
    }
}

/// `peer.unpair` on both at the same moment: what each answers.
fn both_unpair(a: &mut Computer, b: &mut Computer, block: bool) -> [Value; 2] {
    let of = |other: String| json!({"identity": other, "block": block});
    let (for_a, for_b) = (of(b.id()), of(a.id()));
    let ids = [
        a.app.start("peer.unpair", for_a),
        b.app.start("peer.unpair", for_b),
    ];
    [a.app.reply(ids[0]), b.app.reply(ids[1])]
}

/// Neither lists the other or has anything left to tell, and neither calls
/// the other any more, also after a restart of both. Then they pair again by
/// address and code, and that pairing stays.
fn settled_and_pairs_again(a: &mut Computer, b: &mut Computer, what: &str) {
    for restarted in [false, true] {
        if restarted {
            a.restart();
            b.restart();
        }
        for at in [&mut *a, &mut *b] {
            until(what, || still_to_tell(at).is_empty() && lists_nothing(at));
        }
        let calls = |a: &Computer, b: &Computer| {
            let of = |at: &Computer| {
                at.end
                    .log()
                    .matches("that its pairing ended failed")
                    .count()
            };
            (of(a), of(b))
        };
        // A call that was out when the other's word came has ended by then.
        std::thread::sleep(Duration::from_millis(500));
        let before = calls(a, b);
        std::thread::sleep(Duration::from_millis(700));
        assert_eq!(calls(a, b), before, "{what}: {}", b.end.log());
    }
    join_again(a, b, Again::Address);
    let (a_id, b_id) = (a.id(), b.id());
    for restarted in [false, true] {
        if restarted {
            a.restart();
            b.restart();
        }
        until("B is connected to A", || b.connected_to(&a_id));
        std::thread::sleep(Duration::from_millis(400));
        assert_eq!(b.only(&a_id)["paired"], true, "{what}");
        assert!(a.only(&b_id)["grant"].is_u64(), "{what}");
        assert!(b.connected_to(&a_id), "{what}");
    }
}

/// No second try within a test: what is settled was settled by the first.
const ONE_TRY: [(&str, &str); 1] = [("MOUSSE_NET_END_RETRY_FIRST_MS", "60000")];

/// Two computers that try once to tell each other of an end. `both_ways`:
/// each is paired with the other, else only B may call.
fn one_try(tag: &str, both_ways: bool) -> (Computer, Computer) {
    let mut a = Computer::new(tag, "hostA");
    let mut b = Computer::new(tag, "peerB");
    let hooks = ONE_TRY.map(|(k, v)| (k, Path::new(v)));
    a.restart_with(&hooks);
    b.restart_with(&hooks);
    pair_apps(&mut a.app, &mut b.app);
    if both_ways {
        pair_apps(&mut b.app, &mut a.app);
        both_connected(&mut a, &mut b);
    }
    let a_id = a.id();
    until("B is connected to A", || b.connected_to(&a_id));
    (a, b)
}

/// Journey: both owners remove the other computer in the same moment, with
/// and without a block. Both answers say that it is done, neither has
/// anything left to tell, and the two can pair again.
#[test]
fn two_ends_at_once_settle_each_other() {
    for block in [false, true] {
        for both_ways in [false, true] {
            let what = format!("block: {block}, both ways: {both_ways}");
            let tag = format!("x{}{}", u8::from(block), u8::from(both_ways));
            let (mut a, mut b) = one_try(&tag, both_ways);
            // Control `crossed-ends-wait`.
            for done in both_unpair(&mut a, &mut b, block) {
                assert_eq!(done["unpaired"], true, "{what}: {done}");
                assert_eq!(done["state"], "done", "{what}: {done}\n{}", b.app.err());
            }
            settled_and_pairs_again(&mut a, &mut b, &what);
        }
    }
}

/// Journey: the same, and the two are apart when it happens. Once they meet
/// again both ends are settled.
#[test]
fn two_ends_made_apart_are_settled_when_the_two_meet() {
    for block in [false, true] {
        let what = format!("block: {block}");
        let mut a = Computer::new(&format!("apart{}", u8::from(block)), "hostA");
        let mut b = Computer::new(&format!("apart{}", u8::from(block)), "peerB");
        pair_apps(&mut a.app, &mut b.app);
        let (a_id, b_id) = (a.id(), b.id());
        until("B is connected to A", || b.connected_to(&a_id));
        b.app.kill();
        let by = |other: &str| json!({"identity": other, "block": block});
        let done = a.app.call("peer.unpair", by(&b_id));
        assert_eq!(done["state"], "waiting", "{what}: {done}");
        a.app.kill();
        b.restart();
        let done = b.app.call("peer.unpair", by(&a_id));
        assert_eq!(done["state"], "waiting", "{what}: {done}");
        a.restart();
        settled_and_pairs_again(&mut a, &mut b, &what);
    }
}

/// The device says that the pairing ended while this computer's own removal
/// is under way, and that closes the connection before the word is read. The
/// device calls again at once, so both ends are settled all the same.
#[test]
fn an_end_that_cuts_off_the_word_of_another_is_settled() {
    let (mut a, mut b) = one_try("cutoff", false);
    let hold = Hold::new(&a, &["end-word", "unpair-closed"]);
    let mut hooks = ONE_TRY.map(|(k, v)| (k, Path::new(v))).to_vec();
    hooks.extend(hold.hooks());
    a.restart_with(&hooks);
    let (a_id, b_id) = (a.id(), b.id());
    until("B is connected to A", || b.connected_to(&a_id));
    hold.arm();
    let by_b = b.app.start("peer.unpair", json!({"identity": a_id}));
    until("B's word is on its way", || hold.at("end-word"));
    let by_a = a.app.start("peer.unpair", json!({"identity": b_id}));
    until("A ends it too", || hold.at("unpair-closed"));
    hold.go_on("unpair-closed");
    // Control `cut-off-end-not-asked`.
    let done = a.app.reply(by_a);
    assert_eq!(done["state"], "done", "{done}");
    hold.go_on("end-word");
    let done = b.app.reply(by_b);
    assert_eq!(done["state"], "done", "{done}");
    settled_and_pairs_again(&mut a, &mut b, "cut off");
}

/// Journey: an app let the paired device in once more, to add this computer
/// there over SSH, and that add was never done. Later the device removes this
/// computer: it names no such add, and is heard all the same.
#[test]
fn an_end_is_heard_after_an_add_that_was_never_done() {
    let mut a = Computer::new("undone", "hostA");
    let mut b = Computer::new("undone", "peerB");
    // One way: A never calls B, which would find out too.
    pair_apps(&mut a.app, &mut b.app);
    let (a_id, b_id) = (a.id(), b.id());
    let receipt = "5a".repeat(16);
    let grant = json!({"identity": b_id, "name": "peerB", "receipt": receipt});
    a.app.call("grant.add", grant);
    b.restart();
    until("B is connected to A", || b.connected_to(&a_id));
    std::thread::sleep(Duration::from_millis(300));
    // Control `receipt-counts-as-pairing`.
    assert_eq!(unpair(&mut b, &a_id)["state"], "done");
    until("A drops B", || lists_nothing(&mut a));
    a.restart();
    assert!(lists_nothing(&mut a) && lists_nothing(&mut b));
}

/// Journey: a device calls a computer that never knew it. It hears only
/// that it may not come in, and keeps its entry.
#[test]
fn a_device_never_known_does_not_hear_that_it_was_removed() {
    let mut a = Computer::new("unknown", "hostA");
    let mut b = Computer::new("unknown", "peerB");
    let a_id = a.id();
    let add = json!({"identity": a_id, "name": "hostA", "routes": [a.route()]});
    b.app.call("peer.add", add);
    a.restart();
    b.restart();
    // Control `unknown-reads-removed`.
    let failed = b.app.event("dial.failed", |m| m["identity"] == a_id);
    assert_eq!(failed["why"], "not_authorized", "{failed}");
    assert_eq!(b.only(&a_id)["paired"], true);
    assert!(lists_nothing(&mut a));
}

/// Journey: a device was removed while it was off, and its owner let it in
/// again before it came back. It just connects, and never hears of the end.
#[test]
fn a_device_let_in_again_before_it_is_back_just_connects() {
    let mut a = Computer::new("again", "hostA");
    let mut b = Computer::new("again", "peerB");
    pair_apps(&mut a.app, &mut b.app);
    let (a_id, b_id) = (a.id(), b.id());
    until("B calls A", || b.connected_to(&a_id));
    b.app.kill();
    unpair(&mut a, &b_id);
    a.restart();
    let grant = json!({"identity": b_id, "name": "peerB"});
    a.app.call("grant.add", grant);
    for restarted in [false, true] {
        if restarted {
            a.restart();
        }
        b.restart();
        until("B is connected to A", || b.connected_to(&a_id));
        assert!(b.app.events("peer.ended").is_empty());
        assert!(b.app.events("dial.failed").is_empty());
        assert_eq!(b.only(&a_id)["paired"], true);
        assert_eq!(a.only(&b_id)["blocked"], false);
    }
}

/// Journey: a device was removed while it was off, and the two pair again
/// before it heard of that. The word about the pairing before does not end
/// the new one, whoever starts the pairing, also after a restart of both.
#[test]
fn a_pairing_made_before_the_end_was_heard_stands() {
    for b_joins in [true, false] {
        let (mut a, mut b) = pair(if b_joins { "late1" } else { "late2" });
        let b_id = b.id();
        both_connected(&mut a, &mut b);
        b.app.kill();
        assert_eq!(unpair(&mut a, &b_id)["state"], "waiting");
        // A does not call by itself for the moment.
        let slow = [("MOUSSE_NET_END_RETRY_FIRST_MS", Path::new("60000"))];
        a.restart_with(&slow);
        b.restart();
        if b_joins {
            pair_apps(&mut a.app, &mut b.app);
            pair_apps(&mut b.app, &mut a.app);
        } else {
            pair_apps(&mut b.app, &mut a.app);
            pair_apps(&mut a.app, &mut b.app);
        }
        one_entry_each(&mut a, &mut b);
        a.restart();
        b.restart();
        one_entry_each(&mut a, &mut b);
        std::thread::sleep(Duration::from_millis(700));
        one_entry_each(&mut a, &mut b);
    }
}

/// Journey: this computer is still calling a device, over a slow way, when
/// the two pair again. The pairing comes first: the call does not take its
/// place, also when it could get through, and none starts beside it. The
/// two list one entry each, also after a restart of both.
#[test]
fn a_call_under_way_does_not_take_the_place_of_a_pairing() {
    let mut a = Computer::new("first", "hostA");
    let mut b = Computer::new("first", "peerB");
    pair_apps(&mut b.app, &mut a.app);
    let (a_id, b_id) = (a.id(), b.id());
    let gate = gate_to(&b.route());
    set_routes(&mut a.app, &b_id, &[&gate.route]);
    a.restart();
    gate.wait_accepted();

    let invite = b.app.call("invite.create", json!({"way": "lan"}));
    let invitation = invite["invitation"].as_str().unwrap();
    let join = a
        .app
        .start("join", json!({"ticket": invite["uri"], "pinned": true}));
    let approval = b.app.event("approval", |m| m["invitation"] == invitation);
    gate.open();
    std::thread::sleep(Duration::from_millis(1500));
    // Control `dials-over-pairing`.
    assert_eq!(outbound_ups(&a.app, &b_id), 0, "a call got in between");
    b.app.call(
        "approval.answer",
        json!({"request": approval["request"], "yes": true}),
    );
    let joined = a.app.reply(join);
    assert!(joined.get("error").is_none(), "join: {joined}");
    for restarted in [false, true] {
        if restarted {
            a.restart();
            b.restart();
        }
        until("A is connected to B", || a.connected_to(&b_id));
        assert_eq!(a.only(&b_id)["paired"], true);
        let grants = b.app.call("grants.list", json!({}))["grants"].clone();
        assert_eq!(grants.as_array().unwrap().len(), 1, "{grants}");
        assert_eq!(grants[0]["identity"], a_id, "{grants}");
    }
}

/// Journey: a device was removed while it was off. It comes back, hears of
/// that, and has not finished with it when the two pair again and its owner
/// is asked. The new pairing goes on over the same connection, and each
/// lists the other, also after a restart of both. Control
/// `end-closes-pairing`.
#[test]
fn an_end_heard_while_pairing_again_leaves_the_pairing() {
    let (mut a, mut b) = pair("during");
    let (a_id, b_id) = (a.id(), b.id());
    b.app.kill();
    assert_eq!(unpair(&mut a, &b_id)["state"], "waiting");
    // A does not call by itself for the moment.
    a.restart_with(&[("MOUSSE_NET_END_RETRY_FIRST_MS", Path::new("60000"))]);
    let held = b.app.dir.join("held");
    let hook = format!("end-heard={}", held.display());
    b.restart_with(&[("MOUSSE_HELPER_TEST_HOLD", Path::new(&hook))]);
    until("B heard that A removed it", || held.exists());

    let (join, approval) = ask_to_join(&mut a, &mut b);
    std::fs::remove_file(&held).unwrap();
    b.app.event("peer.ended", |m| m["identity"] == a_id);
    let yes = json!({"request": approval["request"], "yes": true});
    b.app.call("approval.answer", yes);
    let joined = a.app.reply(join);
    assert!(joined.get("error").is_none(), "join: {joined}");
    pair_apps(&mut a.app, &mut b.app);
    one_entry_each(&mut a, &mut b);
    a.restart();
    b.restart();
    one_entry_each(&mut a, &mut b);
}

/// Journey: a device was removed while it was off. Its first call back
/// arrives while the owner is asked about pairing the two again: it is not
/// told of the end, only to call again, and keeps its entry throughout.
/// Control `removed-while-pairing`.
#[test]
fn a_call_that_arrives_while_pairing_again_hears_of_no_end() {
    let (mut a, mut b) = pair("midway");
    let (a_id, b_id) = (a.id(), b.id());
    let gate = gate_to(&a.route());
    set_routes(&mut b.app, &a_id, &[&gate.route]);
    b.app.kill();
    assert_eq!(unpair(&mut a, &b_id)["state"], "waiting");
    a.restart_with(&[("MOUSSE_NET_END_RETRY_FIRST_MS", Path::new("60000"))]);
    b.restart();

    let (join, approval) = ask_to_join(&mut a, &mut b);
    gate.open();
    let failed = b.app.event("dial.failed", |m| m["identity"] == a_id);
    assert_eq!(failed["why"], "internal_error", "{failed}");
    assert!(failed["retry_ms"].is_u64(), "{failed}");
    let yes = json!({"request": approval["request"], "yes": true});
    b.app.call("approval.answer", yes);
    let joined = a.app.reply(join);
    assert!(joined.get("error").is_none(), "join: {joined}");
    assert!(b.app.events("peer.ended").is_empty());
    assert_eq!(b.only(&a_id)["identity"], a_id);
    pair_apps(&mut a.app, &mut b.app);
    one_entry_each(&mut a, &mut b);
    a.restart();
    b.restart();
    one_entry_each(&mut a, &mut b);
}

/// `a` joins an invitation of `b`, whose owner is being asked: the join's
/// request and the question.
fn ask_to_join(a: &mut Computer, b: &mut Computer) -> (u64, Value) {
    let invite = b.app.call("invite.create", json!({"way": "lan"}));
    let join = json!({"ticket": invite["uri"], "pinned": true});
    let join = a.app.start("join", join);
    let asked = |m: &Value| m["invitation"] == invite["invitation"];
    (join, b.app.event("approval", asked))
}

/// Journey: one computer stops letting the other in, and both start again.
/// That is not an end: it still calls the other, and both list each other.
/// Once it stops calling too, nothing pairs them, and both drop the other.
#[test]
fn one_direction_off_leaves_the_other_and_both_off_is_an_end() {
    let (mut a, mut b) = pair("half");
    let (a_id, b_id) = (a.id(), b.id());
    both_connected(&mut a, &mut b);
    let grant = grant_row(&mut a.app, &b_id)["grant"].clone();
    a.app.call("grant.remove", json!({"grant": grant}));
    a.restart();
    b.restart();
    until("A calls B", || a.connected_to(&b_id));
    // Long enough for several calls of B, each refused.
    std::thread::sleep(Duration::from_millis(900));
    assert_eq!(a.only(&b_id)["paired"], true);
    assert_eq!(b.only(&a_id)["paired"], true);
    let refused = b.app.request("dial", json!({"identity": a_id}));
    assert_eq!(refused["why"], "not_authorized", "{refused}");
    assert!(a.connected_to(&b_id));

    a.app.call("peer.forget", json!({"identity": b_id}));
    until("both drop the other", || {
        lists_nothing(&mut a) && lists_nothing(&mut b)
    });
    a.restart();
    b.restart();
    assert!(lists_nothing(&mut a) && lists_nothing(&mut b));
    pair_again(&mut a, &mut b);
}

/// Journey: a blocked device is out also after a restart, and an owner who
/// pairs with it again has it back: a block is no obstacle to a pairing
/// made after it, whichever side shows the code.
#[test]
fn a_new_pairing_lifts_an_older_block() {
    for blocker_invites in [true, false] {
        let (mut a, mut b) = pair(if blocker_invites { "blk1" } else { "blk2" });
        let (a_id, b_id) = (a.id(), b.id());
        both_connected(&mut a, &mut b);
        let done = a
            .app
            .call("peer.unpair", json!({"identity": b_id, "block": true}));
        assert_eq!(done["unpaired"], true, "{done}");
        until("B drops A", || lists_nothing(&mut b));
        a.restart();
        b.restart();
        // The time of an invitation and of a block is kept in seconds.
        std::thread::sleep(Duration::from_millis(1100));
        // Controls `old-block-refuses-pairing` and
        // `old-block-outlives-pairing`.
        if blocker_invites {
            pair_apps(&mut a.app, &mut b.app);
            pair_apps(&mut b.app, &mut a.app);
        } else {
            pair_apps(&mut b.app, &mut a.app);
            // Lifted by its owner's own pairing, before any invitation.
            for _ in 0..2 {
                assert_eq!(a.only(&b_id)["blocked"], false);
                a.restart();
            }
            pair_apps(&mut a.app, &mut b.app);
        }
        one_entry_each(&mut a, &mut b);
        a.restart();
        b.restart();
        one_entry_each(&mut a, &mut b);
        assert_eq!(b.only(&a_id)["paired"], true);
    }
}

/// Journey: the owner blocked a device while what its app sent to pair back
/// was still on its way. That comes in late and does not lift the block:
/// only a pairing made since does.
#[test]
fn a_pairing_back_that_comes_late_lifts_no_block() {
    let (mut a, mut b) = pair("late");
    let b_id = b.id();
    let late = json!({"identity": b_id, "name": "peerB", "routes": [b.route()]});
    let block = json!({"identity": b_id, "block": true});
    a.app.call("peer.unpair", block);
    for _ in 0..2 {
        // Control `late-add-lifts-block`.
        let reply = a.app.request("peer.add", late.clone());
        assert_eq!(reply["error"], "blocked", "{reply}");
        assert!(lists_nothing(&mut a));
        a.restart();
    }
    // The time of an invitation and of a block is kept in seconds.
    std::thread::sleep(Duration::from_millis(1100));
    until("B drops A", || lists_nothing(&mut b));
    pair_apps(&mut a.app, &mut b.app);
    a.app.call("peer.add", late);
    let row = a.only(&b_id);
    let now = (&row["paired"], &row["blocked"]);
    assert_eq!(now, (&json!(true), &json!(false)), "{row}");
}

/// `plus.device.remove` needs no Mousse ID: a device paired by hand goes on
/// both sides, and asking again is no error. This computer itself cannot be
/// removed.
#[test]
fn a_device_paired_by_hand_is_removed_without_a_mousse_id() {
    let (mut a, mut b) = pair("noid");
    let (a_id, b_id) = (a.id(), b.id());
    both_connected(&mut a, &mut b);
    let own = a
        .app
        .request("plus.device.remove", json!({"identity": a_id}));
    assert_eq!(own["error"], "own_device", "{own}");
    let done = a.app.call("plus.device.remove", json!({"identity": b_id}));
    assert_eq!(
        (&done["removed"], &done["state"], &done["device"]),
        (&json!(true), &json!("done"), &json!("done")),
        "{done}"
    );
    assert!(done.get("account").is_none(), "{done}");
    a.restart();
    b.restart();
    assert!(lists_nothing(&mut a) && lists_nothing(&mut b));
    let again = a.app.call("plus.device.remove", json!({"identity": b_id}));
    assert_eq!(again["removed"], false, "{again}");
    assert_eq!(again["state"], "done", "{again}");
    pair_again(&mut a, &mut b);
}

/// The helper that ends a pairing dies right after the device heard of it,
/// before that is written down: it tells it again. The helper that hears
/// of it dies before it dropped the pairing: it is dropped at the next
/// start, whether or not the other can tell it again.
#[test]
fn a_crash_while_the_end_is_told_leaves_it_ended_on_both_sides() {
    let (mut a, mut b) = pair("told");
    let b_id = b.id();
    both_connected(&mut a, &mut b);
    a.stop_at("end-told", "peer.unpair", json!({"identity": b_id}));
    until("B drops A", || lists_nothing(&mut b));
    a.restart();
    until("A has nothing to tell", || still_to_tell(&mut a).is_empty());
    assert!(lists_nothing(&mut a) && lists_nothing(&mut b));
    pair_again(&mut a, &mut b);

    b.restart_with(&[("MOUSSE_HELPER_TEST_CRASH", Path::new("end-heard"))]);
    both_connected(&mut a, &mut b);
    a.app.start("peer.unpair", json!({"identity": b_id}));
    assert_eq!(b.app.exit_within(WAIT), Some(86), "{}", b.app.err());
    a.app.kill();
    b.restart();
    assert!(lists_nothing(&mut b), "{}", list(&mut b));
    a.restart();
    until("A has nothing to tell", || still_to_tell(&mut a).is_empty());
    assert!(lists_nothing(&mut a) && lists_nothing(&mut b));
}

/// Journey: a device moves to another address and says so over what is up.
/// It is reached there from then on, also after a restart of both, and the
/// address it left is gone. What the owner typed stays, and what the owner
/// removed is not brought back.
#[test]
fn an_address_a_device_names_is_used_until_it_names_it_no_more() {
    let (mut a, mut b) = pair("moves");
    let (a_id, b_id) = (a.id(), b.id());
    both_connected(&mut a, &mut b);
    let typed = "tcp://127.0.0.1:9";
    add_route(&mut a.app, &b_id, typed);
    let say = |a: &mut Computer, routes: &[&str]| {
        let fields = json!({"identity": b_id, "routes": routes});
        a.app.call("peer.routes.device", fields)
    };
    let rows = |a: &mut Computer| {
        let row = a.only(&b_id);
        let mut all: Vec<(String, String, String)> = row["routes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                let of = |key: &str| r[key].as_str().unwrap().to_owned();
                (of("destination"), of("source"), of("status"))
            })
            .collect();
        all.sort();
        all
    };
    let row = |d: &str, source: &str, status: &str| (d.to_owned(), source.into(), status.into());
    let sorted = |mut all: Vec<(String, String, String)>| {
        all.sort();
        all
    };
    let old = b.route();
    let mut gone = "wss://nowhere.invalid:443/mousse-net/1".to_owned();
    assert_eq!(say(&mut a, &[&old, &gone])["changed"], true);
    assert_eq!(say(&mut a, &[&gone, &old])["changed"], false);
    a.app.call(
        "peer.route.remove",
        json!({"identity": b_id, "destination": gone}),
    );

    b.port = free_port();
    let new = b.route();
    assert_eq!(say(&mut a, &[&new, &gone])["changed"], true);
    let now = sorted(vec![
        row(typed, "owner", "active"),
        row(&new, "device", "active"),
        row(&gone, "device", "removed"),
    ]);
    assert_eq!(rows(&mut a), now);
    b.restart();
    a.restart();
    until("A reaches B at its new address", || a.connected_to(&b_id));
    assert_eq!(rows(&mut a), now);

    // An address with a transport a device may not name changes nothing.
    gone = "ssh://somewhere".into();
    let refused = a.app.request(
        "peer.routes.device",
        json!({"identity": b_id, "routes": [new, gone]}),
    );
    assert_eq!(refused["error"], "bad_route", "{refused}");
    assert_eq!(rows(&mut a), now);
    assert_eq!(b.only(&a_id)["paired"], true);
}

/// A removal that could not finish (its last files cannot be written) holds
/// no new pairing up, and does not take it along when it finishes. Control
/// `late-removal-takes-new-grant`.
#[cfg(unix)]
#[test]
fn a_removal_that_finishes_late_leaves_the_new_pairing() {
    use std::os::unix::fs::PermissionsExt;
    let (mut a, mut b) = pair("stuck");
    let (a_id, b_id) = (a.id(), b.id());
    both_connected(&mut a, &mut b);
    let joins = a.app.dir.join("joins");
    let mode = |m: u32| {
        std::fs::set_permissions(&joins, std::fs::Permissions::from_mode(m)).unwrap();
    };
    mode(0o555);
    let removed = a.app.request("peer.unpair", json!({"identity": b_id}));
    let paired = pair_apps(&mut a.app, &mut b.app);
    mode(0o755);
    assert_eq!(removed["error"], "store_failed", "{removed}");
    // B's app moves over to the new connection, should the old one still
    // have been up.
    let taken = json!({"identity": a_id, "conn": paired.b_conn});
    b.app.request("peer.active.select", taken);
    until("the removal is finished", || {
        // The kept end is over too: the two are paired again.
        list(&mut a)["peers"][0]["grant"] == paired.enrolled["grant"]
            && still_to_tell(&mut a).is_empty()
    });
    for restarted in [false, true] {
        if restarted {
            a.restart();
            b.restart();
        }
        until("B is connected to A", || b.connected_to(&a_id));
        let grant = grant_row(&mut a.app, &b_id)["grant"].clone();
        assert_eq!(grant, paired.enrolled["grant"], "restarted: {restarted}");
        a.only(&b_id);
        b.only(&a_id);
    }
}

/// The helper dies once the addresses a device named are written down: the
/// next start has them.
#[test]
fn a_crash_once_named_addresses_are_saved_keeps_them() {
    let (mut a, b) = pair("named");
    let b_id = b.id();
    a.restart_with(&[("MOUSSE_HELPER_TEST_CRASH", Path::new("device-routes-saved"))]);
    let named = "wss://nowhere.invalid:443/mousse-net/1";
    a.app.start(
        "peer.routes.device",
        json!({"identity": b_id, "routes": [named]}),
    );
    assert_eq!(a.app.exit_within(WAIT), Some(86), "{}", a.app.err());
    a.restart();
    let routes = a.only(&b_id)["routes"].clone();
    let mut routes = routes.as_array().unwrap().iter();
    let row = routes.find(|r| r["destination"] == named).unwrap();
    assert_eq!(
        (&row["source"], &row["status"]),
        (&json!("device"), &json!("active"))
    );
}

/// How a device pairs again.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Again {
    /// Pair with IP: `join.direct` with an address and a code.
    Address,
    /// The QR or a link: `join` with a ticket.
    Ticket,
}

/// How the pairing before it ended on the host.
#[derive(Clone, Copy, Debug, PartialEq)]
enum End {
    /// `peer.unpair` on the host, unheard.
    OneSide,
    /// `peer.unpair` on both, unheard by either.
    BothSides,
    /// `grant.revoke_local` on the host, which cannot call the device.
    RevokeLocal,
    /// `peer.unpair` on the host, heard by a refusal: the host keeps the end
    /// for a day more.
    ToldByRefusal,
}

/// Between a device let in and the device records that say so: after a commit,
/// and after an enrollment with a ticket.
const LET_IN: [&str; 2] = ["records-follow", "enrolled-follow"];

/// A computer that holds at the points `at` (`MOUSSE_HELPER_TEST_HOLD`), from
/// [`Hold::arm`] on.
struct Hold {
    dir: std::path::PathBuf,
    hook: String,
}

impl Hold {
    fn new(of: &Computer, at: &[&str]) -> Self {
        let dir = of.app.dir.join("hold");
        let at = at
            .iter()
            .map(|point| format!("{point}={}", dir.join(point).display()));
        let hook = at.collect::<Vec<_>>().join(",");
        Self { dir, hook }
    }

    fn hooks(&self) -> [(&str, &Path); 1] {
        [("MOUSSE_HELPER_TEST_HOLD", Path::new(&self.hook))]
    }

    fn arm(&self) {
        std::fs::create_dir(&self.dir).unwrap();
    }

    fn reached(&self) -> bool {
        std::fs::read_dir(&self.dir).unwrap().next().is_some()
    }

    /// Whether it is held at `point`.
    fn at(&self, point: &str) -> bool {
        self.dir.join(point).exists()
    }

    /// Let it go on from `point`, which holds it again the next time.
    fn go_on(&self, point: &str) {
        std::fs::remove_file(self.dir.join(point)).unwrap();
    }

    fn release(&self) {
        std::fs::remove_dir_all(&self.dir).unwrap();
    }
}

/// `b` pairs with `a` again, whose owner allows it: the join's request.
fn allow_again(a: &mut Computer, b: &mut Computer, how: Again) -> u64 {
    let (invite, join) = match how {
        Again::Ticket => {
            let invite = a.app.call("invite.create", json!({"way": "lan"}));
            let join = json!({"ticket": invite["uri"], "pinned": true});
            (invite, b.app.start("join", join))
        }
        Again::Address => {
            let direct = json!({"kind": "direct", "way": "lan"});
            let invite = a.app.call("invite.create", direct);
            let join = json!({"address": invite["address"], "code": invite["code"]});
            (invite, b.app.start("join.direct", join))
        }
    };
    let asked = |m: &Value| m["invitation"] == invite["invitation"];
    let request = a.app.event("approval", asked)["request"].clone();
    let yes = json!({"request": request, "yes": true});
    a.app.call("approval.answer", yes);
    join
}

/// [`allow_again`], until it is done.
fn join_again(a: &mut Computer, b: &mut Computer, how: Again) {
    let join = allow_again(a, b, how);
    let joined = b.app.reply(join);
    assert!(joined.get("error").is_none(), "{how:?}: {joined}");
}

/// Journey: the pairing ended on the host as `end` says, and the device pairs
/// with it again. The word about the old end does not touch the new pairing,
/// although the host still has it when the new connection is up: both list the
/// other, also after a restart of both. `restarted`: the host started again
/// between the end and the pairing.
fn pairs_again_after(end: End, how: Again, restarted: bool) {
    let what = format!("{end:?} {how:?} restarted: {restarted}");
    let tag = format!("w{}{}{}", end as u8, how as u8, u8::from(restarted));
    let mut a = Computer::new(&tag, "hostA");
    let mut b = Computer::new(&tag, "peerB");
    let hold = Hold::new(&a, &LET_IN);
    let hooks = hold.hooks();
    a.restart_with(&hooks);
    let (a_id, b_id) = (a.id(), b.id());
    pair_apps(&mut a.app, &mut b.app);
    if matches!(end, End::OneSide | End::BothSides) {
        pair_apps(&mut b.app, &mut a.app);
        both_connected(&mut a, &mut b);
    }
    let nowhere = "tcp://127.0.0.1:9";
    if end != End::ToldByRefusal {
        // The network between them is cut.
        set_routes(&mut b.app, &a_id, &[nowhere]);
        b.restart();
        if end != End::RevokeLocal {
            set_routes(&mut a.app, &b_id, &[nowhere]);
        }
        a.restart_with(&hooks);
    }
    match end {
        End::OneSide | End::BothSides => {
            assert_eq!(unpair(&mut a, &b_id)["state"], "waiting", "{what}");
            if end == End::BothSides {
                assert_eq!(unpair(&mut b, &a_id)["state"], "waiting", "{what}");
            }
        }
        End::RevokeLocal => {
            let grant = grant_row(&mut a.app, &b_id)["grant"].clone();
            a.app.call("grant.revoke_local", json!({"grant": grant}));
        }
        End::ToldByRefusal => {
            until("B is connected to A", || b.connected_to(&a_id));
            unpair(&mut a, &b_id);
            b.app
                .event("peer.ended", |m| m["identity"] == a_id.as_str());
            assert!(lists_nothing(&mut b), "{what}");
            until("A knows that", || still_to_tell(&mut a).is_empty());
        }
    }
    let untold = if end == End::ToldByRefusal { 0 } else { 1 };
    if restarted {
        a.restart_with(&hooks);
    }
    assert_eq!(still_to_tell(&mut a).len(), untold, "{what}");

    let ends = |at: &Computer| at.app.events("peer.ended").len();
    let before = (ends(&a), ends(&b));
    hold.arm();
    join_again(&mut a, &mut b, how);
    until("the host is held", || hold.reached());
    // Long enough for the host to say the old end several times.
    std::thread::sleep(Duration::from_millis(1200));
    // Neither side hears of an end, nor that the other knows of one. Control
    // `old-end-told-to-new-pairing`.
    assert_eq!((ends(&a), ends(&b)), before, "{what}: {}", b.app.err());
    assert_eq!(b.only(&a_id)["paired"], true, "{what}");
    hold.release();
    for again in [false, true] {
        if again {
            a.restart();
            b.restart();
        }
        until("B is connected to A", || b.connected_to(&a_id));
        std::thread::sleep(Duration::from_millis(400));
        assert_eq!(b.only(&a_id)["paired"], true, "{what}");
        assert!(a.only(&b_id)["grant"].is_u64(), "{what}");
        assert!(b.connected_to(&a_id), "{what}");
        assert_eq!(still_to_tell(&mut a), Vec::<String>::new(), "{what}");
        assert_eq!(still_to_tell(&mut b), Vec::<String>::new(), "{what}");
        let since = if again { (0, 0) } else { before };
        assert_eq!((ends(&a), ends(&b)), since, "{what}");
    }
}

#[test]
fn paired_again_by_address_after_one_side_removed() {
    for restarted in [false, true] {
        pairs_again_after(End::OneSide, Again::Address, restarted);
    }
}

#[test]
fn paired_again_by_ticket_after_one_side_removed() {
    for restarted in [false, true] {
        pairs_again_after(End::OneSide, Again::Ticket, restarted);
    }
}

#[test]
fn paired_again_by_address_after_both_sides_removed() {
    for restarted in [false, true] {
        pairs_again_after(End::BothSides, Again::Address, restarted);
    }
}

#[test]
fn paired_again_by_ticket_after_both_sides_removed() {
    for restarted in [false, true] {
        pairs_again_after(End::BothSides, Again::Ticket, restarted);
    }
}

#[test]
fn paired_again_by_address_after_a_grant_was_revoked() {
    for restarted in [false, true] {
        pairs_again_after(End::RevokeLocal, Again::Address, restarted);
    }
}

#[test]
fn paired_again_by_ticket_after_a_grant_was_revoked() {
    for restarted in [false, true] {
        pairs_again_after(End::RevokeLocal, Again::Ticket, restarted);
    }
}

#[test]
fn paired_again_by_address_after_a_refusal_told_it() {
    for restarted in [false, true] {
        pairs_again_after(End::ToldByRefusal, Again::Address, restarted);
    }
}

#[test]
fn paired_again_by_ticket_after_a_refusal_told_it() {
    for restarted in [false, true] {
        pairs_again_after(End::ToldByRefusal, Again::Ticket, restarted);
    }
}

/// Journey: the word about the old end is out already, and the device looks at
/// it only after the two paired again. It names the pairing that ended, so the
/// new one stands, also after a restart of both. Control
/// `end-names-no-pairing`.
#[test]
fn a_word_read_after_pairing_again_ends_nothing() {
    for how in [Again::Address, Again::Ticket] {
        let (mut a, mut b) = pair(if how == Again::Address { "rd1" } else { "rd2" });
        let (a_id, b_id) = (a.id(), b.id());
        both_connected(&mut a, &mut b);
        // A reaches B through a gate, and B does not reach A.
        let gate = gate_to(&b.route());
        set_routes(&mut a.app, &b_id, &[&gate.route]);
        set_routes(&mut b.app, &a_id, &["tcp://127.0.0.1:9"]);
        let hold = Hold::new(&b, &["inbound-up"]);
        b.restart_with(&hold.hooks());
        a.restart();
        assert_eq!(unpair(&mut a, &b_id)["state"], "waiting", "{how:?}");
        hold.arm();
        gate.open();
        until("A's call is there", || hold.reached());
        // Long enough for A to say it.
        std::thread::sleep(Duration::from_millis(500));
        join_again(&mut a, &mut b, how);
        until("B is connected to A", || b.connected_to(&a_id));
        until("A lists B", || !peer_of(&mut a.app, &b_id).is_null());
        hold.release();
        std::thread::sleep(Duration::from_millis(800));
        for again in [false, true] {
            if again {
                a.restart();
                b.restart();
            }
            until("B is connected to A", || b.connected_to(&a_id));
            assert_eq!(b.only(&a_id)["paired"], true, "{how:?}");
            assert!(a.only(&b_id)["grant"].is_u64(), "{how:?}");
            assert_eq!(b.app.events("peer.ended"), Vec::<Value>::new());
            assert_eq!(still_to_tell(&mut a), Vec::<String>::new());
        }
    }
}

/// Journey: the owner let a device in by address and removes it at once,
/// before its first stream has committed that. It is gone on both sides, also
/// after a restart of both. `known`: the two were paired before. Control
/// `provisional-outlives-removal`.
#[test]
fn a_device_removed_right_after_it_was_let_in_is_out() {
    for known in [false, true] {
        let tag = if known { "prov1" } else { "prov2" };
        let mut a = Computer::new(tag, "hostA");
        let mut b = Computer::new(tag, "peerB");
        let (a_id, b_id) = (a.id(), b.id());
        if known {
            pair_apps(&mut a.app, &mut b.app);
            until("B is connected to A", || b.connected_to(&a_id));
        }
        let hold = Hold::new(&b, &["direct-done-saved"]);
        b.restart_with(&hold.hooks());
        hold.arm();
        let join = allow_again(&mut a, &mut b, Again::Address);
        until("B has the answer", || hold.reached());
        unpair(&mut a, &b_id);
        hold.release();
        b.app.reply(join);
        for again in [false, true] {
            if again {
                a.restart();
                b.restart();
            }
            until("both drop the other", || {
                lists_nothing(&mut a) && lists_nothing(&mut b)
            });
            std::thread::sleep(Duration::from_millis(400));
            assert!(lists_nothing(&mut a), "known: {known}");
            assert!(lists_nothing(&mut b), "known: {known}");
        }
    }
}
