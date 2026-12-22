//! The devices of a computer as its app sees and changes them: one entry
//! each, kept through a restart, a crash at any point and another pairing
//! (`crates/mousse-helper/src/app/devices.rs`).
//!
//! The journeys run two real helpers, each with its own profile and
//! sockets, stop both in the middle, and end by reading what both sides
//! list. The crash tests stop the helper at each point where something was
//! just written, and read what the next start makes of it: the change done
//! or not begun, and no device that is only half linked.

mod common;

use std::path::Path;
use std::time::{Duration, Instant};

use common::*;
use serde_json::{json, Value};

const FAST: [(&str, &str); 4] = [
    ("KEEP_RETRY_FIRST_MS", "100"),
    ("KEEP_RETRY_MAX_MS", "300"),
    ("QUIC", "0"),
    ("JOIN_PROOF_WAIT_MS", "1000"),
];

fn until(what: &str, mut ok: impl FnMut() -> bool) {
    let start = Instant::now();
    while !ok() {
        assert!(start.elapsed() < WAIT, "never: {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A computer that keeps its profile and its port when it starts again.
struct Computer {
    end: Endpoint,
    name: &'static str,
    port: u16,
    app: App,
}

impl Computer {
    fn new(tag: &str, name: &'static str) -> Self {
        let end = Endpoint::init(&format!("dev-{tag}-{name}"));
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let app = Self::start(&end, name, port, &[]);
        Self {
            end,
            name,
            port,
            app,
        }
    }

    fn start(end: &Endpoint, name: &str, port: u16, hooks: &[(&str, &Path)]) -> App {
        let mut app = end.app_raw(name, &FAST, port, hooks);
        app.hello();
        app
    }

    fn restart(&mut self) {
        self.restart_with(&[]);
    }

    fn restart_with(&mut self, hooks: &[(&str, &Path)]) {
        self.app.kill();
        self.app = Self::start(&self.end, self.name, self.port, hooks);
    }

    /// Start again so that it stops at `point`, and ask for `op` there.
    /// Returns once it stopped.
    fn stop_at(&mut self, point: &str, op: &str, fields: Value) {
        self.restart_with(&[("MOUSSE_HELPER_TEST_CRASH", Path::new(point))]);
        self.app.start(op, fields);
        assert_eq!(
            self.app.exit_within(WAIT),
            Some(86),
            "{op} never stopped at {point}: {}",
            self.app.err()
        );
    }

    fn id(&self) -> String {
        self.app.identity.clone()
    }

    fn route(&self) -> String {
        format!("tcp://127.0.0.1:{}", self.port)
    }

    /// The one device it lists, which is `other`.
    fn only(&mut self, other: &str) -> Value {
        let list = self.app.call("peers.list", json!({}))["peers"].clone();
        let list = list.as_array().unwrap();
        assert_eq!(list.len(), 1, "{} lists: {list:?}", self.name);
        assert_eq!(list[0]["identity"], other, "{list:?}");
        list[0].clone()
    }

    fn connected_to(&mut self, other: &str) -> bool {
        peer_of(&mut self.app, other)["dial_state"]["state"] == "connected"
    }

    /// The live connections with `other`, whoever opened them.
    fn live(&self, other: &str) -> usize {
        let of = |ev: &str| {
            let mut all = self.app.events(ev);
            all.retain(|m| m["identity"] == other);
            all
        };
        let down = of("conn.down");
        of("conn.up")
            .iter()
            .filter(|up| down.iter().all(|d| d["conn"] != up["conn"]))
            .count()
    }
}

/// Two computers, each paired with the other by hand on the LAN.
fn pair(tag: &str) -> (Computer, Computer) {
    let mut a = Computer::new(tag, "hostA");
    let mut b = Computer::new(tag, "peerB");
    pair_apps(&mut a.app, &mut b.app);
    pair_apps(&mut b.app, &mut a.app);
    (a, b)
}

/// Each goes on calling the other, over connections of its own.
fn both_connected(a: &mut Computer, b: &mut Computer) {
    let (a_id, b_id) = (a.id(), b.id());
    until("A is connected to B", || a.connected_to(&b_id));
    until("B is connected to A", || b.connected_to(&a_id));
}

fn ways(app: &mut Computer, other: &str, ways: &[&str]) -> Value {
    set_ways(&mut app.app, other, ways)
}

// ---------------------------------------------------------------------
// Journeys: two computers, a restart of both, and both lists at the end
// ---------------------------------------------------------------------

/// Journey: pair in person, restart both, and turn the one way they use
/// off on one of them, first with every other way and then alone. Neither
/// side uses it from then on, whoever calls, also after both start again;
/// the device stays listed as paired. Turned on again, both connect with no
/// new pairing.
#[test]
fn a_way_off_is_off_for_both_directions_until_it_is_on_again() {
    let (mut a, mut b) = pair("ways");
    let (a_id, b_id) = (a.id(), b.id());
    both_connected(&mut a, &mut b);
    // A also finds B on the local network by itself.
    let found = a.end.dir.join("browse-hosts.txt");
    std::fs::write(&found, format!("127.0.0.1:{}\n", b.port)).unwrap();
    let browse = [("MOUSSE_HELPER_BROWSE_FILE", found.as_path())];
    a.restart_with(&browse);
    b.restart();
    both_connected(&mut a, &mut b);

    let off = ways(&mut a, &b_id, &[]);
    assert_eq!(off["ways"], json!([]), "{off}");
    assert_eq!(off["changed"], true, "{off}");
    // The connection A opened ends as well as the one B did.
    until("nothing is open between them", || {
        a.live(&b_id) == 0 && b.live(&a_id) == 0
    });
    for left in [&[][..], &[], &["relay"]] {
        ways(&mut a, &b_id, left);
        let from = (a.app.events("conn.up").len(), b.app.events("conn.up").len());
        let refused = b.app.request("dial", json!({"identity": a_id}));
        assert_eq!(refused["error"], "unreachable", "{refused}");
        assert_eq!(refused["why"], "route_not_allowed", "{refused}");
        let refused = a.app.request("dial", json!({"identity": b_id}));
        assert!(refused.get("conn").is_none(), "{refused}");
        // Long enough for several of the automatic tries of both.
        std::thread::sleep(Duration::from_millis(700));
        let now = (a.app.events("conn.up").len(), b.app.events("conn.up").len());
        assert_eq!(now, from, "a way that is off was used");
        let at_a = a.only(&b_id);
        assert_eq!(at_a["paired"], true, "{at_a}");
        assert_eq!(at_a["ways"], json!(left), "{at_a}");
        if left.is_empty() {
            assert_eq!(at_a["dial_state"]["state"], "parked", "{at_a}");
            assert_eq!(at_a["dial_state"]["why"], "ways_off", "{at_a}");
        }
        let at_b = b.only(&a_id);
        assert_eq!(at_b["paired"], true, "{at_b}");
        a.restart_with(&browse);
        b.restart();
    }

    let on = ways(&mut a, &b_id, &["lan"]);
    assert_eq!(on["ways"], json!(["lan"]), "{on}");
    both_connected(&mut a, &mut b);
    for (at, other) in [(&mut a, &b_id), (&mut b, &a_id)] {
        let row = at.only(other);
        assert_eq!(row["paired"], true, "{row}");
        assert_eq!(row["sources"], json!(["local"]), "{row}");
        assert_eq!(row["ways"], json!(["lan"]), "{row}");
    }
}

/// Journey: pair, remove the route they use on one side, restart both. The
/// removed route stays removed and that side does not dial; the other still
/// calls. A new pairing over it brings back that one route and no other.
#[test]
fn a_removed_route_stays_removed_until_a_pairing_goes_over_it() {
    let (mut a, mut b) = pair("route");
    let (a_id, b_id) = (a.id(), b.id());
    both_connected(&mut a, &mut b);
    let extra = "tcp://127.0.0.1:9";
    add_route(&mut b.app, &a_id, extra);
    for destination in [a.route(), extra.to_owned()] {
        let removed = b.app.call(
            "peer.route.remove",
            json!({"identity": a_id, "destination": destination}),
        );
        assert_eq!(removed["removed"], true, "{removed}");
        let again = b.app.call(
            "peer.route.remove",
            json!({"identity": a_id, "destination": destination}),
        );
        assert_eq!(again["removed"], false, "{again}");
    }
    let status = |b: &mut Computer, destination: &str| {
        let row = b.only(&a_id);
        let routes = row["routes"].as_array().unwrap();
        let route = routes.iter().find(|r| r["destination"] == destination);
        route.map(|r| r["status"].clone()).unwrap_or(Value::Null)
    };
    b.restart();
    a.restart();
    until("A calls B", || a.connected_to(&b_id));
    let before = outbound_ups(&b.app, &a_id);
    let refused = b.app.request("dial", json!({"identity": a_id}));
    assert_eq!(refused["error"], "unreachable", "{refused}");
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(
        outbound_ups(&b.app, &a_id),
        before,
        "a removed route was used"
    );
    assert_eq!(status(&mut b, &a.route()), "removed");
    assert_eq!(status(&mut b, extra), "removed");

    pair_apps(&mut a.app, &mut b.app);
    both_connected(&mut a, &mut b);
    a.restart();
    b.restart();
    both_connected(&mut a, &mut b);
    assert_eq!(status(&mut b, &a.route()), "active");
    assert_eq!(status(&mut b, extra), "removed");
    let row = a.only(&b_id);
    assert_eq!(row["paired"], true, "{row}");
}

/// Journey: remove a device while the two are connected, restart both, and
/// pair again at once. The removed device is gone here and cannot get in;
/// after the new pairing each side lists the other once.
#[test]
fn an_unpaired_device_is_gone_and_pairs_again_at_once() {
    let (mut a, mut b) = pair("again");
    let (a_id, b_id) = (a.id(), b.id());
    both_connected(&mut a, &mut b);
    let gone = a.app.call("peer.unpair", json!({"identity": b_id}));
    assert_eq!(gone["unpaired"], true, "{gone}");
    until("nothing is open between them", || {
        a.live(&b_id) == 0 && b.live(&a_id) == 0
    });
    a.restart();
    b.restart();
    let nothing = a.app.call("peers.list", json!({}));
    assert_eq!(nothing["peers"], json!([]), "{nothing}");
    let grants = a.app.call("grants.list", json!({}));
    assert_eq!(grants["grants"], json!([]), "{grants}");
    let refused = b.app.request("dial", json!({"identity": a_id}));
    assert_eq!(refused["why"], "not_authorized", "{refused}");

    pair_apps(&mut a.app, &mut b.app);
    pair_apps(&mut b.app, &mut a.app);
    both_connected(&mut a, &mut b);
    let (at_a, at_b) = (a.only(&b_id), b.only(&a_id));
    assert_eq!(
        (&at_a["paired"], &at_b["paired"]),
        (&json!(true), &json!(true))
    );
    assert_eq!(at_a["blocked"], false, "{at_a}");
}

/// Journey: a computer that lost its keys pairs again as a new device. Its
/// old entry is retired in the same step: with a stop at each point on the
/// way there is one entry at the next start, the new one, and only it gets
/// in.
#[test]
fn a_computer_with_new_keys_replaces_its_old_entry_in_one_step() {
    for point in [
        "unpair-intended",
        "unpair-fenced",
        "unpair-closed",
        "unpair-revoked",
        "",
    ] {
        // Without a block there is no stop between the grant and the block.
        let tag = format!("keys{}", point.len());
        let (mut a, mut old) = pair(&tag);
        let (a_id, old_id) = (a.id(), old.id());
        let mut new = Computer::new(&format!("{tag}n"), "peerC");
        let new_id = new.id();
        // Not before the new one is paired: never neither.
        let fields = json!({"old": old_id, "new": new_id});
        let early = a.app.request("peer.replace", fields.clone());
        assert_eq!(early["error"], "no_peer", "{early}");
        assert_eq!(peer_of(&mut a.app, &old_id)["paired"], true);
        pair_apps(&mut a.app, &mut new.app);
        pair_apps(&mut new.app, &mut a.app);
        if matches!(point, "" | "unpair-revoked") {
            let done = a.app.call("peer.replace", fields);
            assert_eq!(done["replaced"], true, "{done}");
        } else {
            a.stop_at(point, "peer.replace", fields);
        }
        a.restart();
        both_connected(&mut a, &mut new);
        let row = a.only(&new_id);
        assert_eq!(row["paired"], true, "{point}: {row}");
        assert_eq!(new.only(&a_id)["paired"], true);
        let refused = old.app.request("dial", json!({"identity": a_id}));
        assert_eq!(refused["why"], "not_authorized", "{point}: {refused}");
    }
}

// ---------------------------------------------------------------------
// A stop at every point where a change was just written
// ---------------------------------------------------------------------

/// `peer.add` and `peer.forget` are one write each: stopped right after
/// it, the next start has the whole change.
#[test]
fn a_stop_after_a_device_is_added_or_forgotten_keeps_the_whole_change() {
    let mut a = Computer::new("add", "hostA");
    let b = Computer::new("add", "peerB");
    let b_id = b.id();
    let fields = json!({"identity": b_id, "name": "peerB", "routes": [b.route()]});
    a.stop_at("peer-added", "peer.add", fields);
    a.restart();
    let row = a.only(&b_id);
    assert_eq!(row["paired"], true, "{row}");
    assert_eq!(row["routes"][0]["destination"], b.route().as_str());
    a.stop_at("peer-forgotten", "peer.forget", json!({"identity": b_id}));
    a.restart();
    let list = a.app.call("peers.list", json!({}));
    assert_eq!(list["peers"], json!([]), "{list}");
}

/// A removal stopped anywhere is finished by the next start: the device is
/// listed nowhere, its grant is gone and it cannot get in. With `block`
/// it is kept out as well, even when it is let in again by a grant.
#[test]
fn a_stop_anywhere_in_a_removal_is_finished_at_the_next_start() {
    for point in [
        "unpair-intended",
        "unpair-fenced",
        "unpair-closed",
        "unpair-revoked",
    ] {
        // Only a block has a step after the grant is gone.
        let block = point == "unpair-revoked";
        let (mut a, mut b) = pair(&format!("rm{}", point.len()));
        let (a_id, b_id) = (a.id(), b.id());
        both_connected(&mut a, &mut b);
        a.stop_at(
            point,
            "peer.unpair",
            json!({"identity": b_id, "block": block}),
        );
        // Whatever was left, it is written down that the device goes.
        a.restart();
        let list = a.app.call("peers.list", json!({}));
        assert_eq!(list["peers"], json!([]), "{point}: {list}");
        let grants = a.app.call("grants.list", json!({}));
        assert_eq!(grants["grants"], json!([]), "{point}: {grants}");
        let refused = b.app.request("dial", json!({"identity": a_id}));
        assert_eq!(refused["why"], "not_authorized", "{point}: {refused}");
        let dial = a.app.request("dial", json!({"identity": b_id}));
        assert_eq!(dial["error"], "no_peer", "{point}: {dial}");
        let kept = std::fs::read_to_string(a.end.dir.join("peers.json")).unwrap();
        assert!(!kept.contains("unpair_intent"), "{point}: {kept}");
        // Another start changes nothing.
        a.restart();
        let again = std::fs::read_to_string(a.end.dir.join("peers.json")).unwrap();
        assert_eq!(again, kept, "{point}");
    }
}

/// The file that says A's device records cannot be saved while it exists:
/// before (`fail`) or after (`late`) the new content is in place.
fn saves_fail(a: &Computer) -> std::path::PathBuf {
    a.end.dir.join("saves-fail")
}

/// A removal is written down and nothing after it can be saved: both sides'
/// connections end at once and B cannot get in again, also after A starts
/// again and still cannot save. The first start that can finishes it.
#[test]
fn a_removal_that_cannot_be_saved_further_ends_everything_at_once() {
    let (mut a, mut b) = pair("rmfail");
    let (a_id, b_id) = (a.id(), b.id());
    let (fails, held) = (saves_fail(&a), a.end.dir.join("held"));
    let hold = format!("unpair-intended={}", held.display());
    a.restart_with(&[
        ("MOUSSE_HELPER_TEST_HOLD", Path::new(&hold)),
        ("MOUSSE_HELPER_TEST_PEERS_SAVE_FAILS", &fails),
    ]);
    both_connected(&mut a, &mut b);
    let removal = a.app.start("peer.unpair", json!({"identity": b_id}));
    until("the removal is written down", || held.exists());
    std::fs::write(&fails, b"fail").unwrap();
    std::fs::remove_file(&held).unwrap();
    let reply = a.app.reply(removal);
    assert_eq!(reply["error"], "store_failed", "{reply}");
    let mut out = |a: &mut Computer, when: &str| {
        until(when, || a.live(&b_id) == 0 && b.live(&a_id) == 0);
        let list = a.app.call("peers.list", json!({}));
        assert_eq!(list["peers"], json!([]), "{when}: {list}");
        let grants = a.app.call("grants.list", json!({}));
        assert_eq!(grants["grants"], json!([]), "{when}: {grants}");
        // A dial may still be on its way to the A that was stopped: that one
        // ends as dropped, the next one gets A's answer.
        until(when, || {
            let refused = b.app.request("dial", json!({"identity": a_id}));
            let ended = refused["why"] == "not_authorized";
            assert!(
                ended || refused["why"] == "connection_dropped",
                "{when}: {refused}"
            );
            ended
        });
    };
    out(&mut a, "everything between them ended");
    a.restart_with(&[("MOUSSE_HELPER_TEST_PEERS_SAVE_FAILS", &fails)]);
    out(&mut a, "nothing comes back while it cannot be saved");
    std::fs::remove_file(&fails).unwrap();
    a.restart();
    out(&mut a, "nothing comes back once it could");
    let kept = std::fs::read_to_string(a.end.dir.join("peers.json")).unwrap();
    assert!(!kept.contains("unpair_intent"), "{kept}");
}

/// Neither the removal's journal nor the grant table can be written while a
/// device is removed, so the saved table still lets it in. However often the
/// removal is asked for, it stays written down until a table without the
/// device is saved: stopped before that, the next start keeps it out.
#[test]
fn a_removal_is_not_done_while_the_saved_grants_still_let_the_device_in() {
    let (mut a, mut b) = pair("rmgrant");
    let (a_id, b_id) = (a.id(), b.id());
    both_connected(&mut a, &mut b);
    let (table, journal) = (
        a.end.dir.join("grants.json"),
        a.end.dir.join("revoke.journal"),
    );
    let old = std::fs::read(&table).unwrap();
    std::fs::remove_file(&table).unwrap();
    for file in [&table, &journal] {
        std::fs::create_dir_all(file.join("in-the-way")).unwrap();
    }
    for again in 0..3 {
        let reply = a.app.request("peer.unpair", json!({"identity": b_id}));
        assert_eq!(reply["error"], "store_failed", "try {again}: {reply}");
        let list = a.app.call("peers.list", json!({}));
        assert_eq!(list["peers"], json!([]), "try {again}: {list}");
    }
    // It stops with the old table still the saved one.
    a.app.kill();
    for file in [&table, &journal] {
        std::fs::remove_dir_all(file).unwrap();
    }
    std::fs::write(&table, &old).unwrap();
    a.restart();
    let grants = a.app.call("grants.list", json!({}));
    assert_eq!(grants["grants"], json!([]), "the removed device is back");
    // B may still be on a dial to the A that was stopped: that one ends as
    // dropped, the next one gets A's answer.
    until("B is refused", || {
        let refused = b.app.request("dial", json!({"identity": a_id}));
        assert!(refused["error"].is_string(), "let in: {refused}");
        refused["why"] == "not_authorized"
    });
    let kept = std::fs::read_to_string(a.end.dir.join("peers.json")).unwrap();
    assert!(!kept.contains("unpair_intent"), "{kept}");
}

/// A change that narrows what a device may do is in the file, and making it
/// durable failed: the list shows it, and both directions follow it at once
/// although the request says it was not saved. One that failed before that
/// changes nothing.
#[test]
fn a_change_whose_save_failed_late_holds_for_both_directions() {
    for (op, more) in [
        ("peer.set_ways", json!({"ways": []})),
        ("peer.unpair", json!({})),
        ("peer.forget", json!({})),
    ] {
        let (mut a, mut b) = pair(&format!("late{}", op.len()));
        let (a_id, b_id) = (a.id(), b.id());
        let fails = saves_fail(&a);
        a.restart_with(&[("MOUSSE_HELPER_TEST_PEERS_SAVE_FAILS", &fails)]);
        both_connected(&mut a, &mut b);
        let mut fields = more;
        fields["identity"] = json!(b_id);
        // The connection A opened ends; the one B did as well, unless only
        // A's own pairing was forgotten.
        let left = |c: &Computer, other: &str, dir: &str| {
            let down = c.app.events("conn.down");
            c.app
                .events("conn.up")
                .iter()
                .filter(|m| m["identity"] == other && m["dir"] == dir)
                .filter(|up| down.iter().all(|d| d["conn"] != up["conn"]))
                .count()
        };
        until("both directions are up", || {
            left(&a, &b_id, "out") == 1 && left(&a, &b_id, "in") == 1
        });
        std::fs::write(&fails, b"fail").unwrap();
        let reply = a.app.request(op, fields.clone());
        assert_eq!(reply["error"], "store_failed", "{op}: {reply}");
        let row = a.only(&b_id);
        assert_eq!(
            (&row["paired"], &row["ways"]),
            (&json!(true), &json!(["lan"])),
            "{op}: {row}"
        );
        std::fs::write(&fails, b"late").unwrap();
        let reply = a.app.request(op, fields);
        assert_eq!(reply["error"], "store_failed", "{op}: {reply}");
        until("what A opened ended", || left(&a, &b_id, "out") == 0);
        if op != "peer.forget" {
            until("what B opened ended", || left(&a, &b_id, "in") == 0);
        }
        std::fs::remove_file(&fails).unwrap();
        a.restart();
        std::thread::sleep(Duration::from_millis(500));
        assert_eq!(left(&a, &b_id, "out"), 0, "{op}");
        let list = a.app.call("peers.list", json!({}));
        let row = &list["peers"][0];
        match op {
            "peer.set_ways" => assert_eq!(row["ways"], json!([]), "{list}"),
            "peer.unpair" => assert_eq!(list["peers"], json!([]), "{list}"),
            _ => assert_eq!(row["paired"], false, "{list}"),
        }
        let _ = a_id;
    }
}

/// A change of ways or of a route is there after a stop right behind it,
/// and one stopped before it was written never happened.
#[test]
fn a_stop_in_a_route_or_ways_change_leaves_it_done_or_not_begun() {
    let (mut a, b) = pair("chg");
    let b_id = b.id();
    let more = b.route().replace("127.0.0.1", "localhost");
    let add = |a: &mut Computer, op: &str| {
        let row = peer_of(&mut a.app, &b_id);
        json!({
            "identity": b_id, "target": more, "op_id": op,
            "peer_gen": row["peer_gen"], "route_gen": row["route_gen"],
        })
    };
    let kept = |a: &mut Computer| {
        let row = a.only(&b_id);
        let routes = row["routes"].as_array().unwrap().clone();
        let found = routes
            .into_iter()
            .find(|r| r["destination"] == more.as_str());
        (
            found.map_or(Value::Null, |r| r["status"].clone()),
            row["ways"].clone(),
        )
    };
    ways(&mut a, &b_id, &["lan", "public"]);
    let before = kept(&mut a);
    assert_eq!(before.0, Value::Null);

    let fields = add(&mut a, "one");
    a.stop_at("route-probed", "peer.route.add", fields);
    a.restart();
    assert_eq!(
        kept(&mut a),
        before,
        "an add that was not written left something"
    );

    let fields = add(&mut a, "two");
    a.stop_at("route-added", "peer.route.add", fields.clone());
    a.restart();
    assert_eq!(kept(&mut a).0, "active");
    // The app never heard, and asks again: the same answer, nothing new.
    let again = a.app.call("peer.route.add", fields);
    assert_eq!(again["destination"], more.as_str(), "{again}");
    assert_eq!(again["route_gen"], peer_of(&mut a.app, &b_id)["route_gen"]);

    let fields = json!({"identity": b_id, "destination": more});
    a.stop_at("route-removed", "peer.route.remove", fields);
    a.restart();
    assert_eq!(kept(&mut a).0, "removed");

    let fields = json!({"identity": b_id, "ways": ["lan"]});
    a.stop_at("ways-saved", "peer.set_ways", fields);
    a.restart();
    assert_eq!(kept(&mut a).1, json!(["lan"]));
}

/// The ways of a device change while the owner's choice of another route is
/// tried: the answer that comes back after it chooses nothing and opens
/// nothing.
#[test]
fn a_choice_that_answers_after_a_change_chooses_nothing() {
    let (mut a, b) = pair("choice");
    let b_id = b.id();
    let more = b.route().replace("127.0.0.1", "localhost");
    ways(&mut a, &b_id, &["lan", "public", "quic"]);
    add_route(&mut a.app, &b_id, more.as_str());
    let hold = a.end.dir.join("held");
    let hook = format!("route-probed={}", hold.display());
    a.restart_with(&[("MOUSSE_HELPER_TEST_HOLD", Path::new(&hook))]);
    until("A is connected to B", || a.connected_to(&b_id));

    // Of the two routes, the one it is not connected over.
    let up = a.app.event("conn.up", |m| m["dir"] == "out");
    let other = if up["route"]["address"] == more.as_str() {
        b.route()
    } else {
        more
    };

    let choice = a.app.start(
        "peer.route.choose",
        json!({"identity": b_id, "destination": other}),
    );
    until("the route answered", || hold.exists());
    ways(&mut a, &b_id, &["lan", "public"]);
    std::fs::remove_file(&hold).unwrap();
    let late = a.app.reply(choice);
    assert_eq!(late["error"], "stale_route", "{late}");
    let row = a.only(&b_id);
    assert_eq!(row["preferred"], Value::Null, "{row}");
    // Asked again, on what the device is now, it is chosen.
    let choice = a.app.start(
        "peer.route.choose",
        json!({"identity": b_id, "destination": other}),
    );
    until("the route answered again", || hold.exists());
    std::fs::remove_file(&hold).unwrap();
    let now = a.app.reply(choice);
    assert_eq!(now["preferred"], other.as_str(), "{now}");
    assert_eq!(a.only(&b_id)["preferred"], other.as_str());
}

/// A grant and a record that do not match, as a stop between the two files
/// or a lost one leaves them: the start makes a device of a grant without a
/// record, and none of a record nothing links.
#[test]
fn a_start_repairs_or_drops_a_half_linked_device() {
    let mut a = Computer::new("half", "hostA");
    let mut b = Computer::new("half", "peerB");
    let (a_id, b_id) = (a.id(), b.id());
    pair_apps(&mut a.app, &mut b.app);
    // B dials A; A only lets it in. A loses its records.
    let row = a.only(&b_id);
    assert_eq!((&row["paired"], &row["grant"]), (&json!(false), &json!(0)));
    let grants = a.end.dir.join("grants.json");
    let with_grant = std::fs::read(&grants).unwrap();
    a.app.kill();
    std::fs::remove_file(a.end.dir.join("peers.json")).unwrap();
    a.restart();
    let again = a.only(&b_id);
    assert_eq!(again["grant"], row["grant"], "{again}");
    assert_eq!(again["ways"], json!(["lan"]), "{again}");
    until("B gets in", || b.connected_to(&a_id));

    // The other way round: the record of a grant that is gone.
    let record = std::fs::read(a.end.dir.join("peers.json")).unwrap();
    let grant = row["grant"].clone();
    a.app.call("grant.remove", json!({"grant": grant}));
    a.app.kill();
    std::fs::write(a.end.dir.join("peers.json"), record).unwrap();
    a.restart();
    let list = a.app.call("peers.list", json!({}));
    assert_eq!(list["peers"], json!([]), "{list}");
    assert_ne!(std::fs::read(&grants).unwrap(), with_grant);
}

// ---------------------------------------------------------------------
// The operations
// ---------------------------------------------------------------------

/// What `peer.route.add` refuses, each with its own code, and that nothing
/// is stored then. A route that may only be away can be saved all the
/// same.
#[test]
fn a_route_is_added_only_after_it_answered_and_nothing_changed() {
    let (mut a, b) = pair("ops");
    let b_id = b.id();
    let before = kept_of(&mut a.app, &b_id);
    let row = peer_of(&mut a.app, &b_id);
    let mut ask = |target: Value, op: &str, change: Value| {
        let mut fields = json!({
            "identity": b_id, "target": target, "op_id": op,
            "peer_gen": row["peer_gen"], "route_gen": row["route_gen"],
        });
        for (k, v) in change.as_object().unwrap() {
            fields[k] = v.clone();
        }
        a.app.request("peer.route.add", fields)
    };
    let dead = "tcp://127.0.0.1:9";
    let none = json!({});
    let stale = json!({"route_gen": row["route_gen"].as_u64().unwrap() + 1});
    for (target, op, change, code) in [
        (json!(dead), "a", none.clone(), "unreachable"),
        (json!(dead), "b", stale, "stale_route"),
        (
            json!("tcp://0.0.0.0:9"),
            "c",
            none.clone(),
            "forbidden_address",
        ),
        (json!("ssh://box"), "d", none.clone(), "bad_route"),
        (json!("nowhere"), "e", none.clone(), "bad_route"),
        (json!("quic"), "f", none.clone(), "route_not_allowed"),
        (json!(dead), "", none.clone(), "bad_request"),
        (json!(dead), "g", json!({"identity": "00"}), "bad_request"),
    ] {
        let reply = ask(target.clone(), op, change);
        assert_eq!(reply["error"], code, "{target}: {reply}");
        assert!(
            reply["reason"].as_str().is_some_and(|r| !r.is_empty()),
            "no sentence: {reply}"
        );
        assert_eq!(
            reply["can_save_offline"] == true,
            code == "unreachable",
            "{reply}"
        );
    }
    let saved = ask(json!(dead), "h", json!({"allow_offline": true}));
    assert_eq!(saved["destination"], dead, "{saved}");
    let after = peer_of(&mut a.app, &b_id);
    let route = after["routes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["destination"] == dead)
        .unwrap();
    assert_eq!(route["last_error"]["code"], "unreachable", "{route}");
    a.app.call(
        "peer.route.remove",
        json!({"identity": b_id, "destination": dead}),
    );
    let mut now = kept_of(&mut a.app, &b_id);
    now["routes"]
        .as_array_mut()
        .unwrap()
        .retain(|r| r["destination"] != dead);
    now["route_gen"] = before["route_gen"].clone();
    assert_eq!(now, before);
}

/// `peer.set_ways` needs the list it changes, when the app names one, and a
/// device that is there.
#[test]
fn ways_are_set_only_for_a_device_that_is_there_and_as_last_read() {
    let (mut a, b) = pair("setw");
    let b_id = b.id();
    let gen = peer_of(&mut a.app, &b_id)["policy_gen"].as_u64().unwrap();
    let mut set = |identity: &str, ways: Value, gen: Value| {
        a.app.request(
            "peer.set_ways",
            json!({"identity": identity, "ways": ways, "policy_gen": gen}),
        )
    };
    let stale = set(&b_id, json!([]), json!(gen + 1));
    assert_eq!(stale["error"], "stale_route", "{stale}");
    let unknown = set(&b_id, json!(["carrier-pigeon"]), Value::Null);
    assert_eq!(unknown["error"], "bad_request", "{unknown}");
    let stranger = Computer::new("setw", "stranger").id();
    let unknown = set(&stranger, json!([]), Value::Null);
    assert_eq!(unknown["error"], "no_peer", "{unknown}");
    let same = set(&b_id, json!(["lan"]), json!(gen));
    assert_eq!(
        (&same["changed"], &same["policy_gen"]),
        (&json!(false), &json!(gen))
    );
    let more = set(&b_id, json!(["lan", "relay"]), json!(gen));
    assert_eq!(more["ways"], json!(["lan", "relay"]), "{more}");
    assert_eq!(more["policy_gen"], gen + 1, "{more}");
}

/// The operations this list replaced are gone.
#[test]
fn the_old_operations_are_unknown() {
    let mut a = Computer::new("old", "hostA");
    for op in [
        "peer.addresses.set",
        "peer.relay.allow",
        "peer.relay.disallow",
        "approvals.list",
        "grant.set_ways",
        "path.preference",
    ] {
        let reply = a.app.request(op, json!({}));
        assert_eq!(reply["error"], "unknown_op", "{op}: {reply}");
    }
}
