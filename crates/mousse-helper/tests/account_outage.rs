//! Mousse's servers are gone, and nothing that was linked is cut off
//! (docs/account-trust-design.md §5.3): two real computers on one Mousse
//! ID, each with a profile of its own on real sockets, restarted in the
//! middle. The last signed device list is kept on disk, counts past its
//! time for whoever it already let in, and travels between the computers.

#[path = "common/account_device.rs"]
mod account_device;
mod common;
#[path = "common/hosted.rs"]
mod hosted;
#[path = "common/relay.rs"]
mod relay;
#[path = "../../mousse-relay-plus/tests/support/test_issuer_standin.rs"]
mod test_issuer_standin;

use std::path::Path;
use std::time::{Duration, Instant};

use account_device::{device, Device};
use common::plus_standin::STANDIN_ACCOUNT;
use common::*;
use hosted::Fleet;
use mousse_net_core::account::{pair_secret, AccountKind, SignedMember};
use serde_json::{json, Value};

const WAIT: Duration = Duration::from_secs(30);

const LISTS: &str = "/v1/account/devices";

fn until(what: &str, mut ok: impl FnMut() -> bool) {
    let start = Instant::now();
    while !ok() {
        assert!(start.elapsed() < WAIT, "{what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// One of the two computers: its profile, its port (the same one after
/// every restart) and what it sees on the LAN.
struct Desk {
    end: Endpoint,
    port: u16,
    name: &'static str,
}

impl Desk {
    /// Two computers that see each other on the LAN.
    fn pair(tag: &str) -> [Desk; 2] {
        let desk = |name: &'static str| Desk {
            end: Endpoint::init(&format!("{tag}-{name}")),
            port: std::net::TcpListener::bind("127.0.0.1:0")
                .and_then(|l| l.local_addr())
                .unwrap()
                .port(),
            name,
        };
        let pair = [desk("left"), desk("right")];
        for (at, other) in [(0, 1), (1, 0)] {
            let sees = format!("127.0.0.1:{}", pair[other].port);
            std::fs::write(pair[at].end.dir.join("browse.txt"), sees).unwrap();
        }
        pair
    }

    fn start(&self, fleet: &Fleet) -> App {
        self.start_with(fleet, &[])
    }

    fn start_with(&self, fleet: &Fleet, raw: &[(&str, &Path)]) -> App {
        let url = fleet.plus.url();
        let env = [
            ("PLUS_URL", url.as_str()),
            ("VIA_RELAY_RETRY_FIRST_MS", "100"),
            ("VIA_RELAY_CHECK_MS", "100"),
            ("KEEP_RETRY_FIRST_MS", "100"),
            ("KEEP_RETRY_MAX_MS", "500"),
            ("PLUS_RETRY_FIRST_MS", "100"),
            ("PLUS_ACCOUNT_POLL_SECS", "1"),
            ("QUIC", "0"),
            ("ACCOUNT_ACCESS", "1"),
            ("ACCOUNT_COMPUTERS", "1"),
        ];
        let browse = self.end.dir.join("browse.txt");
        let mut all: Vec<(&str, &Path)> = vec![("MOUSSE_HELPER_BROWSE_FILE", &browse)];
        all.extend_from_slice(raw);
        let mut app = self.end.app_raw(self.name, &env, self.port, &all);
        let hello = json!({"proto": [1, 4], "name": self.name, "features": ["grant-roles"]});
        let reply = app.call("hello", hello);
        app.identity = reply["identity"].as_str().unwrap().to_owned();
        app
    }

    fn state(&self) -> Value {
        serde_json::from_slice(&std::fs::read(self.end.dir.join("account.json")).unwrap()).unwrap()
    }
}

/// Sign `app` in; its endpoint id.
fn sign_in(app: &mut App, fleet: &Fleet) -> [u8; 16] {
    let started = app.call("plus.link.start", json!({}));
    let by = started["browser_url"].as_str();
    let by = by.or(started["user_code"].as_str()).unwrap();
    let endpoint = fleet.plus.approve(by).unwrap();
    app.event("plus.link", |m| m["state"] == "approved");
    endpoint
}

/// Who has access at `app`, and where from.
fn entries(app: &mut App) -> Vec<(String, String)> {
    let grants = app.call("grants.list", json!({}));
    let of = |g: &Value, key: &str| g[key].as_str().unwrap().to_owned();
    let grants = grants["grants"].as_array().unwrap();
    let mut all: Vec<_> = grants
        .iter()
        .map(|g| (of(g, "identity"), of(g, "source")))
        .collect();
    all.sort();
    all
}

fn lets_in(app: &mut App, identity: &str) -> bool {
    entries(app).iter().any(|(id, _)| id == identity)
}

/// The other computers `app` lists.
fn peers(app: &mut App) -> Vec<String> {
    let list = app.call("peers.list", json!({}));
    let peers = list["peers"].as_array().unwrap();
    let id = |p: &Value| p["identity"].as_str().unwrap().to_owned();
    let mut all: Vec<String> = peers.iter().map(id).collect();
    all.sort();
    all
}

/// The card of the phone `identity` waiting at `app`.
fn card(app: &mut App, identity: &str) -> Option<String> {
    let pending = app.call("account.pending", json!({}));
    let cards = pending["pending"].as_array().unwrap();
    let card = cards.iter().find(|p| p["identity"] == identity)?;
    Some(card["request"].as_str().unwrap().to_owned())
}

/// Let the phone `identity` in at `app`, once it is asked about.
fn allow(app: &mut App, identity: &str) {
    let mut request = None;
    until("the phone's card", || {
        request = card(app, identity);
        request.is_some()
    });
    app.call(
        "approval.answer",
        json!({"request": request, "yes": true, "role": "owner"}),
    );
    assert!(lets_in(app, identity));
}

fn state_of(app: &mut App) -> String {
    let status = app.call("account.status", json!({}));
    status["state"].as_str().unwrap().to_owned()
}

/// Whether `app` works on the last list, whose time is over.
fn past_its_time(app: &mut App) -> bool {
    let status = app.call("account.status", json!({}));
    let now = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs();
    status["state"] == "kept" && status["notAfter"].as_u64().unwrap() < now
}

/// Each computer has a direct connection of its own to the other, and a
/// message gets across on both.
fn reach_directly(a: &mut App, b: &mut App) {
    fn one(from: &mut App, to: &mut App) {
        let up = from.wait("a direct connection", WAIT, |st| {
            let down = |c: &Value| {
                let mut all = st.messages.iter();
                all.any(|m| m["ev"] == "conn.down" && m["conn"] == *c)
            };
            let mut all = st.messages.iter().rev();
            all.find(|m| {
                m["ev"] == "conn.up"
                    && m["dir"] == "out"
                    && m["identity"] == to.identity
                    && m["route"]["kind"] == "tcp"
                    && !down(&m["conn"])
            })
            .cloned()
        });
        let seen = to.events("stream.incoming").len();
        let conn = up["conn"].as_u64().unwrap();
        let h = from.open(conn, "mousse.rpc", "interactive");
        from.send(h, b"without Mousse", true);
        let handle = to.wait("the message", WAIT, |st| {
            let all = st.messages.iter();
            let m = all.filter(|m| m["ev"] == "stream.incoming").nth(seen)?;
            Some(m["handle"].as_u64().unwrap() as u32)
        });
        to.accept(handle);
        to.credit(handle, 1 << 20);
        assert_eq!(to.until_fin(handle, WAIT), b"without Mousse");
    }
    one(a, b);
    one(b, a);
}

/// Journey: two computers linked by the Mousse ID alone, and a phone let in
/// at one of them. Mousse's servers and its relay go away for longer than
/// the signed list lasts, and both computers restart. Each still lists the
/// other, they connect directly, and the phone keeps its access; when the
/// servers are back, all goes on as before.
#[test]
fn linked_computers_work_directly_through_an_outage_and_a_restart() {
    let mut fleet = Fleet::start(1);
    // The list's day, in seconds.
    fleet.plus.set_account_list_secs(6);
    let desks = Desk::pair("outage");
    let (mut a, mut b) = (desks[0].start(&fleet), desks[1].start(&fleet));
    sign_in(&mut a, &fleet);
    sign_in(&mut b, &fleet);
    let (a_id, b_id) = (a.identity.clone(), b.identity.clone());
    let phone = device(&fleet.plus, AccountKind::ClientApp);
    allow(&mut a, &phone.identity);
    until("each lets the other in", || {
        lets_in(&mut a, &b_id) && lets_in(&mut b, &a_id)
    });
    reach_directly(&mut a, &mut b);
    let lists = |a: &mut App, b: &mut App| {
        let sides = [(entries(a), peers(a)), (entries(b), peers(b))];
        assert!(sides[0].1.contains(&b_id) && sides[1].1.contains(&a_id));
        sides
    };
    let before = lists(&mut a, &mut b);

    fleet.plus.refuse_all(Some("internal"));
    fleet.stop_relay(0);
    until("the list's time is over at both", || {
        past_its_time(&mut a) && past_its_time(&mut b)
    });
    assert_eq!(lists(&mut a, &mut b), before);
    reach_directly(&mut a, &mut b);

    a.kill();
    b.kill();
    // Neither sees the other on the LAN any more: the address each last
    // reached the other at is still known.
    for desk in &desks {
        std::fs::write(desk.end.dir.join("browse.txt"), "").unwrap();
    }
    (a, b) = (desks[0].start(&fleet), desks[1].start(&fleet));
    // Controls `account-list-not-kept` and `account-let-in-not-kept`.
    assert_eq!(lists(&mut a, &mut b), before);
    assert_eq!(state_of(&mut a), "kept");
    reach_directly(&mut a, &mut b);

    fleet.plus.refuse_all(None);
    until("the servers are back", || {
        state_of(&mut a) == "active" && state_of(&mut b) == "active"
    });
    assert_eq!(lists(&mut a, &mut b), before);
    reach_directly(&mut a, &mut b);
}

/// Journey: one computer cannot reach Mousse's servers, the other can. The
/// first hears from the second that a phone left and another joined. Put
/// back to its files from before that and restarted, still without the
/// servers, it hears it again: the newer list wins on both sides, and the
/// older one brings nothing back.
#[test]
fn a_computer_without_plus_hears_who_left_and_joined_from_the_other() {
    let fleet = Fleet::start(1);
    let desks = Desk::pair("tell");
    let (mut a, mut b) = (desks[0].start(&fleet), desks[1].start(&fleet));
    sign_in(&mut a, &fleet);
    let b_ep = sign_in(&mut b, &fleet);
    let (a_id, b_id) = (a.identity.clone(), b.identity.clone());
    let phone = device(&fleet.plus, AccountKind::ClientApp);
    allow(&mut a, &phone.identity);
    allow(&mut b, &phone.identity);
    reach_directly(&mut a, &mut b);
    let old: Vec<(&str, Vec<u8>)> = ["account.json", "grants.json"]
        .into_iter()
        .map(|f| (f, std::fs::read(desks[1].end.dir.join(f)).unwrap()))
        .collect();

    fleet.plus.refuse_path_for(b_ep, LISTS, Some("internal"));
    // A list request held at the servers since before is answered yet.
    let joined = device(&fleet.plus, AccountKind::ClientApp);
    until("the held request is over", || {
        card(&mut b, &joined.identity).is_some()
    });
    let asked = fleet.plus.request_count(LISTS);
    until("B asks and is refused", || {
        fleet.plus.request_count(LISTS) > asked + 2
    });
    fleet.plus.unlink_endpoint(phone.endpoint);
    let late = device(&fleet.plus, AccountKind::ClientApp);
    until("B hears that the phone left", || {
        !lets_in(&mut b, &phone.identity)
    });
    until("B hears that another joined", || {
        card(&mut b, &late.identity).is_some()
    });
    until("A heard it from the servers", || {
        !lets_in(&mut a, &phone.identity)
    });

    b.kill();
    for (file, bytes) in old {
        std::fs::write(desks[1].end.dir.join(file), bytes).unwrap();
    }
    b = desks[1].start(&fleet);
    until("B hears it again", || !lets_in(&mut b, &phone.identity));
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(entries(&mut a), [(b_id, "account".to_owned())]);
    assert_eq!(entries(&mut b), [(a_id, "account".to_owned())]);
    let order = |d: &Desk| d.state()["checkpoint"]["sequence"].clone();
    assert_eq!(order(&desks[0]), order(&desks[1]));
}

/// The helper dies while a list without a phone is being taken: before it
/// is saved, the next start still has the old list and takes the new one as
/// soon as the servers answer; after, the phone is out from the start.
#[test]
fn a_crash_while_a_list_is_taken_ends_in_the_old_or_the_new_one() {
    let points = ["account-list-checked", "account-list-saved"];
    std::thread::scope(|s| {
        for point in points {
            s.spawn(move || crash_at(point));
        }
    });
}

fn crash_at(point: &str) {
    let fleet = Fleet::start(1);
    let [desk, _] = Desk::pair(point);
    let mut app = desk.start(&fleet);
    sign_in(&mut app, &fleet);
    let phone = device(&fleet.plus, AccountKind::ClientApp);
    let stays = device(&fleet.plus, AccountKind::ClientApp);
    allow(&mut app, &phone.identity);
    allow(&mut app, &stays.identity);
    let held = desk.state()["checkpoint"]["sequence"].clone();
    app.kill();
    fleet.plus.unlink_endpoint(phone.endpoint);
    let mut app = desk.end.app_raw(
        desk.name,
        &[
            ("PLUS_URL", fleet.plus.url().as_str()),
            ("PLUS_RETRY_FIRST_MS", "100"),
            ("PLUS_ACCOUNT_POLL_SECS", "1"),
            ("ACCOUNT_ACCESS", "1"),
        ],
        desk.port,
        &[("MOUSSE_HELPER_TEST_CRASH", Path::new(point))],
    );
    assert!(app.exit_within(WAIT).is_some(), "{point}: still running");
    let saved = desk.state()["checkpoint"]["sequence"] != held;
    assert_eq!(saved, point == "account-list-saved");

    fleet.plus.refuse_path(LISTS, Some("internal"));
    let mut app = desk.start(&fleet);
    assert_eq!(lets_in(&mut app, &phone.identity), !saved, "{point}");
    assert!(lets_in(&mut app, &stays.identity), "{point}");
    fleet.plus.refuse_path(LISTS, None);
    until("the phone is out", || !lets_in(&mut app, &phone.identity));
    assert!(lets_in(&mut app, &stays.identity), "{point}");
}

/// The phone's directory slot with the computer of the account.
fn slot_of(fleet: &Fleet, phone: &Device) -> [u8; 32] {
    let mut computer = None;
    until("the computer posts its statement", || {
        let all = fleet.plus.account_statements(STANDIN_ACCOUNT);
        let mut all = all.iter().filter_map(|e| SignedMember::decode(e).ok());
        computer = all.find(|m| m.statement().kind == AccountKind::Computer);
        computer.is_some()
    });
    let computer = computer.unwrap();
    let secret = pair_secret(&phone.agreement, &phone.statement, computer.statement());
    secret.unwrap().slot_id()
}

/// On the list kept on disk a computer still tells the listed devices how
/// to reach it, but takes nothing away: deleting a slot is for good, so it
/// waits for a list from the servers.
#[test]
fn a_kept_list_writes_slots_and_deletes_none() {
    let fleet = Fleet::start(1);
    let [desk, _] = Desk::pair("slots");
    let mut app = desk.start(&fleet);
    sign_in(&mut app, &fleet);
    let (left, stays) = (
        device(&fleet.plus, AccountKind::ClientApp),
        device(&fleet.plus, AccountKind::ClientApp),
    );
    let (gone, kept) = (slot_of(&fleet, &left), slot_of(&fleet, &stays));
    until("both slots are written", || {
        let has = |slot| fleet.plus.slot_ciphertext(slot).is_some();
        has(gone) && has(kept)
    });
    // One phone leaves while the directory answers nothing: its slot's
    // deletion is still to do at the next start.
    fleet.plus.refuse_path("/v1/dir/delete", Some("internal"));
    fleet.plus.unlink_endpoint(left.endpoint);
    until("the deletion is under way", || {
        let state = desk.state();
        let mut slots = state["slots"].as_array().unwrap().iter();
        slots.any(|s| s["deleting"] == true)
    });
    // Its request was refused, so none is left that the servers read late.
    until("the deletion was refused", || {
        fleet.plus.request_count("/v1/dir/delete") > 0
    });
    app.kill();
    fleet.plus.refuse_path(LISTS, Some("internal"));
    fleet.plus.refuse_path("/v1/dir/delete", None);
    let was = fleet.plus.slot_ciphertext(kept);
    let mut app = desk.start(&fleet);
    // A restart signs a new manifest: the phone that stays gets it.
    until("the slot is written on the kept list", || {
        fleet.plus.slot_ciphertext(kept) != was
    });
    assert_eq!(state_of(&mut app), "kept");
    std::thread::sleep(Duration::from_secs(2));
    // Control `account-kept-list-deletes`.
    assert!(
        fleet.plus.slot_ciphertext(gone).is_some(),
        "deleted on the kept list"
    );
    fleet.plus.refuse_path(LISTS, None);
    until("deleted on a list from the servers", || {
        fleet.plus.slot_ciphertext(gone).is_none()
    });
}
