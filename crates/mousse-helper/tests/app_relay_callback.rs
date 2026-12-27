//! A computer that was let in over the other one's connection reaches it by
//! itself, through the other one's relay (wire.md 9.5: `mousse-keys` and
//! `mousse-manifest` on a connection the host opened). The check cell
//! `phase3.relay-callback` runs this file.
//!
//! A joined B through B's relay, so A calls B; then A lets B in on that
//! connection. No direct way is ever known between the two, and B never had
//! a connection of its own to A.

mod common;
#[path = "common/relay.rs"]
mod relay_fixture;
#[path = "common/relay_routes.rs"]
mod routes;

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use mousse_net_core::identity::IdentityPublicKey;
use mousse_net_core::relay::RelayClientKey;
use mousse_net_io::caller::route_refused;
use mousse_net_io::keystore::IdentityStore;
use mousse_net_io::store::unhex;
use mousse_net_io::{Caller, Limits, SystemClock};
use relay_fixture::{caller_key_of, TestRelay as Relay};
use routes::{carry, dial_up, enroll, join_through, relay_only, relay_status, wait_registered};
use routes::{wait_listed, FAST};
use serde_json::{json, Value};

struct Fx {
    relay: Relay,
    a: App,
    b: App,
    a_end: Endpoint,
    b_end: Endpoint,
    /// A's connection to B, through B's relay.
    a_conn: u64,
}

/// A and B, each with a relay, and A's connection to B through B's. B holds
/// a grant for A; A holds none for B.
fn joined(tag: &str) -> Fx {
    joined_with(tag, &[])
}

/// [`joined`], with `env` set for A too.
fn joined_with(tag: &str, env: &[(&'static str, &'static str)]) -> Fx {
    let relay = Relay::start();
    let a_end = Endpoint::init(&format!("{tag}a"));
    let b_end = Endpoint::init(&format!("{tag}b"));
    let mut a = a_end.app("hostA", &[&FAST[..], env].concat());
    a.hello();
    enroll(&mut a, &relay);
    let mut b = b_end.app("peerB", &FAST);
    b.hello();
    enroll(&mut b, &relay);
    let invite = b.call("invite.create", json!({"way": "relay"}));
    let invitation = invite["invitation"].as_str().unwrap().to_owned();
    let ticket = relay_only(invite["uri"].as_str().unwrap());
    let join = join_through(&mut b, &mut a, &ticket, &invitation, &relay.destination());
    assert!(join.get("error").is_none(), "{join}");
    // B lists A's key, so A comes back by itself after a restart too.
    wait_listed(&mut b, &a.identity.clone());
    Fx {
        relay,
        a_conn: join["conn"].as_u64().unwrap(),
        a,
        b,
        a_end,
        b_end,
    }
}

impl Fx {
    /// A lets B in on A's connection to it. Returns the grant.
    fn let_in(&mut self) -> Value {
        let added = self.a.call(
            "grant.add_connected",
            json!({"conn": self.a_conn, "name": "peerB", "role": "owner"}),
        );
        assert_eq!(added["ways"], json!(["relay"]), "{added}");
        added["grant"].clone()
    }

    /// B records A, with no way to it, and allows A's relay.
    fn record_a(&mut self) {
        self.b.call(
            "peer.add",
            json!({"identity": self.a.identity, "name": "hostA", "routes": []}),
        );
        self.b.call(
            "peer.relay.allow",
            json!({"identity": self.a.identity, "destination": self.relay.destination()}),
        );
    }

    /// A's handle on its relay, and the caller key B uses for A.
    fn relay_entry(&self) -> ([u8; 32], RelayClientKey) {
        (
            self.relay.handle_of(&self.a_end.dir),
            caller_key_of(&self.b_end.dir, &self.a.identity),
        )
    }

    fn b_keys(&mut self) -> bool {
        let a = self.a.identity.clone();
        peer_of(&mut self.b, &a)["relay"]["keys"] == true
    }

    fn refusals(&self) -> usize {
        self.a_end.log().matches("refused a caller key").count()
    }

    fn logs(&self) -> String {
        format!("A: {}\nB: {}", self.a_end.log(), self.b_end.log())
    }

    /// B reaches A on a connection of its own, through the relay.
    fn b_reaches_a(&mut self) -> u64 {
        let up = dial_up(&mut self.b, &self.a.identity.clone());
        assert_eq!(up["route"]["kind"], "relay", "{up}");
        let conn = up["conn"].as_u64().unwrap();
        carry(&mut self.b, conn, &mut self.a, "interactive", b"hello A");
        conn
    }
}

fn until(what: &str, mut ok: impl FnMut() -> bool) {
    let start = Instant::now();
    while !ok() {
        assert!(start.elapsed() < WAIT, "never: {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A stops using B, and B still reaches A through A's relay, also after
/// both restarted: whichever came first, B's record of A or A's grant.
#[test]
fn a_computer_let_in_on_the_others_connection_reaches_it_through_the_relay() {
    for record_first in [false, true] {
        let mut f = joined("cbr");
        if record_first {
            f.record_a();
            f.let_in();
        } else {
            f.let_in();
            f.record_a();
        }
        let (a_id, b_id) = (f.a.identity.clone(), f.b.identity.clone());
        wait_listed(&mut f.a, &b_id);
        until("B has A's keys", || f.b_keys());

        // A stops using B: its connection to B goes, its grant for B stays.
        f.a.call("peer.forget", json!({"identity": b_id}));
        f.a.event("conn.down", |m| m["conn"] == f.a_conn);
        f.b_reaches_a();

        for (app, end, name) in [(&mut f.a, &f.a_end, "hostA"), (&mut f.b, &f.b_end, "peerB")] {
            app.kill();
            *app = end.app(name, &FAST);
            app.hello();
            wait_registered(app);
        }
        f.b_reaches_a();
        // Nothing ever went on a direct way, and A never called B again.
        for app in [&f.a, &f.b] {
            for up in app.events("conn.up") {
                assert_ne!(up["route"]["kind"], "tcp", "{up}");
            }
        }
        assert_eq!(outbound_ups(&f.a, &b_id), 0);
        assert!(outbound_ups(&f.b, &a_id) > 0);
    }
}

/// A's manifest reaches B on A's connection again when it changes.
#[test]
fn a_changed_manifest_reaches_the_computer_let_in() {
    let mut f = joined("cbm");
    f.let_in();
    f.record_a();
    let first = f.b.event("peer.manifest", |_| true);
    let second = Relay::start();
    enroll(&mut f.a, &second);
    let offered = f.b.event("peer.relay.offered", |m| {
        m["destination"] == second.destination()
    });
    assert_eq!(offered["identity"], first["identity"]);
}

/// B gets nothing over A's connection while A holds no grant for it: no
/// manifest, and no answer when it asks for the key of a grant that ended.
#[test]
fn a_computer_without_a_grant_gets_no_keys() {
    let mut f = joined("cbn");
    let (a_id, b_id) = (f.a.identity.clone(), f.b.identity.clone());
    f.record_a();
    // A new manifest goes to every computer A serves, and not to B.
    let second = Relay::start();
    enroll(&mut f.a, &second);
    std::thread::sleep(Duration::from_millis(500));
    assert!(f.b.events("peer.manifest").is_empty(), "{}", f.logs());
    f.b.call("peer.forget", json!({"identity": a_id}));

    // A's offer waits on B, which has no record of A; the grant ends; then
    // B records A and asks. The connection stays up all the while.
    let grant = f.let_in();
    std::thread::sleep(Duration::from_millis(500));
    f.a.call("grant.remove", json!({"grant": grant}));
    assert_eq!(f.refusals(), 0, "{}", f.logs());
    f.record_a();
    until("A refuses B's key", || f.refusals() > 0);
    std::thread::sleep(Duration::from_millis(300));
    assert!(f.b.events("peer.keys").is_empty(), "{}", f.logs());
    assert!(!f.b_keys());
    assert_eq!(relay_status(&mut f.a, &b_id), Value::Null);
    let dial = f.b.request("dial", json!({"identity": a_id}));
    assert!(dial.get("error").is_some(), "{dial}");
    assert!(f.a.events("conn.down").is_empty(), "{}", f.logs());
}

/// Removing A's grant for B cuts B off at once, on the relay and on A's own
/// connection, and only a new grant lets it back in.
#[test]
fn removing_the_grant_stops_the_relay_way_at_once() {
    let mut f = joined("cbx");
    let (a_id, b_id) = (f.a.identity.clone(), f.b.identity.clone());
    let grant = f.let_in();
    f.record_a();
    wait_listed(&mut f.a, &b_id);
    until("B has A's keys", || f.b_keys());
    let conn = f.b_reaches_a();

    f.a.call("grant.remove", json!({"grant": grant}));
    f.b.event("conn.down", |m| m["conn"] == conn);
    // B asks again on A's connection, which stays up.
    f.record_a();
    until("A refuses B's key", || f.refusals() > 0);
    assert_eq!(relay_status(&mut f.a, &b_id), Value::Null);
    let dial = f.b.request("dial", json!({"identity": a_id}));
    assert!(dial.get("error").is_some(), "{dial}");
    assert!(f
        .a
        .events("conn.down")
        .iter()
        .all(|m| m["conn"] != f.a_conn));

    // A new grant: B enrolls its key again without asking for anything.
    f.let_in();
    wait_listed(&mut f.a, &b_id);
    f.b_reaches_a();
}

/// A takes the relay way from B: B hears why on its open connection before
/// the relay cuts it, each time.
#[test]
fn a_device_hears_that_the_relay_way_was_taken_away() {
    let mut f = joined("cbw");
    let b_id = f.b.identity.clone();
    f.let_in();
    f.record_a();
    for _ in 0..5 {
        wait_listed(&mut f.a, &b_id);
        until("B has A's keys", || f.b_keys());
        let conn = f.b_reaches_a();

        set_ways(&mut f.a, &b_id, &["lan"]);
        assert_eq!(relay_status(&mut f.a, &b_id), "way_off");
        let down = f.b.event("conn.down", |m| m["conn"] == conn);
        assert_eq!(down["reason"], "route_not_allowed", "{down}");
        let (handle, key) = f.relay_entry();
        until("the relay refuses B's key", || {
            f.relay.call(handle, &key) == Err("relay_refused")
        });
        set_ways(&mut f.a, &b_id, &["lan", "relay"]);
    }
}

/// Nothing comes back on B's connection any more. A refuses a new one of
/// B's at once, while the relay still lists B, and B is off that list
/// within the bound, however long a closing connection may linger.
#[test]
fn a_silent_device_leaves_the_relay_list_in_time() {
    let mut f = joined_with("cbz", &[("CLOSE_LINGER_MS", "15000")]);
    let b_id = f.b.identity.clone();
    let before = f.relay.connections();
    f.let_in();
    f.record_a();
    wait_listed(&mut f.a, &b_id);
    until("B has A's keys", || f.b_keys());
    f.b_reaches_a();
    let (handle, key) = f.relay_entry();
    let b_key = IdentityStore::new(&f.b_end.dir).load(true).unwrap();
    let b_again = Caller::new(
        Arc::new(b_key),
        Arc::new(SystemClock::new()),
        Limits::DEFAULT,
    );
    let a_pin = IdentityPublicKey::from_sec1(&unhex(&f.a.identity).unwrap()).unwrap();

    f.relay.stall(before..f.relay.connections());
    let start = Instant::now();
    set_ways(&mut f.a, &b_id, &["lan"]);
    assert_eq!(relay_status(&mut f.a, &b_id), "way_off");
    match f.relay.dial_host(handle, &key, &b_again, a_pin) {
        Ok(conn) => panic!("let in ({:?})", conn.status()),
        Err(e) => assert!(route_refused(&e), "{e}"),
    }
    let took = start.elapsed();
    assert!(took < Duration::from_millis(1500), "refused late: {took:?}");
    until("the relay refuses B's key", || {
        f.relay.call(handle, &key) == Err("relay_refused")
    });
    let took = start.elapsed();
    assert!(took < Duration::from_secs(4), "{took:?}");
}

/// With no connection to tell, B is off the relay's list at once.
#[test]
fn a_device_with_no_connection_leaves_the_relay_list_at_once() {
    let mut f = joined("cby");
    let b_id = f.b.identity.clone();
    f.let_in();
    f.record_a();
    wait_listed(&mut f.a, &b_id);
    until("B has A's keys", || f.b_keys());
    let (handle, key) = f.relay_entry();
    f.b.kill();

    let start = Instant::now();
    set_ways(&mut f.a, &b_id, &["lan"]);
    until("the relay refuses B's key", || {
        f.relay.call(handle, &key) == Err("relay_refused")
    });
    let took = start.elapsed();
    assert!(took < Duration::from_secs(1), "{took:?}");
}
