//! A computer that keeps its profile and its port when it starts again, for
//! the tests that restart both sides and read what each lists.
#![allow(dead_code)]

use std::path::Path;
use std::time::{Duration, Instant};

use crate::common::*;
use serde_json::{json, Value};

pub const FAST: [(&str, &str); 6] = [
    ("KEEP_RETRY_FIRST_MS", "100"),
    ("KEEP_RETRY_MAX_MS", "300"),
    ("QUIC", "0"),
    ("JOIN_PROOF_WAIT_MS", "1000"),
    ("END_RETRY_FIRST_MS", "100"),
    ("END_RETRY_MAX_MS", "300"),
];

pub fn until(what: &str, mut ok: impl FnMut() -> bool) {
    let start = Instant::now();
    while !ok() {
        assert!(start.elapsed() < WAIT, "never: {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A port nothing listens on now, for a computer that takes it again when
/// it restarts. Below the ones the system gives to outgoing connections,
/// so no other test's connection sits on it meanwhile.
pub fn free_port() -> u16 {
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let first = std::process::id().wrapping_mul(97);
    loop {
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let port = 20_000 + u16::try_from(first.wrapping_add(n) % 12_000).unwrap();
        if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

/// A computer that keeps its profile and its port when it starts again.
pub struct Computer {
    pub end: Endpoint,
    pub name: &'static str,
    pub port: u16,
    pub app: App,
}

impl Computer {
    pub fn new(tag: &str, name: &'static str) -> Self {
        let end = Endpoint::init(&format!("dev-{tag}-{name}"));
        let port = free_port();
        let app = Self::start(&end, name, port, &[]);
        Self {
            end,
            name,
            port,
            app,
        }
    }

    pub fn start(end: &Endpoint, name: &str, port: u16, hooks: &[(&str, &Path)]) -> App {
        let mut app = end.app_raw(name, &FAST, port, hooks);
        app.hello();
        app
    }

    pub fn restart(&mut self) {
        self.restart_with(&[]);
    }

    pub fn restart_with(&mut self, hooks: &[(&str, &Path)]) {
        self.app.kill();
        self.app = Self::start(&self.end, self.name, self.port, hooks);
    }

    /// Start again so that it stops at `point`, and ask for `op` there.
    /// Returns once it stopped.
    pub fn stop_at(&mut self, point: &str, op: &str, fields: Value) {
        self.restart_with(&[("MOUSSE_HELPER_TEST_CRASH", Path::new(point))]);
        self.app.start(op, fields);
        assert_eq!(
            self.app.exit_within(WAIT),
            Some(86),
            "{op} never stopped at {point}: {}",
            self.app.err()
        );
    }

    pub fn id(&self) -> String {
        self.app.identity.clone()
    }

    pub fn route(&self) -> String {
        format!("tcp://127.0.0.1:{}", self.port)
    }

    /// The one device it lists, which is `other`.
    pub fn only(&mut self, other: &str) -> Value {
        let list = self.app.call("peers.list", json!({}))["peers"].clone();
        let list = list.as_array().unwrap();
        assert_eq!(list.len(), 1, "{} lists: {list:?}", self.name);
        assert_eq!(list[0]["identity"], other, "{list:?}");
        list[0].clone()
    }

    pub fn connected_to(&mut self, other: &str) -> bool {
        peer_of(&mut self.app, other)["dial_state"]["state"] == "connected"
    }

    /// The live connections with `other`, whoever opened them.
    pub fn live(&self, other: &str) -> usize {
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
pub fn pair(tag: &str) -> (Computer, Computer) {
    let mut a = Computer::new(tag, "hostA");
    let mut b = Computer::new(tag, "peerB");
    pair_apps(&mut a.app, &mut b.app);
    pair_apps(&mut b.app, &mut a.app);
    (a, b)
}

/// Each goes on calling the other, over connections of its own.
pub fn both_connected(a: &mut Computer, b: &mut Computer) {
    let (a_id, b_id) = (a.id(), b.id());
    until("A is connected to B", || a.connected_to(&b_id));
    until("B is connected to A", || b.connected_to(&a_id));
}

pub fn ways(app: &mut Computer, other: &str, ways: &[&str]) -> Value {
    set_ways(&mut app.app, other, ways)
}
