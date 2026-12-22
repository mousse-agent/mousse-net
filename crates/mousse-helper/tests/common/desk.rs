//! Real computers on one Mousse ID, each with a profile of its own on real
//! sockets, and what they list. Test files include it with `#[path]`,
//! beside the fixture named `hosted`.
#![allow(dead_code)]

use std::path::Path;
use std::time::{Duration, Instant};

use crate::common::*;
use crate::hosted::Fleet;
use serde_json::{json, Value};

pub const WAIT: Duration = Duration::from_secs(30);

pub fn until(what: &str, mut ok: impl FnMut() -> bool) {
    let start = Instant::now();
    while !ok() {
        assert!(start.elapsed() < WAIT, "{what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// One of the two computers: its profile, its port (the same one after
/// every restart) and what it sees on the LAN.
pub struct Desk {
    pub end: Endpoint,
    pub port: u16,
    pub name: &'static str,
}

impl Desk {
    /// Two computers that see each other on the LAN.
    pub fn pair(tag: &str) -> [Desk; 2] {
        Self::group(tag, ["left", "right"])
    }

    /// Computers that see each other on the LAN.
    pub fn group<const N: usize>(tag: &str, names: [&'static str; N]) -> [Desk; N] {
        let desks = names.map(|name| Desk {
            end: Endpoint::init(&format!("{tag}-{name}")),
            port: std::net::TcpListener::bind("127.0.0.1:0")
                .and_then(|l| l.local_addr())
                .unwrap()
                .port(),
            name,
        });
        for at in &desks {
            let sees: Vec<String> = desks
                .iter()
                .filter(|d| d.port != at.port)
                .map(|d| format!("127.0.0.1:{}", d.port))
                .collect();
            std::fs::write(at.end.dir.join("browse.txt"), sees.join("\n")).unwrap();
        }
        desks
    }

    pub fn start(&self, fleet: &Fleet) -> App {
        self.start_with(fleet, &[])
    }

    pub fn start_with(&self, fleet: &Fleet, raw: &[(&str, &Path)]) -> App {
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

    pub fn state(&self) -> Value {
        serde_json::from_slice(&std::fs::read(self.end.dir.join("account.json")).unwrap()).unwrap()
    }
}

/// Sign `app` in; its endpoint id.
pub fn sign_in(app: &mut App, fleet: &Fleet) -> [u8; 16] {
    let started = app.call("plus.link.start", json!({}));
    let by = started["browser_url"].as_str();
    let by = by.or(started["user_code"].as_str()).unwrap();
    let endpoint = fleet.plus.approve(by).unwrap();
    app.event("plus.link", |m| m["state"] == "approved");
    endpoint
}

/// Who has access at `app`, and where from.
pub fn entries(app: &mut App) -> Vec<(String, String)> {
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

pub fn lets_in(app: &mut App, identity: &str) -> bool {
    entries(app).iter().any(|(id, _)| id == identity)
}

/// The other computers `app` lists.
pub fn peers(app: &mut App) -> Vec<String> {
    let list = app.call("peers.list", json!({}));
    let peers = list["peers"].as_array().unwrap();
    let id = |p: &Value| p["identity"].as_str().unwrap().to_owned();
    let mut all: Vec<String> = peers.iter().map(id).collect();
    all.sort();
    all
}

/// The card of the phone `identity` waiting at `app`.
pub fn card(app: &mut App, identity: &str) -> Option<String> {
    let pending = app.call("account.pending", json!({}));
    let cards = pending["pending"].as_array().unwrap();
    let card = cards.iter().find(|p| p["identity"] == identity)?;
    Some(card["request"].as_str().unwrap().to_owned())
}

/// Let the phone `identity` in at `app`, once it is asked about.
pub fn allow(app: &mut App, identity: &str) {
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

pub fn state_of(app: &mut App) -> String {
    let status = app.call("account.status", json!({}));
    status["state"].as_str().unwrap().to_owned()
}

/// Each computer has a direct connection of its own to the other, and a
/// message gets across on both.
pub fn reach_directly(a: &mut App, b: &mut App) {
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
