//! Account trust, per phone (docs/account-trust-design.md §7.2): a
//! computer with account access on a hosted relay lists each account
//! phone's derived caller key in its relay allow-set and writes its
//! directory slot, which the phone opens with the pair secret it derives
//! itself; unlinking the phone takes both away.

#[path = "common/account_device.rs"]
mod account_device;
mod common;
#[path = "common/hosted.rs"]
mod hosted;
#[path = "common/relay.rs"]
mod relay;
#[path = "../../mousse-relay-plus/tests/support/test_issuer_standin.rs"]
mod test_issuer_standin;

use std::time::{Duration, Instant};

use account_device::{device, relink, Device};
use common::plus_standin::STANDIN_ACCOUNT;
use common::*;
use hosted::Fleet;
use mousse_net_core::account::{pair_secret, AccountKind, SignedMember};
use mousse_net_core::manifest::{Envelope, Manifest};
use mousse_net_core::pairmail;
use serde_json::{json, Value};

const WAIT: Duration = Duration::from_secs(30);

const ENV: [(&str, &str); 9] = [
    ("VIA_RELAY_RETRY_FIRST_MS", "100"),
    ("VIA_RELAY_CHECK_MS", "100"),
    ("KEEP_RETRY_FIRST_MS", "100"),
    ("KEEP_RETRY_MAX_MS", "500"),
    ("PLUS_RETRY_FIRST_MS", "100"),
    ("PLUS_MAIL_POLL_SECS", "30"),
    ("QUIC", "0"),
    ("ACCOUNT_ACCESS", "1"),
    ("PLUS_ACCOUNT_POLL_SECS", "1"),
];

fn until(what: &str, mut ok: impl FnMut() -> bool) {
    let start = Instant::now();
    while !ok() {
        assert!(start.elapsed() < WAIT, "{what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn relay_status(app: &mut App, identity: &str) -> Option<String> {
    allow_waiting(app);
    let list = app.call("grants.list", json!({}));
    list["grants"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["identity"] == identity)
        .map(|g| g["relay"].as_str().unwrap_or_default().to_owned())
}

#[test]
fn an_account_phone_gets_a_relay_entry_and_a_slot_and_loses_both_when_unlinked() {
    let fleet = Fleet::start(1);
    let end = Endpoint::init("account-relay");
    let mut env: Vec<(&str, &str)> = ENV.to_vec();
    let url = fleet.plus.url();
    env.push(("PLUS_URL", &url));
    let mut host = end.app("hostA", &env);
    host.hello();
    let started = host.call("plus.link.start", json!({}));
    fleet
        .plus
        .approve(
            started["browser_url"]
                .as_str()
                .or(started["user_code"].as_str())
                .unwrap(),
        )
        .unwrap();
    host.event("plus.link", |m| m["state"] == "approved");
    fleet.until("a handle admitted on relay 0", |f| {
        f.handles_on(0).len() == 1
    });

    let phone = device(&fleet.plus, AccountKind::ClientApp);
    until("the phone's caller key is listed", || {
        relay_status(&mut host, &phone.identity).as_deref() == Some("listed")
    });

    // The phone derives the same pair secret from the computer's statement
    // and reads the slot the computer wrote: the manifest the computer's
    // identity signed.
    let computer = fleet
        .plus
        .account_statements(STANDIN_ACCOUNT)
        .into_iter()
        .filter_map(|e| SignedMember::decode(&e).ok())
        .map(|m| m.statement().clone())
        .find(|s| s.kind == AccountKind::Computer)
        .expect("the computer's statement");
    let secret = pair_secret(&phone.agreement, &phone.statement, &computer).unwrap();
    let mut sealed = None;
    until("the computer writes the phone's slot", || {
        sealed = fleet.plus.slot_ciphertext(secret.slot_id());
        sealed.is_some()
    });
    let plain = pairmail::open(&secret.slot_key(), &sealed.unwrap()).unwrap();
    let (manifest, _inbox) = pairmail::split_slot(&plain).unwrap();
    Manifest::open(&Envelope::decode(manifest).unwrap(), &computer.identity).unwrap();

    // On disk: the checkpoint, pin, the last signed list and slot records,
    // never a phone's pair material (derived again from the list).
    let saved = std::fs::read_to_string(end.dir.join("account.json")).unwrap();
    let keys: Vec<String> = serde_json::from_str::<serde_json::Map<String, Value>>(&saved)
        .unwrap()
        .keys()
        .cloned()
        .collect();
    for key in &keys {
        assert!(
            [
                "version",
                "endpoint",
                "account",
                "pin",
                "statement",
                "request",
                "posted",
                "checkpoint",
                "key_changed",
                "lost",
                "slots",
                "kept",
                "chain",
                "left",
                "removing"
            ]
            .contains(&key.as_str()),
            "account.json keeps {key:?}: {saved}"
        );
    }
    for part in [secret.slot_key(), secret.deposit_token()] {
        assert!(
            !saved.contains(&mousse_net_io::store::hex(part.as_slice())),
            "pair material on disk: {saved}"
        );
    }

    // Dashboard Devices → Unlink: the grant, the relay entry and the slot go.
    fleet.plus.unlink_endpoint(phone.endpoint);
    until("the phone's grant goes", || {
        relay_status(&mut host, &phone.identity).is_none()
    });
    until("the phone's slot goes", || {
        fleet.plus.slot_ciphertext(secret.slot_id()).is_none()
    });
}

/// A computer with account access on relay 0 of `fleet` (the manual clock
/// if `clock`), signed in, with a handle admitted.
fn host(fleet: &Fleet, end: &Endpoint, access: bool, clock: bool) -> App {
    host_with(fleet, end, access, clock, &[])
}

fn host_with(
    fleet: &Fleet,
    end: &Endpoint,
    access: bool,
    clock: bool,
    extra: &[(&str, &str)],
) -> App {
    host_on(fleet, end, (access, clock), extra, 0)
}

/// [`host_with`] on `port` (0: any), the same one when it starts again.
fn host_on(
    fleet: &Fleet,
    end: &Endpoint,
    (access, clock): (bool, bool),
    extra: &[(&str, &str)],
    port: u16,
) -> App {
    let hook = clock.then_some(("MOUSSE_HELPER_MANUAL_CLOCK", std::path::Path::new("1")));
    host_hooked(fleet, end, access, extra, port, hook)
}

/// [`host_on`] with the test hook `hook`.
fn host_hooked(
    fleet: &Fleet,
    end: &Endpoint,
    access: bool,
    extra: &[(&str, &str)],
    port: u16,
    hook: Option<(&str, &std::path::Path)>,
) -> App {
    let url = fleet.plus.url();
    let mut env: Vec<(&str, &str)> = ENV
        .iter()
        .copied()
        .filter(|(k, _)| *k != "ACCOUNT_ACCESS")
        .filter(|(k, _)| !extra.iter().any(|(e, _)| e == k))
        .collect();
    // On by default; `false` opts out.
    if !access {
        env.push(("ACCOUNT_ACCESS", "0"));
    }
    env.extend_from_slice(extra);
    env.push(("PLUS_URL", &url));
    // Slow directory writes finish instead of timing out (see
    // `slow_directory_writes_do_not_delay_a_revocation`).
    env.push(("PLUS_TIMEOUT_MS", "60000"));
    let mut app = end.app_raw("hostA", &env, port, hook.as_slice());
    if extra.contains(&("ACCOUNT_COMPUTERS", "1")) {
        let reply = app.call(
            "hello",
            json!({"proto":[1,4], "name":"hostA","features":["grant-roles"]}),
        );
        app.identity = reply["identity"].as_str().unwrap().to_owned();
    } else {
        app.hello();
    }
    app
}

fn free_port() -> u16 {
    let any = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    any.local_addr().unwrap().port()
}

fn sign_in(app: &mut App, fleet: &Fleet) {
    sign_in_count(app, fleet, 1)
}

fn sign_in_count(app: &mut App, fleet: &Fleet, count: usize) {
    let started = app.call("plus.link.start", json!({}));
    fleet
        .plus
        .approve(
            started["browser_url"]
                .as_str()
                .or(started["user_code"].as_str())
                .unwrap(),
        )
        .unwrap();
    app.event("plus.link", |m| m["state"] == "approved");
    fleet.until("a handle admitted on relay 0", |f| {
        f.handles_on(0).len() == count
    });
}

// No pairing, route hints, QUIC, relay approval or phone Allow.
#[test]
fn automatic_computers_use_the_hosted_relay_until_sign_out() {
    let fleet = Fleet::start(1);
    let left = Endpoint::init("account-left");
    let right = Endpoint::init("account-right");
    let opts = [("ACCOUNT_COMPUTERS", "1")];
    let mut a = host_with(&fleet, &left, true, false, &opts);
    let mut b = host_with(&fleet, &right, true, false, &opts);
    sign_in(&mut a, &fleet);
    sign_in_count(&mut b, &fleet, 2);
    {
        let (app, peer) = (&mut a, b.identity.clone());
        app.event("account", |_| true);
        until("verified roster includes other computer", || {
            app.call("account.devices", json!({}))["members"]
                .as_array()
                .unwrap()
                .iter()
                .any(|m| m["identity"] == peer)
        });
        let grants = app.call("grants.list", json!({}));
        let grant = grants["grants"]
            .as_array()
            .unwrap()
            .iter()
            .find(|g| g["identity"] == peer)
            .expect("automatic computer grant");
        assert_eq!(grant["role"], "work");
        assert_eq!(grant["source"], "account");
        assert_eq!(grant["computer_binding"].as_str().unwrap().len(), 64);
    }
    fn exchange(from: &mut App, to: &mut App) -> Value {
        let up = from.event("conn.up", |m| {
            m["dir"] == "out" && m["identity"] == to.identity
        });
        assert_eq!(up["route"]["kind"], "relay", "{up}");
        let h = from.open(up["conn"].as_u64().unwrap(), "mousse.rpc", "interactive");
        from.send(h, b"hello", true);
        let incoming = to.event("stream.incoming", |_| true);
        let handle = incoming["handle"].as_u64().unwrap() as u32;
        to.accept(handle);
        to.credit(handle, 1 << 20);
        assert_eq!(to.until_fin(handle, WAIT), b"hello");
        up["conn"].clone()
    }
    let ab = exchange(&mut a, &mut b);
    let ba = exchange(&mut b, &mut a);
    a.call("plus.unlink", json!({}));
    a.event("conn.down", |m| m["conn"] == ab);
    b.event("conn.down", |m| m["conn"] == ba);
    until("both computers revoke", || {
        [&mut a, &mut b].iter_mut().all(|app| {
            app.call("grants.list", json!({}))["grants"]
                .as_array()
                .unwrap()
                .is_empty()
        })
    });
}

/// Two computers on one Mousse ID account move from the Plus-hosted relay
/// to a direct QUIC path: their grants have the `work` role and `quic` in
/// their default ways, and no pairing, role or added route is involved.
#[test]
fn automatic_computers_punch_direct_quic_over_the_hosted_relay() {
    let fleet = Fleet::start(1);
    let left = Endpoint::init("quic-left");
    let right = Endpoint::init("quic-right");
    let opts = [("ACCOUNT_COMPUTERS", "1"), ("QUIC", "1")];
    let mut a = host_with(&fleet, &left, true, false, &opts);
    let mut b = host_with(&fleet, &right, true, false, &opts);
    sign_in(&mut a, &fleet);
    sign_in_count(&mut b, &fleet, 2);
    let peer = b.identity.clone();
    until("A's automatic grant for B", || {
        a.call("grants.list", json!({}))["grants"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["identity"] == peer)
    });
    let grants = a.call("grants.list", json!({}));
    let grant = grants["grants"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["identity"] == peer)
        .unwrap()
        .clone();
    assert_eq!(grant["role"], "work", "{grant}");
    assert_eq!(grant["source"], "account", "{grant}");
    assert!(
        grant["ways"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w == "quic"),
        "{grant}"
    );
    let relayed = a.event("conn.up", |m| {
        m["dir"] == "out" && m["identity"] == b.identity
    });
    assert_eq!(relayed["route"]["kind"], "relay", "{relayed}");
    let reopen = a.event("path.reopen", |m| m["from"] == relayed["conn"]);
    let quic = reopen["conn"].clone();
    let up = a.event("conn.up", |m| m["conn"] == quic);
    assert_eq!(up["route"]["kind"], "quic", "{up}");
    let identity = a.identity.clone();
    b.event("conn.up", |m| {
        m["dir"] == "in" && m["identity"] == identity && m["route"]["kind"] == "quic"
    });
    let reply = a.call(
        "peer.active.select",
        json!({"identity": b.identity, "conn": quic}),
    );
    assert!(reply.get("error").is_none(), "{reply}");
    a.event("conn.down", |m| m["conn"] == relayed["conn"]);
    let h = a.open(quic.as_u64().unwrap(), "mousse.rpc", "interactive");
    a.send(h, b"over quic", true);
    let incoming = b.event("stream.incoming", |_| true);
    let handle = incoming["handle"].as_u64().unwrap() as u32;
    b.accept(handle);
    b.credit(handle, 1 << 20);
    assert_eq!(b.until_fin(handle, WAIT), b"over quic");
}

#[test]
fn automatic_computer_manual_pairback_survives_sign_out() {
    let fleet = Fleet::start(1);
    let left = Endpoint::init("manual-left");
    let right = Endpoint::init("manual-right");
    let opts = [("ACCOUNT_COMPUTERS", "1")];
    let mut a = host_with(&fleet, &left, true, false, &opts);
    let mut b = host_with(&fleet, &right, true, false, &opts);
    sign_in(&mut a, &fleet);
    sign_in_count(&mut b, &fleet, 2);
    a.event("conn.up", |m| m["dir"] == "in");
    let fields =
        json!({"identity": b.identity, "name": "Desk", "receipt": "ab".repeat(16), "role": "view"});
    let added = a.call("grant.add", fields.clone());
    assert_eq!(added["already"], false, "{added}");
    assert_eq!(added["role"], "view");
    assert_eq!(a.call("grant.add", fields)["already"], true);
    a.call("plus.unlink", json!({}));
    let grant = &a.call("grants.list", json!({}))["grants"][0];
    assert_eq!(grant["source"], "local");
    assert_eq!(grant["grant"], added["grant"]);
    assert_eq!(grant["receipt"], "ab".repeat(16));
}

/// Two computers signed in to one account, each linked to the other. Bind
/// the ends first, so the apps stop before their directories go.
fn linked(fleet: &Fleet, ends: [&Endpoint; 2]) -> (App, App) {
    let opts = [("ACCOUNT_COMPUTERS", "1")];
    let mut a = host_with(fleet, ends[0], true, false, &opts);
    let mut b = host_with(fleet, ends[1], true, false, &opts);
    sign_in(&mut a, fleet);
    sign_in_count(&mut b, fleet, 2);
    for (from, to) in [(&a, &b), (&b, &a)] {
        from.event("conn.up", |m| {
            m["dir"] == "out" && m["identity"] == to.identity
        });
    }
    (a, b)
}

/// The grants `app` holds for `identity`, by source.
fn grants_of(app: &mut App, identity: &str) -> Vec<(String, Value)> {
    let mut rows: Vec<(String, Value)> = app.call("grants.list", json!({}))["grants"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|g| g["identity"] == identity)
        .map(|g| (g["source"].as_str().unwrap().to_owned(), g.clone()))
        .collect();
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    rows
}

fn sources(app: &mut App, identity: &str) -> Vec<String> {
    grants_of(app, identity)
        .into_iter()
        .map(|(source, _)| source)
        .collect()
}

/// `from` sends `bytes` to `to` on its own connection `conn`.
fn send_over(from: &mut App, conn: u64, to: &mut App, bytes: &[u8]) {
    let seen = to.events("stream.incoming").len();
    let h = from.open(conn, "mousse.rpc", "interactive");
    from.send(h, bytes, true);
    let handle = to.wait("the stream", WAIT, |st| {
        st.messages
            .iter()
            .filter(|m| m["ev"] == "stream.incoming")
            .nth(seen)
            .map(|m| m["handle"].as_u64().unwrap() as u32)
    });
    to.accept(handle);
    to.credit(handle, 1 << 20);
    assert_eq!(to.until_fin(handle, WAIT), bytes);
}

/// A computer paired one way with another of its account: both hold what
/// the account gave them beside it. Signing out ends the account's part
/// alone. The pairing dials on, over its own route and role, and gives the
/// paired computer nothing the other way.
#[test]
fn a_one_way_pairing_beside_the_account_outlives_sign_out() {
    let fleet = Fleet::start(1);
    let ends = [
        Endpoint::init("beside-left"),
        Endpoint::init("beside-right"),
    ];
    let (mut a, mut b) = linked(&fleet, [&ends[0], &ends[1]]);
    let (a_id, b_id) = (a.identity.clone(), b.identity.clone());
    b.call(
        "grant.add",
        json!({"identity": a_id, "name": "left", "role": "client"}),
    );
    let route = route_of(&mut b);
    a.call(
        "peer.add",
        json!({"identity": b_id, "name": "right", "routes": [route]}),
    );
    assert_eq!(sources(&mut b, &a_id), ["account", "local"]);
    assert_eq!(sources(&mut a, &b_id), ["account"]);

    // The path the account made is there still, and ends with the account.
    let linked = a.event("conn.up", |m| m["dir"] == "out");
    assert!(a
        .events("conn.down")
        .iter()
        .all(|m| m["conn"] != linked["conn"]));
    let seen = outbound_ups(&a, &b_id);
    a.call("plus.unlink", json!({}));
    a.event("conn.down", |m| m["conn"] == linked["conn"]);
    wait_outbound(&a, &b_id, seen);
    until("only the pairing is left", || {
        sources(&mut b, &a_id) == ["local"] && sources(&mut a, &b_id).is_empty()
    });
    let up = a.wait("the pairing's own path", WAIT, |st| {
        st.messages
            .iter()
            .rfind(|m| m["ev"] == "conn.up" && m["dir"] == "out")
            .cloned()
    });
    assert_eq!(up["route"]["kind"], "tcp", "{up}");
    send_over(&mut a, up["conn"].as_u64().unwrap(), &mut b, b"paired");
    assert_eq!(grants_of(&mut b, &a_id)[0].1["role"], "client");
    // A dial under way when the account ended may answer for this one.
    until("B has no way to dial A", || {
        b.request("dial", json!({"identity": a_id}))["error"] == "no_peer"
    });
}

/// A pairing lands while a dial for the account's link is about to come up:
/// what that dial opened is the account's, and ends when it signs out.
/// Control `account-dial-kept`.
#[test]
fn a_dial_for_the_account_does_not_become_the_pairings() {
    let fleet = Fleet::start(1);
    let ends = [
        Endpoint::init("crossed-left"),
        Endpoint::init("crossed-right"),
    ];
    let (hold, adding) = (ends[0].dir.join("held"), ends[0].dir.join("adding"));
    let at = format!(
        "relay-publish={},peer-added={}",
        hold.display(),
        adding.display()
    );
    let url = fleet.plus.url();
    let mut env = ENV.to_vec();
    env.extend([("PLUS_URL", url.as_str()), ("ACCOUNT_COMPUTERS", "1")]);
    let hooks = [("MOUSSE_HELPER_TEST_HOLD", std::path::Path::new(&at))];
    let mut a = ends[0].app_raw("hostA", &env, 0, &hooks);
    a.hello();
    let mut b = host_with(&fleet, &ends[1], true, false, &[("ACCOUNT_COMPUTERS", "1")]);
    let (a_id, b_id) = (a.identity.clone(), b.identity.clone());
    // B serves that dial under the pairing's grant: only A can end it.
    b.call(
        "grant.add",
        json!({"identity": a_id, "name": "left", "role": "client"}),
    );
    sign_in(&mut b, &fleet);
    sign_in_count(&mut a, &fleet, 2);
    until("A's dial is about to come up", || hold.exists());
    // The pairing is stored, and the dials under way are not stale yet.
    // Nothing answers at its address: only the relay is left.
    let added = a.start(
        "peer.add",
        json!({"identity": b_id, "name": "right", "routes": ["tcp://127.0.0.1:9"]}),
    );
    until("the pairing is stored", || adding.exists());
    std::fs::remove_file(&hold).unwrap();
    until("that dial came up", || outbound_ups(&a, &b_id) > 0);
    std::fs::remove_file(&adding).unwrap();
    assert!(a.reply(added).get("error").is_none());
    let relayed: Vec<Value> = a
        .events("conn.up")
        .into_iter()
        .filter(|m| m["dir"] == "out" && m["route"]["kind"] == "relay")
        .collect();
    a.call("plus.unlink", json!({}));
    for up in relayed {
        // By A itself, not because its relay went with the account.
        let down = a.event("conn.down", |m| m["conn"] == up["conn"]);
        assert_eq!(down["reason"], "cancelled", "{down}");
    }
}

/// The entries of `app` for other computers: whose, and each one's grants
/// (where they come from, and their ways).
type Entries = Vec<(String, Vec<(String, Value)>)>;

fn entries(app: &mut App) -> Entries {
    let list = app.call("peers.list", json!({}));
    let mut all: Vec<String> = list["peers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["identity"].as_str().unwrap().to_owned())
        .collect();
    all.sort();
    all.into_iter()
        .map(|id| {
            let mut grants: Vec<(String, Value)> = grants_of(app, &id)
                .into_iter()
                .map(|(source, grant)| (source, grant["ways"].clone()))
                .collect();
            grants.sort_by(|a, b| a.0.cmp(&b.0));
            (id, grants)
        })
        .collect()
}

/// Journey: two computers paired by hand sign in to one Mousse ID, both
/// restart, and sign out again. Each lists the other once all along, and
/// the way the owner of one of them turned off stays off: signing in gives
/// nothing back, and signing out takes nothing away. Neither needs a new pairing, and both still reach the other after
/// one more restart.
#[test]
fn a_hand_made_pair_keeps_its_entry_and_ways_through_sign_in_and_out() {
    let fleet = Fleet::start(1);
    let ends = [Endpoint::init("hand-left"), Endpoint::init("hand-right")];
    let ports = [free_port(), free_port()];
    let start = |i: usize| {
        let opts = [("ACCOUNT_COMPUTERS", "1")];
        host_on(&fleet, &ends[i], (true, false), &opts, ports[i])
    };
    let (mut a, mut b) = (start(0), start(1));
    pair_apps(&mut a, &mut b);
    pair_apps(&mut b, &mut a);
    let (a_id, b_id) = (a.identity.clone(), b.identity.clone());
    let left = ["lan", "tailnet", "quic", "tunnel", "ssh", "relay"];
    set_ways(&mut a, &b_id, &left);
    let ways_at = |id: &String| {
        if *id == b_id {
            json!(left)
        } else {
            json!(ALL_WAYS)
        }
    };
    let own = |id: &String| vec![(id.clone(), vec![("local".to_owned(), ways_at(id))])];
    let reach = |a: &mut App, b: &mut App| {
        for (from, to) in [(&*a, &b_id), (&*b, &a_id)] {
            from.event("conn.up", |m| m["dir"] == "out" && m["identity"] == *to);
        }
        a.call("dial", json!({"identity": b_id}));
        b.call("dial", json!({"identity": a_id}));
    };
    assert_eq!((entries(&mut a), entries(&mut b)), (own(&b_id), own(&a_id)));

    sign_in(&mut a, &fleet);
    sign_in_count(&mut b, &fleet, 2);
    let both_sources = |app: &mut App, id: &String| {
        let all = entries(app);
        all.len() == 1
            && all[0].0 == *id
            && all[0]
                .1
                .iter()
                .map(|(s, _)| s.as_str())
                .eq(["account", "local"])
            && all[0].1.iter().all(|(_, ways)| *ways == ways_at(id))
    };
    for round in 0..2 {
        until("each lists the other once, with the account beside", || {
            both_sources(&mut a, &b_id) && both_sources(&mut b, &a_id)
        });
        if round == 0 {
            a.kill();
            b.kill();
            (a, b) = (start(0), start(1));
        }
    }
    reach(&mut a, &mut b);

    a.call("plus.unlink", json!({}));
    b.call("plus.unlink", json!({}));
    for restarted in [false, true] {
        if restarted {
            a.kill();
            b.kill();
            (a, b) = (start(0), start(1));
        }
        until("only the pairing is left, with its own ways", || {
            entries(&mut a) == own(&b_id) && entries(&mut b) == own(&a_id)
        });
    }
    reach(&mut a, &mut b);
}

/// Removing the pairing of a computer the account links too: its
/// connections close, and it comes back under the account with the
/// account's role, on both sides.
#[test]
fn a_removed_pairing_falls_back_to_the_account() {
    let fleet = Fleet::start(1);
    let ends = [Endpoint::init("back-left"), Endpoint::init("back-right")];
    let (mut a, mut b) = linked(&fleet, [&ends[0], &ends[1]]);
    let (a_id, b_id) = (a.identity.clone(), b.identity.clone());
    let added = b.call(
        "grant.add",
        json!({"identity": a_id, "name": "left", "role": "client"}),
    );
    let route = route_of(&mut b);
    a.call(
        "peer.add",
        json!({"identity": b_id, "name": "right", "routes": [route]}),
    );
    let (at_b, paired) = connect(&mut b, &mut a);

    let seen = outbound_ups(&a, &b_id);
    a.call("peer.forget", json!({"identity": b_id}));
    a.event("conn.down", |m| m["conn"] == paired);
    b.event("conn.down", |m| m["conn"] == at_b);
    // A is back at once, and B still lets it in under the pairing's grant:
    // that connection ends with the grant, and the next one is the
    // account's.
    wait_outbound(&a, &b_id, seen);
    let mut ups = a.events("conn.up").into_iter();
    let last = ups.rfind(|m| m["dir"] == "out").unwrap()["conn"].clone();
    let seen = outbound_ups(&a, &b_id);
    b.call("grant.remove", json!({"grant": added["grant"]}));
    a.event("conn.down", |m| m["conn"] == last);
    wait_outbound(&a, &b_id, seen);
    let left = grants_of(&mut b, &a_id);
    assert_eq!(left.len(), 1, "{left:?}");
    assert_eq!(
        (left[0].0.as_str(), &left[0].1["role"]),
        ("account", &json!("work"))
    );
    let up = a.wait("the account's path", WAIT, |st| {
        st.messages
            .iter()
            .rfind(|m| m["ev"] == "conn.up" && m["dir"] == "out")
            .cloned()
    });
    assert_eq!(up["route"]["kind"], "relay", "{up}");
    send_over(&mut a, up["conn"].as_u64().unwrap(), &mut b, b"linked");
}

/// A pairs by link with a computer of its account, which has a relay of its
/// own, and ends the pairing once it is stored and before the join reports
/// it. The account still links the two, so A's relay entry for it stays,
/// without what the pairing brought: the join puts neither the ticket's tag
/// nor its relay back. Control `relay-replay-after-forget`.
#[test]
fn a_pairing_ended_as_its_join_ends_leaves_nothing_of_it_beside_the_account() {
    let fleet = Fleet::start(1);
    let own = relay::TestRelay::start();
    let ends = [Endpoint::init("late-left"), Endpoint::init("late-right")];
    let (mut a, mut b) = linked(&fleet, [&ends[0], &ends[1]]);
    let (b_id, a_dir) = (b.identity.clone(), ends[0].dir.clone());
    let enrolled = b.call("relay.enroll", json!({"link": own.link()}));
    assert_eq!(enrolled["relay"]["state"], "registered", "{enrolled}");
    let entry = || {
        let bytes = std::fs::read(a_dir.join("relay-peers.json")).unwrap();
        let file: Value = serde_json::from_slice(&bytes).unwrap();
        let mut peers = file["peers"].as_array().unwrap().iter();
        peers.find(|p| p["identity"] == b_id).cloned().unwrap()
    };
    a.kill();
    let held = a_dir.join("held");
    let hold = format!("link-joined={}", held.display());
    let hook = ("MOUSSE_HELPER_TEST_HOLD", std::path::Path::new(&hold));
    let opts = [("ACCOUNT_COMPUTERS", "1")];
    let mut a = host_hooked(&fleet, &ends[0], true, &opts, 0, Some(hook));

    let invite = b.call("invite.create", json!({"kind": "link", "way": "relay"}));
    let join = a.start(
        "join",
        json!({"ticket": invite["uri"], "arrival": "link", "approved": [own.destination()]}),
    );
    a.event("join.code_needed", |m| {
        m["invitation"] == invite["invitation"]
    });
    a.call(
        "join.code",
        json!({"invitation": invite["invitation"], "code": invite["code"]}),
    );
    until("the join is stored", || held.exists());
    let kept = |e: &Value| !e["ticket_routes"].as_array().is_none_or(Vec::is_empty);
    assert!(kept(&entry()), "the pairing brought no relay: {}", entry());

    let gone = a.call("peer.forget", json!({"identity": b_id}));
    assert_eq!(gone["forgotten"], true, "{gone}");
    until("what the pairing brought goes", || !kept(&entry()));
    std::fs::remove_file(&held).unwrap();
    let reply = a.reply(join);
    assert_eq!(reply["error"], "forgotten", "{reply}");
    let left = entry();
    assert!(!kept(&left) && left["join_tag"].is_null(), "{left}");
    let row = peer_of(&mut a, &b_id);
    assert_eq!(
        (&row["sources"], &row["paired"]),
        (&json!(["account"]), &json!(false))
    );
}

/// What a peer opened under its account grant ends when that grant does,
/// though the peer is paired with the same role by then and the
/// connection, this computer's own pairing's, stays.
#[test]
fn a_stream_ends_with_its_own_grant_though_another_stays() {
    let fleet = Fleet::start(1);
    let ends = [Endpoint::init("own-left"), Endpoint::init("own-right")];
    let (mut a, mut b) = linked(&fleet, [&ends[0], &ends[1]]);
    let (a_id, b_id) = (a.identity.clone(), b.identity.clone());
    b.call("grant.add", json!({"identity": a_id, "name": "left"}));
    // A is paired with B before it dials, so the path is the pairing's.
    let route = route_of(&mut b);
    a.call(
        "peer.add",
        json!({"identity": b_id, "name": "right", "routes": [route]}),
    );
    let (at_b, conn) = connect(&mut b, &mut a);
    send_over(&mut a, conn, &mut b, b"first");
    let call = b.open(at_b, "mousse.rpc", "interactive");
    b.send(call, b"before", false);
    let served = a.incoming(conn, 0);
    a.accept(served);
    a.credit(served, 1 << 20);
    a.wait("the call's first bytes", WAIT, |st| {
        (st.rx.get(&served)?.bytes == b"before").then_some(())
    });
    a.call(
        "grant.add",
        json!({"identity": b_id, "name": "right", "role": "work"}),
    );

    a.call("plus.unlink", json!({}));
    // Must-fail control `stream-outlives-grant`: the pairing's grant keeps
    // the call open.
    let reset = a.event("stream.reset", |m| m["handle"] == served);
    assert_eq!(reset["code"], "grant_revoked", "{reset}");
    b.event("stream.reset", |m| m["handle"] == call);
    // The path stays, and serves B under the pairing.
    let next = b.open(at_b, "mousse.rpc", "interactive");
    b.send(next, b"again", true);
    let again = a.incoming(conn, 1);
    a.accept(again);
    a.credit(again, 1 << 20);
    assert_eq!(a.until_fin(again, WAIT), b"again");
    assert!(a.events("conn.down").iter().all(|m| m["conn"] != conn));
}

/// A paired computer the account links too, coming in on a way the account
/// gave, enrolls its caller key for the pairing: the account's own key would
/// end with the account.
#[test]
fn a_caller_key_is_kept_for_the_pairing_over_an_account_connection() {
    let fleet = Fleet::start(1);
    let ends = [Endpoint::init("keys-left"), Endpoint::init("keys-right")];
    let (mut a, mut b) = linked(&fleet, [&ends[0], &ends[1]]);
    let (a_id, b_id) = (a.identity.clone(), b.identity.clone());
    let added = b.call("grant.add", json!({"identity": a_id, "name": "left"}));
    let route = route_of(&mut b);
    a.call(
        "peer.add",
        json!({"identity": b_id, "name": "right", "routes": [route]}),
    );
    let (at_b, _) = connect(&mut b, &mut a);
    let up = b.event("conn.up", |m| m["conn"] == at_b);
    assert_eq!(
        up["route"]["kind"], "tcp",
        "the LAN, the account's way: {up}"
    );
    until("the pairing's caller key is listed", || {
        grants_of(&mut b, &a_id)
            .iter()
            .any(|(_, g)| g["grant"] == added["grant"] && g["relay"] == "listed")
    });
}

#[test]
fn automatic_computer_retries_a_lan_refusal_until_the_peer_is_ready() {
    let fleet = Fleet::start(1);
    let left = Endpoint::init("lan-left");
    let right = Endpoint::init("lan-right");
    // B registered its membership, then restarted before it could load A's.
    let mut b = host(&fleet, &right, true, false);
    sign_in(&mut b, &fleet);
    until("B is in the account's list", || {
        b.call("account.status", json!({}))["state"] == "active"
    });
    b.kill();
    let mut b = right.app(
        "hostB",
        &[("JOIN_PROOF_WAIT_MS", "1000"), ("ACCOUNT_ACCESS", "0")],
    );
    b.hello();
    let browse = left.dir.join("browse.txt");
    std::fs::write(&browse, route_of(&mut b).trim_start_matches("tcp://")).unwrap();
    let url = fleet.plus.url();
    let mut env = ENV.to_vec();
    env.extend([("PLUS_URL", url.as_str()), ("ACCOUNT_COMPUTERS", "1")]);
    let mut a = left.app_with("caller", &env, 0, Some(&browse));
    let hello = a.call("hello", json!({"proto":[1,4],"features":["grant-roles"]}));
    a.identity = hello["identity"].as_str().unwrap().to_owned();
    let started = a.call("plus.link.start", json!({}));
    fleet
        .plus
        .approve(
            started["browser_url"]
                .as_str()
                .or(started["user_code"].as_str())
                .unwrap(),
        )
        .unwrap();
    let failed = a.event("dial.failed", |m| {
        m["identity"] == b.identity && m["why"] == "not_authorized"
    });
    assert!(failed["retry_ms"].is_number(), "{failed}");
    b.call("grant.add", json!({"identity":a.identity,"name":"caller"}));
    let up = a.event("conn.up", |m| {
        m["dir"] == "out" && m["identity"] == b.identity
    });
    assert_eq!(up["route"]["kind"], "tcp");
}

/// A computer linked by the account alone is away on the LAN, and its relay
/// takes a circuit without ever answering. Once the account link ends, the
/// dial that is out tries its LAN address no more.
#[test]
fn a_dial_stops_trying_the_lan_once_the_account_link_ends() {
    let mut fleet = Fleet::start(1);
    let ends = [Endpoint::init("ends-left"), Endpoint::init("ends-right")];
    // Where A finds B on the LAN: every connection is closed at once.
    let lan = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let browse = ends[0].dir.join("browse.txt");
    std::fs::write(&browse, lan.local_addr().unwrap().to_string()).unwrap();
    let tries = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = tries.clone();
    std::thread::spawn(move || {
        for _ in lan.incoming() {
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    });
    let tried = || tries.load(std::sync::atomic::Ordering::SeqCst);
    let url = fleet.plus.url();
    let mut env = ENV.to_vec();
    env.extend([
        ("PLUS_URL", url.as_str()),
        ("ACCOUNT_COMPUTERS", "1"),
        // Past the wait below. The first dial may skip the LAN, which
        // failed just before: the next one does not.
        ("VIA_RELAY_DIAL_MS", "2000"),
    ]);
    let mut a = ends[0].app_with("hostA", &env, 0, Some(&browse));
    let hello = a.call("hello", json!({"proto":[1,4],"features":["grant-roles"]}));
    a.identity = hello["identity"].as_str().unwrap().to_owned();
    let mut b = host_with(&fleet, &ends[1], true, false, &[("ACCOUNT_COMPUTERS", "1")]);
    sign_in(&mut a, &fleet);
    sign_in_count(&mut b, &fleet, 2);
    let up = a.event("conn.up", |m| {
        m["dir"] == "out" && m["identity"] == b.identity
    });
    assert_eq!(up["route"]["kind"], "relay", "{up}");
    // The relay is gone; what is at its address now never answers.
    let addr = fleet.relays[0].addr;
    fleet.stop_relay(0);
    let silent = std::net::TcpListener::bind(addr).unwrap();
    a.event("conn.down", |m| m["conn"] == up["conn"]);
    let before = tried();
    until("A trying the LAN again and again", || tried() > before + 5);
    a.call("plus.unlink", json!({}));
    until("A's link to B ends", || {
        sources(&mut a, &b.identity).is_empty()
    });
    std::thread::sleep(Duration::from_millis(300));
    let settled = tried();
    std::thread::sleep(Duration::from_millis(1500));
    assert_eq!(tried(), settled, "the LAN was dialled after the link ended");
    drop(silent);
}

#[test]
fn automatic_computer_removed_relay_stays_removed() {
    let fleet = Fleet::start(1);
    let left = Endpoint::init("remove-left");
    let right = Endpoint::init("remove-right");
    let opts = [("ACCOUNT_COMPUTERS", "1")];
    let mut a = host_with(&fleet, &left, true, false, &opts);
    let mut b = host_with(&fleet, &right, true, false, &opts);
    sign_in(&mut a, &fleet);
    sign_in_count(&mut b, &fleet, 2);
    let dest = fleet.destination(0);
    let up = a.event("conn.up", |m| m["dir"] == "out");
    let other = b.event("conn.up", |m| m["dir"] == "out");
    let removed = a.request(
        "peer.route.remove",
        json!({"identity": b.identity, "destination": dest}),
    );
    let stopped = b.call(
        "peer.route.remove",
        json!({"identity": a.identity, "destination": dest}),
    );
    assert_eq!(stopped["removed"], true, "{stopped}");
    assert_eq!(removed["removed"], true, "{removed}");
    a.event("conn.down", |m| m["conn"] == up["conn"]);
    b.event("conn.down", |m| m["conn"] == other["conn"]);
    let peers = [b.identity.clone(), a.identity.clone()];
    for (app, peer) in [&mut a, &mut b].into_iter().zip(peers) {
        let reply = app.request("dial", json!({"identity": peer}));
        assert_eq!(reply["error"], "unreachable", "{reply}");
    }
}

/// A computer the account alone links runs a relay of its own and names it:
/// the other neither lists it nor connects to it, and goes on through the
/// Mousse relay. Paired by hand, it may use it.
#[test]
fn a_computer_linked_by_the_account_brings_no_relay_of_its_own() {
    let fleet = Fleet::start(1);
    let own = relay::TestRelay::start();
    let (left, right) = (Endpoint::init("names-left"), Endpoint::init("names-right"));
    let opts = [("ACCOUNT_COMPUTERS", "1")];
    let mut a = host_with(&fleet, &left, true, false, &opts);
    let mut b = host_with(&fleet, &right, true, false, &opts);
    let enrolled = b.call("relay.enroll", json!({"link": own.link()}));
    assert_eq!(enrolled["relay"]["state"], "registered", "{enrolled}");
    let registered = own.connections();
    sign_in(&mut a, &fleet);
    sign_in_count(&mut b, &fleet, 2);
    let b_id = b.identity.clone();
    let relays = |app: &mut App| {
        let routes = routes_in_use(app, &b_id);
        let named = routes.iter().filter(|r| r["way"] == "relay");
        named
            .map(|r| r["destination"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    a.event("conn.up", |m| m["dir"] == "out" && m["identity"] == b_id);
    until("B's manifest is here", || {
        peer_of(&mut a, &b_id)["relay"]["manifest"].is_object()
    });
    let listed = relays(&mut a);
    assert_eq!(listed.len(), 1, "{listed:?}");
    assert!(listed[0].starts_with("mousse-relay:"), "{listed:?}");
    assert_eq!(
        own.connections(),
        registered,
        "A connected to B's own relay"
    );

    pair_apps(&mut b, &mut a);
    until("the relay B names is in use once they are paired", || {
        relays(&mut a).contains(&own.destination())
    });
}

/// The phone's pair secret with the account's computer.
fn secret_of(fleet: &Fleet, phone: &Device) -> mousse_net_core::pairmail::PairSecret {
    let statement = || {
        fleet
            .plus
            .account_statements(STANDIN_ACCOUNT)
            .into_iter()
            .filter_map(|e| SignedMember::decode(&e).ok())
            .map(|m| m.statement().clone())
            .find(|s| s.kind == AccountKind::Computer)
    };
    until("the computer posts its statement", || statement().is_some());
    let computer = statement().unwrap();
    pair_secret(&phone.agreement, &phone.statement, &computer).unwrap()
}

#[test]
fn a_day_without_plus_or_account_access_off_never_deletes_a_slot() {
    let fleet = Fleet::start(1);
    let end = Endpoint::init("account-slot-keep");
    let mut app = host(&fleet, &end, true, true);
    sign_in(&mut app, &fleet);
    let phone = device(&fleet.plus, AccountKind::ClientApp);
    let slot = secret_of(&fleet, &phone).slot_id();
    until("the phone's slot is written", || {
        fleet.plus.slot_ciphertext(slot).is_some()
    });
    until("the phone has access", || {
        relay_status(&mut app, &phone.identity).is_some()
    });
    // A day passes on the monotonic clock and Plus serves no list: the
    // phone keeps its access, and the slot stays.
    fleet
        .plus
        .refuse_path("/v1/account/devices", Some("internal"));
    app.call("test.clock", json!({"advance_mono_ms": 90_000_000u64}));
    until("the computer works on the last list", || {
        app.call("account.status", json!({}))["state"] == "kept"
    });
    std::thread::sleep(Duration::from_secs(2));
    assert!(relay_status(&mut app, &phone.identity).is_some());
    assert!(
        fleet.plus.slot_ciphertext(slot).is_some(),
        "slot kept after expiry"
    );
    // Account access turned off: the mailbox runs, the slot stays.
    drop(app);
    let _app = host(&fleet, &end, false, false);
    std::thread::sleep(Duration::from_secs(4));
    assert!(
        fleet.plus.slot_ciphertext(slot).is_some(),
        "slot kept with access off"
    );
}

#[test]
fn an_account_phone_gets_a_slot_but_no_deposit_token() {
    let fleet = Fleet::start(1);
    let end = Endpoint::init("account-no-token");
    let mut app = host(&fleet, &end, true, false);
    sign_in(&mut app, &fleet);
    let phone = device(&fleet.plus, AccountKind::ClientApp);
    let secret = secret_of(&fleet, &phone);
    until("the phone's slot is written", || {
        fleet.plus.slot_ciphertext(secret.slot_id()).is_some()
    });
    assert!(!fleet.plus.inbox_tags().contains(&secret.tag()));
}

#[test]
fn a_relinked_phone_gets_a_new_slot_and_its_old_one_goes() {
    let fleet = Fleet::start(1);
    let end = Endpoint::init("account-relink");
    let mut app = host(&fleet, &end, true, false);
    sign_in(&mut app, &fleet);
    let phone = device(&fleet.plus, AccountKind::ClientApp);
    let old = secret_of(&fleet, &phone).slot_id();
    until("the old slot is written", || {
        fleet.plus.slot_ciphertext(old).is_some()
    });
    let again = relink(&fleet.plus, &phone);
    let new = secret_of(&fleet, &again).slot_id();
    assert_ne!(old, new);
    until("the new slot is written", || {
        fleet.plus.slot_ciphertext(new).is_some()
    });
    until("the old slot goes", || {
        fleet.plus.slot_ciphertext(old).is_none()
    });
}

#[test]
fn a_lost_first_write_never_leaves_a_readable_slot_behind() {
    let fleet = Fleet::start(1);
    let end = Endpoint::init("account-lost-put");
    // Slow retries: the phone leaves before the lost write is sent again.
    let mut app = host_with(
        &fleet,
        &end,
        true,
        false,
        &[("PLUS_RETRY_FIRST_MS", "30000")],
    );
    sign_in(&mut app, &fleet);
    // The first slot write reaches Plus, but its answer is lost.
    fleet.plus.lose_next_answer("/v1/dir/put");
    let phone = device(&fleet.plus, AccountKind::ClientApp);
    let slot = secret_of(&fleet, &phone).slot_id();
    until("the slot is at Plus", || {
        fleet.plus.slot_ciphertext(slot).is_some()
    });
    fleet.plus.unlink_endpoint(phone.endpoint);
    until("the orphaned slot goes", || {
        fleet.plus.slot_ciphertext(slot).is_none()
    });
}

#[test]
fn slow_directory_writes_do_not_delay_a_revocation() {
    let fleet = Fleet::start(1);
    let end = Endpoint::init("account-slow-dir");
    let mut app = host(&fleet, &end, true, false);
    sign_in(&mut app, &fleet);
    let first = device(&fleet.plus, AccountKind::ClientApp);
    until("the first phone is listed", || {
        relay_status(&mut app, &first.identity).as_deref() == Some("listed")
    });
    // Directory writes now take 20 s; a second phone joins, so a slot
    // write is under way when the first phone is unlinked.
    fleet.plus.set_dir_put_delay_ms(20_000);
    let second = device(&fleet.plus, AccountKind::ClientApp);
    until("the second phone has a grant", || {
        relay_status(&mut app, &second.identity).is_some()
    });
    std::thread::sleep(Duration::from_millis(500));
    let unlinked = Instant::now();
    fleet.plus.unlink_endpoint(first.endpoint);
    until("the first phone's grant goes", || {
        relay_status(&mut app, &first.identity).is_none()
    });
    assert!(
        unlinked.elapsed() < Duration::from_secs(10),
        "revocation took {:?}",
        unlinked.elapsed()
    );
    fleet.plus.set_dir_put_delay_ms(0);
}

#[test]
fn a_restart_while_plus_is_down_keeps_every_slot() {
    let fleet = Fleet::start(1);
    let end = Endpoint::init("account-restart-slots");
    let mut app = host(&fleet, &end, true, false);
    sign_in(&mut app, &fleet);
    let phone = device(&fleet.plus, AccountKind::ClientApp);
    let slot = secret_of(&fleet, &phone).slot_id();
    until("the phone's slot is written", || {
        fleet.plus.slot_ciphertext(slot).is_some()
    });
    drop(app);
    // Restarted while Plus answers no device list: nothing is confirmed, so
    // nothing is deleted.
    fleet
        .plus
        .refuse_path("/v1/account/devices", Some("internal"));
    let mut app = host(&fleet, &end, true, false);
    std::thread::sleep(Duration::from_secs(4));
    assert!(
        fleet.plus.slot_ciphertext(slot).is_some(),
        "slot burned at restart"
    );
    fleet.plus.refuse_path("/v1/account/devices", None);
    until("the phone's grant is back", || {
        relay_status(&mut app, &phone.identity).is_some()
    });
    std::thread::sleep(Duration::from_secs(2));
    assert!(fleet.plus.slot_ciphertext(slot).is_some(), "slot lost");
}

/// The servers were restored from a backup without this computer's statement:
/// their list leaves it out, so no list is kept. Restarted before it could
/// post a new one, it knows of no phone at all, and still deletes nothing.
/// Control `account-slots-unconfirmed` deletes every slot.
#[test]
fn a_restart_with_no_list_in_force_keeps_every_slot() {
    let fleet = Fleet::start(1);
    let end = Endpoint::init("account-unlisted-slots");
    let mut app = host(&fleet, &end, true, false);
    sign_in(&mut app, &fleet);
    let phone = device(&fleet.plus, AccountKind::ClientApp);
    let slot = secret_of(&fleet, &phone).slot_id();
    until("the phone's slot is written", || {
        fleet.plus.slot_ciphertext(slot).is_some()
    });
    fleet
        .plus
        .refuse_path("/v1/account/member", Some("internal"));
    fleet.plus.restore_account_lists();
    until("the list leaves this computer out", || {
        app.call("account.status", json!({}))["state"] == "error"
    });
    app.kill();
    let mut app = host(&fleet, &end, true, false);
    std::thread::sleep(Duration::from_secs(4));
    assert_ne!(app.call("account.status", json!({}))["state"], "kept");
    assert!(
        fleet.plus.slot_ciphertext(slot).is_some(),
        "slot burned with no list in force"
    );
}

#[test]
fn a_new_key_chain_keeps_every_slot() {
    let fleet = Fleet::start(1);
    let end = Endpoint::init("account-chain-slots");
    let mut app = host(&fleet, &end, true, false);
    sign_in(&mut app, &fleet);
    let phone = device(&fleet.plus, AccountKind::ClientApp);
    let slot = secret_of(&fleet, &phone).slot_id();
    until("the phone's slot is written", || {
        fleet.plus.slot_ciphertext(slot).is_some()
    });
    fleet.plus.new_account_chain();
    device(&fleet.plus, AccountKind::ClientApp);
    until("key changed", || {
        app.call("account.status", json!({}))["state"] == "key_changed"
    });
    std::thread::sleep(Duration::from_secs(3));
    assert!(
        fleet.plus.slot_ciphertext(slot).is_some(),
        "slot burned by a key change"
    );
}

#[test]
fn one_stuck_deletion_does_not_hold_up_the_others() {
    let fleet = Fleet::start(1);
    let end = Endpoint::init("account-stuck-delete");
    let mut app = host(&fleet, &end, true, false);
    sign_in(&mut app, &fleet);
    let first = device(&fleet.plus, AccountKind::ClientApp);
    let first_slot = secret_of(&fleet, &first).slot_id();
    until("the first slot is written", || {
        fleet.plus.slot_ciphertext(first_slot).is_some()
    });
    let second = device(&fleet.plus, AccountKind::ClientApp);
    let second_slot = secret_of(&fleet, &second).slot_id();
    until("the second slot is written", || {
        fleet.plus.slot_ciphertext(second_slot).is_some()
    });
    fleet.plus.refuse_slot_delete(first_slot);
    fleet.plus.unlink_endpoint(first.endpoint);
    fleet.plus.unlink_endpoint(second.endpoint);
    until("the second slot goes despite the first", || {
        fleet.plus.slot_ciphertext(second_slot).is_none()
    });
    let _ = &mut app;
}

/// Allow every account phone waiting here as `owner`: account grants need
/// one explicit Allow (docs/account-trust-design.md §15); the approval
/// itself is tested in `account_approval.rs`. Refusals (a card that ended
/// meanwhile, account access off) are fine.
fn allow_waiting(app: &mut App) {
    let pending = app.request("account.pending", json!({}));
    for p in pending["pending"].as_array().cloned().unwrap_or_default() {
        let _ = app.request(
            "approval.answer",
            json!({"request": p["request"], "yes": true, "role": "owner"}),
        );
    }
}
