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

    // On disk: the checkpoint, pin and slot records, never the phones'
    // signed statements (their pair material comes from the verified list
    // in memory).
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
                "slots"
            ]
            .contains(&key.as_str()),
            "account.json keeps {key:?}: {saved}"
        );
    }
    for envelope in fleet.plus.account_statements(STANDIN_ACCOUNT) {
        let m = SignedMember::decode(&envelope).unwrap();
        if m.statement().kind == AccountKind::ClientApp {
            assert!(
                !saved.contains(&mousse_net_io::store::hex(&envelope)),
                "a phone's statement on disk: {saved}"
            );
        }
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
    let raw: Vec<(&str, &std::path::Path)> = if clock {
        vec![("MOUSSE_HELPER_MANUAL_CLOCK", std::path::Path::new("1"))]
    } else {
        Vec::new()
    };
    let mut app = end.app_raw("hostA", &env, 0, &raw);
    if extra.contains(&("ACCOUNT_COMPUTERS", "1")) {
        let reply = app.call(
            "hello",
            json!({"proto":[1,2], "name":"hostA","features":["grant-roles"]}),
        );
        app.identity = reply["identity"].as_str().unwrap().to_owned();
    } else {
        app.hello();
    }
    app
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
    let reply = a.call("path.reopened", json!({"conn": quic}));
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
    let fields = json!({"identity": b.identity, "name": "Desk", "receipt": "ab".repeat(16), "role": "view", "ways": ALL_WAYS});
    let added = a.call("grant.add", fields.clone());
    assert_eq!(added["already"], false, "{added}");
    assert_eq!(added["role"], "view");
    assert_eq!(a.call("grant.add", fields)["already"], true);
    a.call("plus.unlink", json!({}));
    let grant = &a.call("grants.list", json!({}))["grants"][0];
    assert_eq!(grant["source"], "paired");
    assert_eq!(grant["grant"], added["grant"]);
    assert_eq!(grant["receipt"], "ab".repeat(16));
}

/// A pairing that ended on one computer only: B let A in by a pairing and
/// took that away, and A still holds its half. Both are on one account, so
/// B lets A in under the account and lists the caller key derived from it,
/// while A's own record says "paired". A's call through the hosted relay
/// has to reach B all the same.
#[test]
fn a_pairing_left_on_one_computer_still_calls_through_the_hosted_relay() {
    half_pairing_calls(Fleet::start(1), "10000");
}

/// The same with a relay that takes longer to refuse the pairing's key than
/// the whole dial may last: the account's key still gets its turn, first in
/// the next dial.
#[test]
fn a_slow_refusal_never_keeps_the_accounts_key_from_its_turn() {
    half_pairing_calls(Fleet::start_refusing(1, 5_000), "1000");
}

/// `dial_ms`: a relay dial's time; a race of them may last twice that.
fn half_pairing_calls(fleet: Fleet, dial_ms: &str) {
    let left = Endpoint::init("half-left");
    let right = Endpoint::init("half-right");
    let opts = [
        ("ACCOUNT_COMPUTERS", "1"),
        ("JOIN_PROOF_WAIT_MS", "1000"),
        ("PLUS_SLOT_READ_SECS", "10"),
        ("VIA_RELAY_DIAL_MS", dial_ms),
    ];
    let mut a = host_with(&fleet, &left, true, false, &opts);
    let mut b = host_with(&fleet, &right, true, false, &opts);
    let route = route_of(&mut b);
    trust(&mut b, &mut a, &[&route]);
    a.event("peer.keys", |m| m["identity"] == b.identity);
    let paired = grant_row(&mut b, &a.identity);
    b.call("grant.remove", json!({"grant": paired["grant"]}));
    sign_in(&mut a, &fleet);
    sign_in_count(&mut b, &fleet, 2);
    until("B lets A in under the account", || {
        b.call("grants.list", json!({}))["grants"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["identity"] == a.identity && g["source"] == "account")
    });
    // By the relay only, as when A is away.
    set_ways(&mut b, &a.identity, &["relay"]);
    let row = grant_row(&mut b, &a.identity);
    assert_eq!(row["relay"], "listed", "{row}");
    let kept = peer_of(&mut a, &b.identity);
    assert_ne!(kept, Value::Null, "A keeps its half");

    // A finds B's relay in the slot B writes for it, and A's owner allows it.
    let mut offered = Vec::new();
    until("A reads B's directory slot", || {
        let _ = a.request("dial", json!({"identity": b.identity}));
        offered = a.events("peer.relay.offered");
        !offered.is_empty()
    });
    a.call(
        "peer.relay.allow",
        json!({"identity": b.identity, "destination": offered[0]["destination"]}),
    );

    let up = a.wait("A reaches B through the relay", WAIT, |st| {
        st.messages
            .iter()
            .find(|m| {
                m["ev"] == "conn.up"
                    && m["dir"] == "out"
                    && m["identity"] == b.identity
                    && m["route"]["kind"] == "relay"
            })
            .cloned()
    });
    let conn = up["conn"].as_u64().unwrap();
    let h = a.open(conn, "mousse.rpc", "interactive");
    a.send(h, b"hello", true);
    let incoming = b.event("stream.incoming", |_| true);
    let handle = incoming["handle"].as_u64().unwrap() as u32;
    b.accept(handle);
    b.credit(handle, 1 << 20);
    assert_eq!(b.until_fin(handle, WAIT), b"hello");
}

#[test]
fn automatic_computer_retries_a_lan_refusal_until_the_peer_is_ready() {
    let fleet = Fleet::start(1);
    let left = Endpoint::init("lan-left");
    let right = Endpoint::init("lan-right");
    // B registered its membership, then restarted before it could load A's.
    let mut b = host(&fleet, &right, true, false);
    sign_in(&mut b, &fleet);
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
    let hello = a.call("hello", json!({"proto":[1,2],"features":["grant-roles"]}));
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
    b.call(
        "grant.add",
        json!({"identity":a.identity,"name":"caller", "ways": ALL_WAYS}),
    );
    let up = a.event("conn.up", |m| {
        m["dir"] == "out" && m["identity"] == b.identity
    });
    assert_eq!(up["route"]["kind"], "tcp");
}

/// A paired B by hand and B holds no grant of that pairing: B lets A in
/// under the account they share, and A's own record keeps B from being an
/// automatic computer there. Both just started, and neither has read the
/// account's list, so B refuses A. A tries again once the list names B, and
/// goes on trying until B has read it too.
#[test]
fn a_computer_paired_by_hand_on_one_side_is_dialled_until_the_account_lets_it_in() {
    let fleet = Fleet::start(1);
    let left = Endpoint::init("byhand-left");
    let right = Endpoint::init("byhand-right");
    let opts = [("ACCOUNT_COMPUTERS", "1")];
    let mut b = host_with(&fleet, &right, true, false, &opts);
    sign_in(&mut b, &fleet);
    b.kill();
    let mut b = right.app(
        "hostB",
        &[("JOIN_PROOF_WAIT_MS", "1000"), ("ACCOUNT_ACCESS", "0")],
    );
    b.hello();
    let b_id = b.identity.clone();
    let route = route_of(&mut b);

    let mut a = host_with(&fleet, &left, true, false, &opts);
    a.call(
        "peer.add",
        json!({"identity": b_id, "name": "Desk", "routes": [route]}),
    );
    let refused = |m: &Value| {
        m["ev"] == "dial.failed" && m["identity"] == b_id && m["why"] == "not_authorized"
    };
    let failed = a.event("dial.failed", refused);
    assert_eq!(failed["retry_ms"], Value::Null, "no list yet: {failed}");

    sign_in_count(&mut a, &fleet, 2);
    // It slows down to the longest wait and stays there, though the list
    // is read again every second.
    let longest = |m: &Value| refused(m) && m["retry_ms"] == 500;
    a.event("dial.failed", longest);
    std::thread::sleep(Duration::from_millis(2_500));
    let waits: Vec<Value> = a
        .events("dial.failed")
        .into_iter()
        .filter(refused)
        .map(|m| m["retry_ms"].clone())
        .skip_while(|ms| *ms != 500)
        .collect();
    assert!(waits.len() <= 7, "too many dials: {waits:?}");
    assert!(waits.iter().all(|ms| *ms == 500), "{waits:?}");
    let grants = a.call("grants.list", json!({}));
    assert_eq!(grants["grants"], json!([]), "B is not automatic for A");

    // B has read the list. Nothing on A says so.
    b.call(
        "grant.add",
        json!({"identity": a.identity, "name": "caller", "ways": ALL_WAYS}),
    );
    wait_outbound(&a, &b_id, 0);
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
        "peer.relay.disallow",
        json!({"identity": a.identity, "destination": dest}),
    );
    assert_eq!(stopped["changed"], true, "{stopped}");
    assert_eq!(removed["removed"], dest, "{removed}");
    a.event("conn.down", |m| m["conn"] == up["conn"]);
    b.event("conn.down", |m| m["conn"] == other["conn"]);
    let peers = [b.identity.clone(), a.identity.clone()];
    for (app, peer) in [&mut a, &mut b].into_iter().zip(peers) {
        let reply = app.request("dial", json!({"identity": peer}));
        assert_eq!(reply["error"], "unreachable", "{reply}");
    }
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
fn expiry_or_turning_account_access_off_never_deletes_a_slot() {
    let fleet = Fleet::start(1);
    let end = Endpoint::init("account-slot-keep");
    let mut app = host(&fleet, &end, true, true);
    sign_in(&mut app, &fleet);
    let phone = device(&fleet.plus, AccountKind::ClientApp);
    let slot = secret_of(&fleet, &phone).slot_id();
    until("the phone's slot is written", || {
        fleet.plus.slot_ciphertext(slot).is_some()
    });
    // A day passes on the monotonic clock: the grant ends, the slot stays.
    app.call("test.clock", json!({"advance_mono_ms": 90_000_000u64}));
    until("the grant ends", || {
        relay_status(&mut app, &phone.identity).is_none()
    });
    std::thread::sleep(Duration::from_secs(2));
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
