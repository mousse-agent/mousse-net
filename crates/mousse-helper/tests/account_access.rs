//! Account trust on a computer (docs/account-trust-design.md §5), against
//! the Plus stand-in: a client app on the computer's Plus account gets a
//! full-access grant with no pairing, loses it when it is unlinked, and a
//! second computer on the account gets nothing.

#[path = "common/account_device.rs"]
mod account_device;
mod common;

use std::time::{Duration, Instant};

use account_device::{device, device_with_key};
use common::plus_standin::PlusStandIn;
use common::*;
use mousse_net_core::account::AccountKind;
use serde_json::{json, Value};

/// A computer with account access on, signed in to the stand-in.
fn computer(end: &Endpoint, standin: &PlusStandIn, access: bool) -> App {
    let url = standin.url();
    let mut env = vec![
        ("PLUS_URL", url.as_str()),
        ("PLUS_RETRY_FIRST_MS", "100"),
        ("PLUS_ACCOUNT_POLL_SECS", "1"),
    ];
    // On by default; `false` opts out.
    if !access {
        env.push(("ACCOUNT_ACCESS", "0"));
    }
    let mut app = end.app("account", &env);
    app.hello();
    let link = app.call("plus.link.start", json!({}));
    standin
        .approve(
            link["browser_url"]
                .as_str()
                .or(link["user_code"].as_str())
                .unwrap(),
        )
        .unwrap();
    app.event("plus.link", |m| m["state"] == "approved");
    app
}

fn grant_of(app: &mut App, identity: &str) -> Option<Value> {
    allow_waiting(app);
    let grants = app.call("grants.list", json!({}));
    grants["grants"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["identity"] == identity)
        .cloned()
}

/// Whether `identity` has access here, allowing nobody who waits.
fn let_in(app: &mut App, identity: &str) -> bool {
    let grants = app.call("grants.list", json!({}));
    let grants = grants["grants"].as_array().unwrap();
    grants.iter().any(|g| g["identity"] == identity)
}

/// The card of the account phone `identity` waiting for an answer here.
fn waiting(app: &mut App, identity: &str) -> Option<String> {
    let pending = app.call("account.pending", json!({}));
    let cards = pending["pending"].as_array().unwrap();
    let card = cards.iter().find(|p| p["identity"] == identity)?;
    Some(card["request"].as_str().unwrap().to_owned())
}

fn until(what: &str, mut ok: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !ok() {
        assert!(Instant::now() < deadline, "{what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Wait until `cond` holds for the grant of `identity` (or its absence).
fn wait_grant(app: &mut App, identity: &str, what: &str, cond: impl Fn(Option<&Value>) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let g = grant_of(app, identity);
        if cond(g.as_ref()) {
            return;
        }
        assert!(Instant::now() < deadline, "{what}: {g:?}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn an_account_phone_gets_full_access_and_loses_it_when_unlinked() {
    let standin = PlusStandIn::start();
    let end = Endpoint::init("account-phone");
    let mut app = computer(&end, &standin, true);
    let hello = app.request("hello", json!({"proto": [1, 4], "name": "account"}));
    assert!(
        hello["features"]
            .as_array()
            .unwrap()
            .contains(&json!("account-access")),
        "{hello}"
    );
    let d = device(&standin, AccountKind::ClientApp);
    let (phone, phone_ep) = (d.identity, d.endpoint);
    wait_grant(&mut app, &phone, "phone gets an account grant", |g| {
        g.is_some_and(|g| g["source"] == "account" && g["role"] == "owner")
    });
    // Let in by one explicit Allow (its card ends `allowed`); a list only
    // brings back a phone already allowed (`account.joined`).
    let allowed = app.event("approval.ended", |m| m["reason"] == "allowed");
    assert!(allowed["request"]
        .as_str()
        .unwrap()
        .contains(phone.as_str()));
    let status = app.call("account.status", json!({}));
    assert_eq!(status["state"], "active", "{status}");
    let devices = app.call("account.devices", json!({}));
    assert!(devices["members"]
        .as_array()
        .unwrap()
        .iter()
        .any(|m| m["identity"] == phone.as_str() && m["kind"] == "client"));

    // Dashboard Devices → Unlink: the grant goes within seconds.
    standin.unlink_endpoint(phone_ep);
    wait_grant(&mut app, &phone, "unlinked phone loses its grant", |g| {
        g.is_none()
    });
}

#[test]
fn a_second_computer_on_the_account_gets_nothing() {
    let standin = PlusStandIn::start();
    let end = Endpoint::init("account-computer");
    let mut app = computer(&end, &standin, true);
    let other = device(&standin, AccountKind::Computer).identity;
    let phone = device(&standin, AccountKind::ClientApp).identity;
    wait_grant(&mut app, &phone, "phone gets an account grant", |g| {
        g.is_some()
    });
    assert!(grant_of(&mut app, &other).is_none());
}

#[test]
fn deleting_the_account_drops_every_account_grant() {
    let standin = PlusStandIn::start();
    let end = Endpoint::init("account-delete");
    let mut app = computer(&end, &standin, true);
    let phone = device(&standin, AccountKind::ClientApp).identity;
    wait_grant(&mut app, &phone, "phone gets an account grant", |g| {
        g.is_some()
    });
    standin.delete_account(common::plus_standin::STANDIN_ACCOUNT);
    wait_grant(&mut app, &phone, "account deleted", |g| g.is_none());
    // The grants go first; the state follows them.
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let status = app.call("account.status", json!({}));
        if status["state"] == "signed_out" {
            break;
        }
        assert!(Instant::now() < deadline, "{status}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn a_new_key_chain_lets_nobody_new_in_and_ends_no_link() {
    let standin = PlusStandIn::start();
    let end = Endpoint::init("account-keychange");
    let mut app = computer(&end, &standin, true);
    let phone = device(&standin, AccountKind::ClientApp).identity;
    wait_grant(&mut app, &phone, "phone gets an account grant", |g| {
        g.is_some()
    });
    standin.new_account_chain();
    // The next list is signed by a key outside the pinned chain.
    let late = device(&standin, AccountKind::ClientApp).identity;
    until("the new chain is seen", || {
        app.call("account.status", json!({}))["state"] == "key_changed"
    });
    std::thread::sleep(Duration::from_secs(2));
    assert!(
        waiting(&mut app, &late).is_none(),
        "asked about a new phone"
    );
    assert!(!let_in(&mut app, &late));
    assert!(let_in(&mut app, &phone), "a changed key ended a link");
}

/// On by default: an account phone can be explicitly allowed.
#[test]
fn account_access_is_on_by_default() {
    let standin = PlusStandIn::start();
    let end = Endpoint::init("account-default");
    let mut app = computer(&end, &standin, true);
    let phone = device(&standin, AccountKind::ClientApp).identity;
    wait_grant(&mut app, &phone, "phone gets an account grant", |g| {
        g.is_some_and(|g| g["source"] == "account")
    });
    assert_eq!(app.call("account.status", json!({}))["state"], "active");
}

/// `MOUSSE_NET_ACCOUNT_ACCESS=0` opts out: nothing of the account here.
#[test]
fn account_access_opts_out_with_zero() {
    let standin = PlusStandIn::start();
    let end = Endpoint::init("account-off");
    let mut app = computer(&end, &standin, false);
    let phone = device(&standin, AccountKind::ClientApp).identity;
    std::thread::sleep(Duration::from_secs(2));
    assert!(grant_of(&mut app, &phone).is_none());
    assert_eq!(app.call("account.status", json!({}))["state"], "off");
    assert_eq!(
        standin
            .account_members(common::plus_standin::STANDIN_ACCOUNT)
            .len(),
        1
    );
}

#[test]
fn after_a_restart_without_plus_only_devices_let_in_before_have_access() {
    let standin = PlusStandIn::start();
    let end = Endpoint::init("account-restart");
    let mut app = computer(&end, &standin, true);
    let phone = device(&standin, AccountKind::ClientApp).identity;
    wait_grant(&mut app, &phone, "phone gets an account grant", |g| {
        g.is_some()
    });
    // A second phone is on the list too, and nobody answered its card.
    let asked = device(&standin, AccountKind::ClientApp).identity;
    until("the second phone's card", || {
        waiting(&mut app, &asked).is_some()
    });
    drop(app);
    // Plus answers nothing after the restart.
    standin.refuse_all(Some("internal"));
    let url = standin.url();
    let mut app = end.app(
        "account",
        &[
            ("PLUS_URL", url.as_str()),
            ("PLUS_RETRY_FIRST_MS", "100"),
            ("PLUS_ACCOUNT_POLL_SECS", "1"),
            ("ACCOUNT_ACCESS", "1"),
        ],
    );
    app.hello();
    // At once, with no wait for Plus. Control `account-list-not-kept`.
    assert!(let_in(&mut app, &phone), "an outage cut the phone off");
    let status = app.call("account.status", json!({}));
    assert_eq!(status["state"], "kept", "{status}");
    assert!(status["issuedAt"].is_u64(), "{status}");
    // Control `account-kept-list-admits`: the kept list asks about nobody.
    std::thread::sleep(Duration::from_secs(3));
    assert!(waiting(&mut app, &asked).is_none(), "asked without Plus");
    assert!(!let_in(&mut app, &asked));
    assert!(let_in(&mut app, &phone));
    // Plus answers: the second phone is asked about again.
    standin.refuse_all(None);
    until("the card is back", || waiting(&mut app, &asked).is_some());
    assert!(let_in(&mut app, &phone));
    assert_eq!(app.call("account.status", json!({}))["state"], "active");
}

#[test]
fn a_clock_moved_back_does_not_keep_a_list_admitting() {
    let standin = PlusStandIn::start();
    standin.set_account_list_secs(60);
    let end = Endpoint::init("account-clock");
    let url = standin.url();
    let mut app = end.app_raw(
        "account",
        &[
            ("PLUS_URL", url.as_str()),
            ("PLUS_RETRY_FIRST_MS", "100"),
            ("PLUS_ACCOUNT_POLL_SECS", "1"),
            ("ACCOUNT_ACCESS", "1"),
        ],
        0,
        &[("MOUSSE_HELPER_MANUAL_CLOCK", std::path::Path::new("1"))],
    );
    app.hello();
    let link = app.call("plus.link.start", json!({}));
    standin
        .approve(
            link["browser_url"]
                .as_str()
                .or(link["user_code"].as_str())
                .unwrap(),
        )
        .unwrap();
    app.event("plus.link", |m| m["state"] == "approved");
    let phone = device(&standin, AccountKind::ClientApp).identity;
    wait_grant(&mut app, &phone, "phone gets an account grant", |g| {
        g.is_some()
    });
    let asked = device(&standin, AccountKind::ClientApp).identity;
    until("the second phone's card", || {
        waiting(&mut app, &asked).is_some()
    });
    let card = waiting(&mut app, &asked).unwrap();
    // Plus goes away, the wall clock is set back an hour, and a minute
    // passes: the list's 60 s are over on the monotonic clock.
    drop(standin);
    app.call(
        "test.clock",
        json!({"advance_secs": -3600, "advance_mono_ms": 61_000}),
    );
    until("the monotonic deadline ends the card", || {
        waiting(&mut app, &asked).is_none()
    });
    let late = app.request(
        "approval.answer",
        json!({"request": card, "yes": true, "role": "owner"}),
    );
    assert_ne!(late["ok"], true, "{late}");
    assert!(!let_in(&mut app, &asked));
    assert!(let_in(&mut app, &phone), "the time over ended a link");
}

/// A computer's own connection to a phone on its account, on which the phone
/// opened a call. The list's time runs out while Plus does not answer: the
/// call goes on, and a new one on the same connection is served.
#[test]
fn a_call_outlives_an_outage_of_plus() {
    let standin = PlusStandIn::start();
    standin.set_account_list_secs(6);
    let (end, phone_end) = (Endpoint::init("outage"), Endpoint::init("outage-phone"));
    let mut phone = phone_end.app("phone", &[]);
    phone.hello();
    let key = mousse_net_io::keystore::IdentityStore::new(&phone_end.dir)
        .load(true)
        .unwrap();
    device_with_key(&standin, AccountKind::ClientApp, key.software_key().clone());
    let mut app = computer(&end, &standin, true);
    let id = phone.identity.clone();
    wait_grant(&mut app, &id, "the phone gets an account grant", |g| {
        g.is_some()
    });

    // The computer dials and calls the phone, which calls back on that
    // connection.
    let routes = route_of(&mut phone);
    trust(&mut phone, &mut app, &[&routes]);
    let (at_phone, conn) = connect(&mut phone, &mut app);
    let first = app.open(conn, "mousse.rpc", "interactive");
    app.send(first, b"hello", true);
    phone.incoming(at_phone, 0);
    let call = phone.open(at_phone, "mousse.rpc", "interactive");
    phone.send(call, b"before", false);
    let served = app.incoming(conn, 0);
    app.accept(served);
    app.credit(served, 1 << 20);
    app.wait("the call's first bytes", WAIT, |st| {
        (st.rx.get(&served)?.bytes == b"before").then_some(())
    });

    standin.refuse_all(Some("internal"));
    until("the list's time is over", || {
        let status = app.call("account.status", json!({}));
        let now = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs();
        status["state"] == "kept" && status["notAfter"].as_u64().unwrap() < now
    });
    std::thread::sleep(Duration::from_secs(1));
    phone.send(call, b" and after", true);
    assert_eq!(app.until_fin(served, WAIT), b"before and after");

    let next = phone.open(at_phone, "mousse.rpc", "interactive");
    phone.send(next, b"again", true);
    let again = app.incoming(conn, 1);
    app.accept(again);
    app.credit(again, 1 << 20);
    assert_eq!(app.until_fin(again, WAIT), b"again");
    assert!(app.events("stream.reset").is_empty());
    assert!(app.events("conn.down").is_empty());
}

/// A computer with account access, returning its endpoint id too.
fn computer_with_ep(
    end: &Endpoint,
    standin: &PlusStandIn,
    extra: &[(&str, &str)],
) -> (App, [u8; 16]) {
    let url = standin.url();
    let mut env = vec![
        ("PLUS_URL", url.as_str()),
        ("PLUS_RETRY_FIRST_MS", "100"),
        ("PLUS_ACCOUNT_POLL_SECS", "1"),
        ("ACCOUNT_ACCESS", "1"),
    ];
    env.extend_from_slice(extra);
    let mut app = end.app("account", &env);
    app.hello();
    let link = app.call("plus.link.start", json!({}));
    let ep = standin
        .approve(
            link["browser_url"]
                .as_str()
                .or(link["user_code"].as_str())
                .unwrap(),
        )
        .unwrap();
    app.event("plus.link", |m| m["state"] == "approved");
    (app, ep)
}

#[test]
fn a_revocation_takes_effect_even_when_it_cannot_be_saved() {
    let standin = PlusStandIn::start();
    let end = Endpoint::init("account-disk");
    let marker = end.dir.join("account-save-fails");
    let marker_text = marker.to_string_lossy().into_owned();
    let (app, _) = computer_with_ep(&end, &standin, &[]);
    drop(app);
    let url = standin.url();
    let mut app = end.app_raw(
        "account",
        &[
            ("PLUS_URL", url.as_str()),
            ("PLUS_RETRY_FIRST_MS", "100"),
            ("PLUS_ACCOUNT_POLL_SECS", "1"),
            ("ACCOUNT_ACCESS", "1"),
        ],
        0,
        &[(
            "MOUSSE_HELPER_TEST_ACCOUNT_SAVE_FAILS",
            std::path::Path::new(&marker_text),
        )],
    );
    app.hello();
    let d = device(&standin, AccountKind::ClientApp);
    let (phone, phone_ep) = (d.identity, d.endpoint);
    wait_grant(&mut app, &phone, "phone gets an account grant", |g| {
        g.is_some()
    });
    // The disk fails, then the phone is unlinked: it loses access anyway.
    std::fs::write(&marker, b"1").unwrap();
    standin.unlink_endpoint(phone_ep);
    wait_grant(&mut app, &phone, "revoked in memory", |g| g.is_none());
    // While the save fails, no account grant is given.
    let other = device(&standin, AccountKind::ClientApp).identity;
    std::thread::sleep(Duration::from_secs(3));
    assert!(grant_of(&mut app, &other).is_none());
    // Once saves work again, access resumes.
    std::fs::remove_file(&marker).unwrap();
    wait_grant(&mut app, &other, "access resumes", |g| g.is_some());
}

#[test]
fn grant_remove_refuses_an_account_grant() {
    let standin = PlusStandIn::start();
    let end = Endpoint::init("account-remove");
    let (mut app, _) = computer_with_ep(&end, &standin, &[]);
    let phone = device(&standin, AccountKind::ClientApp).identity;
    wait_grant(&mut app, &phone, "phone gets an account grant", |g| {
        g.is_some()
    });
    let grant = grant_of(&mut app, &phone).unwrap()["grant"]
        .as_u64()
        .unwrap();
    let reply = app.request("grant.remove", json!({"grant": grant}));
    assert_eq!(reply["error"], "managed_by_account", "{reply}");
    assert!(grant_of(&mut app, &phone).is_some());
}

#[test]
fn an_identical_list_after_the_monotonic_deadline_admits_nobody() {
    let standin = PlusStandIn::start();
    standin.set_account_list_secs(60);
    standin.release_held_requests();
    let end = Endpoint::init("account-identical");
    let url = standin.url();
    let mut app = end.app_raw(
        "account",
        &[
            ("PLUS_URL", url.as_str()),
            ("PLUS_RETRY_FIRST_MS", "100"),
            ("PLUS_ACCOUNT_POLL_SECS", "1"),
            ("ACCOUNT_ACCESS", "1"),
        ],
        0,
        &[("MOUSSE_HELPER_MANUAL_CLOCK", std::path::Path::new("1"))],
    );
    app.hello();
    let link = app.call("plus.link.start", json!({}));
    standin
        .approve(
            link["browser_url"]
                .as_str()
                .or(link["user_code"].as_str())
                .unwrap(),
        )
        .unwrap();
    app.event("plus.link", |m| m["state"] == "approved");
    let phone = device(&standin, AccountKind::ClientApp).identity;
    wait_grant(&mut app, &phone, "phone gets an account grant", |g| {
        g.is_some()
    });
    let asked = device(&standin, AccountKind::ClientApp).identity;
    until("the second phone's card", || {
        waiting(&mut app, &asked).is_some()
    });
    // The list's minute runs out on the monotonic clock while the wall
    // clock reads five minutes behind (within the skew, so the same signed
    // list still verifies); Plus keeps answering that same list.
    app.call(
        "test.clock",
        json!({"advance_secs": -300, "advance_mono_ms": 61_000}),
    );
    until("the deadline ends the card", || {
        waiting(&mut app, &asked).is_none()
    });
    let until = Instant::now() + Duration::from_secs(3);
    while Instant::now() < until {
        assert!(
            waiting(&mut app, &asked).is_none(),
            "re-armed by the same list"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(let_in(&mut app, &phone), "the time over ended a link");
}

#[test]
fn a_list_refreshed_at_the_same_order_reaches_the_computer_before_its_own_expires() {
    // Six-second lists; another device keeps Plus's cached list fresh, so a
    // request that names the computer's order would be held for 50 s.
    let standin = PlusStandIn::start();
    standin.set_account_list_secs(6);
    let end = Endpoint::init("account-refresh");
    let (mut app, _) = computer_with_ep(&end, &standin, &[]);
    let phone = device(&standin, AccountKind::ClientApp).identity;
    wait_grant(&mut app, &phone, "phone gets an account grant", |g| {
        g.is_some()
    });
    let asked = device(&standin, AccountKind::ClientApp).identity;
    until("the second phone's card", || {
        waiting(&mut app, &asked).is_some()
    });
    let until = Instant::now() + Duration::from_secs(12);
    while Instant::now() < until {
        let _ = standin.account_list(common::plus_standin::STANDIN_ACCOUNT);
        assert!(
            waiting(&mut app, &asked).is_some(),
            "the list lapsed while a fresh one was waiting at Plus"
        );
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// Damage the computer's account state while it is stopped, then have
/// Plus start a new account key chain: after the restart nothing is
/// granted (no replacement root is pinned as if this were a first link)
/// until the computer is linked again.
fn damaged_state_fails_closed_until_relinked(name: &str, damage: impl Fn(&std::path::Path)) {
    let standin = PlusStandIn::start();
    let end = Endpoint::init(name);
    let mut app = computer(&end, &standin, true);
    let phone = device(&standin, AccountKind::ClientApp).identity;
    wait_grant(&mut app, &phone, "phone gets an account grant", |g| {
        g.is_some()
    });
    drop(app);
    damage(&end.dir.join("account.json"));
    standin.new_account_chain();
    let url = standin.url();
    let mut app = end.app(
        "account",
        &[
            ("PLUS_URL", url.as_str()),
            ("PLUS_RETRY_FIRST_MS", "100"),
            ("PLUS_ACCOUNT_POLL_SECS", "1"),
            ("ACCOUNT_ACCESS", "1"),
        ],
    );
    app.hello();
    std::thread::sleep(Duration::from_secs(4));
    assert!(
        grant_of(&mut app, &phone).is_none(),
        "granted from a replacement root with no signed rotation"
    );
    let status = app.call("account.status", json!({}));
    assert_eq!(status["state"], "error", "{status}");
    assert!(
        status["why"].as_str().unwrap_or("").contains("link"),
        "{status}"
    );
    // The way back: link again.
    app.call("plus.unlink", json!({}));
    let link = app.call("plus.link.start", json!({}));
    standin
        .approve(
            link["browser_url"]
                .as_str()
                .or(link["user_code"].as_str())
                .unwrap(),
        )
        .unwrap();
    app.event("plus.link", |m| m["state"] == "approved");
    wait_grant(&mut app, &phone, "granted again after linking again", |g| {
        g.is_some_and(|g| g["source"] == "account")
    });
}

#[test]
fn unreadable_account_state_fails_closed_until_relinked() {
    damaged_state_fails_closed_until_relinked("account-badstate", |file| {
        std::fs::write(file, b"{ truncated").unwrap();
    });
}

#[test]
fn a_malformed_pin_fails_closed_until_relinked() {
    damaged_state_fails_closed_until_relinked("account-badpin", |file| {
        let mut state: Value = serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
        assert_eq!(state["pin"]["state"], "pinned", "{state}");
        state["pin"]["key"] = json!("00ff");
        std::fs::write(file, serde_json::to_vec(&state).unwrap()).unwrap();
    });
}

#[test]
fn a_null_pin_on_an_enrolled_link_fails_closed_until_relinked() {
    damaged_state_fails_closed_until_relinked("account-nullpin", |file| {
        let mut state: Value = serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
        assert_eq!(state["posted"], json!(true), "{state}");
        state["pin"] = Value::Null;
        std::fs::write(file, serde_json::to_vec(&state).unwrap()).unwrap();
    });
}

#[test]
fn a_missing_pin_on_an_enrolled_link_fails_closed_until_relinked() {
    damaged_state_fails_closed_until_relinked("account-nopin", |file| {
        let mut state: Value = serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
        state.as_object_mut().unwrap().remove("pin");
        std::fs::write(file, serde_json::to_vec(&state).unwrap()).unwrap();
    });
}

#[test]
fn a_missing_checkpoint_on_an_enrolled_link_fails_closed_until_relinked() {
    damaged_state_fails_closed_until_relinked("account-nockpt", |file| {
        let mut state: Value = serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
        assert!(state["checkpoint"].is_object(), "{state}");
        state.as_object_mut().unwrap().remove("checkpoint");
        std::fs::write(file, serde_json::to_vec(&state).unwrap()).unwrap();
    });
}

/// The state is damaged and the computer's old link is gone at Plus before
/// it starts again: one new link brings account access back (the loss is
/// the old link's, not the new one's), and the damaged file was kept aside
/// before anything replaced it.
#[test]
fn damaged_state_and_an_old_link_gone_at_plus_need_one_relink() {
    let standin = PlusStandIn::start();
    let end = Endpoint::init("account-goneold");
    let (mut app, old) = computer_with_ep(&end, &standin, &[]);
    let phone = device(&standin, AccountKind::ClientApp).identity;
    wait_grant(&mut app, &phone, "phone gets an account grant", |g| {
        g.is_some()
    });
    drop(app);
    let file = end.dir.join("account.json");
    std::fs::write(&file, b"{ truncated").unwrap();
    standin.unlink_endpoint(old);
    let url = standin.url();
    let mut app = end.app(
        "account",
        &[
            ("PLUS_URL", url.as_str()),
            ("PLUS_RETRY_FIRST_MS", "100"),
            ("PLUS_ACCOUNT_POLL_SECS", "1"),
            ("ACCOUNT_ACCESS", "1"),
        ],
    );
    app.hello();
    std::thread::sleep(Duration::from_secs(2));
    assert!(grant_of(&mut app, &phone).is_none());
    let kept: Vec<_> = std::fs::read_dir(&end.dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("account.json.damaged")
        })
        .map(|e| std::fs::read(e.path()).unwrap())
        .collect();
    assert_eq!(
        kept,
        vec![b"{ truncated".to_vec()],
        "the damaged file kept aside"
    );
    // One new link, with no unlink first (the old one is gone at Plus).
    let link = app.call("plus.link.start", json!({}));
    standin
        .approve(
            link["browser_url"]
                .as_str()
                .or(link["user_code"].as_str())
                .unwrap(),
        )
        .unwrap();
    app.event("plus.link", |m| m["state"] == "approved");
    wait_grant(&mut app, &phone, "granted after one new link", |g| {
        g.is_some_and(|g| g["source"] == "account")
    });
}

/// A lost state that has lost its endpoint is damage too: the link it was
/// lost for never starts over at first use (and pins no new root).
#[test]
fn a_lost_state_missing_its_endpoint_stays_lost() {
    let standin = PlusStandIn::start();
    let end = Endpoint::init("account-lostnoep");
    let mut app = computer(&end, &standin, true);
    let phone = device(&standin, AccountKind::ClientApp).identity;
    wait_grant(&mut app, &phone, "phone gets an account grant", |g| {
        g.is_some()
    });
    drop(app);
    let file = end.dir.join("account.json");
    std::fs::write(&file, b"{ torn").unwrap();
    let url = standin.url();
    let env = [
        ("PLUS_URL", url.as_str()),
        ("PLUS_RETRY_FIRST_MS", "100"),
        ("PLUS_ACCOUNT_POLL_SECS", "1"),
        ("ACCOUNT_ACCESS", "1"),
    ];
    let mut app = end.app("account", &env);
    app.hello();
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut state: Value = loop {
        if let Some(v) = std::fs::read(&file)
            .ok()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            .filter(|v| v["pin"]["state"] == "lost")
        {
            break v;
        }
        assert!(Instant::now() < deadline, "the lost state is written");
        std::thread::sleep(Duration::from_millis(100));
    };
    drop(app);
    state["pin"].as_object_mut().unwrap().remove("endpoint");
    std::fs::write(&file, serde_json::to_vec(&state).unwrap()).unwrap();
    standin.new_account_chain();
    let mut app = end.app("account", &env);
    app.hello();
    std::thread::sleep(Duration::from_secs(4));
    assert!(
        grant_of(&mut app, &phone).is_none(),
        "the lost link started over at first use"
    );
    let status = app.call("account.status", json!({}));
    assert_eq!(status["state"], "error", "{status}");
}

/// A roster already on its way when this computer unlinks: answered after
/// the unlink, it installs nothing (no grant, no join notice), and the old
/// grants go.
#[test]
fn a_roster_answered_after_a_local_unlink_grants_nothing() {
    let standin = PlusStandIn::start();
    let end = Endpoint::init("account-moved");
    let mut app = computer(&end, &standin, true);
    let first = device(&standin, AccountKind::ClientApp).identity;
    wait_grant(&mut app, &first, "phone gets an account grant", |g| {
        g.is_some()
    });
    // The next poll is held at Plus; its answer, once made, takes 3 s.
    std::thread::sleep(Duration::from_millis(1500));
    standin.set_answer_delay_ms("/v1/account/devices", 3000);
    let second = device(&standin, AccountKind::ClientApp).identity;
    std::thread::sleep(Duration::from_millis(500));
    app.call("plus.unlink", json!({}));
    wait_grant(&mut app, &first, "the old link's grant goes", |g| {
        g.is_none()
    });
    std::thread::sleep(Duration::from_secs(4));
    assert!(grant_of(&mut app, &second).is_none());
    let joined = app.events("account.joined");
    assert!(
        !joined.iter().any(|e| e["identity"] == second.as_str()),
        "the roster answered after the unlink was installed: {joined:?}"
    );
}

/// An unlink that races a grant install: the install pauses after its last
/// check (under the host's lock), the computer unlinks meanwhile, and once
/// the unlink has returned no account grant is left, nor appears.
#[test]
fn an_unlink_racing_a_grant_install_leaves_no_grant() {
    let standin = PlusStandIn::start();
    let end = Endpoint::init("account-race");
    let pause = end.dir.join("install-pause");
    let url = standin.url();
    let mut app = end.app_raw(
        "account",
        &[
            ("PLUS_URL", url.as_str()),
            ("PLUS_RETRY_FIRST_MS", "100"),
            ("PLUS_ACCOUNT_POLL_SECS", "1"),
            ("ACCOUNT_ACCESS", "1"),
        ],
        0,
        &[("MOUSSE_HELPER_TEST_ACCOUNT_INSTALL_PAUSE", pause.as_path())],
    );
    app.hello();
    let link = app.call("plus.link.start", json!({}));
    standin
        .approve(
            link["browser_url"]
                .as_str()
                .or(link["user_code"].as_str())
                .unwrap(),
        )
        .unwrap();
    app.event("plus.link", |m| m["state"] == "approved");
    let first = device(&standin, AccountKind::ClientApp).identity;
    wait_grant(&mut app, &first, "phone gets an account grant", |g| {
        g.is_some()
    });
    // The next install pauses between its last check and the grants.
    std::fs::write(&pause, b"").unwrap();
    let second = device(&standin, AccountKind::ClientApp).identity;
    std::thread::sleep(Duration::from_millis(1500));
    app.call("plus.unlink", json!({}));
    let until = Instant::now() + Duration::from_secs(5);
    while Instant::now() < until {
        let grants = app.call("grants.list", json!({}));
        let account: Vec<&Value> = grants["grants"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|g| g["source"] == "account")
            .collect();
        assert!(
            account.is_empty(),
            "an account grant after the unlink returned ({first}, {second}): {account:?}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// An unlink whose answer is late while the app approves a new link: the
/// late unlink ends only the link it started with, so the new link and its
/// account grants stay.
#[test]
fn a_late_unlink_leaves_a_newer_link_and_its_grants() {
    let standin = PlusStandIn::start();
    let end = Endpoint::init("account-lateunlink");
    let (mut app, old) = computer_with_ep(&end, &standin, &[]);
    let phone = device(&standin, AccountKind::ClientApp).identity;
    wait_grant(&mut app, &phone, "phone gets an account grant", |g| {
        g.is_some()
    });
    // Plus unlinks at once; its answer takes 3 s.
    standin.set_answer_delay_ms("/v1/endpoint/unlink", 3_000);
    let unlink = app.start("plus.unlink", json!({}));
    std::thread::sleep(Duration::from_millis(500));
    let link = app.call("plus.link.start", json!({}));
    let new = standin
        .approve(
            link["browser_url"]
                .as_str()
                .or(link["user_code"].as_str())
                .unwrap(),
        )
        .unwrap();
    assert_ne!(new, old);
    let reply = app.reply(unlink);
    assert!(reply.get("error").is_none(), "{reply}");
    let status = app.call("plus.status", json!({}));
    assert!(
        matches!(status["state"].as_str(), Some("connected" | "degraded")),
        "{status}"
    );
    wait_grant(&mut app, &phone, "granted under the new link", |g| {
        g.is_some_and(|g| g["source"] == "account")
    });
    let until = Instant::now() + Duration::from_secs(3);
    while Instant::now() < until {
        assert!(
            grant_of(&mut app, &phone).is_some(),
            "the new link's grant went"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// The watchdog reads an expired deadline and pauses before acting; the
/// computer links again meanwhile and asks about the phone afresh. Released,
/// the old timer ends nothing of the new binding.
#[test]
fn an_old_expiry_never_ends_a_new_bindings_cards() {
    let standin = PlusStandIn::start();
    standin.set_account_list_secs(60);
    let end = Endpoint::init("account-oldexpiry");
    let pause = end.dir.join("expiry-pause");
    let url = standin.url();
    let mut app = end.app_raw(
        "account",
        &[
            ("PLUS_URL", url.as_str()),
            ("PLUS_RETRY_FIRST_MS", "100"),
            ("PLUS_ACCOUNT_POLL_SECS", "1"),
            ("ACCOUNT_ACCESS", "1"),
        ],
        0,
        &[
            ("MOUSSE_HELPER_MANUAL_CLOCK", std::path::Path::new("1")),
            ("MOUSSE_HELPER_TEST_ACCOUNT_EXPIRY_PAUSE", pause.as_path()),
        ],
    );
    app.hello();
    let link = app.call("plus.link.start", json!({}));
    standin
        .approve(
            link["browser_url"]
                .as_str()
                .or(link["user_code"].as_str())
                .unwrap(),
        )
        .unwrap();
    app.event("plus.link", |m| m["state"] == "approved");
    let phone = device(&standin, AccountKind::ClientApp).identity;
    wait_grant(&mut app, &phone, "phone gets an account grant", |g| {
        g.is_some()
    });
    // The list's 60 s pass on the monotonic clock; the watchdog sees the
    // expired deadline and pauses before acting on it.
    std::fs::write(&pause, b"").unwrap();
    app.call("test.clock", json!({"advance_mono_ms": 61_000}));
    std::thread::sleep(Duration::from_millis(1_500));
    // Linked again (a new binding): fresh grants with a fresh deadline.
    let link = app.call("plus.link.start", json!({}));
    standin
        .approve(
            link["browser_url"]
                .as_str()
                .or(link["user_code"].as_str())
                .unwrap(),
        )
        .unwrap();
    std::thread::sleep(Duration::from_millis(500));
    until("the phone's card under the new binding", || {
        waiting(&mut app, &phone).is_some()
    });
    // The old timer goes on.
    std::fs::remove_file(&pause).unwrap();
    let until = Instant::now() + Duration::from_secs(3);
    while Instant::now() < until {
        assert!(
            waiting(&mut app, &phone).is_some(),
            "the old expiry ended the new binding's card"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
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

/// An expiry that pauses just before publishing its status while the
/// computer links again: the new binding's `active` status and devices
/// stay; the old expiry publishes nothing over them.
#[test]
fn an_old_expiry_never_overwrites_a_new_bindings_status() {
    let standin = PlusStandIn::start();
    standin.set_account_list_secs(60);
    let end = Endpoint::init("account-oldstatus");
    let pause = end.dir.join("status-pause");
    let url = standin.url();
    let mut app = end.app_raw(
        "account",
        &[
            ("PLUS_URL", url.as_str()),
            ("PLUS_RETRY_FIRST_MS", "100"),
            ("PLUS_ACCOUNT_POLL_SECS", "1"),
            ("ACCOUNT_ACCESS", "1"),
        ],
        0,
        &[
            ("MOUSSE_HELPER_MANUAL_CLOCK", std::path::Path::new("1")),
            ("MOUSSE_HELPER_TEST_ACCOUNT_STATUS_PAUSE", pause.as_path()),
        ],
    );
    app.hello();
    let link = app.call("plus.link.start", json!({}));
    standin
        .approve(
            link["browser_url"]
                .as_str()
                .or(link["user_code"].as_str())
                .unwrap(),
        )
        .unwrap();
    app.event("plus.link", |m| m["state"] == "approved");
    let phone = device(&standin, AccountKind::ClientApp).identity;
    wait_grant(&mut app, &phone, "phone gets an account grant", |g| {
        g.is_some()
    });
    // The list's 60 s pass; the expiry runs and pauses before its status.
    std::fs::write(&pause, b"").unwrap();
    app.call("test.clock", json!({"advance_mono_ms": 61_000}));
    let deadline = Instant::now() + Duration::from_secs(5);
    while !pause.with_extension("reached").exists() {
        assert!(Instant::now() < deadline, "the expiry reached publication");
        std::thread::sleep(Duration::from_millis(20));
    }
    // Linked again: fresh grants, `active`, the phone listed.
    let link = app.call("plus.link.start", json!({}));
    standin
        .approve(
            link["browser_url"]
                .as_str()
                .or(link["user_code"].as_str())
                .unwrap(),
        )
        .unwrap();
    until("the phone's card under the new binding", || {
        waiting(&mut app, &phone).is_some()
    });
    wait_grant(&mut app, &phone, "granted under the new binding", |g| {
        g.is_some_and(|g| g["source"] == "account")
    });
    let deadline = Instant::now() + Duration::from_secs(20);
    while app.call("account.status", json!({}))["state"] != "active" {
        assert!(Instant::now() < deadline, "the new binding goes active");
        std::thread::sleep(Duration::from_millis(100));
    }
    // The old expiry goes on.
    std::fs::remove_file(&pause).unwrap();
    let until = Instant::now() + Duration::from_secs(3);
    while Instant::now() < until {
        let status = app.call("account.status", json!({}));
        assert_eq!(status["state"], "active", "{status}");
        let devices = app.call("account.devices", json!({}));
        assert!(
            devices["members"].as_array().is_some_and(|m| !m.is_empty()),
            "{devices}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}
