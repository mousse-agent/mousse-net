//! Account phones need Allow on each computer (docs/account-trust-design.md
//! §15), against the Plus stand-in: a phone new to this computer is asked
//! about with the device approval card, gets the chosen role, and keeps it
//! across lists and restarts; "Not now", Block, leaving the account and
//! `account_auto_allow` do what the design says. These run with account
//! access at its default (on).

#[path = "common/account_device.rs"]
mod account_device;
mod common;

use std::time::{Duration, Instant};

use account_device::device;
use common::plus_standin::PlusStandIn;
use common::*;
use mousse_net_core::account::AccountKind;
use serde_json::{json, Value};

fn env(url: &str) -> Vec<(&str, &str)> {
    vec![
        ("PLUS_URL", url),
        ("PLUS_RETRY_FIRST_MS", "100"),
        ("PLUS_ACCOUNT_POLL_SECS", "1"),
    ]
}

/// A computer with account access on, signed in to the stand-in; account
/// phones ask (the default).
fn computer(end: &Endpoint, standin: &PlusStandIn) -> App {
    let url = standin.url();
    let mut app = end.app("account", &env(&url));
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
    let grants = app.call("grants.list", json!({}));
    grants["grants"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["identity"] == identity)
        .cloned()
}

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

/// The approval card for `phone`: its event, checked.
fn asked(app: &App, phone: &str) -> Value {
    let ev = app.event("approval", |m| {
        m["kind"] == "account" && m["identity"] == phone
    });
    // Bound to the membership: identity and endpoint.
    assert_eq!(
        ev["request"],
        format!("account-{phone}-{}", ev["endpoint"].as_str().unwrap())
    );
    assert_eq!(ev["name"], ev["platform"]);
    let device = ev["device"].as_str().unwrap();
    assert_eq!(device.len(), 16, "{ev}");
    ev
}

fn pending(app: &mut App) -> Vec<Value> {
    app.call("account.pending", json!({}))["pending"]
        .as_array()
        .unwrap()
        .clone()
}

fn ended(app: &App, request: &str, reason: &str) {
    app.event("approval.ended", |m| {
        m["request"] == request && m["reason"] == reason && m["kind"] == "account"
    });
}

/// A phone new to this computer gets nothing until Allow; Allow gives the
/// chosen role, the next list keeps it with no new card, and a restart
/// keeps the choice.
#[test]
fn an_account_phone_is_allowed_with_each_role_and_kept_across_restarts() {
    let standin = PlusStandIn::start();
    let end = Endpoint::init("account-approve");
    let mut app = computer(&end, &standin);
    let owner_phone = device(&standin, AccountKind::ClientApp).identity;
    let client_phone = device(&standin, AccountKind::ClientApp).identity;
    let a = asked(&app, &owner_phone);
    let b = asked(&app, &client_phone);
    assert!(grant_of(&mut app, &owner_phone).is_none());
    assert_eq!(pending(&mut app).len(), 2);
    let devices = app.call("account.devices", json!({}));
    assert!(devices["members"]
        .as_array()
        .unwrap()
        .iter()
        .any(|m| m["identity"] == owner_phone.as_str()));

    // Allow needs a role: no default.
    let bare = app.request(
        "approval.answer",
        json!({"request": a["request"], "yes": true}),
    );
    assert_eq!(bare["error"], "bad_request", "{bare}");
    app.call(
        "approval.answer",
        json!({"request": a["request"], "yes": true, "role": "owner"}),
    );
    ended(&app, a["request"].as_str().unwrap(), "allowed");
    app.call(
        "approval.answer",
        json!({"request": b["request"], "yes": true, "role": "client"}),
    );
    ended(&app, b["request"].as_str().unwrap(), "allowed");
    wait_grant(&mut app, &owner_phone, "allowed as owner", |g| {
        g.is_some_and(|g| g["source"] == "account" && g["role"] == "owner")
    });
    wait_grant(&mut app, &client_phone, "allowed as client", |g| {
        g.is_some_and(|g| g["source"] == "account" && g["role"] == "client")
    });
    assert!(pending(&mut app).is_empty());
    // An answer to something no longer waiting.
    let again = app.request(
        "approval.answer",
        json!({"request": a["request"], "yes": true, "role": "owner"}),
    );
    assert_eq!(again["error"], "no_request", "{again}");

    // Later lists: same grants, no new card, and an allowed card never
    // ends again as `left`.
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(app.events("approval").len(), 2);
    for card in [&a, &b] {
        let ends: Vec<Value> = app
            .events("approval.ended")
            .into_iter()
            .filter(|e| e["request"] == card["request"])
            .collect();
        assert_eq!(ends.len(), 1, "{ends:?}");
        assert_eq!(ends[0]["reason"], "allowed");
    }
    assert_eq!(grant_of(&mut app, &client_phone).unwrap()["role"], "client");

    // A role change goes through grant.set_role and is kept.
    let g = grant_of(&mut app, &client_phone).unwrap();
    let edit = app.request(
        "grant.set_role",
        json!({"grant": g["grant"], "role": "owner", "expected_revision": g["revision"]}),
    );
    assert!(edit.get("error").is_none(), "{edit}");
    wait_grant(&mut app, &client_phone, "role edited", |g| {
        g.is_some_and(|g| g["role"] == "owner")
    });

    // A restart: the choices are on disk, no card comes, and the grants
    // come back with the next list.
    drop(app);
    let url = standin.url();
    let mut app = end.app("account", &env(&url));
    app.hello();
    wait_grant(&mut app, &owner_phone, "owner phone after restart", |g| {
        g.is_some_and(|g| g["role"] == "owner")
    });
    wait_grant(&mut app, &client_phone, "edited phone after restart", |g| {
        g.is_some_and(|g| g["role"] == "owner")
    });
    assert!(pending(&mut app).is_empty());
    assert!(app.events("approval").is_empty());
}

/// "Not now" leaves the phone waiting; Block denies it; a phone that leaves
/// the account takes its card with it.
#[test]
fn not_now_block_and_leaving_the_account() {
    let standin = PlusStandIn::start();
    let end = Endpoint::init("account-notnow");
    let mut app = computer(&end, &standin);
    let later = device(&standin, AccountKind::ClientApp);
    let blocked = device(&standin, AccountKind::ClientApp).identity;
    let a = asked(&app, &later.identity);
    let b = asked(&app, &blocked);

    // Not now: the card goes, the phone stays waiting, nothing is granted.
    app.call(
        "approval.answer",
        json!({"request": a["request"], "yes": false}),
    );
    ended(&app, a["request"].as_str().unwrap(), "not_now");
    std::thread::sleep(Duration::from_secs(2));
    assert!(grant_of(&mut app, &later.identity).is_none());
    assert!(pending(&mut app)
        .iter()
        .any(|p| p["identity"] == later.identity.as_str()));
    assert_eq!(
        app.events("approval")
            .iter()
            .filter(|e| e["identity"] == later.identity.as_str())
            .count(),
        1,
        "asked again after Not now"
    );

    // Block: denied here, not waiting, no grant.
    let bad = app.request(
        "approval.answer",
        json!({"request": b["request"], "yes": true, "deny": true}),
    );
    assert_eq!(bad["error"], "bad_request", "{bad}");
    app.call(
        "approval.answer",
        json!({"request": b["request"], "yes": false, "deny": true}),
    );
    ended(&app, b["request"].as_str().unwrap(), "denied");
    std::thread::sleep(Duration::from_secs(2));
    assert!(grant_of(&mut app, &blocked).is_none());
    assert!(!pending(&mut app)
        .iter()
        .any(|p| p["identity"] == blocked.as_str()));

    // Leaving the account: its card ends with `left`.
    standin.unlink_endpoint(later.endpoint);
    ended(&app, a["request"].as_str().unwrap(), "left");
    assert!(!pending(&mut app)
        .iter()
        .any(|p| p["identity"] == later.identity.as_str()));
}

/// `account.devices` says which phones are blocked here, and
/// `account.unblock` lifts the block: the phone is waiting again at once,
/// with a new card, and can be allowed.
#[test]
fn a_blocked_phone_shows_as_blocked_and_unblock_asks_again() {
    let standin = PlusStandIn::start();
    let end = Endpoint::init("account-unblock");
    let mut app = computer(&end, &standin);
    let phone = device(&standin, AccountKind::ClientApp).identity;
    let card = asked(&app, &phone);
    let blocked = |app: &mut App| {
        let devices = app.call("account.devices", json!({}));
        devices["members"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["identity"] == phone.as_str())
            .map(|m| m["blocked"].clone())
    };
    assert_eq!(blocked(&mut app), Some(json!(false)));

    app.call(
        "approval.answer",
        json!({"request": card["request"], "yes": false, "deny": true}),
    );
    ended(&app, card["request"].as_str().unwrap(), "denied");
    assert_eq!(blocked(&mut app), Some(json!(true)));
    assert!(pending(&mut app).is_empty());

    // Bad requests change nothing.
    let bare = app.request("account.unblock", json!({}));
    assert_eq!(bare["error"], "bad_request", "{bare}");
    let bad = app.request("account.unblock", json!({"identity": "zz"}));
    assert_eq!(bad["error"], "bad_request", "{bad}");
    assert_eq!(blocked(&mut app), Some(json!(true)));

    // Unblocked: waiting again at once (not at the next list), with a new
    // card.
    let done = app.call("account.unblock", json!({"identity": phone}));
    assert_eq!(done["unblocked"], true, "{done}");
    assert!(
        pending(&mut app)
            .iter()
            .any(|p| p["identity"] == phone.as_str()),
        "not waiting again at once"
    );
    assert_eq!(blocked(&mut app), Some(json!(false)));
    let again = app.wait("a new card", Duration::from_secs(20), |st| {
        st.messages
            .iter()
            .filter(|m| m["ev"] == "approval" && m["identity"] == phone.as_str())
            .nth(1)
            .cloned()
    });
    assert_eq!(again["request"], card["request"], "same membership");
    assert!(again["since"].as_u64() >= card["since"].as_u64(), "{again}");
    assert!(grant_of(&mut app, &phone).is_none());

    // Not blocked any more: nothing to lift.
    let twice = app.call("account.unblock", json!({"identity": phone}));
    assert_eq!(twice["unblocked"], false, "{twice}");

    // The new card works.
    app.call(
        "approval.answer",
        json!({"request": again["request"], "yes": true, "role": "client"}),
    );
    wait_grant(&mut app, &phone, "allowed after unblock", |g| {
        g.is_some_and(|g| g["source"] == "account" && g["role"] == "client")
    });
}

/// An allowed phone that leaves the account loses access, and asks again if
/// it comes back.
#[test]
fn an_allowed_phone_that_leaves_loses_access_and_asks_again() {
    let standin = PlusStandIn::start();
    let end = Endpoint::init("account-leave");
    let mut app = computer(&end, &standin);
    let phone = device(&standin, AccountKind::ClientApp);
    let a = asked(&app, &phone.identity);
    app.call(
        "approval.answer",
        json!({"request": a["request"], "yes": true, "role": "client"}),
    );
    wait_grant(&mut app, &phone.identity, "allowed", |g| g.is_some());
    let back = account_device::relink(&standin, &phone);
    wait_grant(
        &mut app,
        &phone.identity,
        "access ends with the unlink",
        |g| g.is_none(),
    );
    // Back on the account: a new card, for the new membership.
    let deadline = Instant::now() + Duration::from_secs(20);
    while app
        .events("approval")
        .iter()
        .filter(|e| e["identity"] == back.identity.as_str())
        .count()
        < 2
    {
        assert!(Instant::now() < deadline, "asked again");
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(grant_of(&mut app, &phone.identity).is_none());
    let new_card = app.events("approval").last().unwrap().clone();
    assert_ne!(new_card["request"], a["request"]);
    // An answer to the old card is stale and grants nothing.
    let old = app.request(
        "approval.answer",
        json!({"request": a["request"], "yes": true, "role": "owner"}),
    );
    assert_eq!(old["error"], "stale", "{old}");
    assert!(grant_of(&mut app, &phone.identity).is_none());
}

/// `account_auto_allow` grants its role with no card; off again, a phone
/// with no choice asks.
#[test]
fn auto_allow_grants_its_role_without_a_card() {
    let standin = PlusStandIn::start();
    let end = Endpoint::init("account-auto");
    let mut app = computer(&end, &standin);
    let set = app.call("account.auto_allow", json!({"role": "client"}));
    assert_eq!(set["autoAllow"], "client");
    assert_eq!(app.call("account.status", json!({}))["autoAllow"], "client");
    let phone = device(&standin, AccountKind::ClientApp).identity;
    wait_grant(&mut app, &phone, "auto-allowed", |g| {
        g.is_some_and(|g| g["source"] == "account" && g["role"] == "client")
    });
    assert!(app.events("approval").is_empty());
    // Off: the phone has no choice, so it asks at the next list.
    let off = app.call("account.auto_allow", json!({"role": null}));
    assert!(off["autoAllow"].is_null());
    asked(&app, &phone);
    wait_grant(&mut app, &phone, "access ends", |g| g.is_none());
}

/// With account access off, `account.auto_allow` is refused and status
/// shows no setting.
#[test]
fn auto_allow_is_refused_with_account_access_off() {
    let end = Endpoint::init("account-off");
    let mut app = end.app("account", &[]);
    app.hello();
    let status = app.call("account.status", json!({}));
    assert_eq!(status["state"], "off");
    assert!(status.get("autoAllow").is_none(), "{status}");
    let set = app.request("account.auto_allow", json!({"role": "owner"}));
    assert_eq!(set["error"], "account_off", "{set}");
    let unblock = app.request("account.unblock", json!({"identity": "00"}));
    assert_eq!(unblock["error"], "account_off", "{unblock}");
}

/// Another grant op that settles a waiting phone (here a local grant, as a
/// pairing makes) takes its card away at once, before the next list.
#[test]
fn a_grant_made_another_way_ends_the_card_at_once() {
    let standin = PlusStandIn::start();
    let end = Endpoint::init("account-other-op");
    let mut app = computer(&end, &standin);
    let phone = device(&standin, AccountKind::ClientApp).identity;
    let card = asked(&app, &phone);
    let added = app.call(
        "grant.add",
        json!({"identity": phone, "name": "my phone", "role": "client"}),
    );
    assert!(added.get("error").is_none(), "{added}");
    let started = Instant::now();
    ended(&app, card["request"].as_str().unwrap(), "left");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    assert!(pending(&mut app).is_empty());
    assert_eq!(grant_of(&mut app, &phone).unwrap()["source"], "paired");
}

/// Signing out ends the binding: the choices go, and after signing in
/// again every phone is asked about again.
#[test]
fn a_sign_out_forgets_the_choices() {
    let standin = PlusStandIn::start();
    let end = Endpoint::init("account-signout");
    let mut app = computer(&end, &standin);
    let phone = device(&standin, AccountKind::ClientApp).identity;
    let card = asked(&app, &phone);
    app.call(
        "approval.answer",
        json!({"request": card["request"], "yes": true, "role": "client"}),
    );
    wait_grant(&mut app, &phone, "allowed", |g| g.is_some());
    app.call("plus.unlink", json!({}));
    wait_grant(&mut app, &phone, "access ends at sign-out", |g| g.is_none());
    let link = app.call("plus.link.start", json!({}));
    standin
        .approve(
            link["browser_url"]
                .as_str()
                .or(link["user_code"].as_str())
                .unwrap(),
        )
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    while app
        .events("approval")
        .iter()
        .filter(|e| e["identity"] == phone.as_str())
        .count()
        < 2
    {
        assert!(Instant::now() < deadline, "asked again after signing in");
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(grant_of(&mut app, &phone).is_none());
}

/// A restart with account access off forgets the approvals: turned on
/// again, the phone is asked again.
#[test]
fn turning_account_access_off_forgets_the_approvals() {
    let standin = PlusStandIn::start();
    let end = Endpoint::init("account-access-off");
    let mut app = computer(&end, &standin);
    let phone = device(&standin, AccountKind::ClientApp).identity;
    let card = asked(&app, &phone);
    app.call(
        "approval.answer",
        json!({"request": card["request"], "yes": true, "role": "client"}),
    );
    wait_grant(&mut app, &phone, "allowed", |g| g.is_some());
    drop(app);
    let url = standin.url();
    // Off: no account access, and its approvals go.
    let mut off = env(&url);
    off.push(("ACCOUNT_ACCESS", "0"));
    let mut app = end.app("account", &off);
    app.hello();
    assert!(grant_of(&mut app, &phone).is_none());
    drop(app);
    // On again: the phone asks, and has no access until Allow.
    let mut app = end.app("account", &env(&url));
    app.hello();
    asked(&app, &phone);
    std::thread::sleep(Duration::from_secs(2));
    assert!(grant_of(&mut app, &phone).is_none());
}
