//! Account trust on a computer (docs/account-trust-design.md §5), against
//! the Plus stand-in: a client app on the computer's Plus account gets a
//! full-access grant with no pairing, loses it when it is unlinked, and a
//! second computer on the account gets nothing.

#[path = "common/account_device.rs"]
mod account_device;
mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use account_device::device;
use common::plus_standin::PlusStandIn;
use common::*;
use mousse_net_core::account::AccountKind;
use mousse_net_io::SystemClock;
use serde_json::{json, Value};

/// A computer with account access on, signed in to the stand-in.
fn computer(end: &Endpoint, standin: &PlusStandIn, access: bool) -> App {
    let url = standin.url();
    let mut env = vec![
        ("PLUS_URL", url.as_str()),
        ("PLUS_RETRY_FIRST_MS", "100"),
        ("PLUS_ACCOUNT_POLL_SECS", "1"),
    ];
    if access {
        env.push(("ACCOUNT_ACCESS", "1"));
    }
    let mut app = end.app("account", &env);
    app.hello();
    let link = app.call("plus.link.start", json!({}));
    standin
        .approve(link["user_code"].as_str().unwrap())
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
    let hello = app.request("hello", json!({"proto": [1, 2], "name": "account"}));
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
    let joined = app.event("account.joined", |m| m["identity"] == phone.as_str());
    assert_eq!(joined["identity"], phone.as_str());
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
    let status = app.call("account.status", json!({}));
    assert_eq!(status["state"], "signed_out", "{status}");
}

#[test]
fn a_new_key_chain_stops_account_access_until_signing_in_again() {
    let standin = PlusStandIn::start();
    let end = Endpoint::init("account-keychange");
    let mut app = computer(&end, &standin, true);
    let phone = device(&standin, AccountKind::ClientApp).identity;
    wait_grant(&mut app, &phone, "phone gets an account grant", |g| {
        g.is_some()
    });
    standin.new_account_chain();
    // The next list is signed by a key outside the pinned chain.
    device(&standin, AccountKind::ClientApp);
    wait_grant(&mut app, &phone, "key changed drops grants", |g| {
        g.is_none()
    });
    let status = app.call("account.status", json!({}));
    assert_eq!(status["state"], "key_changed", "{status}");
}

#[test]
fn account_access_is_off_by_default() {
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
fn after_a_restart_nothing_is_granted_until_plus_answers() {
    let standin = PlusStandIn::start();
    let end = Endpoint::init("account-restart");
    let mut app = computer(&end, &standin, true);
    let phone = device(&standin, AccountKind::ClientApp).identity;
    wait_grant(&mut app, &phone, "phone gets an account grant", |g| {
        g.is_some()
    });
    drop(app);
    // Plus answers nothing: after the restart, no account grant.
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
    std::thread::sleep(Duration::from_secs(3));
    assert!(
        grant_of(&mut app, &phone).is_none(),
        "granted before Plus answered"
    );
    // Plus answers: the fresh list grants again.
    standin.refuse_all(None);
    wait_grant(&mut app, &phone, "granted once Plus answers", |g| {
        g.is_some_and(|g| g["source"] == "account")
    });
}

#[test]
fn a_clock_moved_back_does_not_extend_account_access() {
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
        .approve(link["user_code"].as_str().unwrap())
        .unwrap();
    app.event("plus.link", |m| m["state"] == "approved");
    let phone = device(&standin, AccountKind::ClientApp).identity;
    wait_grant(&mut app, &phone, "phone gets an account grant", |g| {
        g.is_some()
    });
    // Plus goes away, the wall clock is set back an hour, and a minute
    // passes: the list's 60 s are over on the monotonic clock.
    drop(standin);
    app.call(
        "test.clock",
        json!({"advance_secs": -3600, "advance_mono_ms": 61_000}),
    );
    wait_grant(&mut app, &phone, "the monotonic deadline ends it", |g| {
        g.is_none()
    });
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
        .approve(link["user_code"].as_str().unwrap())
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

/// Restart `end`'s helper with Plus unreachable at `url`.
#[test]
fn an_identical_list_after_the_monotonic_deadline_grants_nothing() {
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
        .approve(link["user_code"].as_str().unwrap())
        .unwrap();
    app.event("plus.link", |m| m["state"] == "approved");
    let phone = device(&standin, AccountKind::ClientApp).identity;
    wait_grant(&mut app, &phone, "phone gets an account grant", |g| {
        g.is_some()
    });
    // The list's minute runs out on the monotonic clock while the wall
    // clock reads five minutes behind (within the skew, so the same signed
    // list still verifies); Plus keeps answering that same list.
    app.call(
        "test.clock",
        json!({"advance_secs": -300, "advance_mono_ms": 61_000}),
    );
    wait_grant(&mut app, &phone, "the deadline ends it", |g| g.is_none());
    std::thread::sleep(Duration::from_secs(3));
    assert!(
        grant_of(&mut app, &phone).is_none(),
        "re-armed by the same list"
    );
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
    let until = Instant::now() + Duration::from_secs(12);
    while Instant::now() < until {
        let _ = standin.account_list(common::plus_standin::STANDIN_ACCOUNT);
        assert!(
            grant_of(&mut app, &phone).is_some(),
            "access lapsed while a fresh list was waiting at Plus"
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
        .approve(link["user_code"].as_str().unwrap())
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
        .approve(link["user_code"].as_str().unwrap())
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
        .approve(link["user_code"].as_str().unwrap())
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
        .approve(link["user_code"].as_str().unwrap())
        .unwrap();
    assert_ne!(new, old);
    let reply = app.reply(unlink);
    assert!(reply.get("error").is_none(), "{reply}");
    let status = app.call("plus.status", json!({}));
    assert_eq!(status["linked"], json!(true), "{status}");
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
/// computer links again meanwhile and installs fresh grants. Released, the
/// old timer ends nothing of the new binding.
#[test]
fn an_old_expiry_never_ends_a_new_bindings_grants() {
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
        .approve(link["user_code"].as_str().unwrap())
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
        .approve(link["user_code"].as_str().unwrap())
        .unwrap();
    std::thread::sleep(Duration::from_millis(500));
    wait_grant(&mut app, &phone, "granted under the new binding", |g| {
        g.is_some_and(|g| g["source"] == "account")
    });
    // The old timer goes on.
    std::fs::remove_file(&pause).unwrap();
    let until = Instant::now() + Duration::from_secs(3);
    while Instant::now() < until {
        assert!(
            grant_of(&mut app, &phone).is_some(),
            "the old expiry ended the new binding's grant"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// A phone session straight to the computer's route, as `device`.
fn session(
    rt: &tokio::runtime::Runtime,
    app: &mut App,
    device: &account_device::Device,
) -> Result<mousse_net_io::conn::Connection, String> {
    let route = route_of(app);
    let addr = route.trim_start_matches("tcp://").to_owned();
    let pin = mousse_net_io::store::identity_from_hex(&app.identity).unwrap();
    let caller = mousse_net_io::caller::Caller::new(
        Arc::new(device.identity_key().clone()),
        Arc::new(SystemClock::new()),
        mousse_net_io::limits::Limits::DEFAULT,
    );
    rt.block_on(async move {
        let tcp = tokio::net::TcpStream::connect(&addr)
            .await
            .map_err(|e| e.to_string())?;
        tokio::time::timeout(Duration::from_secs(5), caller.dial(tcp, pin))
            .await
            .map_err(|_| "timeout".to_owned())?
            .map_err(|e| e.to_string())
    })
}

/// The `account.devices` row of `identity`.
fn device_row(app: &mut App, identity: &str) -> Option<Value> {
    app.call("account.devices", json!({}))["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["identity"] == identity)
        .cloned()
}

fn wait_row(app: &mut App, identity: &str, what: &str, cond: impl Fn(&Value) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let row = device_row(app, identity);
        if row.as_ref().is_some_and(&cond) {
            return;
        }
        assert!(Instant::now() < deadline, "{what}: {row:?}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// A local block wins over account access: the phone's session closes,
/// it gets no account grant (also after a restart, with a valid list), and
/// lifting the block lets it in again.
#[test]
fn a_blocked_account_phone_is_shut_out_until_unblocked_also_across_a_restart() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let standin = PlusStandIn::start();
    let end = Endpoint::init("account-block");
    let mut app = computer(&end, &standin, true);
    let phone = account_device::device(&standin, AccountKind::ClientApp);
    wait_grant(
        &mut app,
        &phone.identity,
        "phone gets an account grant",
        |g| g.is_some(),
    );
    let conn = session(&rt, &mut app, &phone).expect("the phone's session");
    wait_row(&mut app, &phone.identity, "connected, not blocked", |r| {
        r["connected"] == true && r["blocked"] == false && r["paired"] == false
    });
    let denied = app.call("grant.deny", json!({"identity": phone.identity}));
    assert_eq!(denied["denied"], true, "{denied}");
    rt.block_on(async { tokio::time::timeout(Duration::from_secs(20), conn.closed()).await })
        .expect("the blocked phone's session closes");
    assert!(grant_of(&mut app, &phone.identity).is_none());
    wait_row(&mut app, &phone.identity, "blocked", |r| {
        r["blocked"] == true && r["connected"] == false
    });
    // Restarted: a fresh valid list names the phone; still blocked.
    drop(app);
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
    let deadline = Instant::now() + Duration::from_secs(20);
    while app.call("account.status", json!({}))["state"] != "active" {
        assert!(Instant::now() < deadline, "the list after the restart");
        std::thread::sleep(Duration::from_millis(100));
    }
    wait_row(&mut app, &phone.identity, "still blocked", |r| {
        r["blocked"] == true
    });
    for _ in 0..10 {
        assert!(
            grant_of(&mut app, &phone.identity).is_none(),
            "a blocked phone got a grant"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
    assert!(
        session(&rt, &mut app, &phone).is_err(),
        "a blocked phone got in"
    );
    // Unblocked: account access resumes.
    let undenied = app.call("grant.undeny", json!({"identity": phone.identity}));
    assert_eq!(undenied["undenied"], true, "{undenied}");
    wait_grant(&mut app, &phone.identity, "access resumes", |g| {
        g.is_some_and(|g| g["source"] == "account")
    });
    assert!(
        session(&rt, &mut app, &phone).is_ok(),
        "the unblocked phone gets in"
    );
    wait_row(&mut app, &phone.identity, "not blocked", |r| {
        r["blocked"] == false
    });
}

/// A newer valid list grants every listed phone but a blocked one.
#[test]
fn a_blocked_phone_gets_no_account_grant_from_a_newer_list() {
    let standin = PlusStandIn::start();
    let end = Endpoint::init("account-block-list");
    let mut app = computer(&end, &standin, true);
    let phone = account_device::device(&standin, AccountKind::ClientApp);
    wait_grant(
        &mut app,
        &phone.identity,
        "phone gets an account grant",
        |g| g.is_some(),
    );
    app.call("grant.deny", json!({"identity": phone.identity}));
    let other = account_device::device(&standin, AccountKind::ClientApp);
    wait_grant(&mut app, &other.identity, "the newer list is in", |g| {
        g.is_some()
    });
    assert!(grant_of(&mut app, &phone.identity).is_none());
}
