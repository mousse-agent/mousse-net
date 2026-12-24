//! Account trust on a computer (docs/account-trust-design.md §5), against
//! the Plus stand-in: a client app on the computer's Plus account gets a
//! full-access grant with no pairing, loses it when it is unlinked, and a
//! second computer on the account gets nothing.

#[path = "common/account_device.rs"]
mod account_device;
mod common;

use std::time::{Duration, Instant};

use account_device::device;
use common::plus_standin::{PlusStandIn, STANDIN_ACCOUNT};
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
    app.event("plus.link", |m| m["state"] == "approved");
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

fn remove_device(app: &mut App, identity: &str) -> Value {
    app.request("account.device.remove", json!({"identity": identity}))
}

fn is_listed(app: &mut App, identity: &str) -> bool {
    app.call("account.devices", json!({}))["members"]
        .as_array()
        .unwrap()
        .iter()
        .any(|m| m["identity"] == identity)
}

/// `account.device.remove`: Plus takes the phone off the account, and its
/// access here is over with the answer. A list signed before that, which
/// comes after it, does not let it in again; nor does a restart.
#[test]
fn a_device_taken_off_the_account_here_has_no_access_from_then_on() {
    let standin = PlusStandIn::start();
    let end = Endpoint::init("account-take-off");
    let (mut app, _) = computer_with_ep(&end, &standin, &[]);
    let d = device(&standin, AccountKind::ClientApp);
    let other = device(&standin, AccountKind::ClientApp).identity;
    for phone in [&d.identity, &other] {
        wait_grant(&mut app, phone, "both phones are let in", |g| g.is_some());
    }
    // The list that still names both is what Plus answers from now on.
    standin.serve_account_list(Some(standin.account_list(STANDIN_ACCOUNT)));

    let reply = remove_device(&mut app, &d.identity);
    assert_eq!(reply["removed"], true, "{reply}");
    assert!(!standin.linked_endpoints().contains(&d.endpoint));
    let until = Instant::now() + Duration::from_secs(4);
    while Instant::now() < until {
        assert!(grant_of(&mut app, &d.identity).is_none(), "let in again");
        assert!(!is_listed(&mut app, &d.identity), "still listed");
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(
        grant_of(&mut app, &other).is_some(),
        "the other phone stays"
    );

    // Asked once more, it is gone already, and nobody is asked.
    let asked = standin.request_count("/v1/account/unlink");
    let again = remove_device(&mut app, &d.identity);
    assert_eq!(again["removed"], false, "{again}");
    assert_eq!(standin.request_count("/v1/account/unlink"), asked);

    standin.serve_account_list(None);
    drop(app);
    let url = standin.url();
    let mut app = end.app(
        "account",
        &[
            ("PLUS_URL", url.as_str()),
            ("PLUS_RETRY_FIRST_MS", "100"),
            ("PLUS_ACCOUNT_POLL_SECS", "1"),
        ],
    );
    app.hello();
    wait_grant(&mut app, &other, "the other phone is back", |g| g.is_some());
    assert!(grant_of(&mut app, &d.identity).is_none());
}

/// Nothing changes when Plus does not take the device off: it is asked and
/// refuses, has a limit, or was never reached in this run.
#[test]
fn a_device_stays_when_plus_does_not_take_it_off() {
    let standin = PlusStandIn::start();
    let end = Endpoint::init("account-take-off-fails");
    let (mut app, _) = computer_with_ep(&end, &standin, &[]);
    let d = device(&standin, AccountKind::ClientApp);
    wait_grant(&mut app, &d.identity, "let in", |g| g.is_some());
    let stays = |app: &mut App, word: &str| {
        let reply = remove_device(app, &d.identity);
        assert_eq!(reply["error"], word, "{reply}");
        assert!(grant_of(app, &d.identity).is_some(), "after {word}");
        assert!(is_listed(app, &d.identity), "after {word}");
    };
    standin.refuse_path("/v1/account/unlink", Some("internal"));
    stays(&mut app, "internal");
    standin.refuse_path("/v1/account/unlink", None);
    standin.rate_limit_next("/v1/account/unlink", Some(60), 60);
    stays(&mut app, "rate_limited");
    assert!(standin.linked_endpoints().contains(&d.endpoint));

    // No list was read in this run: whether it is on the account is not known.
    standin.refuse_all(Some("internal"));
    drop(app);
    let url = standin.url();
    let mut app = end.app(
        "account",
        &[("PLUS_URL", url.as_str()), ("PLUS_RETRY_FIRST_MS", "100")],
    );
    app.hello();
    let reply = remove_device(&mut app, &d.identity);
    assert_eq!(reply["error"], "no_list", "{reply}");
}

/// Only another device the account names is taken off it: never this
/// computer itself, one of nobody's, or anything while signed out.
#[test]
fn only_a_device_of_the_account_is_taken_off_it() {
    let standin = PlusStandIn::start();
    let end = Endpoint::init("account-take-off-whose");
    let (mut app, own) = computer_with_ep(&end, &standin, &[]);
    let phone = device(&standin, AccountKind::ClientApp).identity;
    wait_grant(&mut app, &phone, "let in", |g| g.is_some());

    let me = app.identity.clone();
    let reply = remove_device(&mut app, &me);
    assert_eq!(reply["error"], "own_device", "{reply}");
    let stranger = device(&PlusStandIn::start(), AccountKind::ClientApp).identity;
    let reply = remove_device(&mut app, &stranger);
    assert_eq!(reply["removed"], false, "{reply}");
    let reply = remove_device(&mut app, "zz");
    assert_eq!(reply["error"], "bad_request", "{reply}");
    assert_eq!(standin.request_count("/v1/account/unlink"), 0);
    assert!(standin.linked_endpoints().contains(&own));

    app.call("plus.unlink", json!({}));
    let reply = remove_device(&mut app, &phone);
    assert_eq!(reply["removed"], false, "{reply}");
    assert_eq!(standin.request_count("/v1/account/unlink"), 0);
}
