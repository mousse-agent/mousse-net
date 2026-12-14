//! Account trust on a computer (docs/account-trust-design.md §5), against
//! the Plus stand-in: a client app on the computer's Plus account gets a
//! full-access grant with no pairing, loses it when it is unlinked, and a
//! second computer on the account gets nothing.

mod common;

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::plus_standin::PlusStandIn;
use common::*;
use mousse_net_core::account::{
    AccountId, AccountKind, AgreementKey, EndpointId, MemberStatement, SignedMember,
};
use mousse_net_core::identity::SoftwareKey;
use mousse_net_io::rng::os_rng;
use mousse_net_io::SystemClock;
use mousse_plus_client::{no_log, KeyLoad, Plus, PlusKeyStore, PlusSigner, Settings};
use serde_json::{json, Value};

/// A Plus key kept in memory, for the simulated devices.
struct MemKeys(Mutex<Option<SoftwareKey>>);

impl PlusKeyStore for MemKeys {
    fn load(&self) -> KeyLoad {
        match &*self.0.lock().unwrap() {
            Some(k) => KeyLoad::Key(Arc::new(k.clone())),
            None => KeyLoad::None,
        }
    }
    fn has_set_aside(&self) -> bool {
        false
    }
    fn create(&self, _fresh: bool) -> Result<Arc<dyn PlusSigner>, String> {
        let k = SoftwareKey::generate(&mut os_rng());
        *self.0.lock().unwrap() = Some(k.clone());
        Ok(Arc::new(k))
    }
    fn set_aside(&self, _now: u64) -> Result<(), String> {
        Ok(())
    }
}

/// Another device on the account, linked through Plus with `kind`, that
/// has posted its member statement: its identity (hex) and endpoint id.
fn device(standin: &PlusStandIn, kind: AccountKind) -> (String, [u8; 16]) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let dir = std::env::temp_dir().join(format!(
            "mousse-account-device-{}-{}",
            std::process::id(),
            mousse_net_io::store::hex(&mousse_net_io::rng::random_bytes::<4>())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let plus = Plus::open(
            Some(&standin.url()),
            &dir,
            Arc::new(SystemClock::new()),
            Box::new(MemKeys(Mutex::new(None))),
            Settings::default(),
            no_log(),
            tx,
        )
        .unwrap()
        .unwrap();
        plus.set_link_kind(kind.code());
        let link = plus.link_start().await.unwrap();
        let endpoint = standin.approve(&link.user_code).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while !plus.is_linked() {
            assert!(Instant::now() < deadline, "device link");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let (account, _) = plus.account_ids().await.unwrap();
        let identity = SoftwareKey::generate(&mut os_rng());
        let statement = MemberStatement {
            account: AccountId(account),
            endpoint: EndpointId(endpoint),
            plus_key: plus.key().unwrap().public_key(),
            identity: identity.public_key(),
            agreement: AgreementKey::generate(&mut os_rng()).public_key(),
            kind,
            issued_at: mousse_net_core::time::UnixTime(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs(),
            ),
        };
        let signed = SignedMember::sign(statement, &identity).unwrap();
        plus.account_member([1; 16], signed.envelope())
            .await
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        (
            mousse_net_io::store::hex(identity.public_key().as_bytes()),
            endpoint,
        )
    })
}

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
    let (phone, phone_ep) = device(&standin, AccountKind::ClientApp);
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
    let (other, _) = device(&standin, AccountKind::Computer);
    let (phone, _) = device(&standin, AccountKind::ClientApp);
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
    let (phone, _) = device(&standin, AccountKind::ClientApp);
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
    let (phone, _) = device(&standin, AccountKind::ClientApp);
    wait_grant(&mut app, &phone, "phone gets an account grant", |g| {
        g.is_some()
    });
    standin.new_account_chain();
    // The next list is signed by a key outside the pinned chain.
    let (_, _) = device(&standin, AccountKind::ClientApp);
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
    let (phone, _) = device(&standin, AccountKind::ClientApp);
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
    let (phone, _) = device(&standin, AccountKind::ClientApp);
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
    let (phone, _) = device(&standin, AccountKind::ClientApp);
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
    let (phone, phone_ep) = device(&standin, AccountKind::ClientApp);
    wait_grant(&mut app, &phone, "phone gets an account grant", |g| {
        g.is_some()
    });
    // The disk fails, then the phone is unlinked: it loses access anyway.
    std::fs::write(&marker, b"1").unwrap();
    standin.unlink_endpoint(phone_ep);
    wait_grant(&mut app, &phone, "revoked in memory", |g| g.is_none());
    // While the save fails, no account grant is given.
    let (other, _) = device(&standin, AccountKind::ClientApp);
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
    let (phone, _) = device(&standin, AccountKind::ClientApp);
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
    let (phone, _) = device(&standin, AccountKind::ClientApp);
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
    let (phone, _) = device(&standin, AccountKind::ClientApp);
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
    let (phone, _) = device(&standin, AccountKind::ClientApp);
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
    let (phone, _) = device(&standin, AccountKind::ClientApp);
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
    let (phone, _) = device(&standin, AccountKind::ClientApp);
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
