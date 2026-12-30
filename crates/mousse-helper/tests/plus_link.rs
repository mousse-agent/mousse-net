//! E-L2: Plus sign-in through the app channel, against the test stand-in.
//! The code is typed in the browser (here: the stand-in approves it); the
//! helper polls until Plus answers, also after a lost answer, and keeps the
//! account and usage on disk so they show at once after a restart, even
//! while Plus is unreachable.

mod common;

use std::time::Duration;

use common::plus_standin::{PlusStandIn, ReturnLinks};
use common::*;
use serde_json::{json, Value};

/// What the website approval of a started link goes by: its browser URL
/// for a return link, else its user code.
fn approval(link: &serde_json::Value) -> String {
    link["browser_url"]
        .as_str()
        .or(link["user_code"].as_str())
        .unwrap()
        .to_owned()
}

/// Wait until nothing listens on `authority` any more.
fn closed(authority: &str) -> bool {
    let started = std::time::Instant::now();
    while std::net::TcpStream::connect(authority).is_ok() {
        if started.elapsed() > Duration::from_secs(10) {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    true
}

fn plus_app(end: &Endpoint, url: &str) -> App {
    let mut app = end.app("plus", &[("PLUS_URL", url), ("PLUS_RETRY_FIRST_MS", "100")]);
    app.hello();
    app
}

/// Linked: Plus answers (with or without a live hosted relay) or not.
fn linked(status: &Value) -> bool {
    matches!(
        status["state"].as_str(),
        Some("connected" | "degraded" | "offline")
    )
}

#[test]
fn plus_sign_in_with_a_typed_code_survives_a_lost_poll_answer() {
    let standin = PlusStandIn::start();
    let end = Endpoint::init("pluslink");
    let mut app = plus_app(&end, &standin.url());
    let status = app.call("plus.status", json!({}));
    assert_eq!(status["configured"], true);
    assert_eq!(status["state"], "unlinked");

    // The typed path: Plus gives no browser URL.
    standin.set_return_links(ReturnLinks::NoBrowserUrl);
    let link = app.call("plus.link.start", json!({}));
    assert!(link["browser_url"].is_null(), "{link}");
    let code = link["user_code"].as_str().unwrap().to_owned();
    assert!(!code.is_empty());
    assert!(link["verify_url"].as_str().unwrap().starts_with("http"));
    // The browser step: the user types the code, Plus approves. The first
    // poll answer that says approved is lost; the helper polls again and
    // still learns it.
    standin.lose_next_approved_poll();
    assert!(standin.approve(&code).is_some());
    let done = app.event("plus.link", |m| m["state"] == "approved");
    assert_eq!(done["state"], "approved");
    let states = standin.poll_states();
    assert!(
        states.iter().filter(|s| **s == 1).count() >= 2,
        "the approved answer was lost and asked again: {states:?}"
    );
    let status = app.event("plus.status", linked);
    assert_eq!(status["account"]["plan"], "active");
    assert!(status["usage"]["bulk"]["available"].as_u64().unwrap() > 0);

    // Another Plus origin: nothing of this one applies.
    drop(app);
    let other = PlusStandIn::start();
    let mut app = plus_app(&end, &other.url());
    assert_eq!(app.call("plus.status", json!({}))["state"], "unlinked");
}

#[test]
fn plus_status_is_shown_from_disk_while_plus_is_down() {
    let standin = PlusStandIn::start();
    let url = standin.url();
    let end = Endpoint::init("plusoffline");
    let mut app = plus_app(&end, &url);
    let link = app.call("plus.link.start", json!({}));
    standin.approve(&approval(&link)).unwrap();
    app.event("plus.status", linked);
    drop(app);
    drop(standin);
    // Same origin, nothing listening: the stored account answers at once.
    let mut app = plus_app(&end, &url);
    let started = std::time::Instant::now();
    let status = app.call("plus.status", json!({}));
    assert!(started.elapsed() < Duration::from_secs(2));
    assert!(linked(&status), "{status}");
    assert_eq!(status["account"]["plan"], "active");
    let reply = app.request("plus.refresh", json!({}));
    assert_eq!(reply["error"], "unreachable");
    let offline = app.event("plus.state", |m| m["state"] == "offline");
    assert!(offline["since"].as_u64().is_some(), "{offline}");
}

#[test]
fn plus_link_denied_or_unknown_ends_the_poll() {
    let standin = PlusStandIn::start();
    let end = Endpoint::init("plusdeny");
    let mut app = plus_app(&end, &standin.url());
    let link = app.call("plus.link.start", json!({}));
    standin.deny(link["user_code"].as_str().unwrap());
    app.event("plus.link", |m| m["state"] == "denied");
    assert_eq!(app.call("plus.status", json!({}))["state"], "unlinked");
    // A link Plus no longer knows (lost in a restore): start again.
    app.call("plus.link.start", json!({}));
    standin.fail_next("/v1/link/poll", "not_found", 404, None);
    app.event("plus.link", |m| m["state"] == "gone");
}

#[test]
fn plus_ops_without_a_plus_url_say_so() {
    let end = Endpoint::init("plusoff");
    let mut app = end.app("plusoff", &[]);
    app.hello();
    assert_eq!(app.call("plus.status", json!({}))["configured"], false);
    assert_eq!(
        app.request("plus.link.start", json!({}))["error"],
        "plus_off"
    );
}

#[test]
fn plus_sign_in_through_the_browser_with_a_returned_or_pasted_code() {
    let standin = PlusStandIn::start();
    let end = Endpoint::init("plusreturn");
    let mut app = plus_app(&end, &standin.url());
    // No link waits for a code yet.
    assert_eq!(
        app.request("plus.link.code", json!({"code": "BCDFGHJK"}))["error"],
        "no_link"
    );

    // The browser comes back to the helper's loopback listener.
    let link = app.call("plus.link.start", json!({}));
    let browser = link["browser_url"].as_str().expect("a return link");
    assert!(browser.starts_with(&format!("{}/link/r/", standin.url())));
    assert!(
        browser.contains("#v="),
        "the verifier rides in the fragment"
    );
    let status = app.call("plus.status", json!({}));
    assert_eq!(status["link"]["browser_url"], browser);
    let code = link["user_code"].as_str().unwrap().to_owned();
    let target = standin.return_target(&code).expect("key 4 sent");
    assert!(target.starts_with("http://127.0.0.1:") && target.ends_with("/plus/return"));
    // The user code doesn't find a return link; its page does.
    assert!(standin.approve(&code).is_none());
    assert!(standin.approve(browser).is_some());
    let done = app.event("plus.link", |m| m["state"] == "approved");
    assert_eq!(done["linked_account"], "ana@example.com");
    let status = app.event("plus.status", linked);
    assert_eq!(status["linked_account"], "ana@example.com");
    // The listener is gone with the link.
    let authority = target
        .trim_start_matches("http://")
        .trim_end_matches("/plus/return");
    assert!(closed(authority));
    app.call("plus.unlink", json!({}));
    assert_eq!(
        app.call("plus.status", json!({}))["linked_account"],
        json!(null)
    );

    // The browser can't come back: the person pastes the code.
    standin.set_browser_returns(false);
    let link = app.call("plus.link.start", json!({}));
    assert!(link["browser_url"].is_string());
    let code = link["user_code"].as_str().unwrap().to_owned();
    assert!(standin.approve(&approval(&link)).is_some());
    let handoff = standin.handoff_code(&code).unwrap();
    assert_eq!(
        app.request("plus.link.code", json!({"code": "nope"}))["error"],
        "bad_code"
    );
    assert_eq!(
        app.request("plus.link.code", json!({}))["error"],
        "bad_request"
    );
    app.call("plus.link.code", json!({ "code": handoff.to_lowercase() }));
    // The second approval (`event` finds the first one again).
    let started = std::time::Instant::now();
    while app
        .events("plus.link")
        .iter()
        .filter(|m| m["state"] == "approved")
        .count()
        < 2
    {
        assert!(started.elapsed() < Duration::from_secs(20), "not approved");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(linked(&app.call("plus.status", json!({}))));

    // The verifiers appear only in `browser_url` of the start reply and of
    // `plus.status`: in no other reply or event and in no log line.
    let verifiers: Vec<String> = [
        browser.to_owned(),
        link["browser_url"].as_str().unwrap().to_owned(),
    ]
    .iter()
    .map(|u| u.split_once("#v=").unwrap().1.to_owned())
    .collect();
    let messages = app.st().messages.clone();
    let mut carried = 0;
    for m in &messages {
        let mut rest = m.clone();
        let mut held = false;
        for pointer in ["/browser_url", "/link/browser_url"] {
            if let Some(field) = rest.pointer_mut(pointer) {
                if field
                    .as_str()
                    .is_some_and(|u| verifiers.iter().any(|v| u.contains(v.as_str())))
                {
                    held = true;
                    *field = json!(null);
                }
            }
        }
        if held {
            carried += 1;
            let start_reply = !m["re"].is_null() && m["user_code"].is_string();
            let status =
                m["ev"] == "plus.status" || (!m["re"].is_null() && m["configured"] == true);
            assert!(start_reply || status, "a verifier in {m}");
        }
        let text = rest.to_string();
        for v in &verifiers {
            assert!(
                !text.contains(v.as_str()),
                "a verifier outside browser_url: {m}"
            );
        }
    }
    assert!(carried >= 2, "the start replies carry them");
    let log = end.log();
    assert!(!log.is_empty(), "the helper logged");
    for v in &verifiers {
        assert!(!log.contains(v.as_str()), "a verifier in helper.log");
    }
}

/// The machine id the helper reads on Linux: `/etc/machine-id`, else
/// `/var/lib/dbus/machine-id`, trimmed.
#[cfg(target_os = "linux")]
fn linux_machine_id() -> Option<String> {
    ["/etc/machine-id", "/var/lib/dbus/machine-id"]
        .iter()
        .find_map(|path| {
            let text = std::fs::read_to_string(path).ok()?;
            let id = text.trim();
            (!id.is_empty() && id != "uninitialized").then(|| id.to_owned())
        })
}

/// Wait until `helper.log` has `text`.
#[cfg(target_os = "linux")]
fn logged(end: &Endpoint, text: &str) -> String {
    let started = std::time::Instant::now();
    loop {
        let log = end.log();
        if log.contains(text) || started.elapsed() > Duration::from_secs(10) {
            return log;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A computer with account access on signs in with its device mark
/// (`link/start` key 7): this computer's machine id and uid, the scope the
/// app gave, kind 1 and the Plus origin. Without `--device-scope` no mark
/// goes and the log says why without any id; with account access off no
/// mark goes either.
#[cfg(target_os = "linux")]
#[test]
fn a_computer_sign_in_sends_its_device_mark() {
    use mousse_plus_client::proto::{device_mark, length_prefixed};
    let standin = PlusStandIn::start();
    let url = standin.url();
    let scope = "default:/home/ana/.mousse";
    let on = [
        ("PLUS_URL", url.as_str()),
        ("PLUS_RETRY_FIRST_MS", "100"),
        ("ACCOUNT_ACCESS", "1"),
    ];
    let machine = linux_machine_id();
    let want = machine.as_ref().map(|machine| {
        let uid = mousse_net_io::private::current_uid().to_string();
        let source = length_prefixed(&[machine.as_bytes(), uid.as_bytes()]).unwrap();
        device_mark(&url, 1, &source, scope.as_bytes()).unwrap()
    });

    let end = Endpoint::init("plusmark");
    let mut app = end.app_args("plus", &on, &["--device-scope", scope]);
    app.hello();
    let link = app.call("plus.link.start", json!({}));
    assert_eq!(standin.link_start_marks(), vec![want]);
    assert!(standin.approve(&approval(&link)).is_some());
    app.event("plus.link", |m| m["state"] == "approved");
    drop(app);

    // No scope: no mark, and the log says so once, naming no id.
    let bare = Endpoint::init("plusnomark");
    let mut app = bare.app("plus", &on);
    app.hello();
    app.call("plus.link.start", json!({}));
    assert_eq!(standin.link_start_marks()[1], None);
    let log = logged(&bare, "no device mark");
    assert_eq!(
        log.matches("Plus link: no device mark (no --device-scope given)")
            .count(),
        1,
        "{log}"
    );
    if let Some(machine) = &machine {
        assert!(
            !log.contains(machine.as_str()),
            "the machine id in helper.log"
        );
    }
    drop(app);

    // Account access off: no kind, so no mark, scope or not.
    let off = Endpoint::init("plusoffmark");
    let env = [
        ("PLUS_URL", url.as_str()),
        ("PLUS_RETRY_FIRST_MS", "100"),
        ("ACCOUNT_ACCESS", "0"),
    ];
    let mut app = off.app_args("plus", &env, &["--device-scope", scope]);
    app.hello();
    app.call("plus.link.start", json!({}));
    assert_eq!(standin.link_start_marks(), vec![want, None, None]);
}
