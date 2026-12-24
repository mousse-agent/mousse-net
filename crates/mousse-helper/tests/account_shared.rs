//! One Allow for chosen computers (docs/account-trust-design.md §16),
//! against the Plus stand-in: an Allow on one computer with `computers`
//! allows the phone on those computers with the same role and ends their
//! cards; an unticked computer keeps asking; an approval never passes a
//! block, a stored choice or the setting; one that does not verify, or was
//! checked against a list since replaced, is ignored; one made while Plus
//! is down is delivered later, signed anew if Plus finds it stale, and
//! survives a crash in the middle of the Allow; one altered on disk is
//! never posted nor signed anew.

#[path = "common/account_device.rs"]
mod account_device;
mod common;

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use account_device::{device, Device};
use common::plus_standin::PlusStandIn;
use common::*;
use mousse_net_core::account::{AccountId, AccountKind, Approval, EndpointId, SignedApproval};
use mousse_net_core::grants::Role;
use mousse_net_core::identity::SoftwareKey;
use mousse_net_core::time::UnixTime;
use mousse_net_io::rng::os_rng;
use mousse_net_io::store::{hex, unhex};
use serde_json::{json, Value};

fn env(url: &str) -> Vec<(&str, &str)> {
    vec![
        ("PLUS_URL", url),
        ("PLUS_RETRY_FIRST_MS", "100"),
        ("PLUS_ACCOUNT_POLL_SECS", "1"),
    ]
}

/// A computer with account access on, signed in to the stand-in.
fn computer(end: &Endpoint, standin: &PlusStandIn) -> App {
    computer_with(end, standin, &[])
}

/// [`computer`], with the debug-build test hooks `raw` set.
fn computer_with(end: &Endpoint, standin: &PlusStandIn, raw: &[(&str, &Path)]) -> App {
    let url = standin.url();
    let mut app = end.app_raw("account", &env(&url), 0, raw);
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

fn wait_for<T>(what: &str, mut probe: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(v) = probe() {
            return v;
        }
        assert!(Instant::now() < deadline, "{what}");
        std::thread::sleep(Duration::from_millis(100));
    }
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

/// The row `app`'s `account.devices` shows for the member `identity`, once
/// it does.
fn row_of(app: &mut App, identity: &str) -> Value {
    wait_for(&format!("{identity} listed"), || {
        app.call("account.devices", json!({}))["members"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["identity"] == identity)
            .cloned()
    })
}

/// The endpoint (hex) of computer `other`, as `app`'s list names it.
fn endpoint_of(app: &mut App, other: &App) -> String {
    let row = row_of(app, &other.identity);
    assert_eq!(row["kind"], "computer", "{row}");
    row["endpoint"].as_str().unwrap().to_owned()
}

/// The approval card for `phone`.
fn asked(app: &App, phone: &str) -> Value {
    app.event("approval", |m| {
        m["kind"] == "account" && m["identity"] == phone
    })
}

fn is_pending(app: &mut App, phone: &str) -> bool {
    app.call("account.pending", json!({}))["pending"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p["identity"] == phone)
}

fn ended(app: &App, request: &str) -> Value {
    app.event("approval.ended", |m| {
        m["request"] == request && m["kind"] == "account"
    })
}

fn allow(app: &mut App, card: &Value, role: &str, computers: &[&str]) -> Value {
    app.call(
        "approval.answer",
        json!({"request": card["request"], "yes": true, "role": role, "computers": computers}),
    )
}

/// An approval signed by `key`, naming `approver` and allowing `phone` on
/// `targets`.
fn approval(
    account: [u8; 16],
    approver: [u8; 16],
    phone: &Device,
    targets: &[[u8; 16]],
    key: &SoftwareKey,
) -> Vec<u8> {
    let mut targets: Vec<EndpointId> = targets.iter().copied().map(EndpointId).collect();
    targets.sort();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    SignedApproval::sign(
        Approval {
            account: AccountId(account),
            approver: EndpointId(approver),
            client: EndpointId(phone.endpoint),
            client_identity: phone.identity_key.public_key(),
            role: Role::new("work").unwrap(),
            targets,
            issued_at: UnixTime(now),
        },
        key,
    )
    .unwrap()
    .envelope()
    .to_vec()
}

/// A answers once with B ticked: B allows the phone with the same role,
/// its card ends naming A, and C (unticked) keeps asking. A's label shows
/// on the others.
#[test]
fn one_allow_reaches_the_ticked_computers_only() {
    let standin = PlusStandIn::start();
    let (ea, eb, ec) = (
        Endpoint::init("shared-a"),
        Endpoint::init("shared-b"),
        Endpoint::init("shared-c"),
    );
    let mut a = computer(&ea, &standin);
    let mut b = computer(&eb, &standin);
    let mut c = computer(&ec, &standin);
    let hello = a.request("hello", json!({"proto": [1, 2], "name": "account"}));
    assert!(
        hello["features"]
            .as_array()
            .unwrap()
            .contains(&json!("account-shared-allow")),
        "{hello}"
    );
    assert!(
        hello["features"]
            .as_array()
            .unwrap()
            .contains(&json!("plus-groups")),
        "{hello}"
    );
    let status = a.call("account.status", json!({}));
    assert_eq!(status["acceptShared"], true, "{status}");
    wait_for("Plus known to share", || {
        let s = a.call("account.status", json!({}));
        (s["sharedAllow"] == "supported").then_some(())
    });
    a.call("account.label", json!({"label": "Studio Mac"}));
    let bad = a.request("account.label", json!({"label": "a\nb"}));
    assert_eq!(bad["error"], "bad_request", "{bad}");

    let b_ep = endpoint_of(&mut a, &b);
    let a_ep = endpoint_of(&mut b, &a);
    endpoint_of(&mut c, &a);

    let phone = device(&standin, AccountKind::ClientApp);
    let card_a = asked(&a, &phone.identity);
    let card_b = asked(&b, &phone.identity);
    let card_c = asked(&c, &phone.identity);

    // A computer that is not another computer of the list is refused, and
    // nothing changes.
    let wrong = a.request(
        "approval.answer",
        json!({"request": card_a["request"], "yes": true, "role": "work",
               "computers": [hex(&[9; 16])]}),
    );
    assert_eq!(wrong["error"], "bad_request", "{wrong}");
    assert!(is_pending(&mut a, &phone.identity));

    let reply = allow(&mut a, &card_a, "work", &[&b_ep]);
    assert_eq!(reply["shared"], 1, "{reply}");
    let end_a = ended(&a, card_a["request"].as_str().unwrap());
    assert_eq!(
        (&end_a["reason"], &end_a["role"]),
        (&json!("allowed"), &json!("work"))
    );
    assert!(end_a.get("by").is_none(), "{end_a}");
    a.event("account.shared", |m| {
        m["request"] == card_a["request"] && m["state"] == "sent"
    });

    // B: allowed with the same role, by A.
    let end_b = ended(&b, card_b["request"].as_str().unwrap());
    assert_eq!(end_b["reason"], "allowed", "{end_b}");
    assert_eq!(end_b["role"], "work", "{end_b}");
    assert_eq!(end_b["by"], a_ep.as_str(), "{end_b}");
    let g = wait_for("B grants the phone", || grant_of(&mut b, &phone.identity));
    assert_eq!(
        (&g["source"], &g["role"]),
        (&json!("account"), &json!("work"))
    );
    assert!(!is_pending(&mut b, &phone.identity));

    // C was not ticked: it still asks, with A's label shown for A.
    let label = wait_for("A's label on C", || {
        let row = row_of(&mut c, &a.identity);
        (row["label"] == "Studio Mac").then_some(row)
    });
    assert_eq!(label["kind"], "computer");
    assert!(is_pending(&mut c, &phone.identity));
    assert!(grant_of(&mut c, &phone.identity).is_none());
    assert!(c
        .events("approval.ended")
        .iter()
        .all(|e| e["request"] != card_c["request"]));
    // Still Allow there by hand.
    allow(&mut c, &card_c, "view", &[]);
    let g = wait_for("C grants the phone", || grant_of(&mut c, &phone.identity));
    assert_eq!(g["role"], "view");
    // ... which leaves B's role alone.
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(grant_of(&mut b, &phone.identity).unwrap()["role"], "work");
}

/// An approval never passes a block or a choice already made on the target,
/// nor a target with approvals from other computers turned off.
#[test]
fn an_approval_never_passes_a_block_a_choice_or_the_setting() {
    let standin = PlusStandIn::start();
    let (ea, eb, ec) = (
        Endpoint::init("shared-guard-a"),
        Endpoint::init("shared-guard-b"),
        Endpoint::init("shared-guard-c"),
    );
    let mut a = computer(&ea, &standin);
    let mut b = computer(&eb, &standin);
    let mut c = computer(&ec, &standin);
    let b_ep = endpoint_of(&mut a, &b);
    let c_ep = endpoint_of(&mut a, &c);
    endpoint_of(&mut b, &a);
    endpoint_of(&mut c, &a);
    let off = c.call("account.accept_shared", json!({"on": false}));
    assert_eq!(off["acceptShared"], false);
    assert_eq!(c.call("account.status", json!({}))["acceptShared"], false);

    let blocked = device(&standin, AccountKind::ClientApp);
    let chosen = device(&standin, AccountKind::ClientApp);
    // B blocks one phone and allows the other as view.
    let card = asked(&b, &blocked.identity);
    b.call(
        "approval.answer",
        json!({"request": card["request"], "yes": false, "deny": true}),
    );
    let card = asked(&b, &chosen.identity);
    allow(&mut b, &card, "view", &[]);
    wait_for("B allows as view", || grant_of(&mut b, &chosen.identity));
    let card_c = asked(&c, &blocked.identity);

    // A allows both everywhere, as owner.
    for phone in [&blocked, &chosen] {
        let card = asked(&a, &phone.identity);
        let reply = allow(&mut a, &card, "owner", &[&b_ep, &c_ep]);
        assert_eq!(reply["shared"], 2, "{reply}");
        a.event("account.shared", |m| {
            m["request"] == card["request"] && m["state"] == "sent"
        });
    }
    // C ignores them: its setting is off.
    wait_for("C counts the approvals it ignored", || {
        let s = c.call("account.status", json!({}));
        (s["sharedIgnored"].as_u64() >= Some(2)).then_some(())
    });
    std::thread::sleep(Duration::from_secs(3));
    // B: the block and the view choice stand.
    assert!(grant_of(&mut b, &blocked.identity).is_none());
    assert_eq!(
        row_of(&mut b, &blocked.identity)["blocked"],
        true,
        "still blocked"
    );
    assert_eq!(grant_of(&mut b, &chosen.identity).unwrap()["role"], "view");
    assert!(b
        .events("approval.ended")
        .iter()
        .all(|e| e.get("by").is_none()));
    // C: still asks.
    assert!(is_pending(&mut c, &blocked.identity));
    assert!(grant_of(&mut c, &blocked.identity).is_none());
    assert!(c
        .events("approval.ended")
        .iter()
        .all(|e| e["request"] != card_c["request"]));

    // Turned back on, the approvals count.
    c.call("account.accept_shared", json!({"on": true}));
    let g = wait_for("C applies once on", || grant_of(&mut c, &blocked.identity));
    assert_eq!(g["role"], "owner");
}

/// What Plus hands over is checked: an approval from a device that is not
/// a computer of the list, or not signed by the computer it names, is
/// ignored; the same approval signed by that computer is applied.
#[test]
fn an_approval_from_a_non_member_or_the_wrong_key_is_ignored() {
    let standin = PlusStandIn::start();
    let eb = Endpoint::init("shared-forged-b");
    let mut b = computer(&eb, &standin);
    let other = device(&standin, AccountKind::Computer);
    let phone = device(&standin, AccountKind::ClientApp);
    let card = asked(&b, &phone.identity);
    row_of(&mut b, &other.identity);
    // B's own endpoint: its list names the others only.
    let b_ep = standin
        .linked_endpoints()
        .into_iter()
        .find(|e| *e != other.endpoint && *e != phone.endpoint)
        .unwrap();
    let account = other.statement.account.0;
    let stranger = SoftwareKey::generate(&mut os_rng());

    // A device outside the list, signing for itself.
    standin.force_approval(
        approval(account, [0x77; 16], &phone, &[b_ep], &stranger),
        vec![b_ep],
    );
    // A computer of the list, but signed with another key.
    standin.force_approval(
        approval(account, other.endpoint, &phone, &[b_ep], &stranger),
        vec![b_ep],
    );
    wait_for("B counts both as ignored", || {
        let s = b.call("account.status", json!({}));
        (s["sharedIgnored"] == 2).then_some(())
    });
    assert!(is_pending(&mut b, &phone.identity));
    assert!(grant_of(&mut b, &phone.identity).is_none());

    // The same, signed by the computer it names: applied.
    standin.force_approval(
        approval(
            account,
            other.endpoint,
            &phone,
            &[b_ep],
            &other.identity_key,
        ),
        vec![b_ep],
    );
    let end = ended(&b, card["request"].as_str().unwrap());
    assert_eq!(end["by"], hex(&other.endpoint), "{end}");
    let g = wait_for("B grants the phone", || grant_of(&mut b, &phone.identity));
    assert_eq!(g["role"], "work");
}

/// Plus is down when A answers, and A restarts before it is back: the
/// approval is kept and delivered once Plus answers.
#[test]
fn an_approval_made_while_plus_is_down_is_delivered_later() {
    let standin = PlusStandIn::start();
    let (ea, eb) = (
        Endpoint::init("shared-later-a"),
        Endpoint::init("shared-later-b"),
    );
    let mut a = computer(&ea, &standin);
    let mut b = computer(&eb, &standin);
    let b_ep = endpoint_of(&mut a, &b);
    let a_ep = endpoint_of(&mut b, &a);
    let phone = device(&standin, AccountKind::ClientApp);
    let card_a = asked(&a, &phone.identity);
    let card_b = asked(&b, &phone.identity);

    standin.refuse_all(Some("fleet_paused"));
    let reply = allow(&mut a, &card_a, "client", &[&b_ep]);
    assert_eq!(reply["shared"], 1, "{reply}");
    std::thread::sleep(Duration::from_secs(2));
    assert!(standin.stored_approvals().is_empty());
    assert!(a.events("account.shared").is_empty());
    // A restarts while Plus is still down.
    drop(a);
    let url = standin.url();
    let mut a = ea.app("account", &env(&url));
    a.hello();
    std::thread::sleep(Duration::from_secs(1));
    assert!(standin.stored_approvals().is_empty());

    standin.refuse_all(None);
    a.event("account.shared", |m| {
        m["request"] == card_a["request"] && m["state"] == "sent"
    });
    assert_eq!(standin.stored_approvals().len(), 1);
    let end_b = ended(&b, card_b["request"].as_str().unwrap());
    assert_eq!(end_b["by"], a_ep.as_str(), "{end_b}");
    let g = wait_for("B grants the phone", || grant_of(&mut b, &phone.identity));
    assert_eq!(g["role"], "client");
}

/// An older Plus without the routes: the feature goes once that is known,
/// and an Allow with computers is `unsupported`, changing nothing.
#[test]
fn an_older_plus_turns_sharing_off() {
    let standin = PlusStandIn::start();
    for path in [
        "/v1/account/approval",
        "/v1/account/approvals",
        "/v1/account/label",
    ] {
        standin.refuse_path(path, Some("not_found"));
    }
    let (ea, eb) = (
        Endpoint::init("shared-old-a"),
        Endpoint::init("shared-old-b"),
    );
    let mut a = computer(&ea, &standin);
    let b = computer(&eb, &standin);
    let b_ep = endpoint_of(&mut a, &b);
    let phone = device(&standin, AccountKind::ClientApp);
    let card = asked(&a, &phone.identity);
    wait_for("sharing known unsupported", || {
        let hello = a.request("hello", json!({"proto": [1, 2], "name": "account"}));
        let listed = hello["features"]
            .as_array()
            .unwrap()
            .contains(&json!("account-shared-allow"));
        (!listed).then_some(())
    });
    // Told live, for an app that read the features before.
    a.event("account", |_| true);
    let status = a.call("account.status", json!({}));
    assert_eq!(status["sharedAllow"], "unsupported", "{status}");
    let refused = a.request(
        "approval.answer",
        json!({"request": card["request"], "yes": true, "role": "owner", "computers": [b_ep]}),
    );
    assert_eq!(refused["error"], "unsupported", "{refused}");
    assert!(is_pending(&mut a, &phone.identity));
    // Without computers, Allow works as before.
    let reply = allow(&mut a, &card, "owner", &[]);
    assert_eq!(reply["shared"], 0, "{reply}");
}

/// A marker file for a debug-build hook, absent until created.
fn marker(end: &Endpoint, name: &str) -> PathBuf {
    end.dir.join(name)
}

/// `end`'s `account-shared.json`, once written.
fn shared_file(end: &Endpoint) -> Option<PathBuf> {
    fn find(dir: &Path) -> Option<PathBuf> {
        for entry in std::fs::read_dir(dir).ok()?.flatten() {
            let path = entry.path();
            if path.file_name().is_some_and(|n| n == "account-shared.json") {
                return Some(path);
            }
            if path.is_dir() {
                if let Some(found) = find(&path) {
                    return Some(found);
                }
            }
        }
        None
    }
    find(&end.dir)
}

/// The approvals in `end`'s outbox.
fn outbox(end: &Endpoint) -> usize {
    let Some(file) = shared_file(end) else {
        return 0;
    };
    let v: Value = serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
    v["outbox"].as_array().map_or(0, Vec::len)
}

/// An approval B fetched is checked against B's list then; if a newer list
/// without its approver is installed before B applies it, it is not
/// applied (checked again under the host's lock).
#[test]
fn an_approval_checked_against_a_list_since_replaced_is_not_applied() {
    let standin = PlusStandIn::start();
    let eb = Endpoint::init("shared-replaced-b");
    let pause = marker(&eb, "shared-pause");
    let mut b = computer_with(
        &eb,
        &standin,
        &[("MOUSSE_HELPER_TEST_ACCOUNT_SHARED_PAUSE", pause.as_path())],
    );
    let other = device(&standin, AccountKind::Computer);
    let phone = device(&standin, AccountKind::ClientApp);
    asked(&b, &phone.identity);
    row_of(&mut b, &other.identity);
    let b_ep = standin
        .linked_endpoints()
        .into_iter()
        .find(|e| *e != other.endpoint && *e != phone.endpoint)
        .unwrap();
    let account = other.statement.account.0;

    // B fetches a good approval from the other computer, and holds it.
    std::fs::write(&pause, b"").unwrap();
    standin.force_approval(
        approval(
            account,
            other.endpoint,
            &phone,
            &[b_ep],
            &other.identity_key,
        ),
        vec![b_ep],
    );
    let reached = PathBuf::from(format!("{}.reached", pause.display()));
    wait_for("B holds the approval", || reached.exists().then_some(()));
    // Meanwhile the approver leaves and B installs the list without it.
    standin.unlink_endpoint(other.endpoint);
    wait_for("B installs the list without the approver", || {
        let members = b.call("account.devices", json!({}))["members"].clone();
        (!members
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["identity"] == other.identity))
        .then_some(())
    });
    std::fs::remove_file(&pause).unwrap();
    wait_for("B ignores it", || {
        let s = b.call("account.status", json!({}));
        (s["sharedIgnored"].as_u64() >= Some(1)).then_some(())
    });
    std::thread::sleep(Duration::from_secs(2));
    assert!(is_pending(&mut b, &phone.identity));
    assert!(grant_of(&mut b, &phone.identity).is_none());
    assert!(b
        .events("approval.ended")
        .iter()
        .all(|e| e.get("by").is_none()));
}

/// Plus is down longer than it allows around an approval's `issued at`
/// (here a 2 s window): Plus refuses the kept approval as stale, and A
/// signs it anew once, which B then applies.
#[test]
fn an_approval_plus_finds_stale_is_signed_anew() {
    let standin = PlusStandIn::start();
    let (ea, eb) = (
        Endpoint::init("shared-stale-a"),
        Endpoint::init("shared-stale-b"),
    );
    let mut a = computer(&ea, &standin);
    let mut b = computer(&eb, &standin);
    let b_ep = endpoint_of(&mut a, &b);
    let a_ep = endpoint_of(&mut b, &a);
    let phone = device(&standin, AccountKind::ClientApp);
    let card_a = asked(&a, &phone.identity);
    let card_b = asked(&b, &phone.identity);

    standin.set_approval_skew_secs(2);
    standin.refuse_all(Some("fleet_paused"));
    let first = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let reply = allow(&mut a, &card_a, "work", &[&b_ep]);
    assert_eq!(reply["shared"], 1, "{reply}");
    std::thread::sleep(Duration::from_secs(5));
    standin.refuse_all(None);
    a.event("account.shared", |m| {
        m["request"] == card_a["request"] && m["state"] == "sent"
    });
    let stored = standin.stored_approvals();
    assert_eq!(stored.len(), 1);
    let kept = SignedApproval::own_approval(&stored[0]).unwrap();
    assert!(kept.issued_at.0 >= first + 4, "signed anew: {kept:?}");
    let end_b = ended(&b, card_b["request"].as_str().unwrap());
    assert_eq!(end_b["by"], a_ep.as_str(), "{end_b}");
    let g = wait_for("B grants the phone", || grant_of(&mut b, &phone.identity));
    assert_eq!(g["role"], "work");
}

/// A crash in the middle of an Allow with computers: before the Allow
/// landed here, nothing is shared (the kept approval is dropped, the phone
/// still asks); after it landed, the approval is still delivered.
#[test]
fn an_allow_cut_short_by_a_crash_shares_only_what_landed() {
    let standin = PlusStandIn::start();
    let (ea, eb) = (
        Endpoint::init("shared-crash-a"),
        Endpoint::init("shared-crash-b"),
    );
    let before = marker(&ea, "crash-before");
    let after = marker(&ea, "crash-after");
    let hooks = [
        ("MOUSSE_HELPER_TEST_ACCOUNT_SHARED_CRASH", before.as_path()),
        (
            "MOUSSE_HELPER_TEST_ACCOUNT_SHARED_CRASH_AFTER_ALLOW",
            after.as_path(),
        ),
    ];
    let mut a = computer_with(&ea, &standin, &hooks);
    let mut b = computer(&eb, &standin);
    let b_ep = endpoint_of(&mut a, &b);
    let a_ep = endpoint_of(&mut b, &a);
    let first = device(&standin, AccountKind::ClientApp);
    let second = device(&standin, AccountKind::ClientApp);
    let card_a1 = asked(&a, &first.identity);
    let card_a2 = asked(&a, &second.identity);
    let card_b2 = asked(&b, &second.identity);
    let url = standin.url();

    // Crash after the approval was kept, before the Allow here.
    std::fs::write(&before, b"").unwrap();
    a.start(
        "approval.answer",
        json!({"request": card_a1["request"], "yes": true, "role": "work", "computers": [b_ep]}),
    );
    assert!(a.exit_within(Duration::from_secs(20)).is_some());
    assert_eq!(outbox(&ea), 1);
    std::fs::remove_file(&before).unwrap();
    let mut a = ea.app_raw("account", &env(&url), 0, &hooks);
    a.hello();
    wait_for("the unbacked approval dropped", || {
        (outbox(&ea) == 0).then_some(())
    });
    std::thread::sleep(Duration::from_secs(2));
    assert!(standin.stored_approvals().is_empty());
    assert!(is_pending(&mut a, &first.identity));
    assert!(is_pending(&mut b, &first.identity));

    // Crash right after the Allow here: still delivered after a restart.
    std::fs::write(&after, b"").unwrap();
    standin.refuse_all(Some("fleet_paused"));
    a.start(
        "approval.answer",
        json!({"request": card_a2["request"], "yes": true, "role": "view", "computers": [b_ep]}),
    );
    assert!(a.exit_within(Duration::from_secs(20)).is_some());
    std::fs::remove_file(&after).unwrap();
    standin.refuse_all(None);
    let mut a = ea.app_raw("account", &env(&url), 0, &hooks);
    a.hello();
    assert!(!is_pending(&mut a, &second.identity));
    let end_b = ended(&b, card_b2["request"].as_str().unwrap());
    assert_eq!(end_b["by"], a_ep.as_str(), "{end_b}");
    let g = wait_for("B grants the phone", || grant_of(&mut b, &second.identity));
    assert_eq!(g["role"], "view");
}

/// The approval cannot be kept (a full disk): the Allow still happens
/// here, shares nothing, and says so.
#[test]
fn an_approval_that_cannot_be_kept_is_reported_not_shared() {
    let standin = PlusStandIn::start();
    let (ea, eb) = (
        Endpoint::init("shared-full-a"),
        Endpoint::init("shared-full-b"),
    );
    let full = marker(&ea, "shared-full");
    let mut a = computer_with(
        &ea,
        &standin,
        &[(
            "MOUSSE_HELPER_TEST_ACCOUNT_SHARED_SAVE_FAILS",
            full.as_path(),
        )],
    );
    let mut b = computer(&eb, &standin);
    let b_ep = endpoint_of(&mut a, &b);
    let phone = device(&standin, AccountKind::ClientApp);
    let card = asked(&a, &phone.identity);
    asked(&b, &phone.identity);
    std::fs::write(&full, b"").unwrap();
    let reply = allow(&mut a, &card, "work", &[&b_ep]);
    assert_eq!(reply["shared"], 0, "{reply}");
    let ev = a.event("account.shared", |m| m["request"] == card["request"]);
    assert_eq!(
        (&ev["state"], &ev["error"]),
        (&json!("failed"), &json!("local"))
    );
    wait_for("A grants the phone", || grant_of(&mut a, &phone.identity));
    std::thread::sleep(Duration::from_secs(3));
    assert!(standin.stored_approvals().is_empty());
    assert!(is_pending(&mut b, &phone.identity));
}

/// The label changes while its post is on the way: the new one is posted
/// too, not taken as done.
#[test]
fn a_label_changed_while_posting_is_posted_again() {
    let standin = PlusStandIn::start();
    let ea = Endpoint::init("shared-label-a");
    let mut a = computer(&ea, &standin);
    let link = standin.linked_endpoints()[0];
    standin.set_answer_delay_ms("/v1/account/label", 1_500);
    a.call("account.label", json!({"label": "One"}));
    std::thread::sleep(Duration::from_millis(500));
    a.call("account.label", json!({"label": "Two"}));
    wait_for("the new label posted", || {
        (standin.label_of(link).as_deref() == Some("Two")).then_some(())
    });
    std::thread::sleep(Duration::from_secs(4));
    assert_eq!(standin.label_of(link).as_deref(), Some("Two"));
}

#[test]
fn the_sharing_worker_parks_when_its_label_post_discovers_revocation() {
    let standin = PlusStandIn::start();
    let end = Endpoint::init("shared-label-revoked");
    let mut app = computer(&end, &standin);
    let link = standin.linked_endpoints()[0];
    let route = "/v1/account/label";
    app.call("account.label", json!({"label": "Before"}));
    wait_for("the initial label posted", || {
        (standin.label_of(link).as_deref() == Some("Before")).then_some(())
    });
    let labels = standin.request_count(route);
    let tokens = standin.request_count("/v1/token");
    standin.fail_next(route, "unauthorized", 401, None);
    standin.fail_next("/v1/token", "unlinked", 401, None);
    app.call("account.label", json!({"label": "Revoked"}));
    app.event("plus.link", |m| {
        m["state"] == "unlinked" && m["already_unlinked"] == true
    });

    // Even an explicit worker wake after revocation leaves it parked.
    app.call("account.label", json!({"label": "While revoked"}));
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(standin.request_count(route), labels + 1);
    assert_eq!(standin.request_count("/v1/token"), tokens + 1);
    let log = end.log();
    assert!(!log.contains("account sharing:"), "{log}");
}

/// An approval a crash left behind before its Allow landed waits behind
/// another one Plus keeps refusing for now; meanwhile the owner allows the
/// same phone here differently (view, nothing ticked). That later Allow is
/// not the one the old approval shares: once Plus answers, the old
/// approval is dropped, never posted, and B still asks.
#[test]
fn an_orphaned_approval_never_rides_a_later_different_allow() {
    let standin = PlusStandIn::start();
    let (ea, eb) = (
        Endpoint::init("shared-orphan-a"),
        Endpoint::init("shared-orphan-b"),
    );
    let crash = marker(&ea, "crash-before");
    let hooks = [("MOUSSE_HELPER_TEST_ACCOUNT_SHARED_CRASH", crash.as_path())];
    let mut a = computer_with(&ea, &standin, &hooks);
    let mut b = computer(&eb, &standin);
    let b_ep = endpoint_of(&mut a, &b);
    let a_ep = endpoint_of(&mut b, &a);
    let first = device(&standin, AccountKind::ClientApp);
    let orphan = device(&standin, AccountKind::ClientApp);
    let card_a1 = asked(&a, &first.identity);
    let card_aq = asked(&a, &orphan.identity);
    let card_b1 = asked(&b, &first.identity);
    let card_bq = asked(&b, &orphan.identity);

    // The first approval is kept, and Plus refuses it for now.
    standin.refuse_path("/v1/account/approval", Some("fleet_paused"));
    let reply = allow(&mut a, &card_a1, "work", &[&b_ep]);
    assert_eq!(reply["shared"], 1, "{reply}");
    // The second is kept, then the helper crashes before allowing.
    std::fs::write(&crash, b"").unwrap();
    a.start(
        "approval.answer",
        json!({"request": card_aq["request"], "yes": true, "role": "owner", "computers": [b_ep]}),
    );
    assert!(a.exit_within(Duration::from_secs(20)).is_some());
    std::fs::remove_file(&crash).unwrap();
    assert_eq!(outbox(&ea), 2);

    // After a restart the owner allows that phone here as view, sharing
    // nothing, while the old approval still waits behind the first.
    let url = standin.url();
    let mut a = ea.app_raw("account", &env(&url), 0, &hooks);
    a.hello();
    wait_for("the phone asks again on A", || {
        is_pending(&mut a, &orphan.identity).then_some(())
    });
    let reply = allow(&mut a, &card_aq, "view", &[]);
    assert_eq!(reply["shared"], 0, "{reply}");
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!(outbox(&ea), 2, "the old approval still waits");

    // Plus answers: the first is delivered, the orphan dropped.
    standin.refuse_path("/v1/account/approval", None);
    let end_b = ended(&b, card_b1["request"].as_str().unwrap());
    assert_eq!(end_b["by"], a_ep.as_str(), "{end_b}");
    wait_for("A's outbox empties", || (outbox(&ea) == 0).then_some(()));
    std::thread::sleep(Duration::from_secs(3));
    let stored = standin.stored_approvals();
    assert_eq!(stored.len(), 1);
    let posted = SignedApproval::own_approval(&stored[0]).unwrap();
    assert_eq!(posted.client.0, first.endpoint);
    assert!(is_pending(&mut b, &orphan.identity));
    assert!(grant_of(&mut b, &orphan.identity).is_none());
    assert!(b
        .events("approval.ended")
        .iter()
        .all(|e| e["request"] != card_bq["request"]));
    assert_eq!(grant_of(&mut a, &orphan.identity).unwrap()["role"], "view");
}

/// A kept approval altered on disk while the helper was down (here: a
/// wider role, an old `issued at` so it would be signed anew, signed by a
/// stranger key) is not this computer's word: it is dropped as `local`,
/// never posted and never signed anew, and B keeps asking.
#[test]
fn a_kept_approval_altered_on_disk_is_never_posted_nor_signed_anew() {
    let standin = PlusStandIn::start();
    let (ea, eb) = (
        Endpoint::init("shared-tamper-a"),
        Endpoint::init("shared-tamper-b"),
    );
    let after = marker(&ea, "crash-after");
    let hooks = [(
        "MOUSSE_HELPER_TEST_ACCOUNT_SHARED_CRASH_AFTER_ALLOW",
        after.as_path(),
    )];
    let mut a = computer_with(&ea, &standin, &hooks);
    let mut b = computer(&eb, &standin);
    let b_ep = endpoint_of(&mut a, &b);
    let phone = device(&standin, AccountKind::ClientApp);
    let card_a = asked(&a, &phone.identity);
    asked(&b, &phone.identity);
    let url = standin.url();

    // The Allow lands here and its approval is kept; the helper stops
    // before posting it.
    std::fs::write(&after, b"").unwrap();
    a.start(
        "approval.answer",
        json!({"request": card_a["request"], "yes": true, "role": "view", "computers": [b_ep]}),
    );
    assert!(a.exit_within(Duration::from_secs(20)).is_some());
    std::fs::remove_file(&after).unwrap();
    assert_eq!(outbox(&ea), 1);

    // Altered on disk: same entry, another body and signature.
    let file = shared_file(&ea).unwrap();
    let mut v: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    let entry = &mut v["outbox"][0];
    let kept = unhex(entry["envelope"].as_str().unwrap()).unwrap();
    let kept = SignedApproval::own_approval(&kept).unwrap();
    let stranger = SoftwareKey::generate(&mut os_rng());
    let forged = SignedApproval::sign(
        Approval {
            role: Role::new("work").unwrap(),
            issued_at: UnixTime(kept.issued_at.0 - 1000),
            ..kept
        },
        &stranger,
    )
    .unwrap();
    entry["envelope"] = json!(hex(forged.envelope()));
    std::fs::write(&file, serde_json::to_vec(&v).unwrap()).unwrap();

    let mut a = ea.app_raw("account", &env(&url), 0, &hooks);
    a.hello();
    wait_for("the altered approval dropped", || {
        (outbox(&ea) == 0).then_some(())
    });
    std::thread::sleep(Duration::from_secs(2));
    assert!(standin.stored_approvals().is_empty());
    assert!(is_pending(&mut b, &phone.identity));
    assert!(grant_of(&mut b, &phone.identity).is_none());
    // The Allow on A itself stands.
    assert_eq!(grant_of(&mut a, &phone.identity).unwrap()["role"], "view");
}
