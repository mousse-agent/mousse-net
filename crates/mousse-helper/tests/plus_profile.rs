//! The Mousse ID profile (username and picture) through the app channel,
//! against the Plus test stand-in: read after a link, at start, on
//! `plus.refresh` and every `PLUS_PROFILE_SECS`, shown in `plus.status` and
//! raised as `plus.profile` when it changed (a new picture URL at the same
//! revision included); set with `plus.profile.set`, a picture uploaded with
//! `plus.profile.avatar` (in parts, an app channel line being at most
//! 64 KiB), the defaults listed, and Plus's refusals passed on.

mod common;

use std::time::Duration;

use common::plus_standin::{PlusStandIn, STANDIN_AVATARS};
use common::*;
use serde_json::{json, Value};

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64(bytes: &[u8]) -> String {
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, b)| n | (u32::from(*b) << (16 - 8 * i)));
        for i in 0..=chunk.len() {
            out.push(char::from(B64[((n >> (18 - 6 * i)) & 63) as usize]));
        }
        for _ in chunk.len()..3 {
            out.push('=');
        }
    }
    out
}

/// The helper's settings: Plus at `url`, the profile read every
/// `profile_secs`.
fn env<'a>(url: &'a str, profile_secs: &'a str) -> Vec<(&'a str, &'a str)> {
    vec![
        ("PLUS_URL", url),
        ("PLUS_RETRY_FIRST_MS", "100"),
        ("PLUS_PROFILE_SECS", profile_secs),
        ("ACCOUNT_ACCESS", "0"),
    ]
}

fn linked(end: &Endpoint, standin: &PlusStandIn, profile_secs: &str) -> App {
    let mut app = end.app("profile", &env(&standin.url(), profile_secs));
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

/// The `plus.profile` events so far.
fn profile_events(app: &App) -> Vec<Value> {
    app.events("plus.profile")
}

#[test]
fn plus_profile_is_read_shown_and_set() {
    let standin = PlusStandIn::start();
    let end = Endpoint::init("plus-profile");
    let mut app = linked(&end, &standin, "5");

    // Read after the link: nothing set yet (Plus writes nulls).
    let first = app.event("plus.profile", |m| m["revision"] == 1);
    assert_eq!(first["username"], Value::Null);
    assert_eq!(first["avatarUrl"], Value::Null);
    let status = app.call("plus.status", json!({}));
    assert_eq!(status["profile"]["revision"], 1, "{status}");

    // Arguments checked here.
    for bad in [
        json!({}),
        json!({"username": 5}),
        json!({"avatar": ["fox"]}),
    ] {
        let r = app.request("plus.profile.set", bad.clone());
        assert_eq!(r["error"], "bad_request", "{bad}: {r}");
    }
    // The username rule, checked by the client: nothing sent.
    let r = app.request("plus.profile.set", json!({"username": "Ada"}));
    assert_eq!(r["error"], "local", "{r}");
    assert_eq!(r["local"], "username_invalid", "{r}");
    // Plus's refusals, as they are.
    standin.take_username("grace");
    let r = app.request("plus.profile.set", json!({"username": "grace"}));
    assert_eq!(r["error"], "taken", "{r}");
    let r = app.request("plus.profile.set", json!({"username": "support"}));
    assert_eq!(r["error"], "reserved", "{r}");
    standin.fail_next("/v1/account/profile", "rate_limited", 429, Some(30));
    let r = app.request("plus.profile.set", json!({"username": "ada"}));
    assert_eq!(r["error"], "rate_limited", "{r}");

    // Set: the answer, the event and the status agree.
    let set = app.call(
        "plus.profile.set",
        json!({"username": "ada", "avatar": "fox"}),
    );
    let profile = &set["profile"];
    assert_eq!(profile["username"], "ada", "{set}");
    assert!(profile["avatarUrl"].as_str().unwrap().ends_with("/fox.png"));
    let rev = profile["revision"].as_u64().unwrap();
    app.event("plus.profile", |m| {
        m["revision"] == rev && m["username"] == "ada"
    });
    let status = app.call("plus.status", json!({}));
    assert_eq!(status["profile"]["username"], "ada");

    // Checking a name before setting it.
    let r = app.request("plus.profile.check", json!({}));
    assert_eq!(r["error"], "bad_request", "{r}");
    let free = app.call("plus.profile.check", json!({"username": "bob"}));
    assert_eq!(free["available"], true, "{free}");
    assert!(free.get("reason").is_none(), "{free}");
    let taken = app.call("plus.profile.check", json!({"username": "grace"}));
    assert_eq!(taken["available"], false, "{taken}");
    assert_eq!(taken["reason"], "taken");
    assert_eq!(taken["suggestion"], "grace1");
    let reserved = app.call("plus.profile.check", json!({"username": "support"}));
    assert_eq!(reserved["reason"], "reserved", "{reserved}");
    assert!(reserved.get("suggestion").is_none(), "{reserved}");
    let invalid = app.call("plus.profile.check", json!({"username": "Bob"}));
    assert_eq!(invalid["available"], false);
    assert_eq!(invalid["reason"], "invalid", "{invalid}");

    let defaults = app.call("plus.profile.defaults", json!({}));
    let ids: Vec<&str> = defaults["defaults"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, STANDIN_AVATARS);

    // Changed on the website: the next periodic read raises it.
    standin.rename_on_site("ada.l");
    app.wait("the renamed profile", Duration::from_secs(20), |st| {
        st.messages
            .iter()
            .find(|m| m["ev"] == "plus.profile" && m["username"] == "ada.l")
            .cloned()
    });
    // No event without a new revision.
    let seen = profile_events(&app).len();
    std::thread::sleep(Duration::from_secs(6));
    assert_eq!(profile_events(&app).len(), seen);

    // Changed while the helper is down: read at start.
    app.kill();
    standin.rename_on_site("ada.lovelace");
    let mut app = end.app("profile", &env(&standin.url(), "5"));
    app.hello();
    app.event("plus.profile", |m| m["username"] == "ada.lovelace");
}

/// `plus.refresh` reads the profile again: a picture whose image Plus
/// replaced (a new URL at the same revision) shows at once, not at the next
/// periodic read. A failed profile read never fails the refresh answer, and
/// a slow one never holds it.
#[test]
fn plus_refresh_reads_the_profile_again() {
    let standin = PlusStandIn::start();
    let end = Endpoint::init("plus-refresh-profile");
    // No periodic read while the test runs: only the one after the link.
    let mut app = linked(&end, &standin, "3600");
    app.event("plus.profile", |m| m["revision"] == 1);

    let redrawn = format!("{}/avatars/default/lilac-2.png", standin.url());
    standin.replace_picture_on_site(&redrawn);
    let reply = app.call("plus.refresh", json!({}));
    assert!(reply["account"].is_object(), "{reply}");
    app.event("plus.profile", |m| {
        m["avatarUrl"] == redrawn.as_str() && m["revision"] == 1
    });
    let status = app.call("plus.status", json!({}));
    assert_eq!(status["profile"]["avatarUrl"], redrawn.as_str(), "{status}");

    // A failed profile read: the account answer all the same.
    standin.fail_next("/v1/account/profile", "internal", 500, None);
    let reply = app.call("plus.refresh", json!({}));
    assert!(reply["account"].is_object(), "{reply}");

    // A slow one: answered without it, and the new picture comes after.
    let later = format!("{}/avatars/default/lilac-3.png", standin.url());
    standin.replace_picture_on_site(&later);
    standin.set_answer_delay_ms("/v1/account/profile", 3_000);
    let reply = app.call("plus.refresh", json!({}));
    assert_eq!(reply["profile"]["avatarUrl"], redrawn.as_str(), "{reply}");
    app.event("plus.profile", |m| m["avatarUrl"] == later.as_str());
}

#[test]
fn plus_profile_avatar_is_uploaded_in_parts_and_size_checked() {
    let standin = PlusStandIn::start();
    let end = Endpoint::init("plus-avatar");
    let mut app = linked(&end, &standin, "5");
    app.event("plus.profile", |m| m["revision"] == 1);

    // Whole, in one line.
    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    png.extend((0..1000u32).map(|i| (i % 251) as u8));
    let r = app.call("plus.profile.avatar", json!({"data": b64(&png)}));
    let url = r["url"].as_str().unwrap().to_owned();
    assert_eq!(standin.last_avatar().unwrap(), ("image/png".into(), png));
    app.event("plus.profile", |m| m["avatarUrl"] == url.as_str());

    // In parts.
    let mut jpeg = vec![0xff, 0xd8, 0xff, 0xe0];
    jpeg.extend((0..120_000u32).map(|i| (i % 253) as u8));
    let parts: Vec<&[u8]> = jpeg.chunks(45_000).collect();
    let mut upload: Option<String> = None;
    let mut last = Value::Null;
    for (i, part) in parts.iter().enumerate() {
        let more = i + 1 < parts.len();
        let mut args = json!({"data": b64(part), "more": more});
        if let Some(u) = &upload {
            args["upload"] = json!(u);
        }
        last = app.call("plus.profile.avatar", args);
        if more {
            let id = last["upload"].as_str().unwrap().to_owned();
            // One id for the whole upload.
            assert!(upload.as_ref().is_none_or(|u| *u == id), "{last}");
            upload = Some(id);
        }
    }
    assert!(last["url"].as_str().is_some(), "{last}");
    assert_eq!(standin.last_avatar().unwrap(), ("image/jpeg".into(), jpeg));
    // Finished: its id is gone.
    let r = app.request(
        "plus.profile.avatar",
        json!({"data": "AAAA", "upload": upload.unwrap()}),
    );
    assert_eq!(r["error"], "no_upload", "{r}");

    // A part before the last must be whole base64 quads.
    let r = app.request(
        "plus.profile.avatar",
        json!({"data": "iVBORw0KGgo", "more": true}),
    );
    assert_eq!(r["error"], "bad_request", "{r}");
    // A wrong or old id leaves the open upload as it is.
    let mut webp = b"RIFF\0\0\0\0WEBPVP8 ".to_vec();
    webp.extend([9u8; 30]);
    let (head, tail) = webp.split_at(12);
    let open = app.call(
        "plus.profile.avatar",
        json!({"data": b64(head), "more": true}),
    );
    let id = open["upload"].as_str().unwrap().to_owned();
    for wrong in ["0000000000000000", "not-an-id"] {
        let r = app.request(
            "plus.profile.avatar",
            json!({"data": b64(tail), "upload": wrong}),
        );
        assert_eq!(r["error"], "no_upload", "{r}");
    }
    let done = app.call(
        "plus.profile.avatar",
        json!({"data": b64(tail), "upload": id}),
    );
    assert!(done["url"].as_str().is_some(), "{done}");
    assert_eq!(standin.last_avatar().unwrap(), ("image/webp".into(), webp));

    // Checked here, nothing sent: not base64, not an image.
    let sent = standin.request_count("/v1/account/avatar");
    let r = app.request("plus.profile.avatar", json!({"data": "@@@"}));
    assert_eq!(r["error"], "bad_request", "{r}");
    let r = app.request("plus.profile.avatar", json!({"data": b64(b"GIF89a......")}));
    assert_eq!(r["local"], "avatar_type", "{r}");

    // Over 5 MB, in parts: refused as the parts pass the limit, and the
    // upload is dropped.
    let part = vec![0x42u8; 48_000];
    let first = app.call(
        "plus.profile.avatar",
        json!({"data": b64(&[b"\x89PNG\r\n\x1a\n".as_slice(), &part].concat()), "more": true}),
    );
    let id = first["upload"].as_str().unwrap().to_owned();
    let mut refused = Value::Null;
    for _ in 0..120 {
        let r = app.request(
            "plus.profile.avatar",
            json!({"data": b64(&part), "upload": id, "more": true}),
        );
        if r.get("error").is_some() {
            refused = r;
            break;
        }
    }
    assert_eq!(refused["local"], "avatar_too_large", "{refused}");
    let r = app.request(
        "plus.profile.avatar",
        json!({"data": b64(&part), "upload": id}),
    );
    assert_eq!(r["error"], "no_upload", "{r}");
    assert_eq!(standin.request_count("/v1/account/avatar"), sent);
}
