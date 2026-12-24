//! App-channel requests for engine-owned features: `removal.*` ("Remove on
//! all my hosts", Phase 4 Part D) and `plus.*` (the Plus client).
//!
//! - `removal.plan {identity}` → `{hosts: [{host, name, grant, list_at}]}`:
//!   for each host where this device is an owner, the grant id its last
//!   grant list named for the device (`null`: "Not known on <host>").
//! - `removal.confirm {identity, name, hosts: [{host, grant}]}` →
//!   `{removals: [...], unknown: [host]}`: one signed removal per host and
//!   grant id the user saw and confirmed.
//! - `removal.ask.answer {identity, host, grant, yes}`: the answer to
//!   `removal.ask` ("<X> is also on <host>. Remove it there?").
//! - `removal.list` → `{removals: [...], asks: [...]}`.
//! - Events: `removal.state {id, host, removed, name, grant, state,
//!   result?}` and `removal.ask {identity, name, host, grant}`.
//! - `plus.status`, `plus.link.start`, `plus.link.cancel`, `plus.refresh`,
//!   `plus.unlink`: the Plus client (`crate::plus`). `plus.link.start`
//!   answers `{user_code, verify_url, expires_at, browser_url}`; with a
//!   `browser_url` the app opens it and the browser finishes the link,
//!   otherwise the app shows the user code and opens the verify URL.
//!   `plus.link` `approved` (and `plus.status`) carry `linked_account`,
//!   the email of the account a link through the browser joined; a code
//!   Plus refused says `plus.link` `code_rejected`.
//! - `plus.link.code {code}`: a handoff code the person pasted for that
//!   link through the browser (`bad_code`: not a code; `no_link`: no such
//!   link waits; `code_rejected`: Plus already refused it).
//! - `plus.groups.nudge`: ask the account Groups event stream to connect now
//!   if not connected (app came to the front, or network returned; also clears
//!   `unsupported`). Notifications arrive as `{"ev": "plus.groups", "state":
//!   "connecting"|"connected"|"disconnected"|"unsupported"|"stopped", "seq"?: n}`.
//!   Advertised in the hello reply's `features` as `plus-groups`.
//! - `plus.spaces {route, body}` → `{status, body}`: `body` (standard
//!   base64 of a CBOR request, at most 16384 bytes decoded) posted to
//!   Plus's `/v1/spaces/<route>` (`route`: `group`, `status`, `list`,
//!   `reserve`, `resolve` or `issuers`) at API 1.2 with this endpoint's bearer; the reply carries
//!   any HTTP answer's status and its body (base64), errors included.
//!   Errors: `invalid` (bad route or body), `too_large`, `not_linked`,
//!   `unavailable` (no HTTP answer), `plus_off` (no Plus configured).
//!   Listed as the `plus-spaces` hello feature (`crate::plus::spaces`).

use std::sync::Arc;

use mousse_net_core::grants::GrantId;
use mousse_net_io::store::identity_from_hex;
use serde_json::{Map, Value};

use super::{error, Shared};

/// The ops handled here.
pub const OPS: [&str; 23] = [
    "removal.plan",
    "removal.confirm",
    "removal.ask.answer",
    "removal.list",
    "plus.status",
    "plus.link.start",
    "plus.link.cancel",
    "plus.link.code",
    "plus.refresh",
    "plus.unlink",
    "plus.profile.set",
    "plus.profile.avatar",
    "plus.profile.defaults",
    "plus.profile.check",
    "plus.groups.nudge",
    "plus.spaces",
    "account.status",
    "account.devices",
    "account.device.remove",
    "account.pending",
    "account.unblock",
    "account.label",
    "account.accept_shared",
];

fn reply(id: &Value, result: Result<Value, String>) -> Value {
    match result {
        Ok(mut v) => {
            v["re"] = id.clone();
            v
        }
        Err(why) => error(id, "failed", why),
    }
}

/// Handle one request.
pub fn on_request(shared: &Arc<Shared>, id: Value, op: &str, map: &Map<String, Value>) {
    if op.starts_with("plus.") {
        return plus_request(shared, id, op, map);
    }
    if op.starts_with("account.") {
        // Account trust (docs/account-trust-design.md §8.2, §15). Every
        // account device needs one explicit Allow.
        let mut v = match (shared.engine.account(), op) {
            (Some(_), "account.unblock") => return account_unblock(shared, id, map),
            (Some(a), "account.label") => return account_label(shared, a, id, map),
            (Some(_), "account.accept_shared") => return account_accept_shared(shared, id, map),
            (Some(a), "account.device.remove") => {
                return account_device_remove(shared, a.clone(), id, map)
            }
            (None, "account.device.remove") => serde_json::json!({"removed": false}),
            (None, "account.unblock" | "account.label" | "account.accept_shared") => {
                return shared.event(error(&id, "account_off", "account access is off here"));
            }
            (Some(a), "account.status") => {
                let mut v = a.status();
                v["acceptShared"] = serde_json::json!(shared.engine.host.account_accept_shared());
                v
            }
            (Some(a), "account.pending") => a.pending(&shared.engine),
            (Some(a), _) => a.devices(&shared.engine),
            // Off: no setting to show.
            (None, "account.status") => serde_json::json!({"state": "off"}),
            (None, "account.pending") => serde_json::json!({"pending": []}),
            (None, _) => serde_json::json!({"members": []}),
        };
        v["re"] = id;
        return shared.event(v);
    }
    let engine = shared.engine.clone();
    let identity = map
        .get("identity")
        .and_then(Value::as_str)
        .map(identity_from_hex);
    let out = match op {
        "removal.plan" => match identity {
            Some(Ok(removed)) => reply(&id, engine.removal_plan(&removed)),
            _ => error(&id, "bad_request", "removal.plan needs identity (hex)"),
        },
        "removal.list" => reply(&id, engine.removal_list()),
        "removal.confirm" => {
            let name = map.get("name").and_then(Value::as_str).unwrap_or("");
            let hosts: Option<Vec<_>> = map
                .get("hosts")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .map(|h| {
                            let host = identity_from_hex(h.get("host")?.as_str()?).ok()?;
                            let grant = GrantId(h.get("grant")?.as_u64()?);
                            Some((host, grant))
                        })
                        .collect()
                })
                .and_then(|v: Vec<Option<_>>| v.into_iter().collect());
            match (identity, hosts) {
                (Some(Ok(removed)), Some(hosts)) if !name.is_empty() => {
                    reply(&id, engine.removal_confirm(&removed, name, &hosts))
                }
                _ => error(
                    &id,
                    "bad_request",
                    "removal.confirm needs identity, name and hosts [{host, grant}]",
                ),
            }
        }
        "removal.ask.answer" => {
            let host = map
                .get("host")
                .and_then(Value::as_str)
                .and_then(|h| identity_from_hex(h).ok());
            let grant = map.get("grant").and_then(Value::as_u64).map(GrantId);
            let yes = map.get("yes").and_then(Value::as_bool);
            match (identity, host, grant, yes) {
                (Some(Ok(removed)), Some(host), Some(grant), Some(yes)) => {
                    reply(&id, engine.removal_ask_answer(&removed, &host, grant, yes))
                }
                _ => error(
                    &id,
                    "bad_request",
                    "removal.ask.answer needs identity, host, grant and yes",
                ),
            }
        }
        other => error(&id, "unknown_op", format!("unknown op {other:?}")),
    };
    shared.event(out);
}

/// Raise `approval.asked_again {kind: "account", request, asked_at}` when a
/// device waiting for Allow here dials again (the host lets one through at
/// most every 30 s per device): the app re-opens that device's card. Runs
/// for the helper's life.
pub async fn forward_asks(shared: Arc<Shared>) {
    let mut asks = shared.engine.host.account_asked_again();
    loop {
        let p = match asks.recv().await {
            Ok(p) => p,
            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
            Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
        };
        if shared.engine.account().is_none() {
            continue;
        }
        shared.event(serde_json::json!({
            "ev": "approval.asked_again",
            "kind": "account",
            "request": crate::plus::account::Account::request_of(&p.identity, &p.endpoint),
            "asked_at": p.asked_at.secs(),
        }));
    }
}

/// `account.label {label}` (account trust §16): the name this computer
/// shows the account's other devices (the desktop sends its computer name).
/// Saved and posted to Plus now and after each new link. Answers
/// `{label}`; `bad_request` for a label that is not 1 to 64 bytes of text
/// without control characters, `account_off` while account access is off.
fn account_label(
    shared: &Arc<Shared>,
    account: &crate::plus::account::Account,
    id: Value,
    map: &Map<String, Value>,
) {
    let label = match map.get("label").and_then(Value::as_str) {
        Some(l) if mousse_plus_client::proto::valid_label(l) => l,
        _ => {
            return shared.event(error(
                &id,
                "bad_request",
                "label is 1 to 64 bytes of text with no control characters",
            ))
        }
    };
    // Saved or not, it is posted in this run.
    let _ = account.shared.set_label(label);
    shared.event(serde_json::json!({"re": id, "label": label}));
}

/// `account.accept_shared {on}` (account trust §16): whether phone
/// approvals from the account's other computers count here (on by
/// default). Saved with the grants. Answers `{acceptShared}`;
/// `bad_request` without a boolean `on`, `store_failed` when not saved,
/// `account_off` while account access is off.
fn account_accept_shared(shared: &Arc<Shared>, id: Value, map: &Map<String, Value>) {
    let Some(on) = map.get("on").and_then(Value::as_bool) else {
        return shared.event(error(
            &id,
            "bad_request",
            "account.accept_shared needs on (true or false)",
        ));
    };
    let out = match shared.engine.host.set_account_accept_shared(on) {
        Ok(()) => serde_json::json!({"re": id, "acceptShared": on}),
        Err(e) => error(&id, "store_failed", e.to_string()),
    };
    shared.event(out);
    shared.event(serde_json::json!({ "ev": "account" }));
}

/// `account.unblock {identity}` (account trust §15): lift this computer's
/// block of an account phone. A phone on the current list is asked again
/// at once (pending, with a new `approval` card). Answers `{unblocked}`: `false`
/// when it was not blocked (nothing changed). `bad_request` without a hex
/// identity, `store_failed` when lifted but not saved, `account_off` while
/// account access is off.
fn account_unblock(shared: &Arc<Shared>, id: Value, map: &Map<String, Value>) {
    let Some(Ok(identity)) = map
        .get("identity")
        .and_then(Value::as_str)
        .map(identity_from_hex)
    else {
        return shared.event(error(
            &id,
            "bad_request",
            "account.unblock needs identity (hex)",
        ));
    };
    let out = match shared.engine.host.undeny(&identity) {
        Ok(lifted) => serde_json::json!({"re": id, "unblocked": lifted}),
        Err(e) => error(&id, "store_failed", e.to_string()),
    };
    shared.event(out);
    // The new card now, not at the next grant change.
    if let Some(account) = shared.engine.account() {
        account.announce(&shared.engine);
    }
    shared.event(serde_json::json!({ "ev": "account" }));
}

/// `account.device.remove {identity}`: take another device of this
/// computer's account, a computer or a phone, off the account. Answers
/// `{removed: true}` once Plus took it off and its account access here
/// ended; `{removed: false}`, asking nobody, when the account does not name
/// it. Any error leaves everything here as it was: the words of `plus.*`,
/// and `own_device`, or `no_list` while the device list was not read in
/// this run.
fn account_device_remove(
    shared: &Arc<Shared>,
    account: Arc<crate::plus::account::Account>,
    id: Value,
    map: &Map<String, Value>,
) {
    let Some(Ok(identity)) = map
        .get("identity")
        .and_then(Value::as_str)
        .map(identity_from_hex)
    else {
        return shared.event(error(
            &id,
            "bad_request",
            "account.device.remove needs identity (hex)",
        ));
    };
    let Some(plus) = shared.engine.plus().cloned() else {
        return shared.event(serde_json::json!({"re": id, "removed": false}));
    };
    let shared = shared.clone();
    tokio::spawn(async move {
        let out = match account
            .remove_device(&shared.engine, &plus, &identity)
            .await
        {
            Ok(removed) => serde_json::json!({"re": id, "removed": removed}),
            Err(e) => match e.local_code() {
                Some(code @ ("own_device" | "no_list")) => error(&id, code, e.to_string()),
                _ => failure(&id, &e),
            },
        };
        shared.event(out);
    });
}

/// A failed `plus.*` op: `error` is the word, `reason` the text, and a
/// local failure also names what failed in `local` (a reason code the app
/// can show, no secrets; the codes are listed in docs/phase1a-design.md
/// §2.3 and on `Failure::Local`).
fn failure(id: &Value, e: &crate::plus::Failure) -> Value {
    let mut out = error(id, &e.word(), e.to_string());
    if let Some(code) = e.local_code() {
        out["local"] = Value::from(code);
    }
    out
}

/// `plus.*`. Answers that need Plus run in the background; the reply comes
/// when Plus answers (or the request fails).
fn plus_request(shared: &Arc<Shared>, id: Value, op: &str, map: &Map<String, Value>) {
    let Some(plus) = shared.engine.plus().cloned() else {
        if op == "plus.status" {
            shared.event(serde_json::json!({"re": id, "configured": false}));
        } else {
            shared.event(failure(&id, &crate::plus::Failure::NotConfigured));
        }
        return;
    };
    // Checked here, before anything is sent.
    let profile_change = match op {
        "plus.profile.set" => match profile_args(map) {
            Ok(change) => Some(change),
            Err(why) => return shared.event(error(&id, "bad_request", why)),
        },
        _ => None,
    };
    let check = match op {
        "plus.profile.check" => match map.get("username").and_then(Value::as_str) {
            Some(name) => Some(name.to_owned()),
            None => {
                return shared.event(error(
                    &id,
                    "bad_request",
                    "plus.profile.check needs username (text)",
                ))
            }
        },
        _ => None,
    };
    let avatar = match op {
        "plus.profile.avatar" => match avatar_part(map) {
            Ok(AvatarPart::Whole(image)) => Some(image),
            Ok(AvatarPart::More(upload)) => {
                return shared.event(serde_json::json!({"re": id, "upload": upload}));
            }
            Err(out) => return shared.event(out(&id)),
        },
        _ => None,
    };
    let spaces = match op {
        "plus.spaces" => match crate::plus::spaces::parse(map) {
            Ok(request) => Some(request),
            Err(e) => return shared.event(spaces_error(&id, e)),
        },
        _ => None,
    };
    let shared = shared.clone();
    let op = op.to_owned();
    let code = map.get("code").and_then(Value::as_str).map(str::to_owned);
    tokio::spawn(async move {
        let out = match op.as_str() {
            "plus.status" => {
                let mut v = plus.status();
                v["configured"] = serde_json::json!(true);
                v["re"] = id.clone();
                v
            }
            "plus.link.start" => match plus.link_start().await {
                Ok(link) => serde_json::json!({
                    "re": id,
                    "user_code": link.user_code,
                    "verify_url": link.verify_url,
                    "expires_at": link.expires_at,
                    "browser_url": link.browser_url,
                }),
                Err(e) => failure(&id, &e),
            },
            "plus.link.code" => match code {
                Some(code) => match plus.link_code(&code) {
                    Ok(()) => serde_json::json!({"re": id}),
                    Err(e) => failure(&id, &e),
                },
                None => error(&id, "bad_request", "plus.link.code needs code (text)"),
            },
            "plus.link.cancel" => match plus.link_cancel() {
                Ok(()) => serde_json::json!({"re": id}),
                Err(e) => failure(&id, &e),
            },
            // The profile is read again too, on its own (a picture changed
            // elsewhere shows now): the answer never waits for it.
            "plus.refresh" => match plus.refresh_with_profile().await {
                Ok(mut v) => {
                    v["re"] = id.clone();
                    v
                }
                Err(e) => failure(&id, &e),
            },
            "plus.unlink" => match plus
                .unlink_with(|origin, endpoint| {
                    shared
                        .engine
                        .prune_unlinked_removals(origin, endpoint)
                        .map_err(|e| crate::plus::Failure::local("state_file", e))
                })
                .await
            {
                Ok(()) => serde_json::json!({"re": id}),
                Err(e) => failure(&id, &e),
            },
            "plus.profile.set" => {
                let (username, avatar) = profile_change.unwrap_or_default();
                match plus
                    .set_profile(username.as_deref(), avatar.as_deref())
                    .await
                {
                    Ok(p) => serde_json::json!({
                        "re": id,
                        "profile": {
                            "username": p.username,
                            "avatarUrl": p.avatar_url,
                            "revision": p.revision,
                        },
                    }),
                    Err(e) => failure(&id, &e),
                }
            }
            "plus.profile.avatar" => match plus.upload_avatar(&avatar.unwrap_or_default()).await {
                Ok(url) => serde_json::json!({"re": id, "url": url}),
                Err(e) => failure(&id, &e),
            },
            "plus.profile.check" => match plus.check_username(&check.unwrap_or_default()).await {
                Ok(crate::plus::proto::UsernameCheck::Available) => {
                    serde_json::json!({"re": id, "available": true})
                }
                Ok(crate::plus::proto::UsernameCheck::Unavailable { reason, suggestion }) => {
                    let mut out = serde_json::json!({"re": id, "available": false});
                    if !reason.is_empty() {
                        out["reason"] = serde_json::json!(reason);
                    }
                    if let Some(s) = suggestion {
                        out["suggestion"] = serde_json::json!(s);
                    }
                    out
                }
                Err(e) => failure(&id, &e),
            },
            "plus.profile.defaults" => match plus.avatar_defaults().await {
                Ok(list) => serde_json::json!({
                    "re": id,
                    "defaults": list
                        .iter()
                        .map(|d| serde_json::json!({"id": d.id, "url": d.url}))
                        .collect::<Vec<_>>(),
                }),
                Err(e) => failure(&id, &e),
            },
            "plus.groups.nudge" => {
                if !plus.is_linked() {
                    failure(&id, &crate::plus::Failure::NotLinked)
                } else {
                    shared.engine.groups_nudge();
                    serde_json::json!({"re": id})
                }
            }
            "plus.spaces" => match spaces {
                Some((route, body)) => match crate::plus::spaces::post(&plus, route, &body).await {
                    Ok((status, answer)) => serde_json::json!({
                        "re": id,
                        "status": status,
                        "body": crate::plus::spaces::b64(&answer),
                    }),
                    Err(e) => spaces_error(&id, e),
                },
                None => spaces_error(&id, crate::plus::spaces::SpacesError::Invalid),
            },
            other => error(&id, "unknown_op", format!("unknown op {other:?}")),
        };
        shared.event(out);
    });
}

/// A failed `plus.spaces`: the fixed code, and no upstream text.
fn spaces_error(id: &Value, e: crate::plus::spaces::SpacesError) -> Value {
    error(id, e.code(), e.code())
}

/// `plus.profile.set {username?, avatar?}`: each a string when given, and
/// at least one given. The username rule is checked by the client.
fn profile_args(map: &Map<String, Value>) -> Result<(Option<String>, Option<String>), String> {
    let text = |key: &str| match map.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(t)) => Ok(Some(t.clone())),
        Some(_) => Err(format!("plus.profile.set: {key} is text")),
    };
    let username = text("username")?;
    let avatar = text("avatar")?;
    if username.is_none() && avatar.is_none() {
        return Err("plus.profile.set needs username or avatar (a default avatar id)".into());
    }
    Ok((username, avatar))
}

/// An avatar upload in parts (an app channel line is at most
/// `IPC_LINE_MAX_BYTES`): the parts so far, under the id the helper gave
/// out. One at a time; a new upload replaces one left unfinished.
struct AvatarUpload {
    id: String,
    image: Vec<u8>,
    touched: std::time::Instant,
}

static AVATAR_UPLOAD: std::sync::Mutex<Option<AvatarUpload>> = std::sync::Mutex::new(None);

/// How long an unfinished upload waits for its next part.
const AVATAR_PART_WAIT: std::time::Duration = std::time::Duration::from_secs(60);

enum AvatarPart {
    /// The whole image: send it.
    Whole(Vec<u8>),
    /// More parts come, under this id.
    More(String),
}

type Refusal = Box<dyn FnOnce(&Value) -> Value>;

/// `plus.profile.avatar {data, upload?, more?}`: `data` is base64 (standard,
/// padding optional). Without `upload` it starts an upload; `more: true`
/// keeps it open and answers its `upload` id (the same for every part), and
/// the next part names it within a minute.
/// The size is checked as parts come, before anything is sent:
/// `avatar_too_large` (local) past 5 MB, which drops the upload.
fn avatar_part(map: &Map<String, Value>) -> Result<AvatarPart, Refusal> {
    let bad = |why: &'static str| -> Refusal { Box::new(move |id| error(id, "bad_request", why)) };
    let Some(data) = map.get("data").and_then(Value::as_str) else {
        return Err(bad("plus.profile.avatar needs data (base64)"));
    };
    let more = map.get("more").and_then(Value::as_bool).unwrap_or(false);
    let upload = map.get("upload").and_then(Value::as_str);
    let too_large = || -> Refusal {
        Box::new(|id| {
            failure(
                id,
                &crate::plus::Failure::local(
                    "avatar_too_large",
                    format!(
                        "a picture is at most {} bytes",
                        crate::plus::proto::AVATAR_MAX
                    ),
                ),
            )
        })
    };
    if data.len() / 4 * 3 > crate::plus::proto::AVATAR_MAX + 3 {
        return Err(too_large());
    }
    // Each part is decoded on its own: one cut inside a base64 quad would
    // decode to the wrong bytes, so every part but the last is whole quads.
    if more && data.len() % 4 != 0 {
        return Err(bad(
            "plus.profile.avatar: a part before the last is a multiple of 4 base64 characters",
        ));
    }
    let Some(part) = crate::ssh::b64_decode(data) else {
        return Err(bad("plus.profile.avatar: data is not base64"));
    };
    let mut slot = AVATAR_UPLOAD.lock().unwrap_or_else(|e| e.into_inner());
    let no_upload =
        || -> Refusal { Box::new(|id| error(id, "no_upload", "no such avatar upload is open")) };
    let mut image = match upload {
        None => Vec::new(),
        // Only the open upload's own id takes it; a wrong or old id leaves
        // it as it is.
        Some(want) => match slot.as_ref() {
            Some(u) if u.id == want && u.touched.elapsed() < AVATAR_PART_WAIT => {
                slot.take().map(|u| u.image).unwrap_or_default()
            }
            Some(u) if u.id == want => {
                // Its own id, but it waited too long: it ends.
                *slot = None;
                return Err(no_upload());
            }
            _ => return Err(no_upload()),
        },
    };
    if image.len() + part.len() > crate::plus::proto::AVATAR_MAX {
        *slot = None;
        return Err(too_large());
    }
    image.extend_from_slice(&part);
    if !more {
        *slot = None;
        return Ok(AvatarPart::Whole(image));
    }
    let id = upload.map_or_else(
        || mousse_net_io::store::hex(&mousse_net_io::rng::random_bytes::<8>()),
        str::to_owned,
    );
    *slot = Some(AvatarUpload {
        id: id.clone(),
        image,
        touched: std::time::Instant::now(),
    });
    Ok(AvatarPart::More(id))
}

/// Whether a stored role is `owner`.
pub fn is_owner(stored: &str) -> bool {
    super::pairing::role_text(stored) == mousse_net_core::grants::Role::OWNER
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plus::Failure;

    /// A local failure names what failed, beside its text.
    #[test]
    fn a_local_failure_names_what_failed() {
        let id = Value::from(4);
        let e = Failure::local("plus_key_create", "Plus key: keystore: refused");
        let out = failure(&id, &e);
        assert_eq!(out["re"], 4);
        assert_eq!(out["error"], "local");
        assert_eq!(out["local"], "plus_key_create");
        assert_eq!(out["reason"], "Plus key: keystore: refused");
        // Other failures have no code.
        let out = failure(&id, &Failure::NotLinked);
        assert_eq!(out["error"], "not_linked");
        assert!(out.get("local").is_none());
    }
}
