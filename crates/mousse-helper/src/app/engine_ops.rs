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

use std::sync::Arc;

use mousse_net_core::grants::GrantId;
use mousse_net_io::store::identity_from_hex;
use serde_json::{Map, Value};

use super::{error, Shared};

/// The ops handled here.
pub const OPS: [&str; 15] = [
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
    "account.status",
    "account.devices",
    "account.pending",
    "account.auto_allow",
    "account.unblock",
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
        // Account trust (docs/account-trust-design.md §8.2, §15).
        let auto_allow = || {
            shared
                .engine
                .host
                .account_auto_allow()
                .map(|r| r.as_str().to_owned())
        };
        let mut v = match (shared.engine.account(), op) {
            (Some(_), "account.auto_allow") => return account_auto_allow(shared, id, map),
            (Some(_), "account.unblock") => return account_unblock(shared, id, map),
            (None, "account.auto_allow" | "account.unblock") => {
                return shared.event(error(&id, "account_off", "account access is off here"));
            }
            (Some(a), "account.status") => {
                let mut v = a.status();
                v["autoAllow"] = serde_json::json!(auto_allow());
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

/// `account.auto_allow {role | null}` (account trust §15): set the role
/// every account phone gets here without being asked, or `null` (the
/// default) to ask for each. Saved with the grants and applied at once:
/// waiting phones are granted, or, turned off, auto-allowed phones end and
/// ask. Answers `{autoAllow}`; `account_off` while account access is off.
fn account_auto_allow(shared: &Arc<Shared>, id: Value, map: &Map<String, Value>) {
    let role = match map.get("role") {
        None | Some(Value::Null) => None,
        Some(Value::String(r)) => match mousse_net_core::grants::Role::new(r) {
            Ok(role) => Some(role),
            Err(e) => return shared.event(error(&id, "bad_request", e.to_string())),
        },
        Some(_) => {
            return shared.event(error(&id, "bad_request", "role is a role name or null"));
        }
    };
    let out = match shared.engine.host.set_account_auto_allow(role.clone()) {
        Ok(()) => serde_json::json!({
            "re": id,
            "autoAllow": role.map(|r| r.as_str().to_owned()),
        }),
        Err(e) => error(&id, "store_failed", e.to_string()),
    };
    shared.event(out);
    // Applied at once: cards come or go, grants change.
    if let Some(account) = shared.engine.account() {
        account.announce(&shared.engine);
    }
    shared.event(serde_json::json!({ "ev": "account" }));
}

/// `account.unblock {identity}` (account trust §15): lift this computer's
/// block of an account phone. A phone on the current list is asked again
/// at once (pending, with a new `approval` card; with auto-allow on it
/// holds its grant as the list gives it). Answers `{unblocked}`: `false`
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
            "plus.refresh" => match plus.refresh().await {
                Ok(mut v) => {
                    v["re"] = id.clone();
                    v
                }
                Err(e) => failure(&id, &e),
            },
            "plus.unlink" => match plus.unlink().await {
                Ok(()) => serde_json::json!({"re": id}),
                Err(e) => failure(&id, &e),
            },
            other => error(&id, "unknown_op", format!("unknown op {other:?}")),
        };
        shared.event(out);
    });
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
