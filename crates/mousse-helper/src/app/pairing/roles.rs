//! Grant roles on the app channel (`docs/pairing-flow-design.md` §8): the
//! role field of `invite.create`, `approval.answer` and `grant.add`, and
//! `grant.set_role`. A device's ways are not a grant's: they are one list,
//! changed with `peer.set_ways` ([`super::super::devices`]).

use std::sync::Arc;

use mousse_net_core::grants::{Grant, GrantId, Role};
use mousse_net_io::RoleEditError;
use serde_json::{json, Map, Value};

use super::super::{cut_unsettled, error, reset_unserved, Shared};
use crate::engine::removals::lists_drained;

/// The fields `grant.set_role` takes.
const SET_ROLE_FIELDS: [&str; 5] = ["op", "id", "grant", "expected_revision", "role"];

/// The optional `role` field of a request: `Ok(None)` when absent, an
/// error text when it is not a valid role name.
pub(super) fn optional_role(map: &Map<String, Value>) -> Result<Option<Role>, String> {
    match map.get("role") {
        None => Ok(None),
        Some(Value::String(name)) => Role::new(name)
            .map(Some)
            .map_err(|_| format!("bad role {name:?}")),
        Some(_) => Err("role is a string".into()),
    }
}

/// `grant.set_role {grant, expected_revision, role}` → `{grant, role,
/// revision, changed}`. The device's connections and the app's calls stay:
/// the app checks what a device may do at every call. What this helper
/// itself gives an owner follows the new role before the reply: the grant
/// list ends here, and signed removals and a new list read the grant as it
/// is. `None`: the reply comes later, once nothing queued under the old role
/// can reach the device.
pub(super) fn set_role(
    shared: &Arc<Shared>,
    id: &Value,
    map: &Map<String, Value>,
) -> Option<Value> {
    if let Some(unknown) = map.keys().find(|k| !SET_ROLE_FIELDS.contains(&k.as_str())) {
        return Some(error(
            id,
            "bad_request",
            format!("unknown field {unknown:?}"),
        ));
    }
    let (Some(grant), Some(expected)) = (
        map.get("grant").and_then(Value::as_u64),
        map.get("expected_revision").and_then(Value::as_u64),
    ) else {
        return Some(error(
            id,
            "bad_request",
            "grant.set_role needs grant and expected_revision",
        ));
    };
    let role = match optional_role(map) {
        Ok(Some(role)) => role,
        Ok(None) => return Some(error(id, "bad_request", "grant.set_role needs role")),
        Err(e) => return Some(error(id, "bad_request", e)),
    };
    if shared.removal.is_paused() {
        return Some(super::paused(shared, id));
    }
    let identity = shared
        .host
        .grants()
        .into_iter()
        .find(|g| g.id == GrantId(grant))
        .map(|g| g.identity);
    let editing = shared.host.edit_role(GrantId(grant), expected, role);
    let (mut lists, mut cut) = (Vec::new(), Vec::new());
    match editing.outcome() {
        Ok((_, true)) => {
            lists = shared.engine.end_grant_lists();
            // An app that takes only owners' calls gets no more of these.
            reset_unserved(shared);
        }
        // The grant is served under neither role now: the host closed its
        // connections, and what this channel serves under it goes too.
        Err(RoleEditError::Unsettled(_)) => {
            if let Some(identity) = &identity {
                cut = cut_unsettled(shared, identity, GrantId(grant));
            }
        }
        _ => {}
    }
    let (shared, id) = (shared.clone(), id.clone());
    tokio::spawn(async move {
        lists_drained(lists).await;
        let result = editing.finish().await;
        for conn in cut {
            conn.fence().await;
        }
        let reply = edit_reply(&shared, &id, grant, result);
        shared.event(reply);
    });
    None
}

/// The reply to `grant.set_role` once the edit is finished.
fn edit_reply(
    shared: &Shared,
    id: &Value,
    grant: u64,
    result: Result<(Grant, bool), RoleEditError>,
) -> Value {
    match result {
        Ok((now, changed)) => {
            json!({
                "re": id,
                "grant": grant,
                "role": now.role.as_str(),
                "revision": now.revision,
                "changed": changed,
            })
        }
        Err(e) => edit_error(shared, id, e),
    }
}

/// The error reply of a role or ways edit that did not commit.
fn edit_error(shared: &Shared, id: &Value, e: RoleEditError) -> Value {
    match e {
        RoleEditError::NoGrant => error(id, "no_grant", "no such grant"),
        RoleEditError::RevisionConflict => error(
            id,
            "revision_conflict",
            "the grant changed since that revision; read grants.list again",
        ),
        e @ RoleEditError::Refused(_) => error(id, "bad_request", e.to_string()),
        RoleEditError::Paused => super::paused(shared, id),
        e @ (RoleEditError::Unsettled(_)
        | RoleEditError::NotSaved(_)
        | RoleEditError::NotServing) => error(id, "store_failed", e.to_string()),
    }
}
