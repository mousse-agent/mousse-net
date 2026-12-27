//! Grant roles and ways on the app channel (`docs/pairing-flow-design.md`
//! §8): the role field of `invite.create`, `approval.answer` and
//! `grant.add`, `grant.set_role`; the ways field of `grant.add` and
//! `grant.add_connected`, and `grant.set_ways`.

use std::sync::Arc;

use mousse_net_core::grants::{Grant, GrantId, Role};
use mousse_net_core::route_select::WaySet;
use mousse_net_io::RoleEditError;
use serde_json::{json, Map, Value};

use super::super::{cut_role, error, reset_unserved, Shared};

/// The fields `grant.set_role` takes.
const SET_ROLE_FIELDS: [&str; 5] = ["op", "id", "grant", "expected_revision", "role"];

/// The fields `grant.set_ways` takes.
const SET_WAYS_FIELDS: [&str; 5] = ["op", "id", "grant", "expected_revision", "ways"];

/// The optional `ways` field of a request: `Ok(None)` when absent, an
/// error text when it is not a list of way names (`lan`, `tailnet`,
/// `public`, `quic`, `tunnel`, `ssh`, `relay`), each at most once, not
/// empty.
pub(super) fn optional_ways(map: &Map<String, Value>) -> Result<Option<WaySet>, String> {
    let Some(value) = map.get("ways") else {
        return Ok(None);
    };
    let Some(list) = value.as_array() else {
        return Err("ways is a list of way names".into());
    };
    let names: Option<Vec<&str>> = list.iter().map(Value::as_str).collect();
    let names = names.ok_or("ways is a list of way names")?;
    WaySet::from_names(names)
        .map(Some)
        .map_err(|e| e.to_string())
}

/// `grant.set_ways {grant, expected_revision, ways}` → `{grant, ways,
/// revision, changed}`: the grant's device may come in on these ways only
/// from now on. Its live connections on a way taken away close with
/// `route_not_allowed`, and the device's streams on them end before the
/// reply; its other connections, with every stream on them, other devices
/// and listeners stay.
pub(super) fn set_ways(shared: &Arc<Shared>, id: &Value, map: &Map<String, Value>) -> Value {
    if let Some(unknown) = map.keys().find(|k| !SET_WAYS_FIELDS.contains(&k.as_str())) {
        return error(id, "bad_request", format!("unknown field {unknown:?}"));
    }
    let (Some(grant), Some(expected)) = (
        map.get("grant").and_then(Value::as_u64),
        map.get("expected_revision").and_then(Value::as_u64),
    ) else {
        return error(
            id,
            "bad_request",
            "grant.set_ways needs grant and expected_revision",
        );
    };
    let ways = match optional_ways(map) {
        Ok(Some(ways)) => ways,
        Ok(None) => return error(id, "bad_request", "grant.set_ways needs ways"),
        Err(e) => return error(id, "bad_request", e),
    };
    if shared.removal.is_paused() {
        return super::paused(shared, id);
    }
    // The relay cuts a caller it no longer lists. Without the relay way, the
    // caller stays listed until its closed connections have said why.
    let leaving = super::super::relay::Leaving::new(shared, grant);
    let edited = shared.host.set_ways(GrantId(grant), expected, ways);
    if matches!(edited, Ok((_, true)) | Err(RoleEditError::Unsettled(_))) {
        // The peer's streams on the connections the edit closed end before
        // the reply; those on its other connections stay.
        reset_unserved(shared);
    }
    match edited {
        Ok((now, changed)) => {
            if changed {
                // The relay allow-set follows now, not at the next check.
                match leaving {
                    Some(leaving) => leaving.finish(now.ways),
                    None => super::super::relay::refresh_allow(shared),
                }
            }
            json!({
            "re": id,
            "grant": grant,
            "ways": now.ways.names(),
            "revision": now.revision,
            "changed": changed,
            })
        }
        Err(e) => edit_error(shared, id, e),
    }
}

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
/// revision, changed}`. `None`: the reply comes later, once every
/// connection the edit closed has dropped what was queued on it under the
/// old role.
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
    // The host commits and closes its connections under the old role;
    // this channel cuts its own at once, before any of them is waited on.
    let editing = shared.host.edit_role(GrantId(grant), expected, role);
    let cut = match editing.outcome() {
        Ok((now, true)) => cut_role(shared, &now.identity),
        Err(RoleEditError::Unsettled(_)) => match &identity {
            // The grant is served under neither role now: cut what this
            // channel serves under it too.
            Some(identity) => cut_role(shared, identity),
            None => Vec::new(),
        },
        _ => Vec::new(),
    };
    let (shared, id) = (shared.clone(), id.clone());
    tokio::spawn(async move {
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
