//! App-channel requests for Groups across the computers of an account
//! (mousse-spaces `docs/groups-account-devices.md` §4 F3, §6), listed as
//! the `groups-slots` hello feature. Every answer, error or not, carries
//! `account` (the first 16 bytes of SHA-256 of the account id, hex; `null`
//! when not known) and `link` (the Plus link generation it is for): an
//! answer whose `link` is not the current one is stale, from before an
//! unlink or another sign-in. 16-byte ids, endpoints, identities and
//! ticket ids and secrets are hex; descriptors, tag keys, keys and signed
//! records are base64url without padding.
//!
//! - `account.groups.list {fresh?}` → `{state: "ok", list, chain: [key…],
//!   not_after, issued_at, order: {epoch, sequence}, fresh: true,
//!   verified_online_at, account, link}`, or `{state: "none" | "expired" |
//!   "key_changed", account, link}`. With `fresh` (a Groups server's
//!   32-byte challenge, hex; otherwise `invalid_challenge`) the list is
//!   fetched from Plus now, bound to the challenge: `ok` adds
//!   `fresh_envelope` (Plus's signed `mousse-plus-fresh-v1` proof), its
//!   `issued_at` is when Plus answered and `list_issued_at` the list's own.
//!   A missing or wrong proof, or Plus not answering, is `unavailable`:
//!   never the list in memory. Concurrent requests for one challenge share
//!   one fetch.
//!   Without it: `ok` only for a list this helper verified online from
//!   Plus in this run while `now <= not_after`; after a restart, `none`
//!   until Plus answers, and while account access is off. Events:
//!   `account.groups.list {state: "expiring", not_after}` then `{state:
//!   "expired"}` (`crate::plus::account`). Events carry `account`, `link`
//!   and that state only: no Group or member id, descriptor, ticket or tag
//!   data, in events or log lines.
//! - `account.groups.bind {group, device_key}` (P-256 SEC1, 65 bytes) →
//!   `{binding, account, link}`: the `mousse-account-groups-device-v1`
//!   record signed by this computer's identity key. `no_account` when not
//!   signed in.
//! - `groups.slots.publish {entries: [{group, member, descriptor,
//!   tag_key}], issued?: [endpoint]}` → `{generation, readers: [{endpoint,
//!   identity, tickets: [{group, member, id, secret}]}], account, link}`.
//!   Errors: `list_expired` (no list verified online in this run, or past
//!   its `not_after`: nothing written), `quota` (the previous generation
//!   kept whole), `rate_limited` with `retry_after` (seconds), `unavailable`,
//!   `link_moved`, `store_failed`, `no_account`, `bad_request`. After
//!   `rate_limited` one retry runs at `retry_after`; its outcome arrives as
//!   the event `groups.slots.published` with the reply's fields (or
//!   `error`), and it is never retried again. A newer publish cancels it.
//! - Event `groups.slots.changed {writer, seq, account, link}`: the
//!   helper read that writer's slots after Plus's account event stream said
//!   they changed (`dir` frames, mousse-plus#260 draft; `seq` is `null`
//!   when the read came from a connect with no frames). `groups.slots.read`
//!   then answers from what was read. See [`watch_dir`].
//! - `groups.slots.read {writers?: [endpoint]}` → `{writers: [{endpoint,
//!   identity, state: "ok" | "incomplete" | "none", sequence, generation,
//!   entries: [{group, member, descriptor, tag_key, ticket: {id,
//!   secret}}]}], unsaved, account, link}`; `unsaved` is true when the
//!   highest sequence read could not be saved (the answer still counts). Errors as for publish; an expired list
//!   reads and deletes nothing.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use mousse_net_core::account::{EndpointId, ID_LEN};
use mousse_net_core::groups_device::{GroupsDevice, SignedGroupsDevice};
use mousse_net_core::groups_slots::Entry;
use mousse_net_core::identity::PublicKey;
use mousse_net_io::store::{hex, unhex};
use serde_json::{json, Map, Value};
use zeroize::Zeroizing;

use super::{error, Shared};
use crate::plus::account::Account;
use crate::plus::client::base64url;
use crate::plus::groups_slots::{account_tag, GroupsError, PlusDir, Run, View};
use crate::plus::Plus;

/// The ops handled here.
pub const OPS: [&str; 4] = [
    "account.groups.list",
    "account.groups.bind",
    "groups.slots.publish",
    "groups.slots.read",
];

/// Handle one request.
pub fn on_request(shared: &Arc<Shared>, id: Value, op: &str, map: &Map<String, Value>) {
    let (Some(account), Some(plus)) = (
        shared.engine.account().cloned(),
        shared.engine.plus().cloned(),
    ) else {
        if op == "account.groups.list" {
            return shared.event(json!({"re": id, "state": "none", "account": null, "link": null}));
        }
        return shared.event(failed(
            &id,
            "no_account",
            "this computer is not signed in to Plus",
            None,
            None,
        ));
    };
    match op {
        "account.groups.bind" => shared.event(bind(shared, &account, &plus, &id, map)),
        "account.groups.list" => {
            // A Groups server's one-time challenge: 32 bytes, hex.
            let fresh = match map.get("fresh") {
                None => None,
                Some(v) => match id_n::<32>(Some(v)) {
                    Some(c) => Some(c),
                    None => {
                        let known = account.ids().map(|(a, _)| account_tag(&a));
                        return shared.event(failed(
                            &id,
                            "invalid_challenge",
                            "fresh is a 32-byte challenge in hex",
                            known,
                            plus.link_generation(),
                        ));
                    }
                },
            };
            let shared = shared.clone();
            tokio::spawn(async move {
                let answer = if let Some(challenge) = fresh {
                    account
                        .groups_list_fresh(&shared.engine, &plus, challenge)
                        .await
                } else {
                    account.groups_list(&shared.engine, &plus).await
                };
                let out = match answer {
                    Ok(mut v) => {
                        v["re"] = id;
                        v
                    }
                    Err(e) => {
                        let known = account.ids().map(|(a, _)| account_tag(&a));
                        failed(
                            &id,
                            "unavailable",
                            e.to_string(),
                            known,
                            plus.link_generation(),
                        )
                    }
                };
                shared.event(out);
            });
        }
        "groups.slots.publish" => match parse_publish(map) {
            Ok((entries, issued)) => {
                account.groups.cancel_retry();
                let shared = shared.clone();
                tokio::spawn(async move {
                    let mut out =
                        publish(shared.clone(), account, plus, entries, issued, true).await;
                    out["re"] = id;
                    shared.event(out);
                });
            }
            Err(why) => shared.event(bad_request(&id, why, &account, &plus)),
        },
        _ => match endpoints(map, "writers") {
            Ok(only) => {
                let shared = shared.clone();
                tokio::spawn(async move {
                    let mut out = read(&shared, &account, &plus, only).await;
                    out["re"] = id;
                    shared.event(out);
                });
            }
            Err(why) => shared.event(bad_request(&id, why, &account, &plus)),
        },
    }
}

fn failed(
    id: &Value,
    code: &str,
    reason: impl Into<String>,
    account: Option<String>,
    link: Option<u64>,
) -> Value {
    let mut v = error(id, code, reason);
    v["account"] = json!(account);
    v["link"] = json!(link);
    v
}

fn bad_request(id: &Value, why: &str, account: &Account, plus: &Plus) -> Value {
    let known = account.ids().map(|(a, _)| account_tag(&a));
    failed(id, "bad_request", why, known, plus.link_generation())
}

fn id_n<const N: usize>(v: Option<&Value>) -> Option<[u8; N]> {
    unhex(v?.as_str()?).ok()?.try_into().ok()
}

fn id16(v: Option<&Value>) -> Option<[u8; ID_LEN]> {
    id_n(v)
}

/// base64url without padding; `None` for anything else.
fn unbase64url(text: &str) -> Option<Vec<u8>> {
    if text.contains(['+', '/', '=']) {
        return None;
    }
    crate::ssh::b64_decode(&text.replace('-', "+").replace('_', "/"))
}

fn bytes(v: Option<&Value>) -> Option<Vec<u8>> {
    unbase64url(v?.as_str()?)
}

/// An optional array of endpoints (hex).
fn endpoints(map: &Map<String, Value>, key: &str) -> Result<Option<Vec<EndpointId>>, &'static str> {
    let Some(v) = map.get(key) else {
        return Ok(None);
    };
    v.as_array()
        .and_then(|a| {
            a.iter()
                .map(|e| id16(Some(e)).map(EndpointId))
                .collect::<Option<Vec<_>>>()
        })
        .map(Some)
        .ok_or("endpoints are 16-byte hex ids")
}

#[allow(clippy::type_complexity)]
fn parse_publish(map: &Map<String, Value>) -> Result<(Vec<Entry>, Vec<EndpointId>), &'static str> {
    let entries = map
        .get("entries")
        .and_then(Value::as_array)
        .ok_or("groups.slots.publish needs entries [{group, member, descriptor, tag_key}]")?
        .iter()
        .map(|e| {
            Some(Entry {
                group: id16(e.get("group"))?,
                member: id16(e.get("member"))?,
                descriptor: bytes(e.get("descriptor"))?,
                tag_key: Zeroizing::new(bytes(e.get("tag_key"))?),
            })
        })
        .collect::<Option<Vec<_>>>()
        .ok_or("an entry is {group, member} (16-byte hex) and {descriptor, tag_key} (base64url)")?;
    let mut keys: Vec<_> = entries.iter().map(|e| (e.group, e.member)).collect();
    keys.sort_unstable();
    if keys.windows(2).any(|w| w[0] == w[1]) {
        return Err("each (group, member) appears once");
    }
    let issued = endpoints(map, "issued")?.unwrap_or_default();
    Ok((entries, issued))
}

/// `account.groups.bind`.
fn bind(
    shared: &Shared,
    account: &Account,
    plus: &Plus,
    id: &Value,
    map: &Map<String, Value>,
) -> Value {
    let group = id16(map.get("group"));
    let device_key = bytes(map.get("device_key"))
        .filter(|k| k.len() == 65)
        .and_then(|k| PublicKey::from_sec1(&k).ok());
    let (Some(group), Some(device_key)) = (group, device_key) else {
        return bad_request(
            id,
            "account.groups.bind needs group (16-byte hex) and device_key (base64url P-256 SEC1, 65 bytes)",
            account,
            plus,
        );
    };
    let link = plus.link_generation();
    let (Some((account_id, endpoint)), true) = (account.ids(), plus.is_linked()) else {
        return failed(
            id,
            "no_account",
            "this computer is not signed in to Plus",
            None,
            link,
        );
    };
    let tag = account_tag(&account_id);
    let binding = GroupsDevice {
        account: account_id,
        endpoint,
        identity: shared.engine.signer.public_key(),
        device_key,
        group,
    };
    match SignedGroupsDevice::sign(binding, &*shared.engine.signer) {
        Ok(signed) => json!({
            "re": id,
            "binding": base64url(signed.envelope()),
            "account": tag,
            "link": link,
        }),
        Err(e) => failed(id, "sign_failed", e.to_string(), Some(tag), link),
    }
}

/// What a slot op runs under, or the error answer (without `re`).
struct Under {
    view: View,
    agreement: mousse_net_core::account::AgreementKey,
    link: [u8; ID_LEN],
    key: Zeroizing<[u8; 32]>,
    gen: Option<u64>,
    tag: String,
}

fn under(shared: &Shared, account: &Account, plus: &Plus) -> Result<Under, Value> {
    let gen = plus.link_generation();
    let no = Value::Null;
    let known = account.ids().map(|(a, _)| account_tag(&a));
    let Some(online) = account.online().filter(|o| !o.expired) else {
        return Err(failed(
            &no,
            "list_expired",
            "no device list verified online in this run",
            known,
            gen,
        ));
    };
    let tag = account_tag(&online.me.account);
    let members: Vec<_> = online
        .list
        .members
        .iter()
        .map(|m| m.member.statement().clone())
        .collect();
    let host = &shared.engine.host;
    let view = View::new(
        online.me.account,
        &members,
        online.me.endpoint,
        &|identity| host.is_denied(identity),
        (online.list.not_after.0, shared.engine.clock.now().0),
    )
    .map_err(|why| {
        failed(
            &no,
            "list_expired",
            format!("the device list does not count: {why:?}"),
            Some(tag.clone()),
            gen,
        )
    })?;
    let agreement = account
        .agreement()
        .map_err(|e| failed(&no, "store_failed", e.to_string(), Some(tag.clone()), gen))?;
    let key = shared
        .relay
        .groups_seal_key(&online.link)
        .map_err(|e| failed(&no, "store_failed", e, Some(tag.clone()), gen))?;
    Ok(Under {
        view,
        agreement,
        link: online.link,
        key,
        gen,
        tag,
    })
}

fn slot_error(e: &GroupsError, u: &Under) -> Value {
    let mut v = failed(
        &Value::Null,
        e.word(),
        e.to_string(),
        Some(u.tag.clone()),
        u.gen,
    );
    if let GroupsError::RateLimited(after) = e {
        v["retry_after"] = json!(after);
    }
    v
}

/// `groups.slots.publish`, without `re`. With `may_retry`, `rate_limited`
/// schedules this once more at `retry_after`, which may not.
fn publish(
    shared: Arc<Shared>,
    account: Arc<Account>,
    plus: Arc<Plus>,
    entries: Vec<Entry>,
    issued: Vec<EndpointId>,
    may_retry: bool,
) -> Pin<Box<dyn Future<Output = Value> + Send>> {
    Box::pin(async move {
        let u = match under(&shared, &account, &plus) {
            Ok(u) => u,
            Err(v) => return v,
        };
        let still = || plus.link_generation() == u.gen && plus.endpoint_id() == Some(u.link);
        let dir = PlusDir {
            plus: &plus,
            link: u.link,
            still: &still,
        };
        let run = Run {
            dir: &dir,
            view: &u.view,
            agreement: &u.agreement,
            link: u.link,
            key: &u.key,
            still: &still,
        };
        match account.groups.publish(&run, entries.clone(), &issued).await {
            Ok(p) => json!({
                "generation": p.generation,
                "readers": p.readers.iter().map(|(r, tickets)| json!({
                    "endpoint": hex(&r.endpoint.0),
                    "identity": hex(r.identity.as_bytes()),
                    "tickets": tickets.iter().map(|t| json!({
                        "group": hex(&t.group),
                        "member": hex(&t.member),
                        "id": hex(&t.id),
                        "secret": hex(&*t.secret),
                    })).collect::<Vec<_>>(),
                })).collect::<Vec<_>>(),
                "account": u.tag,
                "link": u.gen,
            }),
            Err(e @ GroupsError::RateLimited(after)) if may_retry => {
                let (s, a, p) = (shared.clone(), account.clone(), plus.clone());
                account
                    .groups
                    .retry_once(Duration::from_secs(after), async move {
                        let mut v = publish(s.clone(), a, p, entries, issued, false).await;
                        v["ev"] = json!("groups.slots.published");
                        s.event(v);
                    });
                slot_error(&e, &u)
            }
            Err(e) => slot_error(&e, &u),
        }
    })
}

/// `groups.slots.read`, without `re`.
async fn read(
    shared: &Shared,
    account: &Account,
    plus: &Plus,
    only: Option<Vec<EndpointId>>,
) -> Value {
    let u = match under(shared, account, plus) {
        Ok(u) => u,
        Err(v) => return v,
    };
    let still = || plus.link_generation() == u.gen && plus.endpoint_id() == Some(u.link);
    let dir = PlusDir {
        plus,
        link: u.link,
        still: &still,
    };
    let run = Run {
        dir: &dir,
        view: &u.view,
        agreement: &u.agreement,
        link: u.link,
        key: &u.key,
        still: &still,
    };
    match account.groups.read(&run, only.as_deref()).await {
        Ok(pass) => json!({
            "unsaved": pass.save_failed,
            "writers": pass.writers.iter().map(|w| json!({
                "endpoint": hex(&w.writer.endpoint.0),
                "identity": hex(w.writer.identity.as_bytes()),
                "state": w.state.word(),
                "sequence": w.sequence,
                "generation": w.generation,
                "entries": w.entries.iter().map(|(e, t)| json!({
                    "group": hex(&e.group),
                    "member": hex(&e.member),
                    "descriptor": base64url(&e.descriptor),
                    "tag_key": base64url(&e.tag_key),
                    "ticket": {"id": hex(&t.id), "secret": hex(&*t.secret)},
                })).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
            "account": u.tag,
            "link": u.gen,
        }),
        Err(e) => slot_error(&e, &u),
    }
}

/// How long a connect may go without any `dir` frame (a writer's, or the
/// end of the replay) before every listed writer is read once: only an
/// older Plus sends none. One sleep per connect, cancelled by any frame.
const DIR_SETTLE: Duration = Duration::from_secs(3);

type Sleep = Pin<Box<tokio::time::Sleep>>;

/// The writers of the online-verified list this computer reads, with the
/// account tag; empty when there is no such list.
fn listed(
    shared: &Shared,
    account: &Account,
    plus: &Plus,
) -> std::collections::BTreeSet<[u8; ID_LEN]> {
    under(shared, account, plus)
        .map(|u| u.view.computers.iter().map(|m| m.endpoint.0).collect())
        .unwrap_or_default()
}

/// The list or the blocks here changed: the helper rotates its own book
/// when a reader left or is blocked, with no publish from the desktop, and
/// raises `account.groups.list {state: "changed", account, link}` when the
/// list changed or a rotation ran, so the desktop checks again.
async fn rotate_now(shared: &Shared, account: &Account, plus: &Plus, list_changed: bool) {
    let Ok(u) = under(shared, account, plus) else {
        return;
    };
    let still = || plus.link_generation() == u.gen && plus.endpoint_id() == Some(u.link);
    let dir = PlusDir {
        plus,
        link: u.link,
        still: &still,
    };
    let run = Run {
        dir: &dir,
        view: &u.view,
        agreement: &u.agreement,
        link: u.link,
        key: &u.key,
        still: &still,
    };
    let rotated = match account.groups.rotate(&run).await {
        Ok(rotated) => rotated,
        Err(e) => {
            // Tried again on the next list change, block or publish.
            crate::applog::line(format!("groups slots: rotation not written: {}", e.word()));
            false
        }
    };
    if (list_changed || rotated) && still() {
        shared.event(json!({
            "ev": "account.groups.list",
            "state": "changed",
            "account": u.tag,
            "link": u.gen,
        }));
    }
}

/// Read Groups slots when Plus's account event stream says a writer's
/// changed, on connects and on list changes ([`crate::plus::groups_dir`]),
/// for the helper's life. No timer repeats anything: one settle sleep per
/// connect, and one retry after `rate_limited`.
pub async fn watch_dir(shared: Arc<Shared>) {
    use crate::plus::groups::StreamSignal;
    use crate::plus::groups_dir::{changed_event, DirWatch};
    use mousse_plus_client::events::{DirFrame, GroupsStreamState};
    use tokio::sync::broadcast::error::RecvError;

    let (Some(account), Some(plus)) = (
        shared.engine.account().cloned(),
        shared.engine.plus().cloned(),
    ) else {
        return;
    };
    let mut signals = shared.engine.groups_signals();
    let mut lists = account.list_changes();
    let mut grants = shared.engine.host.grants_changed();
    let mut watch = DirWatch::new();
    let mut gen = plus.link_generation();
    let mut settle: Option<Sleep> = None;
    let mut retry: Option<Sleep> = None;
    loop {
        let mut retried = false;
        let reads = tokio::select! {
            s = signals.recv() => match s {
                Ok((g, signal)) => {
                    let now = plus.link_generation();
                    if now != Some(g) {
                        // From a stream of another link: nothing.
                        continue;
                    }
                    if gen != now {
                        // Our own new link or account: start over.
                        (watch, gen, settle, retry) = (DirWatch::new(), now, None, None);
                    }
                    let l = listed(&shared, &account, &plus);
                    match signal {
                        StreamSignal::State(GroupsStreamState::Connecting) => {
                            watch.connecting();
                            Vec::new()
                        }
                        StreamSignal::State(GroupsStreamState::Connected) => {
                            if !watch.is_connected() {
                                settle = Some(Box::pin(tokio::time::sleep(DIR_SETTLE)));
                            }
                            watch.connected(&l)
                        }
                        StreamSignal::State(_) => {
                            watch.disconnected();
                            settle = None;
                            Vec::new()
                        }
                        // Any `dir` frame on a connect: Plus serves them, no
                        // fallback read of every writer.
                        StreamSignal::Dir(DirFrame::Writer(c)) => {
                            settle = None;
                            watch.dir(c.writer, c.seq, &l).into_iter().collect()
                        }
                        StreamSignal::Dir(DirFrame::ReplayEnd) => {
                            settle = None;
                            watch.replay_end(&l)
                        }
                    }
                }
                Err(RecvError::Lagged(_)) => watch.lagged(&listed(&shared, &account, &plus)),
                Err(RecvError::Closed) => return,
            },
            changed = lists.changed() => {
                if changed.is_err() {
                    return;
                }
                if gen != plus.link_generation() {
                    (watch, gen, settle, retry) = (DirWatch::new(), plus.link_generation(), None, None);
                }
                rotate_now(&shared, &account, &plus, true).await;
                let (reads, gone) = watch.list_changed(&listed(&shared, &account, &plus));
                account.groups.drop_writers(&gone).await;
                reads
            }
            changed = grants.changed() => {
                if changed.is_err() {
                    return;
                }
                // A computer blocked or unblocked here: written to and read
                // only while it is not.
                rotate_now(&shared, &account, &plus, false).await;
                let (reads, gone) = watch.list_changed(&listed(&shared, &account, &plus));
                account.groups.drop_writers(&gone).await;
                reads
            }
            () = async { settle.as_mut().expect("guarded").await }, if settle.is_some() => {
                settle = None;
                watch.settled(&listed(&shared, &account, &plus))
            }
            () = async { retry.as_mut().expect("guarded").await }, if retry.is_some() => {
                retry = None;
                retried = true;
                watch.retry(&listed(&shared, &account, &plus))
            }
        };
        if reads.is_empty() || plus.link_generation() != gen {
            continue;
        }
        let u = match under(&shared, &account, &plus) {
            Ok(u) => u,
            // No list in force: nothing is read, the writers stay dirty.
            Err(_) => continue,
        };
        let still = || plus.link_generation() == u.gen && plus.endpoint_id() == Some(u.link);
        let dir = PlusDir {
            plus: &plus,
            link: u.link,
            still: &still,
        };
        let run = Run {
            dir: &dir,
            view: &u.view,
            agreement: &u.agreement,
            link: u.link,
            key: &u.key,
            still: &still,
        };
        let ids: Vec<EndpointId> = reads.iter().copied().map(EndpointId).collect();
        let answer = account.groups.read(&run, Some(&ids)).await;
        if plus.link_generation() != gen {
            // Unlinked or switched meanwhile: the result is the old link's.
            continue;
        }
        match answer {
            Ok(pass) => {
                for r in pass.writers {
                    let ok = r.state != crate::plus::groups_slots::ReadState::Incomplete;
                    let w = r.writer.endpoint.0;
                    watch.done(w, ok);
                    if ok {
                        shared.event(changed_event(&w, watch.seq(&w), &u.tag, u.gen));
                    }
                }
            }
            Err(GroupsError::RateLimited(after)) if !retried => {
                retry = Some(Box::pin(tokio::time::sleep(Duration::from_secs(after))));
            }
            // Kept dirty: read again on the next trigger.
            Err(_) => {}
        }
    }
}
