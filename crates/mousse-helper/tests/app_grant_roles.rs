//! Grant roles on the app channel (`docs/pairing-flow-design.md` §8):
//! choosing the role at invitation, approval and `grant.add`, editing it in
//! place with `grant.set_role` while the connection and the calls on it go
//! on, what follows the role at once, and serving a role other than `owner`
//! only to an app that opted in.
//! The check cell `pairing-roles.grant-roles` runs this file.
//!
//! A is the host; B (and C) joined it.

mod common;
#[path = "common/relay.rs"]
mod relay_fixture;

use std::path::Path;
use std::time::Duration;

use common::*;
use serde_json::{json, Value};

/// `hello` as a 1.2 app that takes `grant-roles`.
fn hello_roles(app: &mut App) {
    let name = app.name.clone();
    let reply = app.call(
        "hello",
        json!({"proto": [1, 4], "name": name, "features": ["grant-roles"]}),
    );
    app.identity = reply["identity"].as_str().unwrap().to_owned();
}

/// A started as a 1.2 app that takes `grant-roles`, and B as a plain app.
fn started(tag: &str) -> (Endpoint, App, Endpoint, App) {
    let a_end = Endpoint::init(&format!("{tag}a"));
    let b_end = Endpoint::init(&format!("{tag}b"));
    let mut a = a_end.app("hostA", &[]);
    hello_roles(&mut a);
    let mut b = b_end.app("peerB", &[]);
    b.hello();
    (a_end, a, b_end, b)
}

/// What pairing in person with roles gave.
struct Paired {
    enrolled: Value,
    join: Value,
    a_conn: u64,
    b_conn: u64,
}

/// B joins A in person: A invites with `invite` (if any) and answers yes
/// with `answer` (if any).
fn pair_as(a: &mut App, b: &mut App, invite: Option<&str>, answer: Option<&str>) -> Paired {
    let fields = match invite {
        Some(role) => json!({"way": "lan", "role": role}),
        None => json!({"way": "lan"}),
    };
    pair_with(a, b, fields, answer)
}

/// [`pair_as`], with A's `invite.create` taking `fields`.
fn pair_with(a: &mut App, b: &mut App, fields: Value, answer: Option<&str>) -> Paired {
    let created = a.call("invite.create", fields);
    let invitation = created["invitation"].as_str().unwrap().to_owned();
    let join_id = b.start("join", json!({"ticket": created["uri"], "pinned": true}));
    let approval = a.event("approval", |m| m["invitation"] == invitation.as_str());
    let mut fields = json!({"request": approval["request"], "yes": true});
    if let Some(role) = answer {
        fields["role"] = json!(role);
    }
    a.call("approval.answer", fields);
    let join = b.reply(join_id);
    assert!(join.get("error").is_none(), "join: {join}");
    let enrolled = a.event("enrolled", |m| m["invitation"] == invitation.as_str());
    let identity = b.identity.clone();
    let a_conn = a.wait("the pairing connection on A", WAIT, |st| {
        st.messages
            .iter()
            .rev()
            .find(|m| {
                m["ev"] == "conn.up" && m["dir"] == "in" && m["identity"] == identity.as_str()
            })
            .map(|m| m["conn"].as_u64().unwrap())
    });
    Paired {
        b_conn: join["conn"].as_u64().unwrap(),
        enrolled,
        join,
        a_conn,
    }
}

/// `identity`'s grant on `app`, as `grants.list` shows it.
fn grant_of(app: &mut App, identity: &str) -> Value {
    app.call("grants.list", json!({}))["grants"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["identity"] == identity)
        .cloned()
        .unwrap_or(Value::Null)
}

/// `app`'s connections stood since it paired: `n` came up, none went down,
/// and no call was reset.
fn assert_undisturbed(app: &App, n: usize) {
    assert_eq!(app.events("conn.up").len(), n, "a connection came up");
    for ev in ["conn.down", "stream.reset"] {
        assert_eq!(app.events(ev), Vec::<Value>::new());
    }
}

/// `grant.set_role` of `identity`'s grant on `app`, from what it is now.
fn set_role(app: &mut App, identity: &str, role: &str) {
    let g = grant_of(app, identity);
    let edited = app.call(
        "grant.set_role",
        json!({"grant": g["grant"], "expected_revision": g["revision"], "role": role}),
    );
    let revision = g["revision"].as_u64().unwrap() + 1;
    assert_eq!(
        edited,
        json!({"re": edited["re"], "grant": g["grant"], "role": role, "revision": revision, "changed": true})
    );
    let changed = app.event("grant.role_changed", |m| {
        m["grant"] == g["grant"] && m["revision"] == revision
    });
    assert_eq!(changed["role"], role);
}

/// `bytes` more on the call `from` opened as `sent` reach `to`'s end `got`.
fn carries(from: &App, sent: u32, to: &App, got: u32, bytes: &[u8]) {
    let before = to.st().rx.get(&got).map_or(0, |rx| rx.bytes.len());
    from.send(sent, bytes, false);
    to.wait("the call's bytes", WAIT, |st| {
        let rx = st.rx.get(&got)?;
        (rx.bytes.get(before..)? == bytes).then_some(())
    });
}

/// The `stream.incoming` on `app` for its `n`th stream on `conn`.
fn incoming(app: &App, conn: u64, n: usize) -> Value {
    app.wait("stream.incoming", WAIT, |st| {
        st.messages
            .iter()
            .filter(|m| m["ev"] == "stream.incoming" && m["conn"] == conn)
            .nth(n)
            .cloned()
    })
}

#[test]
fn the_role_chosen_with_the_answer_is_the_grants_role() {
    let (_ae, mut a, _be, mut b) = started("grra");
    let p = pair_as(&mut a, &mut b, Some("client"), Some("member"));
    assert_eq!(p.enrolled["role"], "member", "{}", p.enrolled);
    assert_eq!(p.join["role"], "member", "{}", p.join);
    let g = grant_of(&mut a, &b.identity);
    assert_eq!((&g["role"], &g["revision"]), (&json!("member"), &json!(1)));
}

/// A "Send link" invitation made with a role other than `owner` enrolls
/// with that role: the grant, `enrolled` and the joiner's reply carry it.
#[test]
fn a_link_invitation_keeps_its_role_on_enrollment() {
    let (_ae, mut a, _be, mut b) = started("grrl2");
    let invite = a.call(
        "invite.create",
        json!({"kind": "link", "role": "viewer", "way": "lan"}),
    );
    let inv = invite["invitation"].as_str().unwrap().to_owned();
    let route = invite["routes"][0].as_str().unwrap().to_owned();
    let id = b.start(
        "join",
        json!({"ticket": invite["uri"], "arrival": "link", "approved": [route]}),
    );
    b.event("join.code_needed", |m| m["invitation"] == inv.as_str());
    b.call(
        "join.code",
        json!({"invitation": inv, "code": invite["code"]}),
    );
    let join = b.reply(id);
    assert_eq!(join["role"], "viewer", "{join}");
    let enrolled = a.event("enrolled", |m| m["invitation"] == inv.as_str());
    assert_eq!(enrolled["role"], "viewer", "{enrolled}");
    let g = grant_of(&mut a, &b.identity);
    assert_eq!((&g["role"], &g["revision"]), (&json!("viewer"), &json!(1)));
}

/// `role` is checked with or without a way, and the invitation carries
/// it: in person to the enrollment and the grant, and as a link through
/// the code.
#[test]
fn a_selected_invitation_carries_its_role_like_an_unselected_one() {
    let (_ae, mut a, _be, mut b) = started("grrw");
    for fields in [
        json!({"role": "Not A Role"}),
        json!({"role": 7}),
        json!({"way": "lan", "role": "Not A Role"}),
        json!({"way": "lan", "role": 7}),
    ] {
        let reply = a.request("invite.create", fields.clone());
        assert_eq!(reply["error"], "bad_request", "{fields}: {reply}");
    }
    let p = pair_with(
        &mut a,
        &mut b,
        json!({"way": "lan", "role": "viewer"}),
        None,
    );
    assert_eq!(p.join["role"], "viewer", "{}", p.join);
    assert_eq!(p.enrolled["role"], "viewer", "{}", p.enrolled);
    let g = grant_of(&mut a, &b.identity);
    assert_eq!((&g["role"], &g["revision"]), (&json!("viewer"), &json!(1)));
    // A link ticket of the chosen way.
    let c_end = Endpoint::init("grrwc");
    let mut c = c_end.app("peerC", &[]);
    c.hello();
    let invite = a.call(
        "invite.create",
        json!({"kind": "link", "way": "lan", "role": "member"}),
    );
    assert_eq!(invite["ways"], json!(["lan"]), "{invite}");
    let inv = invite["invitation"].as_str().unwrap().to_owned();
    let route = invite["routes"][0].as_str().unwrap().to_owned();
    let id = c.start(
        "join",
        json!({"ticket": invite["uri"], "arrival": "link", "approved": [route]}),
    );
    c.event("join.code_needed", |m| m["invitation"] == inv.as_str());
    c.call(
        "join.code",
        json!({"invitation": inv, "code": invite["code"]}),
    );
    assert_eq!(c.reply(id)["role"], "member");
    let enrolled = a.event("enrolled", |m| m["invitation"] == inv.as_str());
    assert_eq!(enrolled["role"], "member", "{enrolled}");
    assert_eq!(grant_of(&mut a, &c.identity)["role"], "member");
}

#[test]
fn without_a_chosen_role_the_grant_takes_the_invitations() {
    let (_ae, mut a, _be, mut b) = started("grrb");
    let p = pair_as(&mut a, &mut b, Some("client"), None);
    assert_eq!(p.enrolled["role"], "client", "{}", p.enrolled);
    assert_eq!(grant_of(&mut a, &b.identity)["role"], "client");
}

#[test]
fn a_bad_answer_is_refused_and_leaves_the_request_waiting() {
    let (_ae, mut a, _be, mut b) = started("grrc");
    let created = a.call("invite.create", json!({"way": "lan"}));
    let invitation = created["invitation"].as_str().unwrap().to_owned();
    let join_id = b.start("join", json!({"ticket": created["uri"], "pinned": true}));
    let approval = a.event("approval", |m| m["invitation"] == invitation.as_str());
    let request = approval["request"].clone();
    for bad in [
        json!({"request": request, "yes": false, "role": "member"}),
        json!({"request": request, "yes": true, "role": "Not A Role"}),
        json!({"request": request, "yes": true, "role": 7}),
    ] {
        let reply = a.request("approval.answer", bad.clone());
        assert_eq!(reply["error"], "bad_request", "{bad}: {reply}");
    }
    a.call(
        "approval.answer",
        json!({"request": request, "yes": true, "role": "viewer"}),
    );
    assert!(b.reply(join_id).get("error").is_none());
    let enrolled = a.event("enrolled", |m| m["invitation"] == invitation.as_str());
    assert_eq!(enrolled["role"], "viewer");
}

#[test]
fn grant_add_takes_a_role_and_never_changes_an_existing_grant() {
    let (_ae, mut a, _be, b) = started("grrd");
    let made = a.call(
        "grant.add",
        json!({"identity": b.identity, "name": "peerB", "role": "viewer"}),
    );
    assert_eq!(
        (&made["role"], &made["already"]),
        (&json!("viewer"), &json!(false))
    );
    let again = a.call(
        "grant.add",
        json!({"identity": b.identity, "name": "peerB", "role": "owner"}),
    );
    assert_eq!(
        (&again["role"], &again["already"]),
        (&json!("viewer"), &json!(true))
    );
    assert_eq!(again["grant"], made["grant"]);
    let bad = a.request(
        "grant.add",
        json!({"identity": b.identity, "name": "peerB", "role": ""}),
    );
    assert_eq!(bad["error"], "bad_request", "{bad}");
}

/// A call is open in each direction on one connection, and each side edits
/// what it gives the other, from owner to work and back. The connection
/// stays the same one and both calls go on carrying bytes, on both sides.
/// Only a removal ends them. Control `role-edit-cuts-calls`.
#[test]
fn a_role_edit_keeps_the_connection_and_the_calls_both_ways() {
    let (_ae, mut a, be, b) = started("grre");
    drop(b);
    let mut b = be.app("peerB", &[]);
    hello_roles(&mut b);
    let p = pair_as(&mut a, &mut b, None, None);
    b.call(
        "grant.add",
        json!({"identity": a.identity, "name": "hostA"}),
    );
    let from_b = b.open(p.b_conn, "mousse.rpc", "interactive");
    let at_a = a.incoming(p.a_conn, 0);
    a.accept(at_a);
    a.credit(at_a, 1 << 18);
    let from_a = a.open(p.a_conn, "mousse.rpc", "interactive");
    let at_b = b.incoming(p.b_conn, 0);
    b.accept(at_b);
    b.credit(at_b, 1 << 18);
    let ups = (a.events("conn.up").len(), b.events("conn.up").len());
    let (a_identity, b_identity) = (a.identity.clone(), b.identity.clone());

    for role in ["work", "owner"] {
        set_role(&mut a, &b_identity, role);
        set_role(&mut b, &a_identity, role);
        carries(&b, from_b, &a, at_a, format!("b as {role}").as_bytes());
        carries(&a, from_a, &b, at_b, format!("a as {role}").as_bytes());
        // A call opened now names the role as it is now.
        let next = b.open(p.b_conn, "mousse.rpc", "interactive");
        let n = a.events("stream.incoming").len();
        b.send(next, b"next", true);
        let latest = a.wait("the next call", WAIT, |st| {
            let mut all = st.messages.iter().filter(|m| m["ev"] == "stream.incoming");
            all.next_back().filter(|m| m["role"] == role).cloned()
        });
        assert_eq!(latest["conn"], p.a_conn, "{latest} after {n}");
    }
    std::thread::sleep(Duration::from_millis(1500));
    assert_undisturbed(&a, ups.0);
    assert_undisturbed(&b, ups.1);

    let grant = grant_of(&mut a, &b_identity)["grant"].clone();
    a.call("grant.remove", json!({"grant": grant}));
    let down = a.event("conn.down", |m| m["conn"] == p.a_conn);
    assert_eq!(down["reason"], "grant_revoked", "{down}");
}

/// B's caller key on A, and the pair secret A answered it with, belong to
/// B's grant, which an edit keeps in place: after the edit A holds the same
/// key with the same salt (so the same pair secret), and B the same sealed
/// secret, without a new `peer.keys`.
#[test]
fn an_edit_keeps_the_caller_key_and_the_pair_secret() {
    let relay = relay_fixture::TestRelay::start();
    let (ae, mut a, be, mut b) = started("grrs");
    let enrolled = a.call("relay.enroll", json!({"link": relay.link()}));
    assert_eq!(enrolled["relay"]["state"], "registered", "{enrolled}");
    pair_as(&mut a, &mut b, None, None);
    // B may come in through the relay too, so its key is listed there.
    set_ways(&mut a, &b.identity, &["lan", "relay"]);
    b.event("peer.keys", |m| m["identity"] == a.identity.as_str());
    let a_identity = a.identity.clone();
    let keys = || -> Vec<Value> {
        let file: Value =
            serde_json::from_slice(&std::fs::read(ae.dir.join("relay-grants.json")).unwrap())
                .unwrap();
        file["keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| json!([k["grant"], k["identity"], k["caller"], k["salt"]]))
            .collect()
    };
    let secret = || -> Value {
        let file: Value =
            serde_json::from_slice(&std::fs::read(be.dir.join("relay-peers.json")).unwrap())
                .unwrap();
        file["peers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["identity"] == a_identity.as_str())
            .map(|p| p["pair_secret"].clone())
            .unwrap_or(Value::Null)
    };
    let (keys_before, secret_before) = (keys(), secret());
    assert_eq!(keys_before.len(), 1, "{keys_before:?}");
    assert!(secret_before.is_string(), "{secret_before}");

    let row = grant_of(&mut a, &b.identity);
    let grant = row["grant"].clone();
    a.call(
        "grant.set_role",
        json!({"grant": grant, "expected_revision": row["revision"], "role": "member"}),
    );
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(keys(), keys_before);
    assert_eq!(secret(), secret_before);
    assert_eq!(b.events("peer.keys").len(), 1);
    let g = grant_of(&mut a, &b.identity);
    assert_eq!(
        (&g["grant"], &g["relay"]),
        (&grant, &json!("listed")),
        "{g}"
    );
}

/// While a removal that failed to save holds networking paused, a role
/// edit is refused as `paused` and changes nothing.
#[test]
fn a_role_edit_while_a_removal_is_not_saved_is_paused() {
    let (ae, mut a, _be, mut b) = started("grrp");
    pair_as(&mut a, &mut b, None, None);
    let (_ce, mut c) = {
        let end = Endpoint::init("grrpc");
        let mut app = end.app("peerC", &[]);
        app.hello();
        (end, app)
    };
    pair_as(&mut a, &mut c, None, None);
    let grant_b = grant_of(&mut a, &b.identity)["grant"].clone();
    let grant_c = grant_of(&mut a, &c.identity)["grant"].clone();
    // The grant table cannot be written: a directory is in its way.
    let table = ae.dir.join("grants.json");
    std::fs::remove_file(&table).unwrap();
    std::fs::create_dir_all(table.join("in-the-way")).unwrap();
    let removed = a.call("grant.remove", json!({"grant": grant_c}));
    assert_eq!(removed["paused"], true, "{removed}");
    let reply = a.request(
        "grant.set_role",
        json!({"grant": grant_b, "expected_revision": 1, "role": "member"}),
    );
    assert_eq!(reply["error"], "paused", "{reply}");
    let g = grant_of(&mut a, &b.identity);
    assert_eq!((&g["role"], &g["revision"]), (&json!("owner"), &json!(1)));
}

/// B joined A as `member` and opened a call on its connection to A. A
/// runs `op` (`grant.remove` or `grant.revoke_local`) on B's grant. With
/// an app that took `grant-roles` (`opted`), the call it got is reset
/// `GRANT_REVOKED` (a removal, not an edit's `CANCELLED`) before the
/// reply; with one that did not, the call never reached it. Either way
/// the grant is gone, and a role edit after it finds no grant, brings
/// nothing back and announces no change.
fn a_restricted_grant_ends_by(tag: &str, op: &str, opted: bool) {
    let a_end = Endpoint::init(&format!("{tag}a"));
    let b_end = Endpoint::init(&format!("{tag}b"));
    let mut a = a_end.app("hostA", &[]);
    if opted {
        hello_roles(&mut a);
    } else {
        let reply = a.call("hello", json!({"proto": [1, 4], "name": "hostA"}));
        a.identity = reply["identity"].as_str().unwrap().to_owned();
    }
    let mut b = b_end.app("peerB", &[]);
    b.hello();
    let p = pair_as(&mut a, &mut b, Some("member"), None);
    let g = grant_of(&mut a, &b.identity);
    assert_eq!(
        (&g["role"], &g["revision"]),
        (&json!("member"), &json!(1)),
        "{g}"
    );
    let grant = g["grant"].clone();
    let h = b.open(p.b_conn, "mousse.rpc", "interactive");
    b.send(h, b"a call", false);
    let served = if opted {
        let at_a = incoming(&a, p.a_conn, 0);
        assert_eq!(at_a["role"], "member", "{at_a}");
        Some(at_a["handle"].clone())
    } else {
        let reset = b.event("stream.reset", |m| m["handle"] == h);
        assert_eq!(reset["code"], "refused_stream", "{reset}");
        None
    };

    let id = a.start(op, json!({"grant": grant}));
    let reply = a.reply(id);
    assert_eq!(reply["removed"], true, "{op}: {reply}");
    if let Some(served) = served {
        // The call ends with its own reset, or with its connection when
        // that ends first; either before the reply.
        let (ended, how, replied) = a.wait("the call's end and the reply", WAIT, |st| {
            let ended = st.messages.iter().position(|m| {
                (m["ev"] == "stream.reset" && m["handle"] == served)
                    || (m["ev"] == "conn.down" && m["conn"] == p.a_conn)
            })?;
            let replied = st
                .messages
                .iter()
                .position(|m| m.get("re") == Some(&json!(id)))?;
            Some((ended, st.messages[ended].clone(), replied))
        });
        assert!(ended < replied, "{op} replied before the call ended");
        let code = if how["ev"] == "stream.reset" {
            &how["code"]
        } else {
            &how["reason"]
        };
        assert_eq!(code, "grant_revoked", "{op}: {how}");
    } else {
        assert!(
            a.events("stream.incoming").is_empty(),
            "{:?}",
            a.events("stream.incoming")
        );
    }
    let down = a.event("conn.down", |m| m["conn"] == p.a_conn);
    assert_eq!(down["reason"], "grant_revoked", "{down}");

    let edit = a.request(
        "grant.set_role",
        json!({"grant": grant, "expected_revision": 1, "role": "owner"}),
    );
    assert_eq!(edit["error"], "no_grant", "{edit}");
    assert_eq!(grant_of(&mut a, &b.identity), Value::Null);
    assert!(a.events("grant.role_changed").is_empty());
}

#[test]
fn a_local_revocation_of_a_restricted_grant_resets_its_calls_first_and_no_edit_revives_it() {
    a_restricted_grant_ends_by("grrlv", "grant.revoke_local", true);
}

#[test]
fn a_removal_of_a_restricted_grant_resets_its_calls_first_and_no_edit_revives_it() {
    a_restricted_grant_ends_by("grrrm", "grant.remove", true);
}

#[test]
fn a_restricted_grant_revoked_under_an_app_that_did_not_opt_in_stays_gone() {
    a_restricted_grant_ends_by("grrln", "grant.revoke_local", false);
}

/// A grants B `member` and edits it to `viewer` (revision 2). Then A joins
/// B by a link of B's: A's completion record of that pairing is written
/// and replayed, by the join and again by `join.status`. It holds A's way
/// to B only, so B's grant on A keeps its role and revision.
#[test]
fn a_link_completion_replay_leaves_the_peers_grant_here_as_it_was() {
    let (_ae, mut a, _be, mut b) = started("grrcr");
    pair_as(&mut a, &mut b, Some("member"), None);
    let grant = grant_of(&mut a, &b.identity)["grant"].clone();
    a.call(
        "grant.set_role",
        json!({"grant": grant, "expected_revision": 1, "role": "viewer"}),
    );
    let mine = |a: &mut App, b: &App| {
        let g = grant_of(a, &b.identity);
        json!([g["grant"], g["role"], g["revision"]])
    };
    let before = mine(&mut a, &b);
    assert_eq!(before, json!([grant, "viewer", 2]));

    let invite = b.call("invite.create", json!({"kind": "link", "way": "lan"}));
    let inv = invite["invitation"].as_str().unwrap().to_owned();
    let route = invite["routes"][0].as_str().unwrap().to_owned();
    let id = a.start(
        "join",
        json!({"ticket": invite["uri"], "arrival": "link", "approved": [route]}),
    );
    a.event("join.code_needed", |m| m["invitation"] == inv.as_str());
    a.call(
        "join.code",
        json!({"invitation": inv, "code": invite["code"]}),
    );
    let join = a.reply(id);
    assert!(join.get("error").is_none(), "join: {join}");
    assert_eq!(mine(&mut a, &b), before);
    let status = a.call("join.status", json!({"ticket_hash": join["ticket_hash"]}));
    assert_eq!(status["done"]["identity"], b.identity.as_str(), "{status}");
    assert_eq!(mine(&mut a, &b), before);
    assert_eq!(a.events("grant.role_changed").len(), 1);
}

#[test]
fn a_stale_revision_is_refused_and_the_same_role_is_no_change() {
    let (_ae, mut a, _be, mut b) = started("grrf");
    pair_as(&mut a, &mut b, None, None);
    let grant = grant_of(&mut a, &b.identity)["grant"].clone();
    a.call(
        "grant.set_role",
        json!({"grant": grant, "expected_revision": 1, "role": "member"}),
    );
    let stale = a.request(
        "grant.set_role",
        json!({"grant": grant, "expected_revision": 1, "role": "owner"}),
    );
    assert_eq!(stale["error"], "revision_conflict", "{stale}");
    let g = grant_of(&mut a, &b.identity);
    assert_eq!((&g["role"], &g["revision"]), (&json!("member"), &json!(2)));
    let same = a.call(
        "grant.set_role",
        json!({"grant": grant, "expected_revision": 2, "role": "member"}),
    );
    assert_eq!(
        (&same["changed"], &same["revision"]),
        (&json!(false), &json!(2))
    );
    for (bad, code) in [
        (
            json!({"grant": 999, "expected_revision": 1, "role": "member"}),
            "no_grant",
        ),
        (json!({"grant": grant, "role": "member"}), "bad_request"),
        (
            json!({"grant": grant, "expected_revision": 2, "role": "Member"}),
            "bad_request",
        ),
        (
            json!({"grant": grant, "expected_revision": 2, "role": "member", "why": "x"}),
            "bad_request",
        ),
    ] {
        let reply = a.request("grant.set_role", bad.clone());
        assert_eq!(reply["error"], code, "{bad}: {reply}");
    }
}

/// B calls A as an owner, and B's grant on A is narrowed: an app that did
/// not opt in to `grant-roles` cannot tell what B may do from then on, so
/// the call ends before the edit is answered, and it never gets another.
/// The connection stays.
fn refused_to(a: &mut App, b: &mut App) {
    let p = pair_as(a, b, None, None);
    let open = b.open(p.b_conn, "mousse.rpc", "interactive");
    let served = a.incoming(p.a_conn, 0);
    set_role(a, &b.identity.clone(), "member");
    let ended = a.events("stream.reset");
    assert_eq!(ended.len(), 1, "{ended:?}");
    assert_eq!(
        (&ended[0]["handle"], &ended[0]["code"]),
        (&json!(served), &json!("cancelled"))
    );
    let reset = b.event("stream.reset", |m| m["handle"] == open);
    assert_eq!(reset["code"], "cancelled", "{reset}");

    let h = b.open(p.b_conn, "mousse.rpc", "interactive");
    b.send(h, b"for an owner only", true);
    let reset = b.event("stream.reset", |m| m["handle"] == h);
    assert_eq!(reset["code"], "refused_stream", "{reset}");
    assert_eq!(a.events("stream.incoming").len(), 1);
    assert!(a.events("conn.down").is_empty());
}

#[test]
fn a_1_2_app_that_did_not_opt_in_never_gets_streams_of_a_restricted_grant() {
    let a_end = Endpoint::init("grrha");
    let b_end = Endpoint::init("grrhb");
    let mut a = a_end.app("hostA", &[]);
    let reply = a.call("hello", json!({"proto": [1, 4], "name": "hostA"}));
    a.identity = reply["identity"].as_str().unwrap().to_owned();
    let mut b = b_end.app("peerB", &[]);
    b.hello();
    refused_to(&mut a, &mut b);
}

/// The other direction: B's app did not opt in to `grant-roles`, and B
/// grants A the role `member`. A call A opens on B's connection to it is
/// refused, and B's app never gets it.
#[test]
fn a_call_from_the_host_under_a_restricted_grant_is_refused_to_an_app_that_did_not_opt_in() {
    let (_ae, mut a, _be, mut b) = started("grrm");
    let p = pair_as(&mut a, &mut b, None, None);
    let added = b.call(
        "grant.add",
        json!({"identity": a.identity, "name": "hostA", "role": "member"}),
    );
    assert_eq!(added["role"], "member", "{added}");
    let h = b.open(p.b_conn, "mousse.rpc", "interactive");
    b.send(h, b"first", true);
    incoming(&a, p.a_conn, 0);
    let call = a.open(p.a_conn, "mousse.rpc", "interactive");
    a.send(call, b"for an owner only", false);
    let reset = a.event("stream.reset", |m| m["handle"] == call);
    assert_eq!(reset["code"], "refused_stream", "{reset}");
    assert!(
        b.events("stream.incoming").is_empty(),
        "{:?}",
        b.events("stream.incoming")
    );
}

/// Streams in both directions carry the grant they are served under: on
/// A, B's grant there; on B, its grant for A.
#[test]
fn every_stream_carries_its_grant_role_and_revision() {
    let (_ae, mut a, _be, mut b) = started("grri");
    let p = pair_as(&mut a, &mut b, None, Some("member"));
    let added = b.call(
        "grant.add",
        json!({"identity": a.identity, "name": "hostA", "role": "owner"}),
    );
    let h = b.open(p.b_conn, "mousse.rpc", "interactive");
    b.send(h, b"to A", true);
    let at_a = incoming(&a, p.a_conn, 0);
    let grant_b = grant_of(&mut a, &b.identity)["grant"].clone();
    assert_eq!(
        (&at_a["grant"], &at_a["role"], &at_a["revision"]),
        (&grant_b, &json!("member"), &json!(1)),
        "{at_a}"
    );
    let h = a.open(p.a_conn, "mousse.rpc", "interactive");
    a.send(h, b"to B", true);
    let at_b = incoming(&b, p.b_conn, 0);
    assert_eq!(
        (&at_b["grant"], &at_b["role"], &at_b["revision"]),
        (&added["grant"], &json!("owner"), &json!(1)),
        "{at_b}"
    );
}

/// A's app has stopped reading: B's bulk fills what A's helper writes to
/// it, and a second stream B opens is announced behind it. A turns off the
/// way B came in on meanwhile. Once A reads again, the cut stream's
/// announcement never arrives: the app hears of no stream after its
/// connection is gone, and of no reset for a stream it never saw.
#[test]
fn an_announcement_waiting_on_a_cut_path_never_reaches_the_app() {
    let (_ae, mut a, _be, mut b) = started("grrq");
    let p = pair_as(&mut a, &mut b, None, None);
    let bulk = b.open(p.b_conn, "mousse.blob", "bulk");
    let first = a.incoming(p.a_conn, 0);
    a.accept(first);
    a.credit(first, 16 << 20);
    a.pause();
    let size = 6 << 20;
    b.send(bulk, &pattern(size, 7), false);
    b.wait("the bulk to go", WAIT, |st| {
        (st.tx[&bulk].sent == size as u64).then_some(())
    });
    std::thread::sleep(Duration::from_millis(500));
    let late = b.open(p.b_conn, "mousse.rpc", "interactive");
    b.send(late, b"late", false);
    std::thread::sleep(Duration::from_millis(500));
    let cut = a.start(
        "peer.set_ways",
        json!({"identity": b.identity, "ways": ["relay"]}),
    );
    std::thread::sleep(Duration::from_millis(1000));
    a.resume();
    let reply = a.reply(cut);
    assert_eq!(reply["error"], json!(null), "{reply}");
    a.event("conn.down", |m| m["conn"] == p.a_conn);
    let announced: Vec<Value> = a
        .events("stream.incoming")
        .into_iter()
        .filter(|m| m["conn"] == p.a_conn)
        .collect();
    assert_eq!(
        announced.len(),
        1,
        "a stream cut with its connection was announced: {announced:?}"
    );
    let resets: Vec<Value> = a
        .events("stream.reset")
        .into_iter()
        .filter(|m| m["handle"] != json!(first))
        .collect();
    assert!(resets.is_empty(), "{resets:?}");
}

/// A opens a call on B's connection to it just before B turns off the way
/// it runs over; B's helper has accepted the call and not served it yet (a
/// test hold keeps it there, and keeps the closed connection's entry). A
/// still holds its grant, but that path is cut: the call is never delivered
/// on it.
#[test]
fn a_call_waiting_on_a_cut_path_is_never_delivered() {
    let a_end = Endpoint::init("grrka");
    let b_end = Endpoint::init("grrkb");
    let mut a = a_end.app("hostA", &[]);
    hello_roles(&mut a);
    let mut b = b_end.app_raw(
        "peerB",
        &[],
        0,
        &[
            ("MOUSSE_HELPER_TEST_STREAM_HOLD_MS", Path::new("1500")),
            ("MOUSSE_HELPER_TEST_DOWN_HOLD_MS", Path::new("5000")),
        ],
    );
    hello_roles(&mut b);
    let p = pair_as(&mut a, &mut b, None, None);
    b.call(
        "grant.add",
        json!({"identity": a.identity, "name": "hostA"}),
    );
    let h = b.open(p.b_conn, "mousse.rpc", "interactive");
    b.send(h, b"first", true);
    incoming(&a, p.a_conn, 0);
    let call = a.open(p.a_conn, "mousse.rpc", "interactive");
    a.send(call, b"late call", false);
    std::thread::sleep(Duration::from_millis(300));
    set_ways(&mut b, &a.identity, &["relay"]);
    // Past the hold, while B still keeps the closed connection's entry.
    std::thread::sleep(Duration::from_millis(2500));
    let delivered: Vec<Value> = b
        .events("stream.incoming")
        .into_iter()
        .filter(|m| m["conn"] == p.b_conn)
        .collect();
    assert!(
        delivered.is_empty(),
        "a call was delivered on a cut path: {delivered:?}"
    );
}

#[test]
fn a_role_edit_survives_a_restart() {
    let (a_end, mut a, _be, mut b) = started("grrk");
    pair_as(&mut a, &mut b, None, None);
    let grant = grant_of(&mut a, &b.identity)["grant"].clone();
    a.call(
        "grant.set_role",
        json!({"grant": grant, "expected_revision": 1, "role": "viewer"}),
    );
    a.kill();
    drop(a);
    let mut a = a_end.app("hostA", &[]);
    hello_roles(&mut a);
    let g = grant_of(&mut a, &b.identity);
    assert_eq!(
        (&g["grant"], &g["role"], &g["revision"]),
        (&grant, &json!("viewer"), &json!(2)),
        "{g}"
    );
}

/// Whether `admin`'s stored grant lists from `host` name `device`.
fn plan_names(admin: &mut App, host: &str, device: &str) -> bool {
    let plan = admin.call("removal.plan", json!({"identity": device}));
    plan["hosts"]
        .as_array()
        .unwrap()
        .iter()
        .any(|h| h["host"] == host && h["grant"].is_u64())
}

/// Wait until `admin`'s stored grant list from `host` names `device`.
fn plan_comes_to_name(admin: &mut App, host: &str, device: &str) {
    let deadline = std::time::Instant::now() + WAIT;
    while !plan_names(admin, host, device) {
        assert!(
            std::time::Instant::now() < deadline,
            "no list from the host"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// A new device `name` that `a` lets in, kept for as long as the test needs
/// its identity.
fn let_in(a: &mut App, name: &str) -> (Endpoint, App, String) {
    let end = Endpoint::init(name);
    let mut app = end.app(name, &[]);
    app.hello();
    let identity = app.identity.clone();
    a.call("grant.add", json!({"identity": identity, "name": name}));
    (end, app, identity)
}

/// B, an owner, gets A's grant list on `mousse-grants`. Once A narrows B's
/// grant, the open list ends and B gets none again: a grant made after the
/// edit never reaches it. Once A makes it an owner again it has the list
/// back. All on one connection, with B's call to A open throughout.
/// Controls `demoted-owner-keeps-grants` and `widened-owner-waits`.
#[test]
fn the_grant_list_follows_the_role_without_a_new_connection() {
    let (_ae, mut a, _be, mut b) = started("grrl");
    let p = pair_as(&mut a, &mut b, None, None);
    let (_ce, _c, phone) = let_in(&mut a, "grrlc");
    // B opens a stream so A may open `mousse-grants` (wire.md 8, step 4).
    let call = b.open(p.b_conn, "mousse.hello", "interactive");
    let served = a.incoming(p.a_conn, 0);
    a.accept(served);
    a.credit(served, 1 << 16);
    let ups = (a.events("conn.up").len(), b.events("conn.up").len());
    let (host, admin) = (a.identity.clone(), b.identity.clone());
    plan_comes_to_name(&mut b, &host, &phone);

    set_role(&mut a, &admin, "member");
    let (_de, _d, tablet) = let_in(&mut a, "grrld");
    std::thread::sleep(Duration::from_secs(2));
    assert!(
        !plan_names(&mut b, &host, &tablet),
        "a demoted owner got a grant list made after the edit"
    );

    set_role(&mut a, &admin, "owner");
    plan_comes_to_name(&mut b, &host, &tablet);
    // And again at once, over and over: the last role counts.
    for role in ["member", "owner", "member", "owner"] {
        set_role(&mut a, &admin, role);
    }
    let (_ee, _e, laptop) = let_in(&mut a, "grrle");
    plan_comes_to_name(&mut b, &host, &laptop);
    carries(&b, call, &a, served, b"still here");
    assert_undisturbed(&a, ups.0);
    assert_undisturbed(&b, ups.1);
}

/// B paired with A as `member`. A makes it an owner: B gets A's grant list
/// on the connection it has and keeps it, also after a restart of both, so
/// it can remove a device on A. Control `widened-list-dropped`.
#[test]
fn a_device_made_an_owner_can_remove_on_the_host() {
    let (ae, mut a, be, mut b) = started("grrw");
    let p = pair_as(&mut a, &mut b, None, Some("member"));
    let (_ce, _c, phone) = let_in(&mut a, "grrwc");
    b.open(p.b_conn, "mousse.hello", "interactive");
    let (host, admin) = (a.identity.clone(), b.identity.clone());
    std::thread::sleep(Duration::from_secs(1));
    assert!(!plan_names(&mut b, &host, &phone), "a member got the list");

    set_role(&mut a, &admin, "owner");
    plan_comes_to_name(&mut b, &host, &phone);
    assert!(b.events("conn.down").is_empty());

    a.kill();
    b.kill();
    let mut a = ae.app("hostA", &[]);
    hello_roles(&mut a);
    let mut b = be.app("peerB", &[]);
    b.hello();
    assert!(
        plan_names(&mut b, &host, &phone),
        "forgotten at the restart"
    );
    assert_eq!(grant_of(&mut a, &admin)["role"], "owner");
}

/// B, an owner of A, has A's list and signs a removal of C right after A
/// narrowed B's grant. It goes out on the connection that stayed, and A
/// refuses it: C keeps its grant. Once B is an owner again, a removal it
/// signs is applied, on the same connection. Control
/// `demoted-signer-removes`.
#[test]
fn a_removal_signed_right_after_the_narrowing_is_refused() {
    let (_ae, mut a, _be, mut b) = started("grrx");
    let p = pair_as(&mut a, &mut b, None, None);
    let (_ce, _c, phone) = let_in(&mut a, "grrxc");
    let (_de, _d, tablet) = let_in(&mut a, "grrxd");
    b.open(p.b_conn, "mousse.hello", "interactive");
    let (host, admin) = (a.identity.clone(), b.identity.clone());
    plan_comes_to_name(&mut b, &host, &tablet);
    let remove = |a: &mut App, b: &mut App, device: &str| {
        let grant = grant_of(a, device)["grant"].clone();
        let confirmed = b.call(
            "removal.confirm",
            json!({"identity": device, "name": "D", "hosts": [{"host": host, "grant": grant}]}),
        );
        let id = confirmed["removals"][0]["id"].clone();
        b.event("removal.state", |m| m["id"] == id && m["state"] == "done")["result"].clone()
    };

    set_role(&mut a, &admin, "member");
    assert_eq!(remove(&mut a, &mut b, &phone), "refused");
    assert!(grant_of(&mut a, &phone)["grant"].is_u64());
    set_role(&mut a, &admin, "owner");
    assert_eq!(remove(&mut a, &mut b, &tablet), "applied");
    let left = a.call("grants.list", json!({}));
    assert!(
        !left["grants"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["identity"] == tablet.as_str()),
        "{left}"
    );
    assert!(a.events("conn.down").iter().all(|m| m["conn"] != p.a_conn));
}
