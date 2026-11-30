//! An in-person ticket that arrives as a link (pasted, or opened from
//! another app) pairs only once the person confirmed its host's short device
//! id against the host's screen: `join {arrival: "link", confirmed}`. A
//! plain link, or one confirmed with any other id, may have been swapped and
//! is refused before anything is dialled. The check
//! `pairing-flow.confirmed-link` runs this file.

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use common::*;
use mousse_net_core::pairing::Ticket;
use mousse_net_io::store::short_id;
use serde_json::{json, Value};

/// A loopback listener that counts the connections it takes.
fn counting_listener() -> (String, Arc<AtomicUsize>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let seen = count.clone();
    std::thread::spawn(move || {
        let mut held = Vec::new();
        for s in listener.incoming().flatten() {
            seen.fetch_add(1, Ordering::SeqCst);
            held.push(s);
        }
    });
    (format!("tcp://{addr}"), count)
}

/// `app` on a new endpoint, greeted with protocol 1.2.
fn start(tag: &str, name: &str) -> (Endpoint, App) {
    let end = Endpoint::init(tag);
    let mut app = end.app(name, &[]);
    app.hello();
    app.call("hello", json!({"proto": [1, 2]}));
    (end, app)
}

/// The short device id `host`'s screen shows, as a person reads it out:
/// four groups of four, in capitals.
fn as_shown(ticket: &Ticket) -> String {
    let id = short_id(&ticket.host_identity).to_ascii_uppercase();
    id.as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join(" ")
}

/// An in-person invitation of `host`: its link and ticket.
fn in_person(host: &mut App) -> (Value, Ticket) {
    let invite = host.call("invite.create", json!({}));
    let ticket = Ticket::from_fragment(invite["uri"].as_str().unwrap()).unwrap();
    (invite, ticket)
}

#[test]
fn a_pasted_in_person_link_pairs_once_its_hosts_device_id_is_confirmed() {
    let (_ae, mut a) = start("cl-pair-a", "hostA");
    let (_be, mut b) = start("cl-pair-b", "peerB");
    // Listed, so an app knows it may send `confirmed`.
    let hello = b.call("hello", json!({"proto": [1, 2]}));
    assert!(
        hello["features"]
            .as_array()
            .unwrap()
            .contains(&json!("confirmed-link")),
        "{hello}"
    );
    let (invite, ticket) = in_person(&mut a);
    let invitation = invite["invitation"].as_str().unwrap().to_owned();
    // join.check gives the id to compare before anything is dialled.
    let check = b.call(
        "join.check",
        json!({"ticket": invite["uri"], "arrival": "link"}),
    );
    assert_eq!(check["needs_confirm"], true, "{check}");
    assert_eq!(
        check["host_device"],
        short_id(&ticket.host_identity).as_str()
    );

    let join = b.start(
        "join",
        json!({"ticket": invite["uri"], "arrival": "link", "confirmed": as_shown(&ticket)}),
    );
    // The host's owner still allows it, as for a scan.
    let approval = a.event("approval", |m| m["invitation"] == invitation.as_str());
    a.call(
        "approval.answer",
        json!({"request": approval["request"], "yes": true}),
    );
    let reply = b.reply(join);
    assert!(reply.get("error").is_none(), "{reply}");
    a.event("enrolled", |m| m["invitation"] == invitation.as_str());
}

#[test]
fn a_plain_or_wrongly_confirmed_link_is_refused_before_anything_is_dialled() {
    let (_ae, mut a) = start("cl-no-a", "hostA");
    let (_be, mut b) = start("cl-no-b", "peerB");
    let (_ce, mut c) = start("cl-no-c", "otherC");
    let (gate, dialled) = counting_listener();
    let (_, mut ticket) = in_person(&mut a);
    ticket.routes = vec![gate];
    let pasted = ticket.to_fragment();
    // The id of another real device (C's own), and one made up.
    let (_, theirs) = in_person(&mut c);
    for confirmed in [
        Value::Null,
        json!(as_shown(&theirs)),
        json!("0000 0000 0000 0000"),
    ] {
        let mut fields = json!({"ticket": pasted, "arrival": "link"});
        if !confirmed.is_null() {
            fields["confirmed"] = confirmed.clone();
        }
        let reply = b.request("join", fields.clone());
        assert_eq!(
            reply["error"], "pairing_failed",
            "join, {confirmed}: {reply}"
        );
        let reply = b.request("join.probe", fields);
        assert_eq!(
            reply["error"], "pairing_failed",
            "probe, {confirmed}: {reply}"
        );
    }
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(dialled.load(Ordering::SeqCst), 0, "nothing was dialled");
    assert!(
        a.events("approval").is_empty(),
        "the host was asked nothing"
    );
}

#[test]
fn a_confirmed_id_goes_only_with_a_link_and_is_a_string() {
    let (_ae, mut a) = start("cl-bad-a", "hostA");
    let (_be, mut b) = start("cl-bad-b", "peerB");
    let (invite, ticket) = in_person(&mut a);
    let id = short_id(&ticket.host_identity);
    for (op, fields) in [
        (
            "join",
            json!({"ticket": invite["uri"], "arrival": "scan", "confirmed": id}),
        ),
        (
            "join",
            json!({"ticket": invite["uri"], "arrival": "link", "confirmed": 7}),
        ),
        (
            "join.check",
            json!({"ticket": invite["uri"], "arrival": "scan", "confirmed": id}),
        ),
        (
            "join.probe",
            json!({"ticket": invite["uri"], "arrival": "link", "confirmed": []}),
        ),
    ] {
        let reply = b.request(op, fields.clone());
        assert_eq!(reply["error"], "bad_request", "{op} {fields}: {reply}");
    }
}
