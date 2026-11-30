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

/// `app` on a new endpoint, greeted with protocol 1.2, and the device id its
/// helper gives for its own screen (`hello.device`): exactly 16 lowercase hex
/// digits, so a person compares the whole id.
fn start(tag: &str, name: &str) -> (Endpoint, App, String) {
    let end = Endpoint::init(tag);
    let mut app = end.app(name, &[]);
    app.hello();
    let hello = app.call("hello", json!({"proto": [1, 2]}));
    let device = hello["device"].as_str().unwrap_or_default().to_owned();
    assert!(
        device.len() == 16
            && device
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "hello.device is 16 lowercase hex digits: {hello}"
    );
    (end, app, device)
}

/// A device id as a person reads it off a screen: four groups of four, in
/// capitals.
fn as_shown(device: &str) -> String {
    device
        .to_ascii_uppercase()
        .as_bytes()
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
    // What the host's own screen shows, from its helper; not derived here.
    let (_ae, mut a, shown) = start("cl-pair-a", "hostA");
    let (_be, mut b, _) = start("cl-pair-b", "peerB");
    // Listed, so an app knows it may send `confirmed`.
    let hello = b.call("hello", json!({"proto": [1, 2]}));
    assert!(
        hello["features"]
            .as_array()
            .unwrap()
            .contains(&json!("confirmed-link")),
        "{hello}"
    );
    let (invite, _) = in_person(&mut a);
    let invitation = invite["invitation"].as_str().unwrap().to_owned();
    // join.check gives the id to compare before anything is dialled: the
    // very id the host's screen shows.
    let check = b.call(
        "join.check",
        json!({"ticket": invite["uri"], "arrival": "link"}),
    );
    assert_eq!(check["needs_confirm"], true, "{check}");
    assert_eq!(check["host_device"], shown.as_str(), "{check}");

    // Confirmed as read off the host's screen, the probe and the join go on.
    let confirmed =
        json!({"ticket": invite["uri"], "arrival": "link", "confirmed": as_shown(&shown)});
    let probe = b.call("join.probe", confirmed.clone());
    assert_eq!(probe["reachable"], true, "{probe}");
    let join = b.start("join", confirmed);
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
    let (_ae, mut a, _) = start("cl-no-a", "hostA");
    let (_be, mut b, _) = start("cl-no-b", "peerB");
    let (_ce, _c, theirs) = start("cl-no-c", "otherC");
    let (gate, dialled) = counting_listener();
    let (_, mut ticket) = in_person(&mut a);
    ticket.routes = vec![gate];
    let pasted = ticket.to_fragment();
    // The id of another real device (C's own), and one made up.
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
}

#[test]
fn a_confirmed_id_goes_only_with_a_link_and_is_a_string() {
    let (_ae, mut a, id) = start("cl-bad-a", "hostA");
    let (_be, mut b, _) = start("cl-bad-b", "peerB");
    let (invite, _) = in_person(&mut a);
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
