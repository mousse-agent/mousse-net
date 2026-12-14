//! Account trust, per phone (docs/account-trust-design.md §7.2): a
//! computer with account access on a hosted relay lists each account
//! phone's derived caller key in its relay allow-set and writes its
//! directory slot, which the phone opens with the pair secret it derives
//! itself; unlinking the phone takes both away.

#[path = "common/account_device.rs"]
mod account_device;
mod common;
#[path = "common/hosted.rs"]
mod hosted;
#[path = "../../mousse-relay-plus/tests/support/test_issuer_standin.rs"]
mod test_issuer_standin;

use std::time::{Duration, Instant};

use account_device::device;
use common::plus_standin::STANDIN_ACCOUNT;
use common::*;
use hosted::Fleet;
use mousse_net_core::account::{pair_secret, AccountKind, SignedMember};
use mousse_net_core::manifest::{Envelope, Manifest};
use mousse_net_core::pairmail;
use serde_json::json;

const WAIT: Duration = Duration::from_secs(30);

const ENV: [(&str, &str); 9] = [
    ("VIA_RELAY_RETRY_FIRST_MS", "100"),
    ("VIA_RELAY_CHECK_MS", "100"),
    ("KEEP_RETRY_FIRST_MS", "100"),
    ("KEEP_RETRY_MAX_MS", "500"),
    ("PLUS_RETRY_FIRST_MS", "100"),
    ("PLUS_MAIL_POLL_SECS", "30"),
    ("QUIC", "0"),
    ("ACCOUNT_ACCESS", "1"),
    ("PLUS_ACCOUNT_POLL_SECS", "1"),
];

fn until(what: &str, mut ok: impl FnMut() -> bool) {
    let start = Instant::now();
    while !ok() {
        assert!(start.elapsed() < WAIT, "{what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn relay_status(app: &mut App, identity: &str) -> Option<String> {
    let list = app.call("grants.list", json!({}));
    list["grants"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["identity"] == identity)
        .map(|g| g["relay"].as_str().unwrap_or_default().to_owned())
}

#[test]
fn an_account_phone_gets_a_relay_entry_and_a_slot_and_loses_both_when_unlinked() {
    let fleet = Fleet::start(1);
    let end = Endpoint::init("account-relay");
    let mut env: Vec<(&str, &str)> = ENV.to_vec();
    let url = fleet.plus.url();
    env.push(("PLUS_URL", &url));
    let mut host = end.app("hostA", &env);
    host.hello();
    let started = host.call("plus.link.start", json!({}));
    fleet
        .plus
        .approve(started["user_code"].as_str().unwrap())
        .unwrap();
    host.event("plus.link", |m| m["state"] == "approved");
    fleet.until("a handle admitted on relay 0", |f| {
        f.handles_on(0).len() == 1
    });

    let phone = device(&fleet.plus, AccountKind::ClientApp);
    until("the phone's caller key is listed", || {
        relay_status(&mut host, &phone.identity).as_deref() == Some("listed")
    });

    // The phone derives the same pair secret from the computer's statement
    // and reads the slot the computer wrote: the manifest the computer's
    // identity signed.
    let computer = fleet
        .plus
        .account_statements(STANDIN_ACCOUNT)
        .into_iter()
        .filter_map(|e| SignedMember::decode(&e).ok())
        .map(|m| m.statement().clone())
        .find(|s| s.kind == AccountKind::Computer)
        .expect("the computer's statement");
    let secret = pair_secret(&phone.agreement, &phone.statement, &computer).unwrap();
    let mut sealed = None;
    until("the computer writes the phone's slot", || {
        sealed = fleet.plus.slot_ciphertext(secret.slot_id());
        sealed.is_some()
    });
    let plain = pairmail::open(&secret.slot_key(), &sealed.unwrap()).unwrap();
    let (manifest, _inbox) = pairmail::split_slot(&plain).unwrap();
    Manifest::open(&Envelope::decode(manifest).unwrap(), &computer.identity).unwrap();

    // Dashboard Devices → Unlink: the grant, the relay entry and the slot go.
    fleet.plus.unlink_endpoint(phone.endpoint);
    until("the phone's grant goes", || {
        relay_status(&mut host, &phone.identity).is_none()
    });
    until("the phone's slot goes", || {
        fleet.plus.slot_ciphertext(secret.slot_id()).is_none()
    });
}
