//! Account phones waiting for Allow at the relay
//! (docs/account-trust-design.md §7.2, §15): a computer lists a waiting
//! phone's derived caller key in its relay allow-set too, so the phone
//! reaches the computer's gate through the hosted relay and hears
//! `AWAITING_APPROVAL` there, not a relay refusal. Allowed, it gets in;
//! blocked, or gone from the list, its entry goes.

#[path = "common/account_device.rs"]
mod account_device;
mod common;
#[path = "common/hosted.rs"]
mod hosted;
#[path = "../../mousse-relay-plus/tests/support/test_issuer_standin.rs"]
mod test_issuer_standin;

use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use account_device::{device, Device};
use common::plus_standin::STANDIN_ACCOUNT;
use common::*;
use hosted::Fleet;
use mousse_net_core::account::{caller_key, pair_secret, AccountKind, SignedMember};
use mousse_net_core::identity::IdentityPublicKey;
use mousse_net_core::manifest::{Envelope, Manifest};
use mousse_net_core::pairmail;
use mousse_net_core::relay::{Class, RelayClientKey};
use mousse_net_core::relay_endpoint::RelayRoute;
use mousse_net_io::caller::Caller;
use mousse_net_io::conn::CloseReason;
use mousse_net_io::limits::Limits;
use mousse_net_io::relay::{dial_call, RelayAddr};
use mousse_net_io::{NetError, SystemClock};
use serde_json::{json, Value};

const WAIT: Duration = Duration::from_secs(30);

const ENV: [(&str, &str); 10] = [
    ("VIA_RELAY_RETRY_FIRST_MS", "100"),
    ("VIA_RELAY_CHECK_MS", "100"),
    ("KEEP_RETRY_FIRST_MS", "100"),
    ("KEEP_RETRY_MAX_MS", "500"),
    ("PLUS_RETRY_FIRST_MS", "100"),
    ("PLUS_MAIL_POLL_SECS", "30"),
    ("QUIC", "0"),
    ("ACCOUNT_ACCESS", "1"),
    ("PLUS_ACCOUNT_POLL_SECS", "1"),
    ("JOIN_PROOF_WAIT_MS", "1000"),
];

fn until(what: &str, mut ok: impl FnMut() -> bool) {
    let start = Instant::now();
    while !ok() {
        assert!(start.elapsed() < WAIT, "{what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// The periodic relay check after the restart: ten minutes, longer than
/// any test, so a waiting phone's relay entry can only come from the push
/// that follows its card.
const SLOW_CHECK_MS: &str = "600000";

/// A computer with account access on relay 0, signed in, with a handle
/// admitted; account phones ask (the default). It signs in with the
/// periodic relay check at 100 ms (the hosted relay starts on that
/// check), then restarts with it at [`SLOW_CHECK_MS`]: from then on the
/// allow-set changes only when something pushes it.
fn computer(fleet: &Fleet, end: &Endpoint) -> App {
    computer_stopped(fleet, end, None)
}

/// [`computer`], whose first run stops by itself at the crash point `stop`,
/// if one is given, instead of at any moment after its handle was admitted.
fn computer_stopped(fleet: &Fleet, end: &Endpoint, stop: Option<&str>) -> App {
    let url = fleet.plus.url();
    let mut env: Vec<(&str, &str)> = ENV.to_vec();
    env.push(("PLUS_URL", &url));
    let mut app = signed_in(fleet, end, &env, stop);
    if stop.is_some() {
        assert_eq!(app.exit_within(WAIT), Some(86), "{}", app.err());
    }
    drop(app);
    for (k, v) in env.iter_mut() {
        if *k == "VIA_RELAY_CHECK_MS" {
            *v = SLOW_CHECK_MS;
        }
    }
    let mut app = end.app("desk", &env);
    app.hello();
    app
}

fn signed_in(fleet: &Fleet, end: &Endpoint, env: &[(&str, &str)], stop: Option<&str>) -> App {
    let hook: Vec<(&str, &Path)> = stop
        .map(|point| ("MOUSSE_HELPER_TEST_CRASH", Path::new(point)))
        .into_iter()
        .collect();
    let mut app = end.app_raw("desk", env, 0, &hook);
    app.hello();
    let started = app.call("plus.link.start", json!({}));
    fleet
        .plus
        .approve(
            started["browser_url"]
                .as_str()
                .or(started["user_code"].as_str())
                .unwrap(),
        )
        .unwrap();
    app.event("plus.link", |m| m["state"] == "approved");
    fleet.until("a handle admitted on relay 0", |f| {
        f.handles_on(0).len() == 1
    });
    app
}

/// The computer's approval card for `phone`.
fn card(app: &App, phone: &Device) -> Value {
    app.event("approval", |m| {
        m["kind"] == "account" && m["identity"] == phone.identity
    })
}

/// A phone on the account, as it reaches the computer: its caller, and
/// the computer's pin, relay routes and the per-pair caller key, from the
/// computer's statement and the slot it wrote.
struct Phone {
    rt: tokio::runtime::Runtime,
    device: Device,
    caller: Caller,
    pin: IdentityPublicKey,
    routes: Vec<RelayRoute>,
    key: RelayClientKey,
}

fn phone(fleet: &Fleet) -> Phone {
    let device = device(&fleet.plus, AccountKind::ClientApp);
    let mut computer = None;
    until("the computer's statement", || {
        computer = fleet
            .plus
            .account_statements(STANDIN_ACCOUNT)
            .into_iter()
            .filter_map(|e| SignedMember::decode(&e).ok())
            .map(|m| m.statement().clone())
            .find(|s| s.kind == AccountKind::Computer);
        computer.is_some()
    });
    let computer = computer.unwrap();
    let secret = pair_secret(&device.agreement, &device.statement, &computer).unwrap();
    let mut sealed = None;
    until("the computer writes the phone's slot", || {
        sealed = fleet.plus.slot_ciphertext(secret.slot_id());
        sealed.is_some()
    });
    let plain = pairmail::open(&secret.slot_key(), &sealed.unwrap()).unwrap();
    let (manifest, _inbox) = pairmail::split_slot(&plain).unwrap();
    let manifest =
        Manifest::open(&Envelope::decode(manifest).unwrap(), &computer.identity).unwrap();
    let caller = Caller::new(
        Arc::new(device.identity_key.clone()),
        Arc::new(SystemClock::new()),
        Limits::DEFAULT,
    );
    Phone {
        rt: tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap(),
        device,
        caller,
        pin: computer.identity,
        routes: manifest.routes.iter().flat_map(|r| r.routes()).collect(),
        key: RelayClientKey::new(caller_key(&secret)),
    }
}

impl Phone {
    /// Dial the computer through its hosted relay: `Ok` once it lets the
    /// phone in, else the relay's word or the computer's close code.
    fn dial(&self) -> Result<(), String> {
        self.rt.block_on(async {
            let mut last = "no route".to_owned();
            for route in &self.routes {
                let ip: IpAddr = route
                    .endpoint
                    .host_text()
                    .trim_matches(|c| c == '[' || c == ']')
                    .parse()
                    .unwrap();
                let addr = RelayAddr {
                    addr: SocketAddr::new(ip, route.endpoint.port),
                    name: None,
                };
                let pipe = match dial_call(
                    &addr,
                    route.relay,
                    route.handle,
                    &self.key,
                    Class::Interactive,
                    Duration::from_secs(10),
                )
                .await
                {
                    Ok(pipe) => pipe,
                    Err(e) => {
                        last = e.word().to_owned();
                        continue;
                    }
                };
                match tokio::time::timeout(WAIT, self.caller.dial(pipe, self.pin)).await {
                    Ok(Ok(_conn)) => return Ok(()),
                    Ok(Err(NetError::Closed(CloseReason::Peer(code)))) => {
                        return Err(code.name().to_owned())
                    }
                    Ok(Err(e)) => last = e.to_string(),
                    Err(_) => last = "timeout".into(),
                }
            }
            Err(last)
        })
    }

    /// Dial until the outcome is `want`.
    fn until_dial(&self, what: &str, want: Result<(), &str>) {
        let mut last = None;
        let start = Instant::now();
        while last.as_ref() != Some(&want.map_err(str::to_owned)) {
            assert!(start.elapsed() < WAIT, "{what}: last {last:?}");
            if last.is_some() {
                std::thread::sleep(Duration::from_millis(100));
            }
            last = Some(self.dial());
        }
    }
}

/// A waiting phone reaches the computer through the relay and is told to
/// wait for Allow; once allowed it gets in.
#[test]
fn a_waiting_phone_hears_awaiting_approval_through_the_relay_and_gets_in_once_allowed() {
    let fleet = Fleet::start(1);
    let end = Endpoint::init("account-pending-relay");
    let mut app = computer(&fleet, &end);
    let phone = phone(&fleet);
    let asked = card(&app, &phone.device);
    phone.until_dial(
        "a waiting phone hears awaiting_approval",
        Err("awaiting_approval"),
    );
    app.call(
        "approval.answer",
        json!({"request": asked["request"], "yes": true, "role": "client"}),
    );
    phone.until_dial("the phone gets in once allowed", Ok(()));
}

/// The computer stops right after it kept a block that funds its hosted
/// relay, before the relay got it. Started again, it presents the block
/// again, so the relay lets a phone through; else every call there would be
/// refused until the block expires.
#[test]
fn a_phone_reaches_a_computer_that_stopped_before_the_relay_got_its_block() {
    let fleet = Fleet::start(1);
    let end = Endpoint::init("account-pending-block");
    let app = computer_stopped(&fleet, &end, Some("lease-kept"));
    let phone = phone(&fleet);
    card(&app, &phone.device);
    phone.until_dial(
        "the phone reaches the gate through the relay",
        Err("awaiting_approval"),
    );
}

/// A waiting phone that is blocked hears so through the relay. One that
/// leaves the account loses its relay entry: the relay no longer puts it
/// through. The other waiting phone keeps its entry.
#[test]
fn a_blocked_waiting_phone_hears_so_and_a_departed_one_loses_its_relay_entry() {
    let fleet = Fleet::start(1);
    let end = Endpoint::init("account-pending-gone");
    let mut app = computer(&fleet, &end);
    let blocked = phone(&fleet);
    let leaving = phone(&fleet);
    let staying = phone(&fleet);
    let asked = card(&app, &blocked.device);
    card(&app, &leaving.device);
    card(&app, &staying.device);
    for p in [&blocked, &leaving, &staying] {
        p.until_dial(
            "each waiting phone reaches the gate",
            Err("awaiting_approval"),
        );
    }

    app.call(
        "approval.answer",
        json!({"request": asked["request"], "yes": false, "deny": true}),
    );
    blocked.until_dial("the blocked phone hears it", Err("kept_out"));

    fleet.plus.unlink_endpoint(leaving.device.endpoint);
    leaving.until_dial("the departed phone's entry goes", Err("relay_refused"));

    assert_eq!(staying.dial(), Err("awaiting_approval".to_owned()));
}
