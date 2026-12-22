//! The client role of account trust (docs/account-trust-design.md §7),
//! end to end against the Plus stand-in and a hosted relay: a client app
//! on the computer's Plus account, using only the shared client API
//! (`mousse_plus_client::account_client`), posts its statement, verifies
//! the device list, derives the pair secret, reads the computer's slot and
//! reaches it through its hosted relay with the per-pair caller key, with
//! no pairing once the computer's owner allows it (§15); it loses that on
//! unlink, account close and expiry.

mod common;
#[path = "common/hosted.rs"]
mod hosted;
#[path = "../../mousse-relay-plus/tests/support/test_issuer_standin.rs"]
mod test_issuer_standin;

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::plus_standin::STANDIN_ACCOUNT;
use common::*;
use hosted::Fleet;
use mousse_net_core::account::{pair_secret, AccountKind, AgreementKey};
use mousse_net_core::identity::{IdentityPublicKey, IdentityRecord, SoftwareKey};
use mousse_net_core::manifest::Manifest;
use mousse_net_core::pairmail;
use mousse_net_io::caller::Caller;
use mousse_net_io::conn::Connection;
use mousse_net_io::limits::Limits;
use mousse_net_io::pipe::AddrPolicy;
use mousse_net_io::private::faults::{plan_replaces, Fault};
use mousse_net_io::relay::RelayDialer;
use mousse_net_io::rng::{os_rng, random_bytes};
use mousse_net_io::store::{hex, unhex};
use mousse_net_io::ManualClock;
use mousse_plus_client::account_client::{
    AccountClient, AccountView, ComputerAccess, DialError, KEPT_FILE, STATE_FILE,
};
use mousse_plus_client::{no_log, Failure, KeyLoad, Plus, PlusKeyStore, PlusSigner, Settings};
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
    // A phone not allowed yet is refused after this wait; long enough for
    // the owner to answer while a connection waits.
    ("JOIN_PROOF_WAIT_MS", "4000"),
];

/// A Plus key kept in memory; a clone is the same store.
#[derive(Clone, Default)]
struct MemKeys(Arc<Mutex<Option<SoftwareKey>>>);

impl PlusKeyStore for MemKeys {
    fn load(&self) -> KeyLoad {
        match &*self.0.lock().unwrap() {
            Some(k) => KeyLoad::Key(Arc::new(k.clone())),
            None => KeyLoad::None,
        }
    }
    fn has_set_aside(&self) -> bool {
        false
    }
    fn create(&self, _fresh: bool) -> Result<Arc<dyn PlusSigner>, String> {
        let k = SoftwareKey::generate(&mut os_rng());
        *self.0.lock().unwrap() = Some(k.clone());
        Ok(Arc::new(k))
    }
    fn set_aside(&self, _now: u64) -> Result<(), String> {
        Ok(())
    }
}

/// The account's computer: a helper with account access on relay 0,
/// signed in, with a handle admitted. Every account phone waits for one
/// explicit Allow ([`answer`]).
fn computer(fleet: &Fleet, end: &Endpoint, clock: bool) -> App {
    let url = fleet.plus.url();
    let mut env: Vec<(&str, &str)> = ENV.to_vec();
    env.push(("PLUS_URL", &url));
    let raw: Vec<(&str, &std::path::Path)> = if clock {
        vec![("MOUSSE_HELPER_MANUAL_CLOCK", std::path::Path::new("1"))]
    } else {
        Vec::new()
    };
    let mut app = end.app_raw("desk", &env, 0, &raw);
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
fn card(app: &App, phone: &IdentityPublicKey) -> Value {
    let identity = hex(phone.as_bytes());
    app.event("approval", |m| {
        m["kind"] == "account" && m["identity"] == identity.as_str()
    })
}

/// The owner answers the card for `phone`: Allow as a client, or Block.
fn answer(app: &mut App, phone: &IdentityPublicKey, yes: bool) {
    let card = card(app, phone);
    let answer = if yes {
        json!({"request": card["request"], "yes": true, "role": "client"})
    } else {
        json!({"request": card["request"], "yes": false, "deny": true})
    };
    app.call("approval.answer", answer);
}

fn identity_of(app: &App) -> IdentityPublicKey {
    IdentityPublicKey::from_sec1(&unhex(&app.identity).unwrap()).unwrap()
}

/// A client app on the account: its own identity, agreement key, Plus
/// link (kind client) and the shared account client.
struct Phone {
    rt: tokio::runtime::Runtime,
    plus: Arc<Plus>,
    client: Arc<AccountClient>,
    caller: Caller,
    dialer: RelayDialer,
    clock: Arc<ManualClock>,
    identity: IdentityPublicKey,
    /// Its identity key and its Plus key, as the phone's keystore has them.
    key: SoftwareKey,
    keys: MemKeys,
    agreement: AgreementKey,
    endpoint: [u8; 16],
    dir: PathBuf,
}

impl Drop for Phone {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// The Plus client on `dir`, as the app opens it at start.
fn open_plus(
    rt: &tokio::runtime::Runtime,
    url: &str,
    dir: &std::path::Path,
    clock: &Arc<ManualClock>,
    keys: &MemKeys,
) -> Arc<Plus> {
    let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
    // `Plus::open` spawns on the runtime.
    let _guard = rt.enter();
    let plus = Plus::open(
        Some(url),
        dir,
        clock.clone(),
        Box::new(keys.clone()),
        Settings::default(),
        no_log(),
        tx,
        mousse_plus_client::system_resolver(),
    )
    .unwrap()
    .unwrap();
    plus.set_link_kind(AccountKind::ClientApp.code());
    plus
}

fn phone(fleet: &Fleet) -> Phone {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let dir = std::env::temp_dir().join(format!(
        "mousse-account-client-{}-{}",
        std::process::id(),
        hex(&random_bytes::<4>())
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let clock = Arc::new(ManualClock::new());
    let keys = MemKeys::default();
    let plus = open_plus(&rt, &fleet.plus.url(), &dir, &clock, &keys);
    let link = rt.block_on(plus.link_start()).unwrap();
    let endpoint = fleet
        .plus
        .approve(link.browser_url.as_deref().unwrap_or(&link.user_code))
        .unwrap();
    until("the phone's link", || plus.is_linked());
    let identity = SoftwareKey::generate(&mut os_rng());
    let agreement = AgreementKey::generate(&mut os_rng());
    let client = AccountClient::open(
        plus.clone(),
        &dir,
        Arc::new(identity.clone()),
        agreement.clone(),
        clock.clone(),
        Limits::DEFAULT,
    );
    let public = identity.public_key();
    let caller = Caller::new(Arc::new(identity.clone()), clock.clone(), Limits::DEFAULT);
    Phone {
        rt,
        plus,
        client,
        caller,
        dialer: RelayDialer::new(AddrPolicy::for_build().unwrap()),
        clock,
        identity: public,
        key: identity,
        keys,
        agreement,
        endpoint,
        dir,
    }
}

impl Phone {
    /// The app is closed and started again: new clients on the same folder
    /// with the same keys, nothing else carried over.
    fn restart(&mut self, fleet: &Fleet) {
        self.plus.close();
        self.plus = open_plus(
            &self.rt,
            &fleet.plus.url(),
            &self.dir,
            &self.clock,
            &self.keys,
        );
        self.client = AccountClient::open(
            self.plus.clone(),
            &self.dir,
            Arc::new(self.key.clone()),
            self.agreement.clone(),
            self.clock.clone(),
            Limits::DEFAULT,
        );
        self.caller = Caller::new(
            Arc::new(self.key.clone()),
            self.clock.clone(),
            Limits::DEFAULT,
        );
    }

    /// Sign out in the app.
    fn sign_out(&self) {
        let _ = self.rt.block_on(self.plus.unlink());
        assert!(!self.plus.is_linked());
    }

    /// Sign in again, to the same account: a new membership.
    fn sign_in(&mut self, fleet: &Fleet) {
        let link = self.rt.block_on(self.plus.link_start()).unwrap();
        let by = link.browser_url.as_deref().unwrap_or(&link.user_code);
        let endpoint = fleet.plus.approve(by).unwrap();
        assert_ne!(endpoint, self.endpoint);
        self.endpoint = endpoint;
        until("the phone's new link", || self.plus.is_linked());
    }

    fn kept_file(&self) -> PathBuf {
        self.dir.join(KEPT_FILE)
    }

    fn sync(&self) -> Result<AccountView, Failure> {
        self.rt.block_on(self.client.sync())
    }

    /// The list once it names `computer`.
    fn view_with(&self, computer: &IdentityPublicKey) -> AccountView {
        let mut view = None;
        until("the list names the computer", || {
            view = self.sync().ok().filter(|v| {
                v.computers
                    .iter()
                    .any(|c| c.statement.identity == *computer)
            });
            view.is_some()
        });
        view.unwrap()
    }

    /// What reaching `computer` takes, once its slot is written.
    fn access(&self, computer: &IdentityPublicKey) -> ComputerAccess {
        self.view_with(computer);
        let mut access = None;
        until("the computer's slot", || {
            access = self.rt.block_on(self.client.computer(computer)).ok();
            access.is_some()
        });
        access.unwrap()
    }

    fn dial(&self, access: &ComputerAccess) -> Result<Connection, DialError> {
        self.rt
            .block_on(access.dial(&self.dialer, &self.caller, Duration::from_secs(10)))
    }

    /// Dial the computer straight at its own listening `route` (as on its
    /// LAN), pinned to `pin`: the computer's answer, as an app that dials
    /// on its own maps it.
    fn dial_direct(&self, route: &str, pin: IdentityPublicKey) -> Result<Connection, DialError> {
        let addr: std::net::SocketAddr = route.trim_start_matches("tcp://").parse().unwrap();
        self.rt.block_on(async {
            let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
            tokio::time::timeout(WAIT, self.caller.dial(tcp, pin))
                .await
                .expect("the computer answers")
                .map_err(|e| DialError::from_net(&e))
        })
    }

    /// Reached through the relay, as the computer lets it in.
    fn reach(&self, computer: &IdentityPublicKey) -> (ComputerAccess, Connection) {
        let access = self.access(computer);
        let mut conn = None;
        until("the phone reaches the computer through its relay", || {
            conn = self.dial(&access).ok();
            conn.is_some()
        });
        (access, conn.unwrap())
    }

    /// The connection closes, and no new one gets in.
    fn shut_out(&self, access: &ComputerAccess, conn: Connection) {
        self.rt
            .block_on(async { tokio::time::timeout(WAIT, conn.closed()).await })
            .expect("the computer closes the phone's connection");
        until("no new connection gets in", || self.dial(access).is_err());
        for _ in 0..3 {
            assert!(self.dial(access).is_err(), "the phone got in again");
            std::thread::sleep(Duration::from_millis(300));
        }
    }
}

fn until(what: &str, mut ok: impl FnMut() -> bool) {
    let start = Instant::now();
    while !ok() {
        assert!(start.elapsed() < WAIT, "{what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn an_account_phone_reaches_the_computer_with_no_pairing_and_loses_it_when_unlinked() {
    let fleet = Fleet::start(1);
    let end = Endpoint::init("account-client-unlink");
    let mut app = computer(&fleet, &end, false);
    let desk = identity_of(&app);
    let phone = phone(&fleet);
    // Listed once it syncs; let in by one explicit Allow.
    phone.view_with(&identity_of(&app));
    answer(&mut app, &phone.identity, true);
    let (access, conn) = phone.reach(&desk);
    // The route is the computer's own hosted relay, and the caller key the
    // one derived for this pair.
    assert!(!access.routes().is_empty());
    assert_eq!(access.pin(), desk);
    fleet.plus.unlink_endpoint(phone.endpoint);
    phone.shut_out(&access, conn);
    // Once a sync fails closed, the access dials no more.
    until("the access is withdrawn", || {
        let _ = phone.sync();
        phone.dial(&access).err() == Some(DialError::NotListed)
    });
}

/// A computer asks before an account phone gets in (§15). Until its owner
/// taps Allow the computer answers `awaiting_approval`, through its hosted
/// relay (which lists a waiting phone) and directly alike (the phone shows
/// "Waiting for Allow" and its short id, which the card shows too); an
/// answer while a connection waits ends that one `cancelled`; once
/// allowed, the phone gets in through the relay.
#[test]
fn an_account_phone_waits_for_allow_on_the_computer() {
    let fleet = Fleet::start(1);
    let end = Endpoint::init("account-client-allow");
    let mut app = computer(&fleet, &end, false);
    let desk = identity_of(&app);
    let route = route_of(&mut app);
    let phone = phone(&fleet);
    let access = phone.access(&desk);
    let asked = card(&app, &phone.identity);
    assert_eq!(asked["device"], phone.client.short_id());

    let mut through_relay = None;
    until(
        "the relay puts the waiting phone through to the gate",
        || {
            through_relay = phone.dial(&access).err();
            through_relay == Some(DialError::AwaitingApproval)
        },
    );
    let refused = phone.dial_direct(&route, desk).err();
    assert_eq!(refused, Some(DialError::AwaitingApproval));
    assert_eq!(refused.unwrap().word(), "awaiting_approval");

    // The owner allows the phone while a connection of it waits.
    let waiting = std::thread::scope(|s| {
        let dial = s.spawn(|| phone.dial_direct(&route, desk));
        std::thread::sleep(Duration::from_millis(1500));
        answer(&mut app, &phone.identity, true);
        dial.join().unwrap()
    });
    assert_eq!(waiting.err(), Some(DialError::Cancelled));

    let mut conn = None;
    until("the phone gets in once allowed", || {
        conn = phone.dial(&access).ok();
        conn.is_some()
    });
}

/// A phone the owner blocked on the computer is refused there
/// (`not_authorized`), and its relay does not put it through.
#[test]
fn an_account_phone_the_owner_blocked_is_not_authorized() {
    let fleet = Fleet::start(1);
    let end = Endpoint::init("account-client-block");
    let mut app = computer(&fleet, &end, false);
    let desk = identity_of(&app);
    let route = route_of(&mut app);
    let phone = phone(&fleet);
    let access = phone.access(&desk);
    answer(&mut app, &phone.identity, false);
    let refused = phone.dial_direct(&route, desk).err();
    assert_eq!(refused, Some(DialError::NotAuthorized));
    assert_eq!(refused.unwrap().word(), "not_authorized");
    assert_eq!(phone.dial(&access).err(), Some(DialError::RelayRefused));
}

/// The other ways an allowed phone fails to dial, each its own outcome:
/// out of time, the wrong pin, the computer offline, and its relay down.
#[test]
fn each_way_an_allowed_phone_fails_to_dial_is_its_own_outcome() {
    let mut fleet = Fleet::start(1);
    let end = Endpoint::init("account-client-outcomes");
    let mut app = computer(&fleet, &end, false);
    let desk = identity_of(&app);
    let route = route_of(&mut app);
    let phone = phone(&fleet);
    // Listed once it syncs; let in by one explicit Allow.
    phone.view_with(&identity_of(&app));
    answer(&mut app, &phone.identity, true);
    let (access, conn) = phone.reach(&desk);
    drop(conn);

    let quick =
        phone
            .rt
            .block_on(access.dial(&phone.dialer, &phone.caller, Duration::from_millis(1)));
    assert_eq!(quick.err(), Some(DialError::Timeout));

    let stranger = SoftwareKey::generate(&mut os_rng()).public_key();
    let wrong = phone.dial_direct(&route, stranger).err().unwrap();
    assert_eq!(wrong.word(), "failed", "{wrong:?}");

    app.kill();
    until("the computer is offline", || {
        phone.dial(&access).err() == Some(DialError::RelayRefused)
    });

    fleet.stop_relay(0);
    until("the relay is down", || {
        matches!(phone.dial(&access), Err(DialError::Unreachable(_)))
    });
}

#[test]
fn an_account_phone_loses_the_computer_when_the_account_is_closed() {
    let fleet = Fleet::start(1);
    let end = Endpoint::init("account-client-close");
    let mut app = computer(&fleet, &end, false);
    let desk = identity_of(&app);
    let phone = phone(&fleet);
    // Listed once it syncs; let in by one explicit Allow.
    phone.view_with(&identity_of(&app));
    answer(&mut app, &phone.identity, true);
    let (access, conn) = phone.reach(&desk);
    fleet.plus.delete_account(STANDIN_ACCOUNT);
    phone.shut_out(&access, conn);
}

/// Plus stops answering for longer than a list lasts, on both sides: the
/// phone's connection goes on, and it gets in again.
#[test]
fn an_outage_longer_than_the_list_never_cuts_an_account_phone_off() {
    // Controls `account-client-outage-cuts-off` (the phone) and
    // `account-outage-cuts-off` (the computer) cut it off.
    let fleet = Fleet::start(1);
    fleet.plus.set_account_list_secs(60);
    let end = Endpoint::init("account-client-expiry");
    let mut app = computer(&fleet, &end, true);
    let desk = identity_of(&app);
    let phone = phone(&fleet);
    // Listed once it syncs; let in by one explicit Allow.
    phone.view_with(&identity_of(&app));
    answer(&mut app, &phone.identity, true);
    let (access, conn) = phone.reach(&desk);
    // Plus stops answering about the account; the list's 60 s run out on
    // both sides (the relay's own admission is another matter).
    fleet
        .plus
        .refuse_path("/v1/account/devices", Some("internal"));
    // In steps, so the connection's own idle timer sees its pings.
    for _ in 0..14 {
        app.call("test.clock", json!({"advance_mono_ms": 5_000}));
        std::thread::sleep(Duration::from_millis(200));
    }
    phone.clock.advance(70);
    until("the computer works on the last list", || {
        app.call("account.status", json!({}))["state"] == "kept"
    });
    std::thread::sleep(Duration::from_secs(2));
    assert!(phone.sync().is_err(), "Plus answered");
    assert!(!conn.is_closing(), "the connection ended with the list");
    drop(conn);
    until("the phone gets in again", || phone.dial(&access).is_ok());
}

/// The phone keeps the same replay checkpoint as a computer: an older list
/// served again after a newer one is refused.
#[test]
fn an_account_phone_refuses_an_older_list_served_again() {
    let fleet = Fleet::start(1);
    let end = Endpoint::init("account-client-replay");
    let mut app = computer(&fleet, &end, false);
    let desk = identity_of(&app);
    let phone = phone(&fleet);
    // Listed once it syncs; let in by one explicit Allow.
    phone.view_with(&identity_of(&app));
    answer(&mut app, &phone.identity, true);
    let first = phone.view_with(&desk);
    let old = fleet.plus.account_list(STANDIN_ACCOUNT);
    // The account changes (another phone joins): a newer list.
    let other = self::phone(&fleet);
    other.view_with(&desk);
    let mut newer = None;
    until("the phone takes the newer list", || {
        newer = phone.sync().ok().filter(|v| v.order > first.order);
        newer.is_some()
    });
    fleet.plus.serve_account_list(Some(old));
    let replayed = phone.sync();
    assert!(
        replayed.is_err(),
        "an older list counted again: {:?}",
        replayed.ok().map(|v| v.order)
    );
}

/// The slot counts only if its manifest is the computer's own: one signed
/// by another key, sealed under the right slot key, is refused.
#[test]
fn an_account_phone_refuses_a_slot_manifest_the_computer_did_not_sign() {
    let fleet = Fleet::start(1);
    let end = Endpoint::init("account-client-forged");
    let mut app = computer(&fleet, &end, false);
    let desk = identity_of(&app);
    let phone = phone(&fleet);
    // Listed once it syncs; let in by one explicit Allow.
    phone.view_with(&identity_of(&app));
    answer(&mut app, &phone.identity, true);
    let access = phone.access(&desk);
    let view = phone.view_with(&desk);
    let computer = view
        .computers
        .iter()
        .find(|c| c.statement.identity == desk)
        .unwrap();
    let secret = pair_secret(&phone.agreement, &view.me, &computer.statement).unwrap();
    // A manifest with the same routes, signed by another key.
    let forger = SoftwareKey::generate(&mut os_rng());
    let record = IdentityRecord::manifest(&Manifest {
        host: forger.public_key(),
        ..access.manifest().clone()
    })
    .unwrap();
    let forged = Manifest::seal(&record, forger.sign_raw(record.as_bytes())).encode();
    let sealed = pairmail::seal(
        &secret.slot_key(),
        random_bytes::<24>(),
        &pairmail::slot_plaintext(&forged, &[0; pairmail::INBOX_ID_LEN]),
    );
    fleet.plus.overwrite_slot(secret.slot_id(), 1_000, sealed);
    let got = phone.rt.block_on(phone.client.computer(&desk));
    assert!(got.is_err(), "a forged manifest counted");
    let _ = &phone.plus;
}

/// A slot served again from before the computer's newest manifest (its
/// routes as they were) is refused once a newer one was taken.
#[test]
fn an_account_phone_refuses_an_older_slot_manifest_served_again() {
    let fleet = Fleet::start(1);
    let end = Endpoint::init("account-client-rollback");
    let mut app = computer(&fleet, &end, false);
    let desk = identity_of(&app);
    let phone = phone(&fleet);
    // Listed once it syncs; let in by one explicit Allow.
    phone.view_with(&identity_of(&app));
    answer(&mut app, &phone.identity, true);
    let first = phone.access(&desk);
    let view = phone.view_with(&desk);
    let statement = &view
        .computers
        .iter()
        .find(|c| c.statement.identity == desk)
        .unwrap()
        .statement;
    let secret = pair_secret(&phone.agreement, &view.me, statement).unwrap();
    let old = fleet.plus.slot_ciphertext(secret.slot_id()).unwrap();
    // The computer restarts and issues a newer manifest into the slot.
    drop(app);
    let url = fleet.plus.url();
    let mut env: Vec<(&str, &str)> = ENV.to_vec();
    env.push(("PLUS_URL", &url));
    let mut app = end.app("desk", &env);
    app.hello();
    until("the phone takes the newer manifest", || {
        phone
            .rt
            .block_on(phone.client.computer(&desk))
            .is_ok_and(|a| a.manifest().sequence > first.manifest().sequence)
    });
    // The old slot served again.
    fleet.plus.overwrite_slot(secret.slot_id(), 1_000_000, old);
    let got = phone.rt.block_on(phone.client.computer(&desk));
    assert!(
        got.is_err(),
        "an older manifest counted again: {:?}",
        got.ok().map(|a| a.manifest().sequence)
    );
}

/// The phone app starts while Mousse's servers answer nothing: it knows
/// its account and gets to its computer through the relay with what the
/// last run kept, asking nobody first, however old that is by now.
#[test]
fn an_account_phone_started_while_the_servers_are_away_reaches_its_computer() {
    let fleet = Fleet::start(1);
    let end = Endpoint::init("account-client-restart");
    let mut app = computer(&fleet, &end, false);
    let desk = identity_of(&app);
    let mut phone = phone(&fleet);
    assert!(phone.client.view().is_none(), "an account before any list");
    // Listed once it syncs; let in by one explicit Allow.
    phone.view_with(&desk);
    answer(&mut app, &phone.identity, true);
    let (first, conn) = phone.reach(&desk);
    drop(conn);
    fleet.plus.refuse_all(Some("internal"));
    phone.restart(&fleet);
    // Control `account-client-not-kept`: nothing is known here.
    let view = phone.client.view().expect("the account is known at start");
    assert!(view.computers.iter().any(|c| c.statement.identity == desk));
    let kept = phone.client.kept_computer(&desk).expect("its routes are");
    assert_eq!(kept.manifest(), first.manifest());
    until("the phone gets in with what it kept", || {
        phone.dial(&kept).is_ok()
    });
    // Asking says the same while nobody answers, and ends nothing.
    assert!(phone.sync().is_err(), "Plus answered");
    let asked = phone.rt.block_on(phone.client.computer(&desk)).unwrap();
    assert_eq!(asked.manifest(), first.manifest());
    assert!(kept.usable().is_ok());
    // How long the servers are away does not matter (the list and the
    // manifest are long past their times).
    phone.clock.advance(400 * 86_400);
    phone.restart(&fleet);
    assert!(phone
        .client
        .kept_computer(&desk)
        .is_some_and(|a| a.usable().is_ok()));
    // The servers are back: the next sync goes on from there.
    fleet.plus.refuse_all(None);
}

/// What a phone keeps ends with its link: signed out in the app, at once
/// and with no server; taken off the account, once Plus says so. Nothing
/// is left for a later start or a new link.
#[test]
fn what_an_account_phone_kept_ends_with_its_link() {
    let fleet = Fleet::start(1);
    let end = Endpoint::init("account-client-kept-end");
    let app = computer(&fleet, &end, false);
    let desk = identity_of(&app);

    // Taken off the account.
    let mut removed = phone(&fleet);
    let access = removed.access(&desk);
    assert!(removed.kept_file().exists());
    fleet.plus.unlink_endpoint(removed.endpoint);
    until("the phone hears it was taken off", || {
        let _ = removed.sync();
        removed.client.view().is_none()
    });
    assert_eq!(access.usable(), Err(DialError::NotListed));
    assert!(!removed.kept_file().exists(), "left on disk");
    removed.restart(&fleet);
    assert!(removed.client.view().is_none());

    // Signed out in the app while the servers are away.
    let mut phone = phone(&fleet);
    let access = phone.access(&desk);
    let kept = std::fs::read(phone.kept_file()).unwrap();
    fleet.plus.refuse_all(Some("internal"));
    let _ = phone.rt.block_on(phone.plus.unlink());
    // Control `account-client-kept-outlives-link`: both go on.
    assert_eq!(access.usable(), Err(DialError::NotListed));
    assert!(
        phone.client.view().is_none(),
        "the account outlived the link"
    );
    assert!(phone.client.kept_computer(&desk).is_none());
    assert!(!phone.kept_file().exists(), "left on disk");
    // Also when the app was killed before it could delete the file.
    std::fs::write(phone.kept_file(), &kept).unwrap();
    phone.restart(&fleet);
    assert!(phone.client.view().is_none());
    assert!(!phone.kept_file().exists(), "left on disk");
    // Linked again: what the old link kept does not count for the new one.
    fleet.plus.refuse_all(None);
    phone.sign_in(&fleet);
    std::fs::write(phone.kept_file(), &kept).unwrap();
    phone.restart(&fleet);
    assert!(phone.client.view().is_none(), "the old link's account");
}

/// A computer taken off the account stays gone over a start without the
/// servers, also when the file that names it could not be replaced; a
/// damaged file costs the phone that start only, not its link.
#[test]
fn a_kept_list_that_was_replaced_never_counts_again() {
    let fleet = Fleet::start(1);
    let end = Endpoint::init("account-client-kept-old");
    let app = computer(&fleet, &end, false);
    let desk = identity_of(&app);
    let mut phone = phone(&fleet);
    phone.access(&desk);
    let old = std::fs::read(phone.kept_file()).unwrap();
    let endpoint = fleet
        .plus
        .linked_endpoints()
        .into_iter()
        .find(|e| *e != phone.endpoint)
        .unwrap();
    fleet.plus.unlink_endpoint(endpoint);
    until("the list without the computer", || {
        phone.sync().is_ok_and(|v| v.computers.is_empty())
    });
    fleet.plus.refuse_all(Some("internal"));
    phone.restart(&fleet);
    let view = phone.client.view().expect("the newest list is kept");
    assert!(view.computers.is_empty());
    assert!(phone.client.kept_computer(&desk).is_none());
    // Control `account-client-kept-any-list`: the computer is back.
    std::fs::write(phone.kept_file(), &old).unwrap();
    phone.restart(&fleet);
    assert!(phone.client.view().is_none(), "a replaced list counted");
    std::fs::write(phone.kept_file(), b"{\"version\": 1").unwrap();
    phone.restart(&fleet);
    assert!(phone.client.view().is_none());
    fleet.plus.refuse_all(None);
    until("the link goes on", || phone.sync().is_ok());
    assert!(phone.kept_file().exists());
}

/// The app holds on to what dialing its computer took over a sign-out and a
/// sign-in to the same account. The computer is listed again, as it was, but
/// that was made for the membership before: it never works again.
#[test]
fn what_dialing_took_ends_with_the_sign_in_it_was_made_under() {
    let fleet = Fleet::start(1);
    let end = Endpoint::init("account-client-again");
    let mut app = computer(&fleet, &end, false);
    let desk = identity_of(&app);
    let mut phone = phone(&fleet);
    phone.view_with(&desk);
    answer(&mut app, &phone.identity, true);
    let (old, conn) = phone.reach(&desk);
    drop(conn);
    phone.sign_out();
    assert_eq!(old.usable(), Err(DialError::NotListed));
    phone.sign_in(&fleet);
    let new = phone.access(&desk);
    // Control `account-client-access-any-link`.
    assert_eq!(old.usable(), Err(DialError::NotListed));
    assert_eq!(phone.dial(&old).err(), Some(DialError::NotListed));
    assert!(new.usable().is_ok());
    assert_ne!(
        old.caller_key().fingerprint(),
        new.caller_key().fingerprint()
    );
    phone.restart(&fleet);
    let kept = phone.client.kept_computer(&desk).unwrap();
    assert_eq!(
        kept.caller_key().fingerprint(),
        new.caller_key().fingerprint()
    );
}

/// A list that takes a computer away is saved, and only making that durable
/// fails: the sync says so, and the computer is gone all the same, now and
/// after a restart. Where nothing was saved, the list before holds.
#[test]
fn a_list_whose_save_failed_late_is_in_force() {
    let fleet = Fleet::start(1);
    let end = Endpoint::init("account-client-late-save");
    let app = computer(&fleet, &end, false);
    let desk = identity_of(&app);
    let mut phone = phone(&fleet);
    let access = phone.access(&desk);
    let computer = phone.view_with(&desk).computers[0].statement.endpoint.0;
    drop(app);
    fleet.plus.unlink_endpoint(computer);

    let state = phone.dir.join(STATE_FILE);
    plan_replaces(&state, &[Fault::BeforeRename]);
    let e = phone.sync().unwrap_err();
    assert_eq!(e.local_code(), Some("state_file"), "{e}");
    assert!(access.usable().is_ok(), "nothing was saved");

    plan_replaces(&state, &[Fault::AfterRename]);
    let e = phone.sync().unwrap_err();
    assert_eq!(e.local_code(), Some("state_file"), "{e}");
    // Control `account-client-late-save-ignored`.
    assert_eq!(access.usable(), Err(DialError::NotListed));
    assert!(phone.client.view().unwrap().computers.is_empty());
    fleet.plus.refuse_all(Some("internal"));
    phone.restart(&fleet);
    assert!(phone.client.view().unwrap().computers.is_empty());
    assert!(phone.client.kept_computer(&desk).is_none());
}

/// The phone takes a newer manifest and stops before it is kept: the older
/// one that is still on disk is not offered after the start.
#[test]
fn routes_since_replaced_are_not_offered_after_a_stop() {
    let fleet = Fleet::start(1);
    let end = Endpoint::init("account-client-stop");
    let app = computer(&fleet, &end, false);
    let desk = identity_of(&app);
    let mut phone = phone(&fleet);
    let old = phone.access(&desk).manifest().sequence;
    // The computer starts again and issues a newer manifest.
    drop(app);
    let url = fleet.plus.url();
    let mut env: Vec<(&str, &str)> = ENV.to_vec();
    env.push(("PLUS_URL", &url));
    let mut app = end.app("desk", &env);
    app.hello();
    plan_replaces(&phone.kept_file(), &[Fault::BeforeRename; 1000]);
    until("the phone takes the newer manifest", || {
        let taken = phone.rt.block_on(phone.client.computer(&desk));
        taken.is_ok_and(|a| a.manifest().sequence > old)
    });
    fleet.plus.refuse_all(Some("internal"));
    phone.restart(&fleet);
    plan_replaces(&phone.kept_file(), &[]);
    assert!(phone.client.view().is_some(), "the list is kept");
    // Control `account-client-kept-older-manifest`.
    let kept = phone.client.kept_computer(&desk);
    assert_eq!(kept.map(|a| a.manifest().sequence), None);
    // The servers are back: the newer one is there again, and kept.
    fleet.plus.refuse_all(None);
    assert!(phone.access(&desk).manifest().sequence > old);
    assert!(phone.client.kept_computer(&desk).is_some());
}

/// The app looks at the account right after a sign-out, and is slow about
/// it: the device is signed in again, with its new list, before what the
/// ended link left is cleared. The new list stays, on disk too.
#[test]
fn clearing_an_ended_link_leaves_the_next_one_alone() {
    let fleet = Fleet::start(1);
    let end = Endpoint::init("account-client-clearing");
    let app = computer(&fleet, &end, false);
    let desk = identity_of(&app);
    let mut phone = phone(&fleet);
    phone.access(&desk);
    phone.sign_out();
    let (seen, looked) = std::sync::mpsc::channel();
    let (go, wait) = std::sync::mpsc::channel::<()>();
    *phone.client.link_seen_gone() = Some(Box::new(move || {
        seen.send(()).unwrap();
        let _ = wait.recv();
    }));
    let client = phone.client.clone();
    let slow = std::thread::spawn(move || client.view().is_none());
    looked.recv_timeout(WAIT).expect("it saw no link");
    phone.sign_in(&fleet);
    phone.access(&desk);
    go.send(()).unwrap();
    assert!(slow.join().unwrap());
    // Control `account-client-drops-new-link`.
    let listed = |phone: &Phone| {
        let view = phone.client.view();
        view.is_some_and(|v| v.computers.iter().any(|c| c.statement.identity == desk))
    };
    assert!(listed(&phone));
    fleet.plus.refuse_all(Some("internal"));
    phone.restart(&fleet);
    assert!(listed(&phone) && phone.client.kept_computer(&desk).is_some());
}
