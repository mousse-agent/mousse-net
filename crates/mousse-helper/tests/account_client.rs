//! The client role of account trust (docs/account-trust-design.md §7),
//! end to end against the Plus stand-in and a hosted relay: a client app
//! on the computer's Plus account, using only the shared client API
//! (`mousse_plus_client::account_client`), posts its statement, verifies
//! the device list, derives the pair secret, reads the computer's slot and
//! reaches it through its hosted relay with the per-pair caller key, with
//! no pairing; it loses that on unlink, account close and expiry.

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
use mousse_net_io::rng::{os_rng, random_bytes};
use mousse_net_io::store::{hex, unhex};
use mousse_net_io::SystemClock;
use mousse_plus_client::account_client::{AccountClient, AccountView, ComputerAccess};
use mousse_plus_client::{no_log, Failure, KeyLoad, Plus, PlusKeyStore, PlusSigner, Settings};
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

/// A Plus key kept in memory.
struct MemKeys(Mutex<Option<SoftwareKey>>);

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
/// signed in, with a handle admitted.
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
        .approve(started["user_code"].as_str().unwrap())
        .unwrap();
    app.event("plus.link", |m| m["state"] == "approved");
    fleet.until("a handle admitted on relay 0", |f| {
        f.handles_on(0).len() == 1
    });
    app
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
    agreement: AgreementKey,
    endpoint: [u8; 16],
    dir: PathBuf,
}

impl Drop for Phone {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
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
    let clock = Arc::new(SystemClock::new());
    let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
    let _guard = rt.enter();
    let plus = Plus::open(
        Some(&fleet.plus.url()),
        &dir,
        clock.clone(),
        Box::new(MemKeys(Mutex::new(None))),
        Settings::default(),
        no_log(),
        tx,
    )
    .unwrap()
    .unwrap();
    plus.set_link_kind(AccountKind::ClientApp.code());
    let link = rt.block_on(plus.link_start()).unwrap();
    let endpoint = fleet.plus.approve(&link.user_code).unwrap();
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
    let caller = Caller::new(Arc::new(identity), clock, Limits::DEFAULT);
    Phone {
        rt,
        plus,
        client,
        caller,
        agreement,
        endpoint,
        dir,
    }
}

impl Phone {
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
        let view = self.view_with(computer);
        let mut access = None;
        until("the computer's slot", || {
            access = self.rt.block_on(self.client.computer(&view, computer)).ok();
            access.is_some()
        });
        access.unwrap()
    }

    fn dial(&self, access: &ComputerAccess) -> Result<Connection, String> {
        self.rt
            .block_on(access.dial(&self.caller, Duration::from_secs(5)))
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
    let app = computer(&fleet, &end, false);
    let desk = identity_of(&app);
    let phone = phone(&fleet);
    let (access, conn) = phone.reach(&desk);
    // The route is the computer's own hosted relay, and the caller key the
    // one derived for this pair.
    assert!(!access.routes().is_empty());
    assert_eq!(access.pin(), desk);
    fleet.plus.unlink_endpoint(phone.endpoint);
    phone.shut_out(&access, conn);
}

#[test]
fn an_account_phone_loses_the_computer_when_the_account_is_closed() {
    let fleet = Fleet::start(1);
    let end = Endpoint::init("account-client-close");
    let app = computer(&fleet, &end, false);
    let desk = identity_of(&app);
    let phone = phone(&fleet);
    let (access, conn) = phone.reach(&desk);
    fleet.plus.delete_account(STANDIN_ACCOUNT);
    phone.shut_out(&access, conn);
}

#[test]
fn an_account_phone_loses_the_computer_when_the_list_expires() {
    let fleet = Fleet::start(1);
    fleet.plus.set_account_list_secs(60);
    let end = Endpoint::init("account-client-expiry");
    let mut app = computer(&fleet, &end, true);
    let desk = identity_of(&app);
    let phone = phone(&fleet);
    let (access, conn) = phone.reach(&desk);
    // Plus goes quiet; the computer's 60 s run out on its monotonic clock.
    fleet.plus.refuse_all(Some("internal"));
    app.call("test.clock", json!({"advance_mono_ms": 61_000}));
    phone.shut_out(&access, conn);
}

/// The phone keeps the same replay checkpoint as a computer: an older list
/// served again after a newer one is refused.
#[test]
fn an_account_phone_refuses_an_older_list_served_again() {
    let fleet = Fleet::start(1);
    let end = Endpoint::init("account-client-replay");
    let app = computer(&fleet, &end, false);
    let desk = identity_of(&app);
    let phone = phone(&fleet);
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
    let app = computer(&fleet, &end, false);
    let desk = identity_of(&app);
    let phone = phone(&fleet);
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
    let got = phone.rt.block_on(phone.client.computer(&view, &desk));
    assert!(got.is_err(), "a forged manifest counted");
    let _ = &phone.plus;
}
