//! A simulated device on a Plus account (a phone, or another computer),
//! for the helper's account trust tests: linked through the stand-in with
//! the shared Plus client, with its member statement posted.
#![allow(dead_code)]

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use mousse_net_core::account::{
    AccountId, AccountKind, AgreementKey, EndpointId, MemberStatement, SignedMember,
};
use mousse_net_core::identity::SoftwareKey;
use mousse_net_io::rng::os_rng;
use mousse_net_io::SystemClock;
use mousse_plus_client::{no_log, KeyLoad, Plus, PlusKeyStore, PlusSigner, Settings};

use crate::common::plus_standin::PlusStandIn;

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

/// A linked device and what it signed.
pub struct Device {
    /// Its identity key, hex.
    pub identity: String,
    pub endpoint: [u8; 16],
    pub agreement: AgreementKey,
    pub statement: MemberStatement,
    /// Its identity key: the one it dials computers with.
    pub identity_key: SoftwareKey,
}

/// Link a device of `kind` to `standin` and post its member statement.
pub fn device(standin: &PlusStandIn, kind: AccountKind) -> Device {
    link(
        standin,
        kind,
        SoftwareKey::generate(&mut os_rng()),
        AgreementKey::generate(&mut os_rng()),
    )
}

/// [`device`], for a device whose identity key is `identity`.
pub fn device_with_key(standin: &PlusStandIn, kind: AccountKind, identity: SoftwareKey) -> Device {
    link(
        standin,
        kind,
        identity,
        AgreementKey::generate(&mut os_rng()),
    )
}

/// The same device, unlinked and linked again with the same keys: a new
/// endpoint, so a new membership incarnation.
pub fn relink(standin: &PlusStandIn, old: &Device) -> Device {
    standin.unlink_endpoint(old.endpoint);
    link(
        standin,
        old.statement.kind,
        old.identity_key.clone(),
        old.agreement.clone(),
    )
}

fn link(
    standin: &PlusStandIn,
    kind: AccountKind,
    identity: SoftwareKey,
    agreement: AgreementKey,
) -> Device {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let dir = std::env::temp_dir().join(format!(
            "mousse-account-device-{}-{}",
            std::process::id(),
            mousse_net_io::store::hex(&mousse_net_io::rng::random_bytes::<4>())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        let plus = Plus::open(
            Some(&standin.url()),
            &dir,
            Arc::new(SystemClock::new()),
            Box::new(MemKeys(Mutex::new(None))),
            Settings::default(),
            no_log(),
            tx,
            mousse_plus_client::system_resolver(),
        )
        .unwrap()
        .unwrap();
        plus.set_link_kind(kind.code());
        let link = plus.link_start().await.unwrap();
        // A return link is approved through its page, a typed one by code.
        let approval = link.browser_url.clone().unwrap_or(link.user_code.clone());
        let endpoint = standin.approve(&approval).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while !plus.is_linked() {
            assert!(Instant::now() < deadline, "device link");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let (account, _) = plus.account_ids().await.unwrap();
        let statement = MemberStatement {
            account: AccountId(account),
            endpoint: EndpointId(endpoint),
            plus_key: plus.key().unwrap().public_key(),
            identity: identity.public_key(),
            agreement: agreement.public_key(),
            kind,
            issued_at: mousse_net_core::time::UnixTime(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs(),
            ),
        };
        let signed = SignedMember::sign(statement.clone(), &identity).unwrap();
        plus.account_member([1; 16], signed.envelope())
            .await
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        Device {
            identity: mousse_net_io::store::hex(identity.public_key().as_bytes()),
            endpoint,
            agreement,
            statement,
            identity_key: identity,
        }
    })
}
