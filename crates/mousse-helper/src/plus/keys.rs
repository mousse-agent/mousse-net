//! The helper's Plus key store: a P-256 key kept like the identity key
//! (OS keystore or an owner-only file), in its own record (`plus-key.json`).

use std::sync::Arc;

use mousse_net_io::keystore::{IdentityStore, KeyStorage, KeystoreFailure, StoredIdentity};
use mousse_net_io::NetError;
use mousse_plus_client::{KeyLoad, PlusKeyStore, PlusSigner};

use crate::applog;

/// The Plus key in the helper's identity store.
pub struct HelperPlusKeys {
    /// How the identity key is stored; the Plus key is kept the same way.
    storage: KeyStorage,
    store: IdentityStore,
    /// Names the keystore entry.
    endpoint_id: String,
}

impl HelperPlusKeys {
    pub fn new(storage: KeyStorage, store: IdentityStore, endpoint_id: &str) -> Self {
        Self {
            storage,
            store,
            endpoint_id: endpoint_id.to_owned(),
        }
    }
}

/// What a load from the identity store means for the Plus key.
pub fn classify(loaded: Result<StoredIdentity, NetError>) -> KeyLoad {
    match loaded {
        Ok(stored) => KeyLoad::Key(signer(stored)),
        Err(NetError::Keystore {
            failure: KeystoreFailure::IdentityLost,
            detail,
        }) => KeyLoad::Lost(detail),
        Err(e) => KeyLoad::Failed(e.to_string()),
    }
}

fn signer(stored: StoredIdentity) -> Arc<dyn PlusSigner> {
    if let Some(e) = stored.move_failed() {
        applog::line(format!(
            "the Plus key could not be moved to where this build keeps it yet ({e}); it is tried again on its next use"
        ));
    }
    Arc::new(stored.software_key().clone())
}

impl PlusKeyStore for HelperPlusKeys {
    fn load(&self) -> KeyLoad {
        if !self.store.exists() {
            return KeyLoad::None;
        }
        classify(self.store.load(self.storage == KeyStorage::InsecureFile))
    }

    fn load_aside(&self, at: u64) -> KeyLoad {
        let store = self.store.aside(at);
        if !store.exists() {
            return KeyLoad::None;
        }
        classify(store.load(self.storage == KeyStorage::InsecureFile))
    }

    fn has_set_aside(&self) -> bool {
        self.store.has_set_aside()
    }

    fn create(&self, fresh: bool) -> Result<Arc<dyn PlusSigner>, String> {
        let made = if fresh {
            self.store.create_fresh(self.storage, &self.endpoint_id)
        } else {
            self.store.create(self.storage, &self.endpoint_id)
        };
        made.map(signer).map_err(|e| e.to_string())
    }

    fn set_aside(&self, now: u64) -> Result<(), String> {
        self.store.set_aside(now).map_err(|e| e.to_string())
    }
}
