//! The device identity key on desktop.
//!
//! The key is a software P-256 key held by the operating system's keystore:
//! Windows Credential Manager (DPAPI), the macOS Keychain, or the Secret
//! Service on Linux. `identity.json` in the state directory records only the
//! public key and where the secret lives.
//!
//! [`KeyStorage::File`] keeps the secret in an owner-only (`0600`) file in the
//! state directory. It is for headless servers with no OS keystore (design
//! §B.13): chosen when the endpoint is created, it loads like a keystore key,
//! and a key file that others can read is refused.
//!
//! [`KeyStorage::InsecureFile`] keeps the secret in a plain file next to it.
//! It exists for tests, and must be asked for explicitly both when the
//! identity is created and every time it is loaded.
//!
//! On macOS the Keychain lets a program read an item without asking only if
//! the item names that program: by its signing team for a team-signed
//! program, by its exact binary for an ad hoc or unsigned one. So where a
//! macOS build keeps the secrets it would give the keystore depends on its
//! signature:
//!
//! - **Signed by a named team** (a Developer ID nightly): in Keychain items
//!   it made itself, under [`OWN_KEYCHAIN_SERVICE`]. Every later build signed
//!   by the same team reads them without asking. The record says
//!   `own-keychain`, so a load knows the item is its own.
//! - **Anything else** (ad hoc or unsigned, which is a new program to the
//!   Keychain at every build): in owner-only files ([`KeyStorage::File`]);
//!   it never writes to the Keychain.
//!
//! A secret kept elsewhere by an earlier build moves to where this build
//! keeps it, the first time it is loaded: one read of the old place (from
//! an item the Keychain doesn't trust this build for, that read asks the
//! user, once), a write to the new place, and then the record is switched.
//! An item under the old service name ([`KEYRING_SERVICE`]) is never
//! written again: changing an item keeps whom it trusts, so a new item is
//! the only way to stop asking. The old items are left in place, since
//! removing one can ask the user too. The relay seed, which has no record
//! of its own, moves together with the identity key before the record is
//! switched, so no build, older ones included, finds an identity whose seed
//! is somewhere it doesn't look and makes a new one. Other systems use the
//! OS keystore under [`KEYRING_SERVICE`] as before.
//!
//! The same store keeps the endpoint's **Plus key** ([`IdentityStore::plus_key`],
//! Phase 4): a separate P-256 key made when the endpoint first links to
//! Plus, so Plus never learns the identity key. It lives in `plus-key.json`
//! and the keystore entry `endpoint-<id>-plus`, kept like the identity.
//!
//! **No dialogs (macOS).** The helper turns Keychain dialogs off for its
//! whole life before it touches a secret ([`never_ask`]). A read the
//! Keychain would have asked the user about fails instead, and each failed
//! read is told apart: the item is gone, the Keychain is locked, this build
//! is not allowed to read the item while the Keychain is unlocked, or
//! anything else (not decided). A load that finds no key decides from what
//! every place the key could be answered ([`KeystoreFailure`]): only when
//! each says the key is gone, or not readable by this team-signed build, is
//! the identity lost. Other systems keep failing as they always have.

use std::borrow::Cow;
use std::fs;
use std::path::{Path, PathBuf};

use mousse_net_core::identity::{
    IdentityPublicKey, IdentityRecord, IdentitySigner, RawSignature, SignerError, SoftwareKey,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::NetError;
use crate::rng::os_rng;
use crate::rng::random_bytes;
use crate::store::{hex, identity_from_hex, unhex, write_atomic};

/// Keystore service name for identity entries (Linux, Windows, and macOS
/// builds before team signing).
pub const KEYRING_SERVICE: &str = "mousse-net";

/// Keychain service name for the items a team-signed macOS build made
/// itself.
pub const OWN_KEYCHAIN_SERVICE: &str = "Mousse Net";

const IDENTITY_FILE: &str = "identity.json";
const INSECURE_KEY_FILE: &str = "identity.key";
const PLUS_FILE: &str = "plus-key.json";
const PLUS_INSECURE_FILE: &str = "plus-key.key";
const FILE_KEY_FILE: &str = "identity.secret";
const PLUS_FILE_KEY_FILE: &str = "plus-key.secret";
/// The account agreement key's record, kept like the Plus key
/// (docs/account-trust-design.md §4.1).
const ACCOUNT_FILE: &str = "account-key.json";
/// The account agreement key in an owner-only file, where no keystore is used.
const ACCOUNT_INSECURE_FILE: &str = "account-key.key";
/// The file key of an account agreement key kept in a file.
const ACCOUNT_FILE_KEY_FILE: &str = "account-key.secret";

/// Where the identity secret is kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyStorage {
    /// The operating system keystore. On a team-signed macOS build, the
    /// Keychain items it made itself.
    OsKeystore,
    /// An owner-only file in the state directory, for headless servers
    /// with no OS keystore, and for macOS builds not signed by a team.
    File,
    /// A plain file in the state directory. Tests only.
    InsecureFile,
    /// When creating only: the OS keystore if it takes the key, otherwise
    /// [`KeyStorage::File`] (a headless server with no keystore). The
    /// identity records which one was used.
    KeystoreOrFile,
}

impl KeyStorage {
    fn name(self) -> &'static str {
        match self {
            KeyStorage::OsKeystore => "os-keystore",
            KeyStorage::File => "file",
            KeyStorage::InsecureFile => "insecure-file",
            KeyStorage::KeystoreOrFile => "keystore-or-file",
        }
    }
}

/// Why an endpoint's secrets can't be used, decided without asking anyone.
/// Each is an exit status of the helper, which the app acts on (the app
/// protocol's exit statuses, `docs/phase1a-design.md` §1). Only macOS
/// decides these for now; on other systems a failed read stays an ordinary
/// failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeystoreFailure {
    /// Status 20, `identity_lost`: no place gave the recorded key, and every
    /// place it could be said it is gone, or that this team-signed build may
    /// not read it while the Keychain is unlocked. The same for a relay seed
    /// that state here was derived from. A new identity is the only way on.
    IdentityLost,
    /// Status 21, `keystore_locked`: the Keychain is locked. Nothing is
    /// decided; trying again once it is unlocked may work.
    Locked,
    /// Status 22, `keystore_other_build`: an item holds the secret, and this
    /// build, not signed by a team, may not read it (a development or ad hoc
    /// build run on the installed app's state).
    OtherBuild,
    /// Status 23, `keystore_store_failed`: a new key could not be stored in
    /// the Keychain.
    StoreFailed,
}

impl KeystoreFailure {
    /// The helper's exit status.
    pub fn exit_status(self) -> i32 {
        match self {
            KeystoreFailure::IdentityLost => 20,
            KeystoreFailure::Locked => 21,
            KeystoreFailure::OtherBuild => 22,
            KeystoreFailure::StoreFailed => 23,
        }
    }

    /// The status's name in the app protocol.
    pub fn name(self) -> &'static str {
        match self {
            KeystoreFailure::IdentityLost => "identity_lost",
            KeystoreFailure::Locked => "keystore_locked",
            KeystoreFailure::OtherBuild => "keystore_other_build",
            KeystoreFailure::StoreFailed => "keystore_store_failed",
        }
    }

    pub(crate) fn text(self) -> &'static str {
        match self {
            KeystoreFailure::IdentityLost => "the key is lost",
            KeystoreFailure::Locked => "the Keychain is locked",
            KeystoreFailure::OtherBuild => "this build may not read the key",
            KeystoreFailure::StoreFailed => "the new key could not be stored",
        }
    }
}

/// What one read of a place answered when it gave no key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Answer {
    /// Nothing there.
    Gone,
    /// An item is there, and this build may not read it; the Keychain was
    /// unlocked before and after a second read. Only the macOS Keychain
    /// gives it.
    #[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
    NotTrusted,
    /// The Keychain is locked.
    Locked,
    /// Anything else: an unknown error, a lock state that changed between
    /// two looks, a key that is not the recorded one.
    Uncertain,
}

/// A read of one place that gave no key, and why.
#[derive(Clone, Debug)]
struct Miss {
    answer: Answer,
    detail: String,
}

impl Miss {
    fn new(answer: Answer, detail: impl Into<String>) -> Self {
        Self {
            answer,
            detail: detail.into(),
        }
    }

    fn at(mut self, place: &str) -> Self {
        self.detail = format!("{place}: {}", self.detail);
        self
    }
}

impl From<Miss> for NetError {
    fn from(miss: Miss) -> Self {
        NetError::Store(format!("keystore: {}", miss.detail))
    }
}

/// Why the relay seed did not move with the identity key.
#[derive(Debug)]
enum SeedMove {
    /// Nothing decided (a write failed, a read was locked or uncertain).
    Failed(String),
    /// The old item answered without the seed.
    Unreadable(Miss),
}

/// What a load that found no key decides from what each place answered
/// (`misses`, one per place read), for a process that keeps secrets as
/// `mode` says. A locked Keychain decides nothing; nor does any uncertain
/// answer. Only a team-signed build decides a key is lost: if every place
/// said gone, or not readable by it. Any other build is not the one the
/// key is kept for, so for it the key is the other build's, even when every
/// place said gone. Other systems (`Mode::Shared`) fail as they always
/// have.
fn verdict(mode: Mode, misses: &[Miss]) -> NetError {
    let detail = misses
        .iter()
        .map(|m| m.detail.as_str())
        .collect::<Vec<_>>()
        .join("; ");
    let any = |answer| misses.iter().any(|m| m.answer == answer);
    let failure = if mode == Mode::Shared || misses.is_empty() {
        None
    } else if any(Answer::Locked) {
        Some(KeystoreFailure::Locked)
    } else if any(Answer::Uncertain) {
        None
    } else if mode != Mode::Own {
        Some(KeystoreFailure::OtherBuild)
    } else {
        Some(KeystoreFailure::IdentityLost)
    };
    match failure {
        Some(failure) => NetError::Keystore { failure, detail },
        None => NetError::Store(format!("keystore: {detail}")),
    }
}

/// A new key that could not be stored in an item.
fn not_stored(mode: Mode, miss: Miss) -> NetError {
    let failure = match (mode, miss.answer) {
        (Mode::Shared, _) => return miss.into(),
        (_, Answer::Locked) => KeystoreFailure::Locked,
        _ => KeystoreFailure::StoreFailed,
    };
    NetError::Keystore {
        failure,
        detail: miss.detail,
    }
}

/// Turn Keychain dialogs off for the rest of this process (macOS): a read
/// or write that would ask the user fails at once instead. The helper calls
/// it first thing, for every command; if it fails, the helper must not go
/// on. Elsewhere there is nothing to turn off.
pub fn never_ask() -> Result<(), NetError> {
    #[cfg(all(target_os = "macos", feature = "os-keystore"))]
    {
        use security_framework::os::macos::keychain::SecKeychain;
        let off = |e: String| NetError::Store(format!("keystore: Keychain dialogs stay on: {e}"));
        let guard = SecKeychain::disable_user_interaction().map_err(|e| off(e.to_string()))?;
        // Dropping the guard turns dialogs back on: it is kept for the life
        // of the process.
        std::mem::forget(guard);
        match SecKeychain::user_interaction_allowed() {
            Ok(false) => {}
            Ok(true) => return Err(off("the switch did not change".into())),
            Err(e) => return Err(off(e.to_string())),
        }
    }
    Ok(())
}

/// Whether this build takes `MOUSSE_HELPER_TEST_KEYCHAIN_FILE` (test hooks,
/// never the release profile); a process test checks it before it runs a
/// helper that would otherwise reach the user's keychains.
pub fn keychain_file_hook() -> bool {
    cfg!(mousse_test_hooks)
}

/// Whether the Keychain may show dialogs to this process (`None`: there is
/// no such switch here, or it could not be read).
pub fn dialogs_allowed() -> Option<bool> {
    #[cfg(all(target_os = "macos", feature = "os-keystore"))]
    {
        use security_framework::os::macos::keychain::SecKeychain;
        SecKeychain::user_interaction_allowed().ok()
    }
    #[cfg(not(all(target_os = "macos", feature = "os-keystore")))]
    None
}

/// The record of a secret in the items a team-signed macOS build made
/// itself. Builds from before them don't know it, so they fail to load the
/// identity rather than make a new one.
const OWN_KEYCHAIN: &str = "own-keychain";

#[derive(Serialize, Deserialize)]
struct IdentityFile {
    version: u32,
    public_key: String,
    storage: String,
    /// The keystore entry. A `file` identity that names one is one the
    /// keystore would hold on a build that uses it (it was moved from there,
    /// or made by a macOS build not signed by a team), and moves to a
    /// team-signed build's own items. A `file` identity that names none
    /// was put in a file on purpose and stays there.
    keyring_user: Option<String>,
}

/// A loaded identity key.
pub struct StoredIdentity {
    key: SoftwareKey,
    storage: KeyStorage,
    move_failed: Option<String>,
}

impl std::fmt::Debug for StoredIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "StoredIdentity({:?}, {:?})",
            self.key.public_key(),
            self.storage
        )
    }
}

impl StoredIdentity {
    /// Where the secret is kept.
    pub fn storage(&self) -> KeyStorage {
        self.storage
    }

    /// The key, for a key that is not the identity key (the Plus key signs
    /// its own domain-tagged records).
    pub fn software_key(&self) -> &SoftwareKey {
        &self.key
    }

    /// Why moving the key to where this build keeps it failed on this load,
    /// if it did. The key works; the move is tried again on the next load.
    pub fn move_failed(&self) -> Option<&str> {
        self.move_failed.as_deref()
    }
}

impl IdentitySigner for StoredIdentity {
    fn public_key(&self) -> IdentityPublicKey {
        self.key.public_key()
    }

    fn sign(&self, record: &IdentityRecord) -> Result<RawSignature, SignerError> {
        Ok(self.key.sign_raw(record.as_bytes()))
    }
}

/// Where this process keeps the secrets it would give the OS keystore.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    /// The OS keystore under [`KEYRING_SERVICE`]: Linux, Windows, and a
    /// build without the keystore (asking it fails, as it always has).
    Shared,
    /// Keychain items under [`OWN_KEYCHAIN_SERVICE`]: a macOS build signed
    /// by a named team.
    Own,
    /// Owner-only files: any other macOS build.
    #[cfg(any(target_os = "macos", test))]
    Files,
}

/// A keystore service.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Service {
    /// [`KEYRING_SERVICE`].
    Shared,
    /// [`OWN_KEYCHAIN_SERVICE`].
    Own,
}

/// Where a secret is: an item of a keystore service, or its owner-only file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Place {
    Item(Service),
    File,
}

impl Place {
    /// Where this process keeps a secret meant for the keystore.
    fn home(mode: Mode) -> Self {
        match mode {
            Mode::Shared => Place::Item(Service::Shared),
            Mode::Own => Place::Item(Service::Own),
            #[cfg(any(target_os = "macos", test))]
            Mode::Files => Place::File,
        }
    }

    fn record(self) -> &'static str {
        match self {
            Place::Item(Service::Shared) => KeyStorage::OsKeystore.name(),
            Place::Item(Service::Own) => OWN_KEYCHAIN,
            Place::File => KeyStorage::File.name(),
        }
    }

    fn storage(self) -> KeyStorage {
        match self {
            Place::Item(_) => KeyStorage::OsKeystore,
            Place::File => KeyStorage::File,
        }
    }
}

/// The identity files of one state directory.
#[derive(Clone, Debug)]
pub struct IdentityStore {
    dir: PathBuf,
    file: Cow<'static, str>,
    insecure_file: Cow<'static, str>,
    file_key_file: Cow<'static, str>,
    user_suffix: &'static str,
    keystore: Keystore,
}

impl IdentityStore {
    /// The store in `dir`.
    pub fn new(dir: &Path) -> Self {
        Self {
            dir: dir.to_path_buf(),
            file: Cow::Borrowed(IDENTITY_FILE),
            insecure_file: Cow::Borrowed(INSECURE_KEY_FILE),
            file_key_file: Cow::Borrowed(FILE_KEY_FILE),
            user_suffix: "",
            keystore: Keystore::default(),
        }
    }

    /// The endpoint's Plus key in `dir` (Phase 4).
    pub fn plus_key(dir: &Path) -> Self {
        Self {
            dir: dir.to_path_buf(),
            file: Cow::Borrowed(PLUS_FILE),
            insecure_file: Cow::Borrowed(PLUS_INSECURE_FILE),
            file_key_file: Cow::Borrowed(PLUS_FILE_KEY_FILE),
            user_suffix: "-plus",
            keystore: Keystore::default(),
        }
    }

    /// The endpoint's account agreement key in `dir`: a P-256 key used
    /// only for ECDH with the account's other devices
    /// (docs/account-trust-design.md §7.1), kept like the Plus key.
    pub fn account_key(dir: &Path) -> Self {
        Self {
            dir: dir.to_path_buf(),
            file: Cow::Borrowed(ACCOUNT_FILE),
            insecure_file: Cow::Borrowed(ACCOUNT_INSECURE_FILE),
            file_key_file: Cow::Borrowed(ACCOUNT_FILE_KEY_FILE),
            user_suffix: "-account",
            keystore: Keystore::default(),
        }
    }

    #[cfg(test)]
    fn with_keystore(mut self, keystore: Keystore) -> Self {
        self.keystore = keystore;
        self
    }

    /// Whether an identity exists here. A record that can't be looked at
    /// counts as one: nothing may be made over it.
    pub fn exists(&self) -> bool {
        present(&self.dir.join(&*self.file)).unwrap_or(true)
    }

    /// Create a new identity for the endpoint `endpoint_id`. Fails if one
    /// exists. The keystore entry is named after the endpoint, so two
    /// endpoints under one OS user get two separate keys. A keystore
    /// `storage` means the keystore where this process keeps secrets in
    /// it: on macOS, the build's own Keychain items if it is signed by a
    /// team, and otherwise an owner-only file.
    ///
    /// A key the keystore would not take fails the creation; on macOS that
    /// is [`KeystoreFailure::StoreFailed`], or [`KeystoreFailure::Locked`]
    /// while the Keychain is locked.
    pub fn create(
        &self,
        storage: KeyStorage,
        endpoint_id: &str,
    ) -> Result<StoredIdentity, NetError> {
        self.create_named(storage, endpoint_id, false)
    }

    /// [`IdentityStore::create`], under a keystore entry name no earlier
    /// key used: for a key made after an earlier one was lost
    /// ([`IdentityStore::set_aside`]), so the item that may still hold the
    /// lost key is never written over.
    pub fn create_fresh(
        &self,
        storage: KeyStorage,
        endpoint_id: &str,
    ) -> Result<StoredIdentity, NetError> {
        self.create_named(storage, endpoint_id, true)
    }

    fn create_named(
        &self,
        storage: KeyStorage,
        endpoint_id: &str,
        fresh: bool,
    ) -> Result<StoredIdentity, NetError> {
        if self.exists() {
            return Err(NetError::Store(format!(
                "an identity already exists in {}",
                self.dir.display()
            )));
        }
        crate::private::make_private_dir(&self.dir)
            .map_err(|e| NetError::Store(format!("{}: {e}", self.dir.display())))?;
        let key = SoftwareKey::generate(&mut os_rng());
        let secret = key.secret_bytes();
        let in_file = |name: &str| -> Result<(), NetError> {
            // write_atomic makes the file owner-only before any byte.
            let text = Zeroizing::new(hex(secret.as_slice()));
            write_atomic(&self.dir.join(name), text.as_bytes())
        };
        let mut user = format!("{}{}", keyring_user(endpoint_id), self.user_suffix);
        if fresh {
            user = format!("{user}-{}", hex(&random_bytes::<4>()));
        }
        let mode = self.keystore.mode();
        let (place, keyring_user) = match storage {
            KeyStorage::OsKeystore | KeyStorage::KeystoreOrFile => match Place::home(mode) {
                Place::File => {
                    in_file(&self.file_key_file)?;
                    (Some(Place::File), Some(user))
                }
                Place::Item(service) => {
                    match self.keystore.set(service, &user, secret.as_slice()) {
                        Ok(()) => (Some(Place::Item(service)), Some(user)),
                        Err(_) if storage == KeyStorage::KeystoreOrFile => {
                            in_file(&self.file_key_file)?;
                            (Some(Place::File), None)
                        }
                        Err(miss) => return Err(not_stored(mode, miss)),
                    }
                }
            },
            KeyStorage::File => {
                in_file(&self.file_key_file)?;
                (Some(Place::File), None)
            }
            KeyStorage::InsecureFile => {
                in_file(&self.insecure_file)?;
                (None, None)
            }
        };
        let (record, storage) = match place {
            Some(place) => (place.record(), place.storage()),
            None => (KeyStorage::InsecureFile.name(), KeyStorage::InsecureFile),
        };
        self.write_file(&IdentityFile {
            version: 1,
            public_key: hex(key.public_key().as_bytes()),
            storage: record.into(),
            keyring_user,
        })?;
        Ok(StoredIdentity {
            key,
            storage,
            move_failed: None,
        })
    }

    fn write_file(&self, file: &IdentityFile) -> Result<(), NetError> {
        let bytes = serde_json::to_vec_pretty(file).map_err(|e| NetError::Store(e.to_string()))?;
        write_atomic(&self.dir.join(&*self.file), &bytes)
    }

    fn read_file(&self) -> Result<IdentityFile, NetError> {
        let path = self.dir.join(&*self.file);
        let bytes = fs::read(&path)
            .map_err(|e| NetError::Store(format!("no identity in {} ({e})", self.dir.display())))?;
        let file: IdentityFile = serde_json::from_slice(&bytes)
            .map_err(|e| NetError::Store(format!("{}: {e}", path.display())))?;
        if file.version != 1 {
            return Err(NetError::Store("unsupported identity file version".into()));
        }
        Ok(file)
    }

    /// The public key, without touching the secret.
    pub fn public_key(&self) -> Result<IdentityPublicKey, NetError> {
        identity_from_hex(&self.read_file()?.public_key)
    }

    /// Load the identity. A plain-file identity loads only with
    /// `allow_insecure_file`.
    ///
    /// A secret meant for the keystore that an earlier build kept somewhere
    /// else than this build keeps it moves on the way; see
    /// [`IdentityStore::move_home`].
    pub fn load(&self, allow_insecure_file: bool) -> Result<StoredIdentity, NetError> {
        let file = self.read_file()?;
        let expected = identity_from_hex(&file.public_key)?;
        let at = match file.storage.as_str() {
            "os-keystore" => Place::Item(Service::Shared),
            OWN_KEYCHAIN => Place::Item(Service::Own),
            "file" => Place::File,
            "insecure-file" => {
                if !allow_insecure_file {
                    return Err(NetError::Store(
                        "this identity is kept in a plain file; pass the insecure file-key flag to use it"
                            .into(),
                    ));
                }
                let path = self.dir.join(&*self.insecure_file);
                let text = Zeroizing::new(
                    fs::read_to_string(&path)
                        .map_err(|e| NetError::Store(format!("{}: {e}", path.display())))?,
                );
                let secret = Zeroizing::new(unhex(text.trim())?);
                return Ok(StoredIdentity {
                    key: key_from_secret(&secret, &expected)?,
                    storage: KeyStorage::InsecureFile,
                    move_failed: None,
                });
            }
            other => return Err(NetError::Store(format!("unknown key storage {other:?}"))),
        };
        let mode = self.keystore.mode();
        let home = match (&file.keyring_user, mode) {
            // A file chosen on purpose, or a system that keeps secrets
            // where they are.
            (None, _) | (Some(_), Mode::Shared) => at,
            (Some(_), _) => Place::home(mode),
        };
        let (key, storage, move_failed) = if home == at {
            match self.read_at(at, &file, &expected) {
                Ok(key) => (key, at.storage(), None),
                // The build's own item gives no key, for good. The key may
                // still be where it moved from (an earlier build's item, the
                // owner-only file): looked at before it is called lost, and
                // put back here if it is there.
                Err(NetError::Keystore {
                    failure: KeystoreFailure::IdentityLost,
                    ..
                }) if mode == Mode::Own && at == Place::Item(Service::Own) => {
                    self.move_home(&file, &expected, Place::Item(Service::Shared), home)?
                }
                Err(e) => return Err(e),
            }
        } else {
            self.move_home(&file, &expected, at, home)?
        };
        Ok(StoredIdentity {
            key,
            storage,
            move_failed,
        })
    }

    /// The key kept at `place`, when it is the only place to look. A key
    /// file is read as it always was; an item that gives no key is judged
    /// alone ([`verdict`]).
    fn read_at(
        &self,
        place: Place,
        file: &IdentityFile,
        expected: &IdentityPublicKey,
    ) -> Result<SoftwareKey, NetError> {
        match place {
            Place::File => self.read_key_file(expected),
            Place::Item(_) => {
                let user = file
                    .keyring_user
                    .as_deref()
                    .ok_or_else(|| NetError::Store("identity file has no keystore entry".into()))?;
                self.find(place, user, expected)
                    .map_err(|miss| verdict(self.keystore.mode(), &[miss]))
            }
        }
    }

    /// The key at `place` if it is there and is the recorded one, asking
    /// nobody, or what the place answered.
    fn find(
        &self,
        place: Place,
        user: &str,
        expected: &IdentityPublicKey,
    ) -> Result<SoftwareKey, Miss> {
        match place {
            Place::File => {
                let path = self.dir.join(&*self.file_key_file);
                match fs::symlink_metadata(&path) {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        return Err(Miss::new(Answer::Gone, "no key file"));
                    }
                    _ => {}
                }
                self.read_key_file(expected)
                    .map_err(|e| Miss::new(Answer::Uncertain, e.to_string()))
            }
            Place::Item(service) => {
                let place = format!("{:?} item", self.keystore.service_name(service));
                let secret = self
                    .keystore
                    .read(service, user)
                    .map_err(|miss| miss.at(&place))?;
                key_from_secret(&secret, expected)
                    .map_err(|e| Miss::new(Answer::Uncertain, format!("{place}: {e}")))
            }
        }
    }

    /// Move a secret meant for the keystore from where the record says it
    /// is (`at`) to where this build keeps it (`home`). Nothing asks the
    /// user ([`never_ask`]):
    ///
    /// - The key is taken from `home` if a move cut short already put it
    ///   there, or from the owner-only key file if a build kept it there.
    ///   Otherwise it is read from `at`. If no place gives it, loading fails
    ///   with what the places answered ([`verdict`]), and nothing is written.
    /// - The key is written to `home`, only if `home` answered that nothing
    ///   is there: an item or file that could not be read is never written
    ///   over.
    /// - For the identity key (not the Plus key), the endpoint's relay seed
    ///   moves too, the same way. The seed has no record of its own, so the
    ///   record is switched only after the seed is at `home`. A seed whose
    ///   old item this build may not read is lost, and with it the identity
    ///   ([`KeystoreFailure::IdentityLost`]): what was derived from it can't
    ///   be derived again.
    /// - Then the record is switched to `home`. It keeps naming the
    ///   keystore entry. An item at `at` stays in place. Owner-only files
    ///   the secrets came from are removed once they are in this build's own
    ///   items.
    ///
    /// If a step fails without deciding anything (a write failed, the seed
    /// read was locked or uncertain) the key still loads, reported where its
    /// record still says, the reason is in [`StoredIdentity::move_failed`],
    /// and the move goes on at the next load.
    fn move_home(
        &self,
        file: &IdentityFile,
        expected: &IdentityPublicKey,
        at: Place,
        home: Place,
    ) -> Result<(SoftwareKey, KeyStorage, Option<String>), NetError> {
        let user = file
            .keyring_user
            .as_deref()
            .ok_or_else(|| NetError::Store("identity file has no keystore entry".into()))?;
        let mode = self.keystore.mode();
        let failed = |key, e: String| Ok((key, at.storage(), Some(e)));
        let key = match self.find(home, user, expected) {
            Ok(key) => key,
            Err(at_home) => {
                let home_empty = at_home.answer == Answer::Gone;
                let mut misses = vec![at_home];
                let mut key = None;
                if let (Place::Item(_), Place::Item(_)) = (at, home) {
                    match self.find(Place::File, user, expected) {
                        Ok(found) => key = Some(found),
                        Err(miss) => misses.push(miss),
                    }
                }
                let key = match key {
                    Some(key) => key,
                    None => match self.find(at, user, expected) {
                        Ok(key) => key,
                        Err(miss) => {
                            misses.push(miss);
                            return Err(verdict(mode, &misses));
                        }
                    },
                };
                if !home_empty {
                    return failed(key, format!("not moved: {}", misses[0].detail));
                }
                if let Err(e) = self.write_at(home, user, key.secret_bytes().as_slice()) {
                    return failed(key, e.to_string());
                }
                key
            }
        };
        if self.user_suffix.is_empty() {
            match self.move_relay_seed(user, at, home) {
                Ok(()) => {}
                Err(SeedMove::Failed(e)) => {
                    return failed(key, format!("relay seed: {e}"));
                }
                Err(SeedMove::Unreadable(miss)) => {
                    return match verdict(mode, std::slice::from_ref(&miss)) {
                        NetError::Keystore {
                            failure:
                                failure @ (KeystoreFailure::IdentityLost | KeystoreFailure::OtherBuild),
                            detail,
                        } => Err(NetError::Keystore {
                            failure,
                            detail: format!("relay seed: {detail}"),
                        }),
                        _ => failed(key, format!("relay seed: {}", miss.detail)),
                    };
                }
            }
        }
        if let Err(e) = self.write_file(&IdentityFile {
            version: 1,
            public_key: file.public_key.clone(),
            storage: home.record().into(),
            keyring_user: file.keyring_user.clone(),
        }) {
            return failed(key, e.to_string());
        }
        if home == Place::Item(Service::Own) {
            let mut files = vec![&*self.file_key_file];
            if self.user_suffix.is_empty() {
                files.push(RELAY_SEED_FILE);
            }
            for name in files {
                let _ = fs::remove_file(self.dir.join(name));
            }
        }
        Ok((key, home.storage(), None))
    }

    /// Write a secret to `place`: its owner-only file, or an item.
    fn write_at(&self, place: Place, user: &str, secret: &[u8]) -> Result<(), NetError> {
        match place {
            Place::File => {
                let text = Zeroizing::new(hex(secret));
                write_atomic(&self.dir.join(&*self.file_key_file), text.as_bytes())
            }
            Place::Item(service) => Ok(self.keystore.set(service, user, secret)?),
        }
    }

    /// Move the relay seed of the endpoint whose identity entry is `user`
    /// from `at` to `home`, unless it is at `home` already or there is none.
    /// A seed in its file (an earlier build kept it there) is taken from
    /// the file without asking.
    fn move_relay_seed(&self, user: &str, at: Place, home: Place) -> Result<(), SeedMove> {
        let endpoint_id = user.strip_prefix("endpoint-").ok_or_else(|| {
            SeedMove::Failed(format!("keystore entry {user:?} names no endpoint"))
        })?;
        let seed_user = relay_seed_user(endpoint_id);
        let path = self.dir.join(RELAY_SEED_FILE);
        let failed = |e: NetError| SeedMove::Failed(e.to_string());
        let secret = match home {
            // A seed file already there must be one this build can use (an
            // owner-only file with a seed in it), or the move stays pending.
            Place::File if present(&path).map_err(failed)? => {
                return match read_seed_file(&path) {
                    Ok(Some(secret)) => parse_seed(&secret).map(|_| ()).map_err(failed),
                    Ok(None) => Err(SeedMove::Failed(format!("{}: gone", path.display()))),
                    Err(e) => Err(failed(e)),
                };
            }
            Place::File => None,
            Place::Item(service) => {
                match self.keystore.read(service, &seed_user) {
                    Ok(_) => return Ok(()),
                    Err(miss) if miss.answer == Answer::Gone => {}
                    Err(miss) => return Err(SeedMove::Failed(miss.detail)),
                }
                read_seed_file(&path).map_err(failed)?
            }
        };
        let secret = match (secret, at) {
            (Some(secret), _) => Some(secret),
            (None, Place::Item(service)) => match self.keystore.read(service, &seed_user) {
                Ok(secret) => Some(secret),
                Err(miss) if miss.answer == Answer::Gone => None,
                Err(miss) => {
                    let place = format!("{:?} item", self.keystore.service_name(service));
                    return Err(SeedMove::Unreadable(miss.at(&place)));
                }
            },
            (None, Place::File) => None,
        };
        let Some(secret) = secret else {
            return Ok(());
        };
        let seed = parse_seed(&secret).map_err(failed)?;
        match home {
            Place::File => {
                let text = Zeroizing::new(hex(seed.as_slice()));
                write_atomic(&path, text.as_bytes()).map_err(failed)
            }
            Place::Item(service) => self
                .keystore
                .set(service, &seed_user, seed.as_slice())
                .map_err(|miss| SeedMove::Failed(miss.detail)),
        }
    }

    /// The owner-only key file's key, if it is the recorded one.
    fn read_key_file(&self, expected: &IdentityPublicKey) -> Result<SoftwareKey, NetError> {
        let path = self.dir.join(&*self.file_key_file);
        check_owner_only(&path)?;
        let text = Zeroizing::new(
            fs::read_to_string(&path)
                .map_err(|e| NetError::Store(format!("{}: {e}", path.display())))?,
        );
        key_from_secret(&Zeroizing::new(unhex(text.trim())?), expected)
    }

    /// Set this store's key aside after it was lost: its record (and its
    /// key files, if any) are renamed to `<name>.lost-<at>`, keeping their
    /// bytes. Its keystore item is left as it is. The next key is made with
    /// [`IdentityStore::create_fresh`].
    pub fn set_aside(&self, at: u64) -> Result<(), NetError> {
        for name in [&self.file, &self.file_key_file, &self.insecure_file] {
            let path = self.dir.join(&**name);
            if !present(&path)? {
                continue;
            }
            let aside = self.dir.join(format!("{name}.lost-{at}"));
            fs::rename(&path, &aside)
                .map_err(|e| NetError::Store(format!("{}: {e}", path.display())))?;
        }
        Ok(())
    }

    /// The store of the key set aside at `at`: only to load it.
    pub fn aside(&self, at: u64) -> Self {
        let named = |name: &str| Cow::Owned(format!("{name}.lost-{at}"));
        Self {
            dir: self.dir.clone(),
            file: named(&self.file),
            insecure_file: named(&self.insecure_file),
            file_key_file: named(&self.file_key_file),
            user_suffix: self.user_suffix,
            keystore: self.keystore.clone(),
        }
    }

    /// Whether a key of this store was set aside.
    pub fn has_set_aside(&self) -> bool {
        let prefix = format!("{}.lost-", self.file);
        fs::read_dir(&self.dir).is_ok_and(|entries| {
            entries
                .flatten()
                .any(|e| e.file_name().to_string_lossy().starts_with(&prefix))
        })
    }

    /// Delete the identity: the keystore entry where this process keeps it,
    /// and the files. An entry an earlier build left elsewhere stays in
    /// place, since removing it can ask the user.
    pub fn delete(&self) -> Result<(), NetError> {
        let file = self.read_file()?;
        if let Some(user) = file.keyring_user.as_deref() {
            if let Place::Item(service) = Place::home(self.keystore.mode()) {
                self.keystore.delete(service, user)?;
            }
        }
        for name in [&self.file, &self.insecure_file, &self.file_key_file] {
            let path = self.dir.join(&**name);
            if path.exists() {
                fs::remove_file(&path)
                    .map_err(|e| NetError::Store(format!("{}: {e}", path.display())))?;
            }
        }
        Ok(())
    }
}

/// The key of a stored secret, if it is the recorded one.
fn key_from_secret(secret: &[u8], expected: &IdentityPublicKey) -> Result<SoftwareKey, NetError> {
    let bytes: Zeroizing<[u8; 32]> = Zeroizing::new(
        secret
            .try_into()
            .map_err(|_| NetError::Store("identity secret has the wrong length".into()))?,
    );
    let key = SoftwareKey::from_secret_bytes(&bytes)
        .map_err(|e| NetError::Store(format!("identity secret: {e}")))?;
    if key.public_key() != *expected {
        return Err(NetError::Store(
            "identity secret does not match the recorded public key".into(),
        ));
    }
    Ok(key)
}

/// A relay seed as stored.
fn parse_seed(secret: &[u8]) -> Result<Zeroizing<[u8; 32]>, NetError> {
    let bytes: [u8; 32] = secret
        .try_into()
        .map_err(|_| NetError::Store("the relay seed has the wrong length".into()))?;
    Ok(Zeroizing::new(bytes))
}

/// Whether there is a file at `path`. Only a file the system says is not
/// there is absent: one that can't be looked at (permissions, an ACL) is an
/// error, never "absent".
pub(crate) fn present(path: &Path) -> Result<bool, NetError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(NetError::Store(format!("{}: {e}", path.display()))),
    }
}

/// The relay seed file's secret, if there is one; it must be owner-only.
fn read_seed_file(path: &Path) -> Result<Option<Zeroizing<Vec<u8>>>, NetError> {
    if !present(path)? {
        return Ok(None);
    }
    check_owner_only(path)?;
    let text = Zeroizing::new(
        fs::read_to_string(path)
            .map_err(|e| NetError::Store(format!("{}: {e}", path.display())))?,
    );
    Ok(Some(Zeroizing::new(unhex(text.trim())?)))
}

/// A new relay seed may be made only once the endpoint's identity record
/// (in `dir`) says its secrets are kept at `place`: until then a seed an
/// earlier build kept elsewhere is still to move there with the identity
/// key ([`IdentityStore::load`]). If the record can't be read it could hide
/// such a seed, so this fails too.
fn new_seed_allowed(dir: &Path, place: Place) -> Result<(), NetError> {
    let record = IdentityStore::new(dir).read_file()?;
    if record.storage == place.record() {
        return Ok(());
    }
    Err(NetError::Store(
        "the relay seed has not moved yet; it moves with the identity key at the next start".into(),
    ))
}

/// A key file must be readable by its owner only (`0600` or stricter, as
/// `ssh` asks of a private key). On Windows the state directory's
/// owner-only DACL, inherited by the file, does this.
fn check_owner_only(path: &Path) -> Result<(), NetError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = fs::symlink_metadata(path)
            .map_err(|e| NetError::Store(format!("{}: {e}", path.display())))?;
        if !meta.file_type().is_file() {
            return Err(NetError::Store(format!(
                "{} is not a plain file",
                path.display()
            )));
        }
        if meta.mode() & 0o077 != 0 {
            return Err(NetError::Store(format!(
                "{} can be read by other users (mode {:o}); make it 0600",
                path.display(),
                meta.mode() & 0o777
            )));
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// The keystore entry name for an endpoint.
pub fn keyring_user(endpoint_id: &str) -> String {
    format!("endpoint-{endpoint_id}")
}

/// The file of the relay seed, beside a file-kept identity (owner-only,
/// written with `write_atomic`).
const RELAY_SEED_FILE: &str = "relay-seed.key";

/// The keystore entry name of an endpoint's relay seed.
pub fn relay_seed_user(endpoint_id: &str) -> String {
    format!("relay-seed-{endpoint_id}")
}

/// The endpoint's relay seed: 32 random bytes, kept where its identity is
/// kept (`storage`), made on first use. Registration keys, caller keys and
/// a host's pair secrets are derived from it with salts kept in the
/// helper's state files, and the secrets a caller is given (a host's pair
/// secret, a ticket's invitation tag) are stored sealed under a key derived
/// from it, so no other relay secret is ever written to a plain file.
///
/// A keystore `storage` means where this process keeps secrets meant for
/// the keystore, as for the identity: a team-signed macOS build's own
/// Keychain items, or on any other macOS build the owner-only file. A seed
/// an earlier build kept elsewhere moves with the identity key
/// ([`IdentityStore::load`]). A new seed is made only once the identity
/// record says the identity is kept where the seed would be; if the record
/// can't be read, or says elsewhere, this fails without asking anyone
/// rather than make a new seed. An endpoint that never used the keystore
/// never asks it.
///
/// On macOS a seed item that gives no seed fails as an identity does
/// ([`IdentityStore::load`]): locked, the other build's, or lost.
pub fn relay_seed(
    dir: &Path,
    endpoint_id: &str,
    storage: KeyStorage,
) -> Result<Zeroizing<[u8; 32]>, NetError> {
    relay_seed_in(dir, endpoint_id, storage, &Keystore::default(), false)
}

/// [`relay_seed`] for an endpoint whose state holds what was derived from
/// its seed (`derived`: relay registrations, pair secrets, sealed secrets).
/// A team-signed macOS build then never makes a new seed in place of a
/// missing one: the seed is lost, and the endpoint with it
/// ([`KeystoreFailure::IdentityLost`]).
pub fn relay_seed_derived(
    dir: &Path,
    endpoint_id: &str,
    storage: KeyStorage,
    derived: bool,
) -> Result<Zeroizing<[u8; 32]>, NetError> {
    relay_seed_in(dir, endpoint_id, storage, &Keystore::default(), derived)
}

fn relay_seed_in(
    dir: &Path,
    endpoint_id: &str,
    storage: KeyStorage,
    keystore: &Keystore,
    derived: bool,
) -> Result<Zeroizing<[u8; 32]>, NetError> {
    let user = relay_seed_user(endpoint_id);
    let mode = keystore.mode();
    match (storage, Place::home(mode)) {
        (KeyStorage::OsKeystore | KeyStorage::KeystoreOrFile, Place::Item(service)) => {
            let at_home = match keystore.read(service, &user) {
                Ok(secret) => return parse_seed(&secret),
                Err(miss) => miss.at("relay seed"),
            };
            if mode == Mode::Own {
                // Until the record says the secrets are kept here, the seed
                // may still be where it was: it moves with the identity key
                // at the next load, and nothing is decided now.
                new_seed_allowed(dir, Place::Item(service))?;
                if let Some(seed) = own_seed_elsewhere(dir, &user, keystore, at_home, derived)? {
                    return Ok(seed);
                }
            } else if at_home.answer != Answer::Gone {
                // Linux and Windows have kept the seed here from the start.
                return Err(verdict(mode, &[at_home]));
            }
            let seed = Zeroizing::new(random_bytes::<32>());
            keystore
                .set(service, &user, seed.as_slice())
                .map_err(|miss| not_stored(mode, miss))?;
            Ok(seed)
        }
        _ => {
            let insecure = storage == KeyStorage::InsecureFile;
            let path = dir.join(RELAY_SEED_FILE);
            if !insecure && present(&path)? {
                check_owner_only(&path)?;
            }
            match fs::read_to_string(&path) {
                Ok(text) => {
                    let text = Zeroizing::new(text);
                    parse_seed(&Zeroizing::new(unhex(text.trim())?))
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    if !insecure {
                        new_seed_allowed(dir, Place::File)?;
                    }
                    let seed = Zeroizing::new(random_bytes::<32>());
                    let text = Zeroizing::new(hex(seed.as_slice()));
                    write_atomic(&path, text.as_bytes())?;
                    Ok(seed)
                }
                Err(e) => Err(NetError::Store(format!("{}: {e}", path.display()))),
            }
        }
    }
}

/// A team-signed build's own seed item gave no seed (`at_home`) though the
/// record says it is kept there: the seed may still be where it moved from
/// (an earlier build's item, the owner-only file). If it is, it is put back
/// (only if the own item answered that nothing is there) and returned.
/// Otherwise the seed is lost if relay state was derived from it
/// (`derived`), or the own item or another place answered something other
/// than gone; what was answered decides ([`verdict`]). `None`: no seed
/// anywhere and nothing derived from one, so a new one may be made.
fn own_seed_elsewhere(
    dir: &Path,
    user: &str,
    keystore: &Keystore,
    at_home: Miss,
    derived: bool,
) -> Result<Option<Zeroizing<[u8; 32]>>, NetError> {
    let home_empty = at_home.answer == Answer::Gone;
    let mut misses = vec![at_home];
    let earlier = format!(
        "relay seed: {:?} item",
        keystore.service_name(Service::Shared)
    );
    let found = match keystore.read(Service::Shared, user) {
        Ok(secret) => Some(secret),
        Err(miss) => {
            misses.push(miss.at(&earlier));
            match read_seed_file(&dir.join(RELAY_SEED_FILE)) {
                Ok(Some(secret)) => Some(secret),
                Ok(None) => {
                    misses.push(Miss::new(Answer::Gone, "relay seed: no file"));
                    None
                }
                Err(e) => {
                    misses.push(Miss::new(Answer::Uncertain, format!("relay seed: {e}")));
                    None
                }
            }
        }
    };
    if let Some(secret) = found {
        let seed = parse_seed(&secret)?;
        if home_empty {
            // Put back for the next start; this one has the seed either way.
            let _ = keystore.set(Service::Own, user, seed.as_slice());
        }
        return Ok(Some(seed));
    }
    let unsure = misses
        .iter()
        .any(|m| matches!(m.answer, Answer::Locked | Answer::Uncertain));
    if derived || unsure || !home_empty {
        return Err(verdict(Mode::Own, &misses));
    }
    Ok(None)
}

/// The OS keystore as the stores reach it, and where this process keeps
/// secrets meant for it. Tests put a stand-in here, or make one the
/// default for their thread, or use the real keystore as a build of
/// another kind under test service names, on macOS in a keychain file of
/// their own.
#[derive(Clone, Debug)]
struct Keystore {
    #[cfg(test)]
    fake: Option<std::sync::Arc<tests::FakeKeystore>>,
    #[cfg(test)]
    real_as: Option<Mode>,
    #[cfg(test)]
    keychain_file: Option<PathBuf>,
}

// Outside tests there is nothing to fill in, but the tests' default isn't empty.
#[cfg_attr(not(test), allow(clippy::derivable_impls))]
impl Default for Keystore {
    fn default() -> Self {
        Self {
            #[cfg(test)]
            fake: tests::THREAD_KEYSTORE.with(|fake| fake.borrow().clone()),
            #[cfg(test)]
            real_as: None,
            #[cfg(test)]
            keychain_file: None,
        }
    }
}

impl Keystore {
    fn mode(&self) -> Mode {
        #[cfg(test)]
        if let Some(fake) = &self.fake {
            return fake.mode();
        }
        #[cfg(test)]
        if let Some(mode) = self.real_as {
            return mode;
        }
        platform_mode()
    }

    fn service_name(&self, service: Service) -> &'static str {
        #[cfg(test)]
        if self.real_as.is_some() {
            return match service {
                Service::Shared => "mousse-net-test",
                Service::Own => "Mousse Net Test",
            };
        }
        match service {
            Service::Shared => KEYRING_SERVICE,
            Service::Own => OWN_KEYCHAIN_SERVICE,
        }
    }

    /// The keychain file to use instead of the user's default keychain:
    /// a test's own, or `MOUSSE_HELPER_TEST_KEYCHAIN_FILE` in builds with
    /// test hooks (never the release profile), which process tests set so
    /// they never reach the user's keychains.
    fn keychain_file(&self) -> Option<PathBuf> {
        #[cfg(test)]
        if let Some(file) = &self.keychain_file {
            return Some(file.clone());
        }
        #[cfg(mousse_test_hooks)]
        if let Some(file) = std::env::var_os("MOUSSE_HELPER_TEST_KEYCHAIN_FILE") {
            return Some(PathBuf::from(file));
        }
        None
    }

    /// Store `secret`, or why it was not stored (locked, or anything else).
    fn set(&self, service: Service, user: &str, secret: &[u8]) -> Result<(), Miss> {
        #[cfg(test)]
        if let Some(fake) = &self.fake {
            return fake.set(service, user, secret);
        }
        os_keystore::set(
            self.service_name(service),
            user,
            secret,
            self.keychain_file().as_deref(),
        )
    }

    /// The secret, or what the item answered: [`Answer::Gone`] when there
    /// is none.
    fn read(&self, service: Service, user: &str) -> Result<Zeroizing<Vec<u8>>, Miss> {
        #[cfg(test)]
        if let Some(fake) = &self.fake {
            return fake.read(service, user);
        }
        os_keystore::read(
            self.service_name(service),
            user,
            self.keychain_file().as_deref(),
        )
    }

    fn delete(&self, service: Service, user: &str) -> Result<(), NetError> {
        #[cfg(test)]
        if let Some(fake) = &self.fake {
            return fake.delete(service, user);
        }
        os_keystore::delete(
            self.service_name(service),
            user,
            self.keychain_file().as_deref(),
        )
    }
}

/// Where the running program keeps secrets meant for the keystore. On
/// macOS that depends on its code signature, checked once per process.
fn platform_mode() -> Mode {
    if cfg!(native_keystore) {
        mac_mode().unwrap_or(Mode::Shared)
    } else {
        Mode::Shared
    }
}

#[cfg(target_os = "macos")]
fn mac_mode() -> Option<Mode> {
    static MODE: std::sync::OnceLock<Mode> = std::sync::OnceLock::new();
    Some(*MODE.get_or_init(|| {
        if signed_by_a_team() {
            Mode::Own
        } else {
            Mode::Files
        }
    }))
}

#[cfg(not(target_os = "macos"))]
fn mac_mode() -> Option<Mode> {
    None
}

/// Whether the running executable is signed by a named team, as `codesign`
/// reports it. If `codesign` can't be run or doesn't answer within five
/// seconds, the answer is no: an item made by a build that isn't signed by
/// a team would trust only that one build.
#[cfg(target_os = "macos")]
fn signed_by_a_team() -> bool {
    use std::io::Read;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let Ok(mut child) = Command::new("/usr/bin/codesign")
        .args(["--display", "--verbose=2"])
        .arg(&exe)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    else {
        return false;
    };
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    }
    // The report is a few hundred bytes, well within a pipe's buffer.
    let mut details = String::new();
    if let Some(mut out) = child.stdout.take() {
        let _ = out.read_to_string(&mut details);
    }
    if let Some(mut err) = child.stderr.take() {
        let _ = err.read_to_string(&mut details);
    }
    team_signature(&details)
}

/// Whether `codesign --display --verbose=2` output names a signing team.
/// An item such a program makes trusts every build the team signs with the
/// same identifier; any other signature names one exact binary, or a
/// certificate the Keychain can't tie to a team.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn team_signature(details: &str) -> bool {
    details
        .lines()
        .find_map(|line| line.trim().strip_prefix("TeamIdentifier="))
        .is_some_and(|team| !team.is_empty() && team != "not set")
}

/// A secret as it is written to the OS keystore: lowercase hex text.
///
/// The keystore client hands every secret to the Linux Secret Service
/// labelled `text/plain`, and KWallet 6.31 and later refuse a `text/plain`
/// secret that is not valid UTF-8, which 32 random bytes almost never are.
/// Hex is valid text everywhere, so the same form is used on every system.
#[cfg_attr(not(native_keystore), allow(dead_code))]
fn keystore_text(secret: &[u8]) -> Zeroizing<String> {
    Zeroizing::new(hex(secret))
}

/// A secret read back from the OS keystore: hex text as [`keystore_text`]
/// writes it, or the raw bytes an earlier build wrote. The secrets kept
/// there are 32 bytes, so a raw one is never 64 hex digits.
#[cfg_attr(not(native_keystore), allow(dead_code))]
fn keystore_secret(stored: &[u8]) -> Zeroizing<Vec<u8>> {
    let as_text = std::str::from_utf8(stored)
        .ok()
        .filter(|text| text.len() == 64)
        .and_then(|text| unhex(text).ok());
    Zeroizing::new(as_text.unwrap_or_else(|| stored.to_vec()))
}

/// The macOS Keychain, called as the `keyring` crate's macOS backend calls
/// it (a generic password named by service and account in the user's
/// default keychain), so that a failed read keeps its status code and the
/// same keychain can be asked whether it is locked.
///
/// With dialogs off ([`never_ask`]) a read the Keychain would ask about
/// fails with `errSecAuthFailed` (macOS 26: both for an item this build is
/// not trusted for and for a locked keychain) or
/// `errSecInteractionNotAllowed`. Such a read is told apart by the
/// keychain's lock state, looked at after the read; while unlocked, the
/// item is read once more and the state looked at again, so a keychain
/// unlocked or locked in between is never taken for an item this build may
/// not read.
#[cfg(all(feature = "os-keystore", target_os = "macos"))]
mod os_keystore {
    use super::{keystore_secret, keystore_text, Answer, Miss, NetError};
    use security_framework::base::Error;
    use security_framework::os::macos::keychain::{SecKeychain, SecPreferencesDomain};
    use security_framework::os::macos::passwords::find_generic_password;
    use std::path::Path;
    use zeroize::Zeroizing;

    const ITEM_NOT_FOUND: i32 = -25300;
    const AUTH_FAILED: i32 = -25293;
    const INTERACTION_NOT_ALLOWED: i32 = -25308;

    fn would_ask(e: &Error) -> bool {
        matches!(e.code(), AUTH_FAILED | INTERACTION_NOT_ALLOWED)
    }

    fn text(e: &Error) -> String {
        format!("{e} ({})", e.code())
    }

    /// The keychain `keyring` reads: the user domain's default one.
    fn keychain(file: Option<&Path>) -> Result<SecKeychain, Miss> {
        match file {
            Some(file) => SecKeychain::open(file),
            None => SecKeychain::default_for_domain(SecPreferencesDomain::User),
        }
        .map_err(|e| Miss::new(Answer::Uncertain, format!("the keychain: {}", text(&e))))
    }

    /// Whether `keychain` is unlocked; `None` if that can't be told.
    fn unlocked(keychain: &SecKeychain) -> Option<bool> {
        crate::private::keychain_unlocked(keychain).ok()
    }

    pub fn read(
        service: &str,
        user: &str,
        file: Option<&Path>,
    ) -> Result<Zeroizing<Vec<u8>>, Miss> {
        let keychain = keychain(file)?;
        let find = || {
            find_generic_password(Some(std::slice::from_ref(&keychain)), service, user)
                .map(|(password, _)| keystore_secret(&Zeroizing::new(password.to_vec())))
        };
        let first = match find() {
            Ok(secret) => return Ok(secret),
            Err(e) if e.code() == ITEM_NOT_FOUND => {
                return Err(Miss::new(Answer::Gone, text(&e)));
            }
            Err(e) if would_ask(&e) => e,
            Err(e) => return Err(Miss::new(Answer::Uncertain, text(&e))),
        };
        match unlocked(&keychain) {
            Some(false) => return Err(Miss::new(Answer::Locked, text(&first))),
            None => {
                return Err(Miss::new(
                    Answer::Uncertain,
                    format!("{}; the lock state can't be read", text(&first)),
                ))
            }
            Some(true) => {}
        }
        match find() {
            Ok(secret) => Ok(secret),
            Err(e) if would_ask(&e) && unlocked(&keychain) == Some(true) => Err(Miss::new(
                Answer::NotTrusted,
                format!("{}; the keychain is unlocked", text(&e)),
            )),
            Err(e) => Err(Miss::new(
                Answer::Uncertain,
                format!("{}, then {}", text(&first), text(&e)),
            )),
        }
    }

    pub fn set(service: &str, user: &str, secret: &[u8], file: Option<&Path>) -> Result<(), Miss> {
        let keychain = keychain(file)?;
        keychain
            .set_generic_password(service, user, keystore_text(secret).as_bytes())
            .map_err(|e| {
                let answer = if would_ask(&e) && unlocked(&keychain) == Some(false) {
                    Answer::Locked
                } else {
                    Answer::Uncertain
                };
                Miss::new(answer, text(&e))
            })
    }

    pub fn delete(service: &str, user: &str, file: Option<&Path>) -> Result<(), NetError> {
        let keychain = keychain(file)?;
        match find_generic_password(Some(std::slice::from_ref(&keychain)), service, user) {
            Ok((_, item)) => {
                item.delete();
                Ok(())
            }
            Err(e) if e.code() == ITEM_NOT_FOUND => Ok(()),
            Err(e) => Err(NetError::Store(format!("keystore: {}", text(&e)))),
        }
    }
}

/// How many times a Secret Service or Credential Manager call is made
/// before its failure is kept. Each call opens a new session, and a
/// session can fail now and then with nothing wrong on this side (KWallet
/// has its own Diffie-Hellman padding fault, KDE bug 514194), so a call
/// that failed in the platform layer is made again. Nothing else is: "no
/// entry" is an answer, and a refused or dismissed unlock (no storage
/// access) is the person's, who is not asked again.
#[cfg_attr(not(all(native_keystore, not(target_os = "macos"))), allow(dead_code))]
const KEYSTORE_ATTEMPTS: usize = 3;

/// `call` until it succeeds, `again` says its error is final, or
/// [`KEYSTORE_ATTEMPTS`] calls were made; the last answer.
#[cfg_attr(not(all(native_keystore, not(target_os = "macos"))), allow(dead_code))]
fn with_attempts<T, E>(
    mut call: impl FnMut() -> Result<T, E>,
    again: impl Fn(&E) -> bool,
) -> Result<T, E> {
    let mut answer = call();
    for _ in 1..KEYSTORE_ATTEMPTS {
        match &answer {
            Err(e) if again(e) => answer = call(),
            _ => break,
        }
    }
    answer
}

/// The OS keystore on other systems (feature `os-keystore`, on by default):
/// Windows Credential Manager or the Secret Service, through `keyring`.
/// The relay builds without it: it keeps no endpoint identity, and a static
/// Linux build cannot link the Secret Service client. Android and iOS have
/// none (`native_keystore` is off there, see build.rs).
#[cfg(all(native_keystore, not(target_os = "macos")))]
mod os_keystore {
    use super::{keystore_secret, keystore_text, with_attempts, Answer, Miss, NetError};
    use std::path::Path;
    use zeroize::Zeroizing;

    fn entry(service: &str, user: &str) -> Result<keyring::Entry, Miss> {
        keyring::Entry::new(service, user).map_err(|e| Miss::new(Answer::Uncertain, e.to_string()))
    }

    /// A failure of the platform layer (where a refused session, such as
    /// KWallet's "Client public key size is invalid", lands) may go away
    /// on the next session. Nothing else is tried again: not "no entry",
    /// and not a refused, dismissed or failed unlock (`NoStorageAccess`),
    /// which would ask the person again.
    fn passing(e: &keyring::Error) -> bool {
        matches!(e, keyring::Error::PlatformFailure(_))
    }

    pub fn set(service: &str, user: &str, secret: &[u8], _: Option<&Path>) -> Result<(), Miss> {
        let entry = entry(service, user)?;
        let text = keystore_text(secret);
        // Setting the same secret again is harmless: an item made by a
        // call that then failed is found and set.
        with_attempts(|| entry.set_secret(text.as_bytes()), passing)
            .map_err(|e| Miss::new(Answer::Uncertain, e.to_string()))
    }

    pub fn read(service: &str, user: &str, _: Option<&Path>) -> Result<Zeroizing<Vec<u8>>, Miss> {
        let entry = entry(service, user)?;
        match with_attempts(|| entry.get_secret(), passing) {
            Ok(stored) => Ok(keystore_secret(&Zeroizing::new(stored))),
            Err(keyring::Error::NoEntry) => Err(Miss::new(Answer::Gone, "no entry")),
            Err(e) => Err(Miss::new(Answer::Uncertain, e.to_string())),
        }
    }

    pub fn delete(service: &str, user: &str, _: Option<&Path>) -> Result<(), NetError> {
        let entry = entry(service, user)?;
        match with_attempts(|| entry.delete_credential(), passing) {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(NetError::Store(format!("keystore: {e}"))),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::passing;

        /// Only a platform failure is tried again.
        #[test]
        fn only_a_platform_failure_is_tried_again() {
            let platform = keyring::Error::PlatformFailure(
                "DBus error: Client public key size is invalid".into(),
            );
            assert!(passing(&platform));
            let dismissed = keyring::Error::NoStorageAccess("prompt dismissed".into());
            assert!(!passing(&dismissed));
            assert!(!passing(&keyring::Error::NoEntry));
            assert!(!passing(&keyring::Error::TooLong("user".into(), 1)));
        }
    }
}

/// No OS keystore: a build without `os-keystore`, or Android and iOS, where
/// keyring would only keep secrets in memory. Every call fails, so
/// keystore-or-file keeps its key in its owner-only file.
#[cfg(not(native_keystore))]
mod os_keystore {
    use super::{Answer, Miss, NetError};
    use std::path::Path;
    use zeroize::Zeroizing;

    const NONE: &str = "this build has no OS keystore";

    pub fn set(_: &str, _: &str, _: &[u8], _: Option<&Path>) -> Result<(), Miss> {
        Err(Miss::new(Answer::Uncertain, NONE))
    }

    pub fn read(_: &str, _: &str, _: Option<&Path>) -> Result<Zeroizing<Vec<u8>>, Miss> {
        Err(Miss::new(Answer::Uncertain, NONE))
    }

    pub fn delete(_: &str, _: &str, _: Option<&Path>) -> Result<(), NetError> {
        Err(NetError::Store(format!("keystore: {NONE}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    thread_local! {
        /// The keystore `Keystore::default()` gives on this thread, for tests
        /// that go through the public API.
        pub(super) static THREAD_KEYSTORE: RefCell<Option<Arc<FakeKeystore>>> =
            const { RefCell::new(None) };
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("mousse-net-io-{tag}-{}", hex(&random_bytes::<6>())));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn insecure_file_identity_needs_the_flag_every_time() {
        let dir = temp_dir("idfile");
        let store = IdentityStore::new(&dir);
        let created = store.create(KeyStorage::InsecureFile, "ep1").unwrap();
        assert!(store.create(KeyStorage::InsecureFile, "ep1").is_err());
        assert!(store.load(false).is_err());
        let loaded = store.load(true).unwrap();
        assert_eq!(loaded.public_key(), created.public_key());
        assert_eq!(store.public_key().unwrap(), created.public_key());
        let pending = mousse_net_core::session_cert::PendingCertificate::new(
            mousse_net_core::session_cert::SessionKey::generate(&mut os_rng()),
            mousse_net_core::session_cert::ValidityWindow::starting_at(
                mousse_net_core::time::UnixTime(1_800_000_000),
                3_600,
            )
            .unwrap(),
        );
        let sig = loaded.sign(pending.record()).unwrap();
        created
            .public_key()
            .verify(pending.record().as_bytes(), &sig)
            .unwrap();
        store.delete().unwrap();
        assert!(!store.exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_file_key_loads_without_the_flag_and_only_while_owner_only() {
        let dir = temp_dir("idsoft");
        let store = IdentityStore::new(&dir);
        let created = store.create(KeyStorage::File, "ep1").unwrap();
        let loaded = store.load(false).unwrap();
        assert_eq!(loaded.public_key(), created.public_key());
        assert_eq!(loaded.storage(), KeyStorage::File);
        assert!(!dir.join(INSECURE_KEY_FILE).exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let key = dir.join(FILE_KEY_FILE);
            assert_eq!(
                fs::metadata(&key).unwrap().permissions().mode() & 0o777,
                0o600
            );
            fs::set_permissions(&key, fs::Permissions::from_mode(0o640)).unwrap();
            let err = store.load(false).unwrap_err().to_string();
            assert!(err.contains("make it 0600"), "{err}");
            fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
            assert!(store.load(false).is_ok());
        }
        store.delete().unwrap();
        assert!(!dir.join(FILE_KEY_FILE).exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Where there is no OS keystore (Android and iOS, or a build without
    /// `os-keystore`), keystore-or-file keeps the key in its owner-only
    /// file, and a fresh store loads it back, as after a restart. Plain
    /// OS-keystore storage refuses rather than pretend it kept the key.
    #[cfg(not(native_keystore))]
    #[test]
    fn with_no_os_keystore_keystore_or_file_keeps_the_key_in_its_file() {
        let dir = temp_dir("nokeystore");
        let created = IdentityStore::new(&dir)
            .create(KeyStorage::KeystoreOrFile, "ep1")
            .unwrap();
        assert_eq!(created.storage(), KeyStorage::File);
        assert!(dir.join(FILE_KEY_FILE).exists());
        let record: serde_json::Value =
            serde_json::from_slice(&fs::read(dir.join(IDENTITY_FILE)).unwrap()).unwrap();
        assert_eq!(record["storage"], "file");
        assert!(record["keyring_user"].is_null());

        let loaded = IdentityStore::new(&dir).load(false).unwrap();
        assert_eq!(loaded.public_key(), created.public_key());
        assert_eq!(loaded.storage(), KeyStorage::File);

        let other = temp_dir("nokeystore-os");
        assert!(IdentityStore::new(&other)
            .create(KeyStorage::OsKeystore, "ep1")
            .is_err());
        assert!(!other.join(FILE_KEY_FILE).exists());
        fs::remove_dir_all(&dir).unwrap();
        fs::remove_dir_all(&other).unwrap();
    }

    #[test]
    fn a_swapped_secret_is_refused() {
        let dir = temp_dir("idswap");
        let store = IdentityStore::new(&dir);
        store.create(KeyStorage::InsecureFile, "ep1").unwrap();
        let other = SoftwareKey::generate(&mut os_rng());
        fs::write(
            dir.join(INSECURE_KEY_FILE),
            hex(other.secret_bytes().as_slice()),
        )
        .unwrap();
        assert!(store.load(true).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    /// KWallet 6.31 and later refuse a `text/plain` secret that is not
    /// valid UTF-8, and the keystore client labels every secret so.
    #[test]
    fn keystore_secrets_are_written_as_text_and_read_back() {
        let mut not_text = 0;
        for _ in 0..64 {
            let secret = random_bytes::<32>();
            not_text += usize::from(std::str::from_utf8(&secret).is_err());
            let stored = keystore_text(&secret);
            assert!(stored.bytes().all(|b| b.is_ascii_hexdigit()));
            assert_eq!(keystore_secret(stored.as_bytes()).as_slice(), secret);
        }
        // Control: raw secrets are not text, so writing them as they are fails.
        assert!(not_text > 0);
    }

    #[test]
    fn a_raw_secret_from_an_earlier_build_still_reads() {
        let mut secret = random_bytes::<32>();
        assert_eq!(keystore_secret(&secret).as_slice(), secret);
        // Even one that happens to be ASCII hex: it is 32 bytes, not 64.
        secret.copy_from_slice(b"0123456789abcdef0123456789abcdef");
        assert_eq!(keystore_secret(&secret).as_slice(), secret);
    }

    /// A keystore in memory that behaves like the macOS Keychain with
    /// dialogs off ([`never_ask`]) towards a series of builds: an item
    /// trusts the build that made it, or every build of its team if a
    /// team-signed build made it. Nothing ever asks the user. Reading an
    /// item the current build isn't trusted for fails at once
    /// ([`Answer::NotTrusted`], counted). While locked, reading an item that
    /// is there, or writing, fails ([`Answer::Locked`]); an item that isn't
    /// there is [`Answer::Gone`], locked or not (as measured on macOS 26). A
    /// read can be made to answer something else ([`FakeKeystore::answer`]),
    /// and an item is never written over with another secret.
    #[derive(Debug, Default)]
    pub(super) struct FakeKeystore {
        build: Mutex<(Option<Mode>, u32)>,
        locked: AtomicBool,
        /// Every item may be read by every build, as if each had once been
        /// allowed for all applications.
        open: AtomicBool,
        refuse_writes: AtomicBool,
        answers: Mutex<HashMap<(Service, String), Answer>>,
        calls: AtomicUsize,
        denied: AtomicUsize,
        entries: Mutex<HashMap<(Service, String), FakeItem>>,
    }

    /// An item's secret, and the build it trusts (`None`: the team).
    type FakeItem = (Vec<u8>, Option<u32>);

    impl FakeKeystore {
        fn new(mode: Mode) -> Arc<Self> {
            let fake = Arc::new(Self::default());
            fake.update_to(mode);
            fake
        }

        fn keystore(self: &Arc<Self>) -> Keystore {
            Keystore {
                fake: Some(self.clone()),
                real_as: None,
                keychain_file: None,
            }
        }

        pub(super) fn mode(&self) -> Mode {
            self.build.lock().unwrap().0.unwrap()
        }

        /// The next build, of the kind `mode` is: Own is team-signed;
        /// Shared stands for an ad hoc macOS build from before team signing
        /// (or Linux, where nothing is refused); Files never writes.
        fn update_to(&self, mode: Mode) {
            let mut build = self.build.lock().unwrap();
            *build = (Some(mode), build.1 + 1);
            self.calls.store(0, Ordering::SeqCst);
            self.denied.store(0, Ordering::SeqCst);
        }

        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }

        /// Reads refused because the item doesn't trust this build.
        fn denied(&self) -> usize {
            self.denied.load(Ordering::SeqCst)
        }

        fn lock(&self, locked: bool) {
            self.locked.store(locked, Ordering::SeqCst);
        }

        fn open_to_all(&self) {
            self.open.store(true, Ordering::SeqCst);
        }

        /// Reads of this item answer `answer` from now on (`None`: as the
        /// item is).
        fn answer(&self, service: Service, user: &str, answer: Option<Answer>) {
            let mut answers = self.answers.lock().unwrap();
            match answer {
                Some(answer) => answers.insert((service, user.to_owned()), answer),
                None => answers.remove(&(service, user.to_owned())),
            };
        }

        fn holds(&self, service: Service, user: &str) -> bool {
            self.secret(service, user).is_some()
        }

        fn secret(&self, service: Service, user: &str) -> Option<Vec<u8>> {
            let entries = self.entries.lock().unwrap();
            entries
                .get(&(service, user.to_owned()))
                .map(|(secret, _)| secret.clone())
        }

        /// The item is gone, as if removed in Keychain Access.
        fn remove(&self, service: Service, user: &str) {
            self.entries
                .lock()
                .unwrap()
                .remove(&(service, user.to_owned()));
        }

        /// Every item's name.
        fn names(&self) -> Vec<(Service, String)> {
            let mut names: Vec<_> = self.entries.lock().unwrap().keys().cloned().collect();
            names.sort_by(|a, b| format!("{a:?}").cmp(&format!("{b:?}")));
            names
        }

        fn trusted(&self, trusts: Option<u32>) -> bool {
            let (mode, id) = *self.build.lock().unwrap();
            self.open.load(Ordering::SeqCst)
                || match trusts {
                    None => mode == Some(Mode::Own),
                    Some(build) => build == id,
                }
        }

        pub(super) fn set(&self, service: Service, user: &str, secret: &[u8]) -> Result<(), Miss> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.refuse_writes.load(Ordering::SeqCst) {
                return Err(Miss::new(Answer::Uncertain, "the write was refused"));
            }
            if self.locked.load(Ordering::SeqCst) {
                return Err(Miss::new(Answer::Locked, "locked"));
            }
            let (mode, id) = *self.build.lock().unwrap();
            assert_ne!(
                mode,
                Some(Mode::Files),
                "a build without a team wrote to the keystore"
            );
            let mut entries = self.entries.lock().unwrap();
            let key = (service, user.to_owned());
            // Changing an item keeps whom it trusts.
            let trusts = match entries.get(&key) {
                Some((old, trusts)) => {
                    assert_eq!(old, secret, "the secret of {key:?} was written over");
                    *trusts
                }
                None if mode == Some(Mode::Own) => None,
                None => Some(id),
            };
            entries.insert(key, (secret.to_vec(), trusts));
            Ok(())
        }

        pub(super) fn read(
            &self,
            service: Service,
            user: &str,
        ) -> Result<Zeroizing<Vec<u8>>, Miss> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if let Some(answer) = self
                .answers
                .lock()
                .unwrap()
                .get(&(service, user.to_owned()))
            {
                return Err(Miss::new(*answer, format!("{answer:?} (made so)")));
            }
            let item = self
                .entries
                .lock()
                .unwrap()
                .get(&(service, user.to_owned()))
                .cloned();
            let Some((secret, trusts)) = item else {
                return Err(Miss::new(Answer::Gone, "no item"));
            };
            if self.locked.load(Ordering::SeqCst) {
                return Err(Miss::new(Answer::Locked, "locked"));
            }
            if !self.trusted(trusts) {
                self.denied.fetch_add(1, Ordering::SeqCst);
                return Err(Miss::new(Answer::NotTrusted, "not trusted"));
            }
            Ok(Zeroizing::new(secret))
        }

        pub(super) fn delete(&self, service: Service, user: &str) -> Result<(), NetError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.remove(service, user);
            Ok(())
        }
    }

    fn mode(path: &Path) -> u32 {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::metadata(path).unwrap().permissions().mode() & 0o777
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            0o600
        }
    }

    fn record(dir: &Path, name: &str) -> IdentityFile {
        serde_json::from_slice(&fs::read(dir.join(name)).unwrap()).unwrap()
    }

    /// The identity key and the Plus key, which share the store's code.
    fn stores(dir: &Path, keystore: &Keystore) -> [(IdentityStore, &'static str); 2] {
        [
            (
                IdentityStore::new(dir).with_keystore(keystore.clone()),
                "endpoint-ep1",
            ),
            (
                IdentityStore::plus_key(dir).with_keystore(keystore.clone()),
                "endpoint-ep1-plus",
            ),
        ]
    }

    const SEED: &str = "relay-seed-ep1";
    const SHARED: Service = Service::Shared;
    const OWN: Service = Service::Own;

    /// What a build of the kind `mode` leaves in `dir`: the identity key,
    /// the Plus key and the relay seed of endpoint `ep1`, made where it
    /// keeps them. Returns the identity's public key and the seed; the
    /// fake stays on that build.
    fn made_by(
        dir: &Path,
        fake: &Arc<FakeKeystore>,
        mode: Mode,
    ) -> (IdentityPublicKey, Zeroizing<[u8; 32]>) {
        fake.update_to(mode);
        let mut public = None;
        for (store, _) in stores(dir, &fake.keystore()) {
            let created = store.create(KeyStorage::OsKeystore, "ep1").unwrap();
            public.get_or_insert(created.public_key());
        }
        let seed =
            relay_seed_in(dir, "ep1", KeyStorage::OsKeystore, &fake.keystore(), false).unwrap();
        (public.unwrap(), seed)
    }

    fn load_identity(dir: &Path, fake: &Arc<FakeKeystore>) -> StoredIdentity {
        IdentityStore::new(dir)
            .with_keystore(fake.keystore())
            .load(false)
            .unwrap()
    }

    /// Load both keys and the relay seed, as a helper start does.
    fn start(dir: &Path, fake: &Arc<FakeKeystore>) -> Result<Zeroizing<[u8; 32]>, NetError> {
        let mut storage = None;
        for (store, _) in stores(dir, &fake.keystore()) {
            storage.get_or_insert(store.load(false)?.storage());
        }
        relay_seed_in(dir, "ep1", storage.unwrap(), &fake.keystore(), false)
    }

    fn seed_file(dir: &Path) -> Option<Vec<u8>> {
        fs::read_to_string(dir.join(RELAY_SEED_FILE))
            .ok()
            .map(|text| unhex(text.trim()).unwrap())
    }

    fn own_seed(fake: &FakeKeystore) -> Option<Vec<u8>> {
        fake.secret(OWN, SEED)
    }

    /// `codesign --display --verbose=2` as macOS prints it for each kind of
    /// build. Only a named team makes Keychain items later builds can read
    /// without asking.
    #[test]
    fn only_a_signature_with_a_team_counts() {
        let rows = [
            // A nightly before team signing: linker-signed ad hoc.
            (
                "Executable=/Applications/Mousse.app/Contents/Resources/net-helper/mousse-helper\n\
                 Identifier=mousse-helper-55554944c40c\nFormat=Mach-O thin (arm64)\n\
                 CodeDirectory v=20400 size=1 flags=0x20002(adhoc,linker-signed) hashes=1+0 location=embedded\n\
                 Signature=adhoc\nInfo.plist=not bound\nTeamIdentifier=not set\nSealed Resources=none\n",
                false,
            ),
            // Not signed at all (Intel builds are not linker-signed).
            ("/x/mousse-helper: code object is not signed at all\n", false),
            // Developer ID, as nightlies are signed now.
            (
                "Identifier=mousse-helper\nCodeDirectory v=20500 size=1 flags=0x10000(runtime)\n\
                 Authority=Developer ID Application: Example (ABCDE12345)\n\
                 Authority=Developer ID Certification Authority\nAuthority=Apple Root CA\n\
                 TeamIdentifier=ABCDE12345\n",
                true,
            ),
            // A self-signed certificate: no team to trust.
            (
                "Identifier=mousse-helper\nAuthority=Local Signing\nTeamIdentifier=not set\n",
                false,
            ),
            // codesign failed or said nothing.
            ("", false),
        ];
        for (details, team) in rows {
            assert_eq!(team_signature(details), team, "{details}");
        }
    }

    /// The real check, on this test binary: cargo leaves it ad hoc signed
    /// (Apple silicon) or unsigned (Intel). Through the public API, a new
    /// key goes to a file.
    #[cfg(all(target_os = "macos", feature = "os-keystore"))]
    #[test]
    fn an_ad_hoc_signed_mac_build_keeps_new_keys_out_of_the_keychain() {
        assert!(!signed_by_a_team());
        assert_eq!(Keystore::default().mode(), Mode::Files);
        let dir = temp_dir("idmac");
        let store = IdentityStore::new(&dir);
        let id = hex(&random_bytes::<16>());
        let created = store.create(KeyStorage::OsKeystore, &id).unwrap();
        if created.storage() == KeyStorage::OsKeystore {
            let _ = store.delete();
            panic!("the key went to the keychain");
        }
        assert_eq!(created.storage(), KeyStorage::File);
        assert_eq!(store.load(false).unwrap().storage(), KeyStorage::File);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn new_keys_go_where_the_build_keeps_them() {
        // Rows: the storage asked for, the build -> the record, and the
        // service whose item holds the key (none: the owner-only file).
        let rows = [
            (KeyStorage::OsKeystore, Mode::Files, "file", None),
            (KeyStorage::KeystoreOrFile, Mode::Files, "file", None),
            (KeyStorage::OsKeystore, Mode::Own, OWN_KEYCHAIN, Some(OWN)),
            (
                KeyStorage::KeystoreOrFile,
                Mode::Own,
                OWN_KEYCHAIN,
                Some(OWN),
            ),
            (
                KeyStorage::OsKeystore,
                Mode::Shared,
                "os-keystore",
                Some(SHARED),
            ),
            (
                KeyStorage::KeystoreOrFile,
                Mode::Shared,
                "os-keystore",
                Some(SHARED),
            ),
            (KeyStorage::File, Mode::Files, "file", None),
            (KeyStorage::File, Mode::Own, "file", None),
            (KeyStorage::File, Mode::Shared, "file", None),
        ];
        for (asked, build, kept, service) in rows {
            let row = format!("{asked:?} {build:?}");
            let fake = FakeKeystore::new(build);
            let dir = temp_dir("idnew");
            for (store, user) in stores(&dir, &fake.keystore()) {
                let created = store.create(asked, "ep1").unwrap();
                let storage = if service.is_some() {
                    KeyStorage::OsKeystore
                } else {
                    KeyStorage::File
                };
                assert_eq!(created.storage(), storage, "{row}");
                let saved = record(&dir, &store.file);
                assert_eq!(saved.storage, kept, "{row}");
                // A key meant for the keystore names its entry, so it can
                // move there later; a file chosen on purpose doesn't.
                let meant = asked != KeyStorage::File;
                assert_eq!(saved.keyring_user.is_some(), meant, "{row}");
                let loaded = store.load(false).unwrap();
                assert_eq!(loaded.public_key(), created.public_key());
                assert_eq!(loaded.storage(), storage);
                for s in [SHARED, OWN] {
                    assert_eq!(fake.holds(s, user), service == Some(s), "{row}");
                }
                if service.is_none() {
                    assert_eq!(mode(&dir.join(&*store.file_key_file)), 0o600);
                }
            }
            if build == Mode::Files || asked == KeyStorage::File {
                assert_eq!(fake.calls(), 0, "{row}: the keystore was asked");
            }
            assert_eq!(fake.denied(), 0, "{row}");
            fs::remove_dir_all(&dir).unwrap();
        }
    }

    fn status(result: Result<impl std::fmt::Debug, NetError>) -> Option<i32> {
        result.expect_err("loaded").exit_status()
    }

    fn identity_bytes(dir: &Path) -> Vec<u8> {
        fs::read(dir.join(IDENTITY_FILE)).unwrap()
    }

    /// The rule a load that found no key decides by, answer by answer, for
    /// each kind of build. Other systems never decide anything.
    #[test]
    fn what_the_places_answered_decides_the_status() {
        use Answer::{Gone, Locked, NotTrusted, Uncertain};
        // Rows: the answers -> the status for a team-signed build, for one
        // without a team.
        let rows: [(&[Answer], Option<i32>, Option<i32>); 10] = [
            (&[Gone], Some(20), Some(22)),
            (&[Gone, Gone, Gone], Some(20), Some(22)),
            (&[NotTrusted], Some(20), Some(22)),
            (&[Gone, NotTrusted], Some(20), Some(22)),
            (&[Locked], Some(21), Some(21)),
            (&[Gone, Locked, NotTrusted], Some(21), Some(21)),
            (&[Uncertain], None, None),
            (&[Gone, Uncertain], None, None),
            (&[Uncertain, NotTrusted], None, None),
            (&[], None, None),
        ];
        for (answers, own, files) in rows {
            let misses: Vec<Miss> = answers.iter().map(|a| Miss::new(*a, "x")).collect();
            assert_eq!(
                verdict(Mode::Own, &misses).exit_status(),
                own,
                "{answers:?}"
            );
            assert_eq!(
                verdict(Mode::Files, &misses).exit_status(),
                files,
                "{answers:?}"
            );
            assert_eq!(
                verdict(Mode::Shared, &misses).exit_status(),
                None,
                "{answers:?}"
            );
        }
    }

    /// The case nightly users are in: an ad hoc nightly kept the keys and
    /// the relay seed in Keychain items only it was trusted for. The first
    /// team-signed build may not read them and asks nobody: the identity is
    /// lost (20), nothing is written, and every later start says the same
    /// without a dialog. A build without a team says the items are another
    /// build's (22).
    #[test]
    fn old_items_this_build_may_not_read_are_lost_without_asking() {
        for (build, expected) in [(Mode::Own, 20), (Mode::Files, 22)] {
            let fake = FakeKeystore::new(Mode::Shared);
            let dir = temp_dir("idlost");
            made_by(&dir, &fake, Mode::Shared);
            let before = identity_bytes(&dir);
            let items = fake.names();
            for _ in 0..3 {
                fake.update_to(build);
                assert_eq!(status(start(&dir, &fake)), Some(expected), "{build:?}");
                assert!(fake.denied() > 0);
            }
            assert_eq!(identity_bytes(&dir), before);
            assert_eq!(fake.names(), items, "{build:?}: an item was written");
            assert!(!dir.join(FILE_KEY_FILE).exists());
            assert_eq!(seed_file(&dir), None);
            fs::remove_dir_all(&dir).unwrap();
        }
    }

    /// Old items this build may read (made by the team, or allowed for
    /// every application) move into the build's own items without a
    /// dialog, and from then on no build of the team reads the old ones.
    #[test]
    fn readable_old_items_move_to_own_items() {
        let fake = FakeKeystore::new(Mode::Shared);
        let dir = temp_dir("idown");
        let (public, seed) = made_by(&dir, &fake, Mode::Shared);
        fake.open_to_all();
        fake.update_to(Mode::Own);
        assert_eq!(start(&dir, &fake).unwrap().as_slice(), seed.as_slice());
        for (store, user) in stores(&dir, &fake.keystore()) {
            let moved = record(&dir, &store.file);
            assert_eq!(moved.storage, OWN_KEYCHAIN);
            assert_eq!(moved.keyring_user.as_deref(), Some(user));
            assert!(fake.holds(OWN, user));
            // The old item stays.
            assert!(fake.holds(SHARED, user));
            assert!(!dir.join(&*store.file_key_file).exists());
        }
        assert_eq!(own_seed(&fake).as_deref(), Some(seed.as_slice()));
        assert!(fake.holds(SHARED, SEED));
        // The next update: another build, same team; the old items are
        // gone by now.
        for user in ["endpoint-ep1", "endpoint-ep1-plus", SEED] {
            fake.remove(SHARED, user);
        }
        fake.update_to(Mode::Own);
        assert_eq!(start(&dir, &fake).unwrap().as_slice(), seed.as_slice());
        assert_eq!(load_identity(&dir, &fake).public_key(), public);
        assert_eq!(fake.denied(), 0);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// The identity's own item is gone (removed, or a reset Keychain): lost.
    /// A seed item gone while state here was derived from it is lost too;
    /// with nothing derived from it yet, a new seed is made as before.
    #[test]
    fn a_missing_item_is_a_lost_identity() {
        let fake = FakeKeystore::new(Mode::Own);
        let dir = temp_dir("idgone");
        made_by(&dir, &fake, Mode::Own);
        fake.remove(OWN, SEED);
        let derived = |d| relay_seed_in(&dir, "ep1", KeyStorage::OsKeystore, &fake.keystore(), d);
        assert_eq!(status(derived(true)), Some(20));
        assert!(!fake.holds(OWN, SEED));
        let seed = derived(false).unwrap();
        assert_eq!(derived(true).unwrap().as_slice(), seed.as_slice());
        fake.remove(OWN, "endpoint-ep1");
        let before = identity_bytes(&dir);
        assert_eq!(status(start(&dir, &fake)), Some(20));
        assert_eq!(identity_bytes(&dir), before);
        // Through the endpoint, as `serve` and the caller commands load it.
        THREAD_KEYSTORE.with(|k| *k.borrow_mut() = Some(fake.clone()));
        let ep_dir = temp_dir("epgone");
        let (endpoint, _) =
            crate::endpoint::Endpoint::create(&ep_dir, None, KeyStorage::OsKeystore).unwrap();
        let user = keyring_user(endpoint.endpoint_id());
        drop(endpoint);
        fake.remove(OWN, &user);
        let endpoint = crate::endpoint::Endpoint::open(&ep_dir).unwrap();
        assert_eq!(status(endpoint.load_identity(false)), Some(20));
        THREAD_KEYSTORE.with(|k| *k.borrow_mut() = None);
        fs::remove_dir_all(&dir).unwrap();
        fs::remove_dir_all(&ep_dir).unwrap();
    }

    /// A locked Keychain decides nothing: no new identity, no new seed,
    /// nothing written; once unlocked the same keys load.
    #[test]
    fn a_locked_keychain_decides_nothing() {
        // Rows: who made the items -> the build that loads them.
        for (maker, build) in [(Mode::Own, Mode::Own), (Mode::Shared, Mode::Own)] {
            let fake = FakeKeystore::new(maker);
            let dir = temp_dir("idlocked");
            let (public, seed) = made_by(&dir, &fake, maker);
            fake.open_to_all();
            let before = identity_bytes(&dir);
            let items = fake.names();
            fake.update_to(build);
            fake.lock(true);
            assert_eq!(status(start(&dir, &fake)), Some(21), "{maker:?}");
            if maker == Mode::Own {
                let seed_now =
                    relay_seed_in(&dir, "ep1", KeyStorage::OsKeystore, &fake.keystore(), true);
                assert_eq!(status(seed_now), Some(21));
                // A new endpoint's key can't be stored either.
                let other = temp_dir("idlocked2");
                let made = IdentityStore::new(&other)
                    .with_keystore(fake.keystore())
                    .create(KeyStorage::OsKeystore, "ep2");
                assert_eq!(status(made), Some(21));
                assert!(!other.join(IDENTITY_FILE).exists());
                fs::remove_dir_all(&other).unwrap();
            }
            assert_eq!(identity_bytes(&dir), before);
            assert_eq!(fake.names(), items);
            fake.lock(false);
            assert_eq!(start(&dir, &fake).unwrap().as_slice(), seed.as_slice());
            assert_eq!(load_identity(&dir, &fake).public_key(), public);
            fs::remove_dir_all(&dir).unwrap();
        }
    }

    /// A build without a team (a development build) run on the installed
    /// app's state: the team's items are not lost, they are another
    /// build's (22), and nothing is written. The team's next build still
    /// loads them.
    #[test]
    fn the_teams_items_are_another_builds_for_a_build_without_a_team() {
        let fake = FakeKeystore::new(Mode::Own);
        let dir = temp_dir("idother");
        let (public, seed) = made_by(&dir, &fake, Mode::Own);
        let before = identity_bytes(&dir);
        fake.update_to(Mode::Files);
        assert_eq!(status(start(&dir, &fake)), Some(22));
        assert_eq!(identity_bytes(&dir), before);
        assert!(!dir.join(FILE_KEY_FILE).exists());
        fake.update_to(Mode::Own);
        assert_eq!(start(&dir, &fake).unwrap().as_slice(), seed.as_slice());
        assert_eq!(load_identity(&dir, &fake).public_key(), public);
        // Even with the team's item gone, a build without a team never
        // decides the key is lost.
        fake.remove(OWN, "endpoint-ep1");
        let items = fake.names();
        fake.update_to(Mode::Files);
        assert_eq!(status(start(&dir, &fake)), Some(22));
        assert_eq!(identity_bytes(&dir), before);
        assert_eq!(fake.names(), items);
        assert!(!dir.join(FILE_KEY_FILE).exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    /// The seed has not moved yet (its old item answered locked or
    /// uncertain while the key moved) and relay state was derived from it:
    /// the seed read at start finds no seed in the build's own item, and
    /// that decides nothing, since the record says the secrets are not kept
    /// there yet. Relays are off this run; the next start moves the seed.
    #[test]
    fn a_seed_not_moved_yet_is_not_lost_with_derived_state() {
        for answer in [Answer::Locked, Answer::Uncertain] {
            let fake = FakeKeystore::new(Mode::Shared);
            let dir = temp_dir("seedunmoved");
            let (public, seed) = made_by(&dir, &fake, Mode::Shared);
            fake.open_to_all();
            fake.update_to(Mode::Own);
            fake.answer(SHARED, SEED, Some(answer));
            let loaded = load_identity(&dir, &fake);
            assert_eq!(loaded.public_key(), public);
            assert!(loaded.move_failed().is_some());
            let now = relay_seed_in(&dir, "ep1", loaded.storage(), &fake.keystore(), true);
            assert_eq!(status(now), None, "{answer:?}");
            assert!(!fake.holds(OWN, SEED));
            fake.answer(SHARED, SEED, None);
            assert_eq!(start(&dir, &fake).unwrap().as_slice(), seed.as_slice());
            let now = relay_seed_in(&dir, "ep1", KeyStorage::OsKeystore, &fake.keystore(), true);
            assert_eq!(now.unwrap().as_slice(), seed.as_slice());
            fs::remove_dir_all(&dir).unwrap();
        }
    }

    /// After a move, only the build's own item is gone (removed in Keychain
    /// Access): the key and the seed are still in the earlier build's items
    /// the move left in place, so they load and are put back, and nothing
    /// is lost. Gone there too, they are lost.
    #[test]
    fn a_key_still_in_the_item_it_moved_from_is_not_lost() {
        let fake = FakeKeystore::new(Mode::Shared);
        let dir = temp_dir("idretained");
        let (public, seed) = made_by(&dir, &fake, Mode::Shared);
        fake.open_to_all();
        fake.update_to(Mode::Own);
        start(&dir, &fake).unwrap();
        assert_eq!(record(&dir, IDENTITY_FILE).storage, OWN_KEYCHAIN);
        fake.remove(OWN, "endpoint-ep1");
        fake.remove(OWN, SEED);
        fake.update_to(Mode::Own);
        let loaded = load_identity(&dir, &fake);
        assert_eq!(loaded.public_key(), public);
        assert_eq!(loaded.move_failed(), None);
        assert!(fake.holds(OWN, "endpoint-ep1"));
        assert_eq!(own_seed(&fake).as_deref(), Some(seed.as_slice()));
        // The seed alone gone from the own item.
        fake.remove(OWN, SEED);
        let now = relay_seed_in(&dir, "ep1", KeyStorage::OsKeystore, &fake.keystore(), true);
        assert_eq!(now.unwrap().as_slice(), seed.as_slice());
        assert_eq!(own_seed(&fake).as_deref(), Some(seed.as_slice()));
        // Control: gone everywhere.
        for name in ["endpoint-ep1", SEED] {
            fake.remove(OWN, name);
            fake.remove(SHARED, name);
        }
        let now = relay_seed_in(&dir, "ep1", KeyStorage::OsKeystore, &fake.keystore(), true);
        assert_eq!(status(now), Some(20));
        assert_eq!(status(start(&dir, &fake)), Some(20));
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A seed file the system won't let this process look at (an ACL that
    /// denies reading its attributes) is not a missing seed: with the seed
    /// gone from both items and relay state derived from it, nothing is
    /// decided (relays stay off) rather than `20`.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_seed_file_that_cannot_be_looked_at_is_not_missing() {
        let fake = FakeKeystore::new(Mode::Shared);
        let dir = temp_dir("seedacl");
        let (_, seed) = made_by(&dir, &fake, Mode::Shared);
        fake.open_to_all();
        fake.update_to(Mode::Own);
        start(&dir, &fake).unwrap();
        fake.remove(OWN, SEED);
        fake.remove(SHARED, SEED);
        let path = dir.join(RELAY_SEED_FILE);
        write_atomic(&path, hex(seed.as_slice()).as_bytes()).unwrap();
        let chmod = |args: &[&str]| {
            let ok = std::process::Command::new("/bin/chmod")
                .args(args)
                .arg(&path)
                .status()
                .unwrap()
                .success();
            assert!(ok, "chmod {args:?}");
        };
        chmod(&["+a", "everyone deny readattr"]);
        let now = relay_seed_in(&dir, "ep1", KeyStorage::OsKeystore, &fake.keystore(), true);
        chmod(&["-N"]);
        assert!(now.is_err());
        assert_eq!(status(now), None);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// The Keychain won't take a new endpoint's key: `init` fails with 23
    /// and leaves no identity. Headless (keystore or file) still falls back
    /// to the file; other systems fail as before.
    #[test]
    fn a_key_the_keychain_will_not_take_fails_with_its_own_status() {
        // Rows: the build, the storage asked for -> the status, or `Ok`.
        let rows = [
            (Mode::Own, KeyStorage::OsKeystore, Some(23)),
            (Mode::Own, KeyStorage::KeystoreOrFile, None),
            (Mode::Shared, KeyStorage::OsKeystore, None),
        ];
        for (build, asked, expected) in rows {
            let fake = FakeKeystore::new(build);
            fake.refuse_writes.store(true, Ordering::SeqCst);
            THREAD_KEYSTORE.with(|k| *k.borrow_mut() = Some(fake.clone()));
            let dir = temp_dir("idrefused");
            let made = crate::endpoint::Endpoint::create(&dir, None, asked);
            match (asked, made) {
                (KeyStorage::KeystoreOrFile, made) => {
                    assert_eq!(made.unwrap().1.storage(), KeyStorage::File);
                }
                (_, Err(e)) => {
                    assert_eq!(e.exit_status(), expected, "{build:?}");
                    assert!(!dir.join(IDENTITY_FILE).exists());
                    assert!(!crate::endpoint::Endpoint::exists(&dir));
                }
                (_, Ok(_)) => panic!("{build:?}: created"),
            }
            THREAD_KEYSTORE.with(|k| *k.borrow_mut() = None);
            fs::remove_dir_all(&dir).unwrap();
        }
    }

    /// An answer that decides nothing (an unknown error) never makes a new
    /// identity: an ordinary failure, retried later.
    #[test]
    fn an_uncertain_answer_is_an_ordinary_failure() {
        let fake = FakeKeystore::new(Mode::Own);
        let dir = temp_dir("iduncertain");
        let (public, _) = made_by(&dir, &fake, Mode::Own);
        fake.answer(OWN, "endpoint-ep1", Some(Answer::Uncertain));
        let failed = IdentityStore::new(&dir)
            .with_keystore(fake.keystore())
            .load(false);
        assert_eq!(status(failed), None);
        fake.answer(OWN, "endpoint-ep1", None);
        assert_eq!(load_identity(&dir, &fake).public_key(), public);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A move cut short: the key is at its new place, the record still
    /// names the old item, and the old item has gone since. If the new place
    /// can't be read this time (uncertain), the key is not lost: an ordinary
    /// failure, and the next load finds it.
    #[test]
    fn an_interrupted_move_with_an_unreadable_copy_is_not_lost() {
        let fake = FakeKeystore::new(Mode::Shared);
        let dir = temp_dir("idinterrupted");
        let (public, seed) = made_by(&dir, &fake, Mode::Shared);
        fake.open_to_all();
        // The seed's read fails this start: the key moved, the record did not.
        fake.update_to(Mode::Own);
        fake.answer(SHARED, SEED, Some(Answer::Uncertain));
        assert!(load_identity(&dir, &fake).move_failed().is_some());
        assert!(fake.holds(OWN, "endpoint-ep1"));
        assert_eq!(record(&dir, IDENTITY_FILE).storage, "os-keystore");
        fake.answer(SHARED, SEED, None);
        fake.remove(SHARED, "endpoint-ep1");
        for answer in [Answer::Uncertain, Answer::Locked] {
            fake.answer(OWN, "endpoint-ep1", Some(answer));
            let failed = IdentityStore::new(&dir)
                .with_keystore(fake.keystore())
                .load(false);
            assert_ne!(status(failed), Some(20), "{answer:?}");
        }
        // Control: with the new place gone too, the key is lost.
        fake.answer(OWN, "endpoint-ep1", Some(Answer::Gone));
        let failed = IdentityStore::new(&dir)
            .with_keystore(fake.keystore())
            .load(false);
        assert_eq!(status(failed), Some(20));
        fake.answer(OWN, "endpoint-ep1", None);
        let loaded = load_identity(&dir, &fake);
        assert_eq!(loaded.public_key(), public);
        assert_eq!(loaded.move_failed(), None);
        assert_eq!(start(&dir, &fake).unwrap().as_slice(), seed.as_slice());
        fs::remove_dir_all(&dir).unwrap();
    }

    /// The identity key is readable but its relay seed's old item is not:
    /// the seed is lost, so is the endpoint (20; 22 for a build without a
    /// team), and no seed is made. A seed read that is locked or uncertain
    /// decides nothing: the key loads, relays are off, no seed is made, and
    /// the next start moves the same seed.
    #[test]
    fn a_seed_this_build_may_not_read_loses_the_endpoint() {
        // Rows: the seed's answer, the build -> the status of the load
        // (`None`: the key loads).
        let rows = [
            (Answer::NotTrusted, Mode::Own, Some(20)),
            (Answer::NotTrusted, Mode::Files, Some(22)),
            (Answer::Locked, Mode::Own, None),
            (Answer::Uncertain, Mode::Own, None),
            (Answer::Uncertain, Mode::Files, None),
        ];
        for (answer, build, expected) in rows {
            let row = format!("{answer:?} {build:?}");
            let fake = FakeKeystore::new(Mode::Shared);
            let dir = temp_dir("seedlost");
            let (public, seed) = made_by(&dir, &fake, Mode::Shared);
            fake.open_to_all();
            let before = identity_bytes(&dir);
            fake.update_to(build);
            fake.answer(SHARED, SEED, Some(answer));
            let loaded = IdentityStore::new(&dir)
                .with_keystore(fake.keystore())
                .load(false);
            match expected {
                Some(_) => assert_eq!(status(loaded), expected, "{row}"),
                None => {
                    let loaded = loaded.unwrap();
                    assert_eq!(loaded.public_key(), public, "{row}");
                    assert!(loaded.move_failed().is_some(), "{row}");
                    // Relay state derived from the seed is here: still
                    // nothing decided, relays are off this run.
                    let now = relay_seed_in(&dir, "ep1", loaded.storage(), &fake.keystore(), true);
                    assert_eq!(status(now), None, "{row}");
                }
            }
            assert_eq!(identity_bytes(&dir), before, "{row}");
            assert!(!fake.holds(OWN, SEED), "{row}");
            assert_eq!(seed_file(&dir), None, "{row}");
            fake.answer(SHARED, SEED, None);
            fake.update_to(build);
            assert_eq!(
                start(&dir, &fake).unwrap().as_slice(),
                seed.as_slice(),
                "{row}"
            );
            fs::remove_dir_all(&dir).unwrap();
        }
    }

    /// Keys and a seed an ad hoc or unsigned build kept in owner-only
    /// files, made there or moved there from an older build's items, move
    /// into the team-signed build's own items, and the files go.
    #[test]
    fn files_from_a_build_without_a_team_move_to_own_items() {
        // Rows: the build before the unsigned one, if any.
        for older in [None, Some(Mode::Shared)] {
            let fake = FakeKeystore::new(Mode::Files);
            let dir = temp_dir("idfiles");
            let (public, seed) = match older {
                None => made_by(&dir, &fake, Mode::Files),
                Some(older) => {
                    let made = made_by(&dir, &fake, older);
                    fake.open_to_all();
                    fake.update_to(Mode::Files);
                    start(&dir, &fake).unwrap();
                    made
                }
            };
            assert_eq!(seed_file(&dir).as_deref(), Some(seed.as_slice()));
            fake.update_to(Mode::Own);
            assert_eq!(start(&dir, &fake).unwrap().as_slice(), seed.as_slice());
            assert_eq!(load_identity(&dir, &fake).public_key(), public);
            for (store, user) in stores(&dir, &fake.keystore()) {
                assert_eq!(record(&dir, &store.file).storage, OWN_KEYCHAIN);
                assert!(fake.holds(OWN, user));
                assert!(!dir.join(&*store.file_key_file).exists());
            }
            assert_eq!(own_seed(&fake).as_deref(), Some(seed.as_slice()));
            assert_eq!(seed_file(&dir), None);
            fs::remove_dir_all(&dir).unwrap();
        }
    }

    /// A key file chosen on purpose (`--key-file`, or a headless server
    /// whose keystore didn't take the key) stays a file on every build.
    #[test]
    fn a_key_file_chosen_on_purpose_is_never_moved() {
        for build in [Mode::Own, Mode::Files, Mode::Shared] {
            let fake = FakeKeystore::new(build);
            let dir = temp_dir("idchosen");
            for (store, _) in stores(&dir, &fake.keystore()) {
                store.create(KeyStorage::File, "ep1").unwrap();
            }
            let storage = load_identity(&dir, &fake).storage();
            let seed = relay_seed_in(&dir, "ep1", storage, &fake.keystore(), false).unwrap();
            for later in [Mode::Own, Mode::Files, Mode::Shared] {
                fake.update_to(later);
                assert_eq!(start(&dir, &fake).unwrap().as_slice(), seed.as_slice());
                assert_eq!(fake.calls(), 0, "{build:?} then {later:?}");
                assert_eq!(record(&dir, IDENTITY_FILE).storage, "file");
            }
            fs::remove_dir_all(&dir).unwrap();
        }
    }

    /// A seed file already where the seed moves to that this build can't
    /// use (here a link to nothing) is not a finished move: the record is
    /// not switched, and once it is gone the seed moves as usual.
    #[cfg(unix)]
    #[test]
    fn an_unusable_seed_file_leaves_the_move_pending() {
        let fake = FakeKeystore::new(Mode::Shared);
        let dir = temp_dir("seeddangle");
        let (public, seed) = made_by(&dir, &fake, Mode::Shared);
        fake.open_to_all();
        fake.update_to(Mode::Files);
        let path = dir.join(RELAY_SEED_FILE);
        std::os::unix::fs::symlink(dir.join("nothing-here"), &path).unwrap();
        let before = identity_bytes(&dir);
        let loaded = load_identity(&dir, &fake);
        assert_eq!(loaded.public_key(), public);
        assert!(loaded.move_failed().is_some());
        assert_eq!(identity_bytes(&dir), before);
        fs::remove_file(&path).unwrap();
        let loaded = load_identity(&dir, &fake);
        assert_eq!(loaded.move_failed(), None);
        assert_eq!(record(&dir, IDENTITY_FILE).storage, "file");
        assert_eq!(seed_file(&dir).as_deref(), Some(seed.as_slice()));
        fs::remove_dir_all(&dir).unwrap();
    }

    /// An ad hoc or unsigned build keeps everything in owner-only files: a
    /// key and seed an earlier build kept in Keychain items it may read
    /// move to files once, and the items are not read again.
    #[test]
    fn without_a_team_readable_keychain_secrets_move_to_files_once() {
        for earlier in [Mode::Shared, Mode::Own] {
            let fake = FakeKeystore::new(earlier);
            let dir = temp_dir("idmove");
            let (_, seed) = made_by(&dir, &fake, earlier);
            fake.open_to_all();
            fake.update_to(Mode::Files);
            assert_eq!(start(&dir, &fake).unwrap().as_slice(), seed.as_slice());
            for (store, user) in stores(&dir, &fake.keystore()) {
                let moved = record(&dir, &store.file);
                assert_eq!(moved.storage, "file");
                assert_eq!(moved.keyring_user.as_deref(), Some(user));
                assert_eq!(mode(&dir.join(&*store.file_key_file)), 0o600);
            }
            assert_eq!(seed_file(&dir).as_deref(), Some(seed.as_slice()));
            assert_eq!(mode(&dir.join(RELAY_SEED_FILE)), 0o600);
            let calls = fake.calls();
            for _ in 0..3 {
                assert_eq!(start(&dir, &fake).unwrap().as_slice(), seed.as_slice());
            }
            assert_eq!(fake.calls(), calls, "read again after the move");
            // Deleting leaves the old items alone.
            IdentityStore::new(&dir)
                .with_keystore(fake.keystore())
                .delete()
                .unwrap();
            assert_eq!(fake.calls(), calls);
            let service = if earlier == Mode::Own { OWN } else { SHARED };
            assert!(fake.holds(service, "endpoint-ep1"));
            fs::remove_dir_all(&dir).unwrap();
        }
    }

    /// Linux and Windows keep using the keystore as before: nothing moves,
    /// and a missing entry is an ordinary failure, with no status of its
    /// own.
    #[test]
    fn on_other_systems_keys_stay_in_the_keystore() {
        let fake = FakeKeystore::new(Mode::Shared);
        let dir = temp_dir("idshared");
        let (_, seed) = made_by(&dir, &fake, Mode::Shared);
        // Linux and Windows refuse no program.
        fake.open_to_all();
        fake.update_to(Mode::Shared);
        assert_eq!(start(&dir, &fake).unwrap().as_slice(), seed.as_slice());
        for (store, _) in stores(&dir, &fake.keystore()) {
            assert_eq!(record(&dir, &store.file).storage, "os-keystore");
            assert!(!dir.join(&*store.file_key_file).exists());
        }
        assert_eq!(seed_file(&dir), None);
        assert!(!fake.holds(OWN, "endpoint-ep1"));
        fake.remove(SHARED, SEED);
        let seed_now = relay_seed_in(&dir, "ep1", KeyStorage::OsKeystore, &fake.keystore(), true);
        assert!(seed_now.is_ok());
        IdentityStore::new(&dir)
            .with_keystore(fake.keystore())
            .delete()
            .unwrap();
        assert!(!fake.holds(SHARED, "endpoint-ep1"));
        fs::write(dir.join(IDENTITY_FILE), {
            let mut file = IdentityFile {
                version: 1,
                public_key: hex(SoftwareKey::generate(&mut os_rng()).public_key().as_bytes()),
                storage: "os-keystore".into(),
                keyring_user: None,
            };
            file.keyring_user = Some("endpoint-ep1".into());
            serde_json::to_vec(&file).unwrap()
        })
        .unwrap();
        for answer in [Answer::Gone, Answer::Locked, Answer::NotTrusted] {
            fake.answer(SHARED, "endpoint-ep1", Some(answer));
            let failed = IdentityStore::new(&dir)
                .with_keystore(fake.keystore())
                .load(false);
            assert_eq!(status(failed), None, "{answer:?}");
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Deleting removes the build's own item; an older build's item stays.
    #[test]
    fn deleting_removes_only_the_builds_own_items() {
        let fake = FakeKeystore::new(Mode::Shared);
        let dir = temp_dir("iddelete");
        made_by(&dir, &fake, Mode::Shared);
        fake.open_to_all();
        fake.update_to(Mode::Own);
        start(&dir, &fake).unwrap();
        fake.update_to(Mode::Own);
        let store = IdentityStore::new(&dir).with_keystore(fake.keystore());
        store.delete().unwrap();
        assert!(!store.exists());
        assert!(!fake.holds(OWN, "endpoint-ep1"));
        assert!(fake.holds(SHARED, "endpoint-ep1"));
        fs::remove_dir_all(&dir).unwrap();
    }

    /// After a seed read that decided nothing, every later build, of any
    /// kind, still gets the original seed.
    #[test]
    fn a_seed_not_moved_is_never_replaced_by_a_later_build() {
        for first in [Mode::Own, Mode::Files] {
            for later in [Mode::Own, Mode::Files] {
                let fake = FakeKeystore::new(Mode::Shared);
                let dir = temp_dir("seedleft");
                let (_, earlier) = made_by(&dir, &fake, Mode::Shared);
                fake.open_to_all();
                fake.update_to(first);
                fake.answer(SHARED, SEED, Some(Answer::Uncertain));
                assert!(start(&dir, &fake).is_err());
                fake.answer(SHARED, SEED, None);
                fake.update_to(later);
                let seed = start(&dir, &fake).unwrap();
                assert_eq!(seed.as_slice(), earlier.as_slice(), "{first:?} {later:?}");
                fs::remove_dir_all(&dir).unwrap();
            }
        }
    }

    #[test]
    fn a_relay_seed_is_made_only_where_the_record_says_the_identity_is() {
        // Rows: (the identity record, the build, storage passed) -> whether
        // a seed is made. No seed exists anywhere yet. When none may be
        // made, nothing is written.
        #[derive(Clone, Copy, Debug)]
        enum Record {
            Missing,
            Chosen,
            Made(Mode),
        }
        use KeyStorage::{File, InsecureFile, OsKeystore};
        let rows = [
            (Record::Chosen, Mode::Files, File, true),
            (Record::Chosen, Mode::Own, File, true),
            (Record::Chosen, Mode::Shared, File, true),
            (Record::Chosen, Mode::Files, InsecureFile, true),
            (Record::Made(Mode::Files), Mode::Files, File, true),
            // Its seed goes to the file and moves with the key next start.
            (Record::Made(Mode::Files), Mode::Own, File, true),
            (Record::Made(Mode::Own), Mode::Own, OsKeystore, true),
            (Record::Made(Mode::Shared), Mode::Shared, OsKeystore, true),
            // The seed may still be in the old place.
            (Record::Made(Mode::Shared), Mode::Own, OsKeystore, false),
            (Record::Made(Mode::Shared), Mode::Files, OsKeystore, false),
            (Record::Made(Mode::Shared), Mode::Files, File, false),
            (Record::Made(Mode::Own), Mode::Files, OsKeystore, false),
            (Record::Made(Mode::Files), Mode::Own, OsKeystore, false),
            // A record that can't be read could hide one.
            (Record::Missing, Mode::Files, File, false),
            (Record::Missing, Mode::Own, OsKeystore, false),
        ];
        for (record, build, asked, made) in rows {
            let row = format!("{record:?} {build:?} {asked:?}");
            let fake = FakeKeystore::new(build);
            let dir = temp_dir("seednew");
            match record {
                Record::Missing => {}
                Record::Chosen => {
                    IdentityStore::new(&dir)
                        .with_keystore(fake.keystore())
                        .create(KeyStorage::File, "ep1")
                        .unwrap();
                }
                Record::Made(by) => {
                    fake.update_to(by);
                    IdentityStore::new(&dir)
                        .with_keystore(fake.keystore())
                        .create(KeyStorage::OsKeystore, "ep1")
                        .unwrap();
                }
            }
            fake.update_to(build);
            let first = relay_seed_in(&dir, "ep1", asked, &fake.keystore(), false);
            assert_eq!(fake.denied(), 0, "{row}");
            if made {
                let again = relay_seed_in(&dir, "ep1", asked, &fake.keystore(), false).unwrap();
                assert_eq!(first.unwrap().as_slice(), again.as_slice(), "{row}");
            } else {
                assert!(first.is_err(), "{row}");
                assert!(!dir.join(RELAY_SEED_FILE).exists(), "{row}");
                assert!(!fake.holds(SHARED, SEED) && !fake.holds(OWN, SEED), "{row}");
            }
            fs::remove_dir_all(&dir).unwrap();
        }
    }

    /// A move cut short after the key reached its new place (a crash, a
    /// failed write, a seed read that decided nothing): the next load takes
    /// the key from there and doesn't read the old item for it.
    #[test]
    fn a_move_cut_short_finishes_without_reading_the_old_key_again() {
        for build in [Mode::Own, Mode::Files] {
            let fake = FakeKeystore::new(Mode::Shared);
            let dir = temp_dir("idcut");
            let (public, seed) = made_by(&dir, &fake, Mode::Shared);
            fake.open_to_all();
            fake.update_to(build);
            fake.answer(SHARED, SEED, Some(Answer::Uncertain));
            assert!(load_identity(&dir, &fake).move_failed().is_some());
            // Next start: the old key item can't be read; the key still loads.
            fake.update_to(build);
            fake.answer(SHARED, "endpoint-ep1", Some(Answer::Uncertain));
            let loaded = load_identity(&dir, &fake);
            assert_eq!(loaded.public_key(), public);
            assert!(loaded.move_failed().is_some());
            // The start after: the seed reads, and the move finishes.
            fake.update_to(build);
            fake.answer(SHARED, SEED, None);
            let loaded = load_identity(&dir, &fake);
            assert_eq!(loaded.move_failed(), None);
            assert_eq!(
                record(&dir, IDENTITY_FILE).storage,
                Place::home(build).record()
            );
            let now =
                relay_seed_in(&dir, "ep1", loaded.storage(), &fake.keystore(), false).unwrap();
            assert_eq!(now.as_slice(), seed.as_slice());
            fs::remove_dir_all(&dir).unwrap();
        }

        // Control: a key file with another key is not used; the old item
        // this build may not read is then asked nobody, and the load fails
        // without deciding the key lost (the file is not a clean "gone").
        let fake = FakeKeystore::new(Mode::Shared);
        let dir = temp_dir("idcut2");
        made_by(&dir, &fake, Mode::Shared);
        let other = SoftwareKey::generate(&mut os_rng());
        write_atomic(
            &dir.join(FILE_KEY_FILE),
            hex(other.secret_bytes().as_slice()).as_bytes(),
        )
        .unwrap();
        fake.update_to(Mode::Own);
        let store = IdentityStore::new(&dir).with_keystore(fake.keystore());
        assert_eq!(status(store.load(false)), None);
        assert_eq!(fake.denied(), 1);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// The record can't be switched (here: the state folder is read-only):
    /// the key still loads and says why the move failed, and the next load
    /// finishes it.
    #[cfg(unix)]
    #[test]
    fn a_record_that_cant_be_switched_still_loads_and_finishes_later() {
        use std::os::unix::fs::PermissionsExt;
        for build in [Mode::Own, Mode::Files] {
            let fake = FakeKeystore::new(Mode::Shared);
            let dir = temp_dir("idro");
            let (public, seed) = made_by(&dir, &fake, Mode::Shared);
            fake.open_to_all();
            // So the files the move writes are there already.
            fake.update_to(Mode::Files);
            let store = IdentityStore::new(&dir).with_keystore(fake.keystore());
            write_atomic(&dir.join(RELAY_SEED_FILE), hex(seed.as_slice()).as_bytes()).unwrap();
            store.load(false).unwrap();
            fs::write(dir.join(IDENTITY_FILE), {
                let mut back = record(&dir, IDENTITY_FILE);
                back.storage = "os-keystore".into();
                serde_json::to_vec(&back).unwrap()
            })
            .unwrap();
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).unwrap();
            if fs::write(dir.join("probe"), b"").is_ok() {
                // Running as root: permissions don't stop the write.
                fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
                fs::remove_dir_all(&dir).unwrap();
                return;
            }
            fake.update_to(build);
            let loaded = store.load(false).unwrap();
            assert_eq!(loaded.public_key(), public);
            assert!(loaded.move_failed().is_some());
            assert_eq!(record(&dir, IDENTITY_FILE).storage, "os-keystore");
            let now =
                relay_seed_in(&dir, "ep1", loaded.storage(), &fake.keystore(), false).unwrap();
            assert_eq!(now.as_slice(), seed.as_slice(), "{build:?}");
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
            let again = store.load(false).unwrap();
            assert_eq!(again.move_failed(), None);
            assert_eq!(
                record(&dir, IDENTITY_FILE).storage,
                Place::home(build).record()
            );
            let now = relay_seed_in(&dir, "ep1", again.storage(), &fake.keystore(), false).unwrap();
            assert_eq!(now.as_slice(), seed.as_slice(), "{build:?}");
            fs::remove_dir_all(&dir).unwrap();
        }
    }

    /// Through the endpoint, as the helper does it: `Endpoint::load_identity`,
    /// then `relay_seed` with the endpoint's folder, id and the key's
    /// storage (what `serve` hands the relay state).
    #[test]
    fn an_endpoint_from_an_ad_hoc_nightly_keeps_its_relay_seed() {
        use crate::endpoint::Endpoint;
        let fake = FakeKeystore::new(Mode::Shared);
        THREAD_KEYSTORE.with(|k| *k.borrow_mut() = Some(fake.clone()));
        let dir = temp_dir("epmove");
        let (endpoint, key) = Endpoint::create(&dir, None, KeyStorage::OsKeystore).unwrap();
        let id = endpoint.endpoint_id().to_owned();
        let earlier = relay_seed(endpoint.dir(), &id, key.storage()).unwrap();
        drop(endpoint);
        fake.open_to_all();
        let seed_now = |build: Mode| {
            fake.update_to(build);
            let endpoint = Endpoint::open(&dir).unwrap();
            let key = endpoint.load_identity(false).unwrap();
            relay_seed_derived(endpoint.dir(), &id, key.storage(), true)
        };
        // The first team-signed build: the seed's read decides nothing, so
        // relays are off this start, with no new seed.
        fake.answer(SHARED, &relay_seed_user(&id), Some(Answer::Uncertain));
        assert!(seed_now(Mode::Own).is_err());
        fake.answer(SHARED, &relay_seed_user(&id), None);
        // Later builds: same seed every time.
        for build in [Mode::Own, Mode::Own, Mode::Files, Mode::Own] {
            let seed = seed_now(build).unwrap();
            assert_eq!(seed.as_slice(), earlier.as_slice(), "{build:?}");
        }
        assert_eq!(record(&dir, IDENTITY_FILE).storage, OWN_KEYCHAIN);
        THREAD_KEYSTORE.with(|k| *k.borrow_mut() = None);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A lost Plus key is set aside, bytes kept; the next one is made under
    /// a name no earlier key used, so the old item is never written over.
    #[test]
    fn a_lost_plus_key_is_set_aside_and_the_next_gets_a_fresh_name() {
        let fake = FakeKeystore::new(Mode::Own);
        let dir = temp_dir("pluslost");
        made_by(&dir, &fake, Mode::Own);
        let plus = IdentityStore::plus_key(&dir).with_keystore(fake.keystore());
        let old = fs::read(dir.join(PLUS_FILE)).unwrap();
        fake.remove(OWN, "endpoint-ep1-plus");
        assert_eq!(status(plus.load(false)), Some(20));
        assert!(!plus.has_set_aside());
        plus.set_aside(1234).unwrap();
        assert!(!plus.exists());
        assert!(plus.has_set_aside());
        assert_eq!(fs::read(dir.join("plus-key.json.lost-1234")).unwrap(), old);
        // The identity is untouched.
        load_identity(&dir, &fake);
        let fresh = plus.create_fresh(KeyStorage::OsKeystore, "ep1").unwrap();
        let name = record(&dir, PLUS_FILE).keyring_user.unwrap();
        assert!(name.starts_with("endpoint-ep1-plus-"), "{name}");
        assert!(fake.holds(OWN, &name));
        assert!(!fake.holds(OWN, "endpoint-ep1-plus"));
        assert_eq!(plus.load(false).unwrap().public_key(), fresh.public_key());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn each_endpoint_has_its_own_keystore_entry() {
        assert_eq!(keyring_user("ab12"), "endpoint-ab12");
        assert_ne!(keyring_user("a"), keyring_user("b"));
    }

    /// A throwaway keychain file for the real-Keychain tests, in
    /// `MOUSSE_TEST_KEYCHAIN_DIR` (or the tests' temporary folder). It is
    /// never added to the keychain search list, and its files are removed
    /// when dropped. The user's own keychains are never touched.
    #[cfg(all(target_os = "macos", feature = "os-keystore"))]
    struct TestKeychain {
        path: PathBuf,
    }

    #[cfg(all(target_os = "macos", feature = "os-keystore"))]
    impl TestKeychain {
        const PASSWORD: &'static str = "mousse-net-test";

        fn new(tag: &str) -> Self {
            let dir = std::env::var_os("MOUSSE_TEST_KEYCHAIN_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|| temp_dir("keychains"));
            let path = dir.join(format!("{tag}-{}.keychain", hex(&random_bytes::<6>())));
            let keychain = Self { path };
            keychain.security(&["create-keychain", "-p", Self::PASSWORD]);
            // No locking after a while or on sleep while the test runs.
            keychain.security(&["set-keychain-settings"]);
            keychain
        }

        /// `security <args> <this keychain>`, which must succeed.
        fn security(&self, args: &[&str]) {
            let status = std::process::Command::new("/usr/bin/security")
                .args(args)
                .arg(&self.path)
                .status()
                .unwrap();
            assert!(status.success(), "security {args:?}");
        }

        fn lock(&self) {
            self.security(&["lock-keychain"]);
        }

        fn unlock(&self) {
            self.security(&["unlock-keychain", "-p", Self::PASSWORD]);
        }

        /// The real Keychain, as a build of the kind `mode` is, in this
        /// file under test service names.
        fn as_build(&self, mode: Mode) -> Keystore {
            Keystore {
                fake: None,
                real_as: Some(mode),
                keychain_file: Some(self.path.clone()),
            }
        }

        /// An item no program is trusted for, as an earlier ad hoc build's
        /// item is for a later build.
        fn add_untrusted(&self, keystore: &Keystore, service: Service, user: &str, secret: &[u8]) {
            let name = keystore.service_name(service);
            let text = hex(secret);
            self.security(&[
                "add-generic-password",
                "-s",
                name,
                "-a",
                user,
                "-w",
                &text,
                "-T",
                "",
            ]);
        }
    }

    #[cfg(all(target_os = "macos", feature = "os-keystore"))]
    impl Drop for TestKeychain {
        fn drop(&mut self) {
            let mut db = self.path.clone().into_os_string();
            db.push("-db");
            let _ = fs::remove_file(&self.path);
            let _ = fs::remove_file(PathBuf::from(db));
        }
    }

    /// The user's keychain search list, which the tests must leave as it is.
    #[cfg(all(target_os = "macos", feature = "os-keystore"))]
    fn search_list() -> Vec<u8> {
        std::process::Command::new("/usr/bin/security")
            .args(["list-keychains", "-d", "user"])
            .output()
            .unwrap()
            .stdout
    }

    /// Runs `load` on its own thread and gives its exit status (`Ok` if it
    /// loaded). Twenty seconds without an answer means something waits on
    /// a dialog.
    #[cfg(all(target_os = "macos", feature = "os-keystore"))]
    fn answer_of<T: Send + 'static>(
        load: impl FnOnce() -> Result<T, NetError> + Send + 'static,
    ) -> Result<T, Option<i32>> {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(load().map_err(|e| e.exit_status()));
        });
        rx.recv_timeout(std::time::Duration::from_secs(20))
            .expect("no answer in 20 s: a dialog may be up")
    }

    /// A record that names an item `user` under the build's own service.
    #[cfg(all(target_os = "macos", feature = "os-keystore"))]
    fn own_record(dir: &Path, key: &SoftwareKey, user: &str) {
        IdentityStore::new(dir)
            .write_file(&IdentityFile {
                version: 1,
                public_key: hex(key.public_key().as_bytes()),
                storage: OWN_KEYCHAIN.into(),
                keyring_user: Some(user.into()),
            })
            .unwrap();
    }

    /// With dialogs off, on this Mac's real Keychain (a keychain file of
    /// its own): an item this program may not read, a missing item and a
    /// locked keychain each give their status at once, and never a dialog.
    /// Run by hand on a Mac:
    /// `MOUSSE_TEST_KEYCHAIN_DIR=<folder> cargo test -p mousse-net-io -- --ignored real_keychain`.
    #[cfg(all(target_os = "macos", feature = "os-keystore"))]
    #[test]
    #[ignore]
    fn real_keychain_answers_without_dialogs() {
        use security_framework::os::macos::keychain::SecKeychain;
        let listed = search_list();
        never_ask().unwrap();
        assert_eq!(SecKeychain::user_interaction_allowed().ok(), Some(false));
        let keychain = TestKeychain::new("answers");
        let own = keychain.as_build(Mode::Own);
        let files = keychain.as_build(Mode::Files);
        let load = |dir: &Path, keystore: &Keystore| {
            let store = IdentityStore::new(dir).with_keystore(keystore.clone());
            answer_of(move || store.load(false).map(|key| key.public_key()))
        };

        // Its own item: loads.
        let mine = temp_dir("kc-mine");
        let id = hex(&random_bytes::<16>());
        let created = IdentityStore::new(&mine)
            .with_keystore(own.clone())
            .create(KeyStorage::OsKeystore, &id)
            .unwrap();
        assert_eq!(created.storage(), KeyStorage::OsKeystore);
        assert_eq!(load(&mine, &own), Ok(created.public_key()));

        // An item no program is trusted for: lost for a team-signed build,
        // another build's for one without a team.
        let theirs = temp_dir("kc-theirs");
        let key = SoftwareKey::generate(&mut os_rng());
        let user = keyring_user(&hex(&random_bytes::<16>()));
        keychain.add_untrusted(&own, OWN, &user, key.secret_bytes().as_slice());
        own_record(&theirs, &key, &user);
        assert_eq!(load(&theirs, &own), Err(Some(20)));
        assert_eq!(load(&theirs, &files), Err(Some(22)));

        // No item at all: lost.
        let gone = temp_dir("kc-gone");
        own_record(&gone, &key, &keyring_user(&hex(&random_bytes::<16>())));
        assert_eq!(load(&gone, &own), Err(Some(20)));

        // Locked: nothing decided, nothing stored. A missing item reads
        // the same locked or not.
        keychain.lock();
        assert_eq!(load(&mine, &own), Err(Some(21)));
        assert_eq!(load(&theirs, &own), Err(Some(21)));
        assert_eq!(load(&gone, &own), Err(Some(20)));
        let new = temp_dir("kc-new");
        let store = IdentityStore::new(&new).with_keystore(own.clone());
        let made = answer_of(move || {
            store
                .create(KeyStorage::OsKeystore, &hex(&random_bytes::<16>()))
                .map(|key| key.public_key())
        });
        assert_eq!(made, Err(Some(21)));
        assert!(!new.join(IDENTITY_FILE).exists());

        keychain.unlock();
        assert_eq!(load(&mine, &own), Ok(created.public_key()));
        assert_eq!(search_list(), listed, "the keychain search list changed");
        for dir in [mine, theirs, gone, new] {
            fs::remove_dir_all(&dir).unwrap();
        }
    }

    /// What an earlier build left in the real Keychain (a keychain file,
    /// test service names): an identity key and a relay seed for a new
    /// endpoint, under the old service. The test binary writes them itself,
    /// so the Keychain trusts it.
    #[cfg(all(target_os = "macos", feature = "os-keystore"))]
    fn earlier_items(dir: &Path, keystore: &Keystore) -> (String, SoftwareKey, [u8; 32]) {
        never_ask().unwrap();
        let id = hex(&random_bytes::<16>());
        let key = SoftwareKey::generate(&mut os_rng());
        keystore
            .set(SHARED, &keyring_user(&id), key.secret_bytes().as_slice())
            .unwrap();
        let seed = random_bytes::<32>();
        keystore.set(SHARED, &relay_seed_user(&id), &seed).unwrap();
        IdentityStore::new(dir)
            .write_file(&IdentityFile {
                version: 1,
                public_key: hex(key.public_key().as_bytes()),
                storage: "os-keystore".into(),
                keyring_user: Some(keyring_user(&id)),
            })
            .unwrap();
        (id, key, seed)
    }

    /// With the real Keychain (a keychain file), as a team-signed build: a
    /// key and a relay seed an earlier build kept under the old service
    /// move into items under the build's own service, and keep working once
    /// the old items are gone. Run by hand on a Mac, as above.
    #[cfg(all(target_os = "macos", feature = "os-keystore"))]
    #[test]
    #[ignore]
    fn real_keychain_items_move_to_own_items_on_a_team_signed_build() {
        let listed = search_list();
        let keychain = TestKeychain::new("move-own");
        let keystore = keychain.as_build(Mode::Own);
        let dir = temp_dir("idkeychain-own");
        let (id, key, seed) = earlier_items(&dir, &keystore);
        let store = IdentityStore::new(&dir).with_keystore(keystore.clone());
        let loaded = store.load(false).unwrap();
        assert_eq!(loaded.public_key(), key.public_key());
        assert_eq!(loaded.move_failed(), None);
        assert_eq!(loaded.storage(), KeyStorage::OsKeystore);
        assert_eq!(record(&dir, IDENTITY_FILE).storage, OWN_KEYCHAIN);
        assert_eq!(
            keystore
                .read(OWN, &relay_seed_user(&id))
                .unwrap()
                .as_slice(),
            seed
        );
        // From now on only the own items are used.
        keystore.delete(SHARED, &keyring_user(&id)).unwrap();
        keystore.delete(SHARED, &relay_seed_user(&id)).unwrap();
        assert_eq!(store.load(false).unwrap().public_key(), key.public_key());
        let again = relay_seed_in(&dir, &id, KeyStorage::OsKeystore, &keystore, true).unwrap();
        assert_eq!(again.as_slice(), seed);
        assert!(!dir.join(FILE_KEY_FILE).exists() && !dir.join(RELAY_SEED_FILE).exists());
        keystore.delete(OWN, &keyring_user(&id)).unwrap();
        let gone = keystore.read(OWN, &keyring_user(&id)).unwrap_err();
        assert_eq!(gone.answer, Answer::Gone);
        assert_eq!(search_list(), listed);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// The same, as an ad hoc build: the secrets move to owner-only files.
    /// Run by hand on a Mac, as above.
    #[cfg(all(target_os = "macos", feature = "os-keystore"))]
    #[test]
    #[ignore]
    fn real_keychain_items_move_to_files_on_an_ad_hoc_build() {
        let keychain = TestKeychain::new("move-files");
        let keystore = keychain.as_build(Mode::Files);
        let dir = temp_dir("idkeychain-files");
        let (id, key, seed) = earlier_items(&dir, &keystore);
        let store = IdentityStore::new(&dir).with_keystore(keystore.clone());
        let loaded = store.load(false).unwrap();
        assert_eq!(loaded.public_key(), key.public_key());
        assert_eq!(loaded.storage(), KeyStorage::File);
        assert_eq!(record(&dir, IDENTITY_FILE).storage, "file");
        drop(keychain);
        assert_eq!(store.load(false).unwrap().public_key(), key.public_key());
        let again = relay_seed_in(&dir, &id, KeyStorage::File, &keystore, true).unwrap();
        assert_eq!(again.as_slice(), seed);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Writes two endpoints' entries to this machine's real keystore under
    /// one OS user, checks they stay separate, and deletes them. Run by
    /// hand: `cargo test -p mousse-net-io -- --ignored os_keystore`. A
    /// test binary on macOS is not signed by a team, so it never uses the
    /// Keychain and this has nothing to check there.
    #[test]
    #[ignore]
    fn os_keystore_two_endpoints_round_trip() {
        if Keystore::default().mode() != Mode::Shared {
            return;
        }
        let a_dir = temp_dir("idos-a");
        let b_dir = temp_dir("idos-b");
        let a = IdentityStore::new(&a_dir);
        let b = IdentityStore::new(&b_dir);
        let a_id = hex(&random_bytes::<16>());
        let b_id = hex(&random_bytes::<16>());
        let created_a = a.create(KeyStorage::OsKeystore, &a_id).unwrap();
        let created_b = b.create(KeyStorage::OsKeystore, &b_id).unwrap();
        assert!(!a_dir.join(INSECURE_KEY_FILE).exists());
        assert_ne!(created_a.public_key(), created_b.public_key());
        let loaded = a.load(false).unwrap();
        assert_eq!(loaded.public_key(), created_a.public_key());
        assert_eq!(loaded.storage(), KeyStorage::OsKeystore);
        a.delete().unwrap();
        assert!(IdentityStore::new(&a_dir).load(false).is_err());
        assert_eq!(b.load(false).unwrap().public_key(), created_b.public_key());
        b.delete().unwrap();
        fs::remove_dir_all(&a_dir).unwrap();
        fs::remove_dir_all(&b_dir).unwrap();
    }

    /// A keystore call that failed is made again, up to three times in
    /// all; a final answer ("no entry") is not.
    #[test]
    fn a_failed_keystore_call_is_made_again() {
        let calls = std::cell::Cell::new(0);
        // Fails twice, then works: the third call's answer.
        let r: Result<u8, &str> = with_attempts(
            || {
                calls.set(calls.get() + 1);
                if calls.get() < 3 {
                    Err("Client public key size is invalid")
                } else {
                    Ok(7)
                }
            },
            |_| true,
        );
        assert_eq!((r, calls.get()), (Ok(7), 3));
        // Always fails: three calls, the last failure kept.
        calls.set(0);
        let r: Result<u8, usize> = with_attempts(
            || {
                calls.set(calls.get() + 1);
                Err(calls.get())
            },
            |_| true,
        );
        assert_eq!(r, Err(KEYSTORE_ATTEMPTS));
        // A final answer: one call.
        calls.set(0);
        let r: Result<u8, &str> = with_attempts(
            || {
                calls.set(calls.get() + 1);
                Err("no entry")
            },
            |e| *e != "no entry",
        );
        assert_eq!((r, calls.get()), (Err("no entry"), 1));
    }
}
