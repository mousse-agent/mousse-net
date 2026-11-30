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
    file: &'static str,
    insecure_file: &'static str,
    file_key_file: &'static str,
    user_suffix: &'static str,
    keystore: Keystore,
}

impl IdentityStore {
    /// The store in `dir`.
    pub fn new(dir: &Path) -> Self {
        Self {
            dir: dir.to_path_buf(),
            file: IDENTITY_FILE,
            insecure_file: INSECURE_KEY_FILE,
            file_key_file: FILE_KEY_FILE,
            user_suffix: "",
            keystore: Keystore::default(),
        }
    }

    /// The endpoint's Plus key in `dir` (Phase 4).
    pub fn plus_key(dir: &Path) -> Self {
        Self {
            dir: dir.to_path_buf(),
            file: PLUS_FILE,
            insecure_file: PLUS_INSECURE_FILE,
            file_key_file: PLUS_FILE_KEY_FILE,
            user_suffix: "-plus",
            keystore: Keystore::default(),
        }
    }

    #[cfg(test)]
    fn with_keystore(mut self, keystore: Keystore) -> Self {
        self.keystore = keystore;
        self
    }

    /// Whether an identity exists here.
    pub fn exists(&self) -> bool {
        self.dir.join(self.file).exists()
    }

    /// Create a new identity for the endpoint `endpoint_id`. Fails if one
    /// exists. The keystore entry is named after the endpoint, so two
    /// endpoints under one OS user get two separate keys. A keystore
    /// `storage` means the keystore where this process keeps secrets in
    /// it: on macOS, the build's own Keychain items if it is signed by a
    /// team, and otherwise an owner-only file.
    pub fn create(
        &self,
        storage: KeyStorage,
        endpoint_id: &str,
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
        let user = format!("{}{}", keyring_user(endpoint_id), self.user_suffix);
        let (place, keyring_user) = match storage {
            KeyStorage::OsKeystore | KeyStorage::KeystoreOrFile => {
                match Place::home(self.keystore.mode()) {
                    Place::File => {
                        in_file(self.file_key_file)?;
                        (Some(Place::File), Some(user))
                    }
                    Place::Item(service) => {
                        match self.keystore.set(service, &user, secret.as_slice()) {
                            Ok(()) => (Some(Place::Item(service)), Some(user)),
                            Err(_) if storage == KeyStorage::KeystoreOrFile => {
                                in_file(self.file_key_file)?;
                                (Some(Place::File), None)
                            }
                            Err(e) => return Err(e),
                        }
                    }
                }
            }
            KeyStorage::File => {
                in_file(self.file_key_file)?;
                (Some(Place::File), None)
            }
            KeyStorage::InsecureFile => {
                in_file(self.insecure_file)?;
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
        write_atomic(&self.dir.join(self.file), &bytes)
    }

    fn read_file(&self) -> Result<IdentityFile, NetError> {
        let path = self.dir.join(self.file);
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
                let path = self.dir.join(self.insecure_file);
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
            (self.read_at(at, &file, &expected)?, at.storage(), None)
        } else {
            self.move_home(&file, &expected, at, home)?
        };
        Ok(StoredIdentity {
            key,
            storage,
            move_failed,
        })
    }

    /// The key kept at `place`. Reading an item the keystore doesn't trust
    /// this build for asks the user.
    fn read_at(
        &self,
        place: Place,
        file: &IdentityFile,
        expected: &IdentityPublicKey,
    ) -> Result<SoftwareKey, NetError> {
        match place {
            Place::File => self.read_key_file(expected),
            Place::Item(service) => {
                let user = file
                    .keyring_user
                    .as_deref()
                    .ok_or_else(|| NetError::Store("identity file has no keystore entry".into()))?;
                key_from_secret(&self.keystore.get(service, user)?, expected)
            }
        }
    }

    /// The key at `place` if it is there and is the recorded one, asking
    /// nobody: `place` is the key file or this build's own item.
    fn quiet_read(
        &self,
        place: Place,
        user: &str,
        expected: &IdentityPublicKey,
    ) -> Option<SoftwareKey> {
        match place {
            Place::File => self.read_key_file(expected).ok(),
            Place::Item(service) => {
                let secret = self.keystore.get_if_any(service, user).ok()??;
                key_from_secret(&secret, expected).ok()
            }
        }
    }

    /// Move a secret meant for the keystore from where the record says it
    /// is (`at`) to where this build keeps it (`home`):
    ///
    /// - The key is taken from `home` if a move cut short already put it
    ///   there, or from the owner-only key file if a build kept it there;
    ///   neither asks the user. Otherwise it is read from `at` this once
    ///   (an item the Keychain doesn't trust this build for asks the user).
    ///   If that fails, loading fails as it always has, and nothing is
    ///   written.
    /// - The key is written to `home`.
    /// - For the identity key (not the Plus key), the endpoint's relay seed
    ///   moves too, the same way. The seed has no record of its own, so the
    ///   record is switched only after the seed is at `home`.
    /// - Then the record is switched to `home`. It keeps naming the
    ///   keystore entry. An item at `at` stays in place. Owner-only files
    ///   the secrets came from are removed once they are in this build's own
    ///   items.
    ///
    /// If a step fails (the seed refused, a write failed) the key still
    /// loads, reported where its record still says, the reason is in
    /// [`StoredIdentity::move_failed`], and the move goes on at the next
    /// load, without asking for what already moved.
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
        let failed = |key, e: NetError| Ok((key, at.storage(), Some(e.to_string())));
        let key = match self.quiet_read(home, user, expected) {
            Some(key) => key,
            None => {
                let key = match (at, home) {
                    (Place::Item(_), Place::Item(_)) => {
                        self.quiet_read(Place::File, user, expected)
                    }
                    _ => None,
                };
                let key = match key {
                    Some(key) => key,
                    None => self.read_at(at, file, expected)?,
                };
                if let Err(e) = self.write_at(home, user, key.secret_bytes().as_slice()) {
                    return failed(key, e);
                }
                key
            }
        };
        if self.user_suffix.is_empty() {
            if let Err(e) = self.move_relay_seed(user, at, home) {
                return failed(key, NetError::Store(format!("relay seed: {e}")));
            }
        }
        if let Err(e) = self.write_file(&IdentityFile {
            version: 1,
            public_key: file.public_key.clone(),
            storage: home.record().into(),
            keyring_user: file.keyring_user.clone(),
        }) {
            return failed(key, e);
        }
        if home == Place::Item(Service::Own) {
            let mut files = vec![self.file_key_file];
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
                write_atomic(&self.dir.join(self.file_key_file), text.as_bytes())
            }
            Place::Item(service) => self.keystore.set(service, user, secret),
        }
    }

    /// Move the relay seed of the endpoint whose identity entry is `user`
    /// from `at` to `home`, unless it is at `home` already or there is none.
    /// A seed in its file (an earlier build kept it there) is taken from
    /// the file without asking.
    fn move_relay_seed(&self, user: &str, at: Place, home: Place) -> Result<(), NetError> {
        let endpoint_id = user
            .strip_prefix("endpoint-")
            .ok_or_else(|| NetError::Store(format!("keystore entry {user:?} names no endpoint")))?;
        let seed_user = relay_seed_user(endpoint_id);
        let path = self.dir.join(RELAY_SEED_FILE);
        let secret = match home {
            Place::File if path.exists() => return Ok(()),
            Place::File => None,
            Place::Item(service) => {
                if self.keystore.get_if_any(service, &seed_user)?.is_some() {
                    return Ok(());
                }
                read_seed_file(&path)?
            }
        };
        let secret = match (secret, at) {
            (Some(secret), _) => Some(secret),
            (None, Place::Item(service)) => self.keystore.get_if_any(service, &seed_user)?,
            (None, Place::File) => None,
        };
        let Some(secret) = secret else {
            return Ok(());
        };
        let seed = parse_seed(&secret)?;
        match home {
            Place::File => {
                let text = Zeroizing::new(hex(seed.as_slice()));
                write_atomic(&path, text.as_bytes())
            }
            Place::Item(service) => self.keystore.set(service, &seed_user, seed.as_slice()),
        }
    }

    /// The owner-only key file's key, if it is the recorded one.
    fn read_key_file(&self, expected: &IdentityPublicKey) -> Result<SoftwareKey, NetError> {
        let path = self.dir.join(self.file_key_file);
        check_owner_only(&path)?;
        let text = Zeroizing::new(
            fs::read_to_string(&path)
                .map_err(|e| NetError::Store(format!("{}: {e}", path.display())))?,
        );
        key_from_secret(&Zeroizing::new(unhex(text.trim())?), expected)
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
        for name in [self.file, self.insecure_file, self.file_key_file] {
            let path = self.dir.join(name);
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

/// The relay seed file's secret, if there is one; it must be owner-only.
fn read_seed_file(path: &Path) -> Result<Option<Zeroizing<Vec<u8>>>, NetError> {
    if !path.exists() {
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
pub fn relay_seed(
    dir: &Path,
    endpoint_id: &str,
    storage: KeyStorage,
) -> Result<Zeroizing<[u8; 32]>, NetError> {
    relay_seed_in(dir, endpoint_id, storage, &Keystore::default())
}

fn relay_seed_in(
    dir: &Path,
    endpoint_id: &str,
    storage: KeyStorage,
    keystore: &Keystore,
) -> Result<Zeroizing<[u8; 32]>, NetError> {
    let user = relay_seed_user(endpoint_id);
    let mode = keystore.mode();
    match (storage, Place::home(mode)) {
        (KeyStorage::OsKeystore | KeyStorage::KeystoreOrFile, Place::Item(service)) => {
            if let Some(secret) = keystore.get_if_any(service, &user)? {
                return parse_seed(&secret);
            }
            // Linux and Windows have kept the seed here from the start.
            if mode == Mode::Own {
                new_seed_allowed(dir, Place::Item(service))?;
            }
            let seed = Zeroizing::new(random_bytes::<32>());
            keystore.set(service, &user, seed.as_slice())?;
            Ok(seed)
        }
        _ => {
            let insecure = storage == KeyStorage::InsecureFile;
            let path = dir.join(RELAY_SEED_FILE);
            if !insecure && path.exists() {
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

/// The OS keystore as the stores reach it, and where this process keeps
/// secrets meant for it. Tests put a stand-in here, or make one the
/// default for their thread, or use the real keystore as a build of
/// another kind under test service names.
#[derive(Clone, Debug)]
struct Keystore {
    #[cfg(test)]
    fake: Option<std::sync::Arc<tests::FakeKeystore>>,
    #[cfg(test)]
    real_as: Option<Mode>,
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

    fn set(&self, service: Service, user: &str, secret: &[u8]) -> Result<(), NetError> {
        #[cfg(test)]
        if let Some(fake) = &self.fake {
            return fake.set(service, user, secret);
        }
        os_keystore::set(self.service_name(service), user, secret)
    }

    fn get(&self, service: Service, user: &str) -> Result<Zeroizing<Vec<u8>>, NetError> {
        #[cfg(test)]
        if let Some(fake) = &self.fake {
            return fake.get(service, user);
        }
        os_keystore::get(self.service_name(service), user)
    }

    fn get_if_any(
        &self,
        service: Service,
        user: &str,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, NetError> {
        #[cfg(test)]
        if let Some(fake) = &self.fake {
            return fake.get_if_any(service, user);
        }
        os_keystore::get_if_any(self.service_name(service), user)
    }

    fn delete(&self, service: Service, user: &str) -> Result<(), NetError> {
        #[cfg(test)]
        if let Some(fake) = &self.fake {
            return fake.delete(service, user);
        }
        os_keystore::delete(self.service_name(service), user)
    }
}

/// Where the running program keeps secrets meant for the keystore. On
/// macOS that depends on its code signature, checked once per process.
fn platform_mode() -> Mode {
    if cfg!(feature = "os-keystore") {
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
#[cfg_attr(not(feature = "os-keystore"), allow(dead_code))]
fn keystore_text(secret: &[u8]) -> Zeroizing<String> {
    Zeroizing::new(hex(secret))
}

/// A secret read back from the OS keystore: hex text as [`keystore_text`]
/// writes it, or the raw bytes an earlier build wrote. The secrets kept
/// there are 32 bytes, so a raw one is never 64 hex digits.
#[cfg_attr(not(feature = "os-keystore"), allow(dead_code))]
fn keystore_secret(stored: &[u8]) -> Zeroizing<Vec<u8>> {
    let as_text = std::str::from_utf8(stored)
        .ok()
        .filter(|text| text.len() == 64)
        .and_then(|text| unhex(text).ok());
    Zeroizing::new(as_text.unwrap_or_else(|| stored.to_vec()))
}

/// The OS keystore, when this build has one (feature `os-keystore`, on by
/// default). The relay builds without it: it keeps no endpoint identity,
/// and a static Linux build cannot link the Secret Service client.
#[cfg(feature = "os-keystore")]
mod os_keystore {
    use super::{keystore_secret, keystore_text, NetError};
    use zeroize::Zeroizing;

    fn entry(service: &str, user: &str) -> Result<keyring::Entry, NetError> {
        keyring::Entry::new(service, user).map_err(|e| NetError::Store(format!("keystore: {e}")))
    }

    pub fn set(service: &str, user: &str, secret: &[u8]) -> Result<(), NetError> {
        entry(service, user)?
            .set_secret(keystore_text(secret).as_bytes())
            .map_err(|e| NetError::Store(format!("keystore: {e}")))
    }

    pub fn get(service: &str, user: &str) -> Result<Zeroizing<Vec<u8>>, NetError> {
        let stored = Zeroizing::new(
            entry(service, user)?
                .get_secret()
                .map_err(|e| NetError::Store(format!("keystore: {e}")))?,
        );
        Ok(keystore_secret(&stored))
    }

    /// The secret, or `None` when there is no entry.
    pub fn get_if_any(service: &str, user: &str) -> Result<Option<Zeroizing<Vec<u8>>>, NetError> {
        match entry(service, user)?.get_secret() {
            Ok(stored) => Ok(Some(keystore_secret(&Zeroizing::new(stored)))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(NetError::Store(format!("keystore: {e}"))),
        }
    }

    pub fn delete(service: &str, user: &str) -> Result<(), NetError> {
        match entry(service, user)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(NetError::Store(format!("keystore: {e}"))),
        }
    }
}

#[cfg(not(feature = "os-keystore"))]
mod os_keystore {
    use super::NetError;
    use zeroize::Zeroizing;

    fn none() -> NetError {
        NetError::Store("keystore: this build has no OS keystore".into())
    }

    pub fn set(_service: &str, _user: &str, _secret: &[u8]) -> Result<(), NetError> {
        Err(none())
    }

    pub fn get(_service: &str, _user: &str) -> Result<Zeroizing<Vec<u8>>, NetError> {
        Err(none())
    }

    pub fn get_if_any(_service: &str, _user: &str) -> Result<Option<Zeroizing<Vec<u8>>>, NetError> {
        Err(none())
    }

    pub fn delete(_service: &str, _user: &str) -> Result<(), NetError> {
        Err(none())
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

    /// A keystore in memory that behaves like the macOS Keychain towards a
    /// series of builds: an item trusts the build that made it, or every
    /// build of its team if a team-signed build made it. Reading, changing
    /// or removing an item the current build isn't trusted for asks the
    /// user (a prompt, counted), and the prompt can be refused. An item that
    /// isn't there is not asked about.
    #[derive(Debug, Default)]
    pub(super) struct FakeKeystore {
        build: Mutex<(Option<Mode>, u32)>,
        refuse: AtomicBool,
        /// Prompts from this number on (counted since the last update) are
        /// refused: one allowed, the next denied.
        refuse_after: AtomicUsize,
        calls: AtomicUsize,
        prompts: AtomicUsize,
        entries: Mutex<HashMap<(Service, String), FakeItem>>,
    }

    /// An item's secret, and the build it trusts (`None`: the team).
    type FakeItem = (Vec<u8>, Option<u32>);

    impl FakeKeystore {
        fn new(mode: Mode) -> Arc<Self> {
            let fake = Arc::new(Self::default());
            fake.update_to(mode);
            fake.refuse_after.store(usize::MAX, Ordering::SeqCst);
            fake
        }

        fn keystore(self: &Arc<Self>) -> Keystore {
            Keystore {
                fake: Some(self.clone()),
                real_as: None,
            }
        }

        pub(super) fn mode(&self) -> Mode {
            self.build.lock().unwrap().0.unwrap()
        }

        /// The next build, of the kind `mode` is: Own is team-signed;
        /// Shared stands for an ad hoc macOS build from before this change
        /// (or Linux, where nothing asks); Files never writes.
        fn update_to(&self, mode: Mode) {
            let mut build = self.build.lock().unwrap();
            *build = (Some(mode), build.1 + 1);
            self.calls.store(0, Ordering::SeqCst);
            self.prompts.store(0, Ordering::SeqCst);
        }

        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }

        fn prompts(&self) -> usize {
            self.prompts.load(Ordering::SeqCst)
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

        /// Count the call; ask the user if the item exists and doesn't
        /// trust this build.
        fn ask(&self, trusts: Option<Option<u32>>) -> Result<(), NetError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let (mode, id) = *self.build.lock().unwrap();
            let trusted = match trusts {
                None => true,
                Some(None) => mode == Some(Mode::Own),
                Some(Some(build)) => build == id,
            };
            if trusted {
                return Ok(());
            }
            let prompt = self.prompts.fetch_add(1, Ordering::SeqCst);
            if self.refuse.load(Ordering::SeqCst)
                || prompt >= self.refuse_after.load(Ordering::SeqCst)
            {
                return Err(NetError::Store("keystore: the user refused".into()));
            }
            Ok(())
        }

        fn trusts(&self, service: Service, user: &str) -> Option<Option<u32>> {
            let entries = self.entries.lock().unwrap();
            entries
                .get(&(service, user.to_owned()))
                .map(|(_, trusts)| *trusts)
        }

        pub(super) fn set(
            &self,
            service: Service,
            user: &str,
            secret: &[u8],
        ) -> Result<(), NetError> {
            let trusts = self.trusts(service, user);
            self.ask(trusts)?;
            let (mode, id) = *self.build.lock().unwrap();
            assert_ne!(
                mode,
                Some(Mode::Files),
                "a build without a team wrote to the keystore"
            );
            // Changing an item keeps whom it trusts.
            let trusts = trusts.unwrap_or(if mode == Some(Mode::Own) {
                None
            } else {
                Some(id)
            });
            self.entries
                .lock()
                .unwrap()
                .insert((service, user.into()), (secret.to_vec(), trusts));
            Ok(())
        }

        pub(super) fn get(
            &self,
            service: Service,
            user: &str,
        ) -> Result<Zeroizing<Vec<u8>>, NetError> {
            self.get_if_any(service, user)?
                .ok_or_else(|| NetError::Store("keystore: no entry".into()))
        }

        pub(super) fn get_if_any(
            &self,
            service: Service,
            user: &str,
        ) -> Result<Option<Zeroizing<Vec<u8>>>, NetError> {
            self.ask(self.trusts(service, user))?;
            Ok(self.secret(service, user).map(Zeroizing::new))
        }

        pub(super) fn delete(&self, service: Service, user: &str) -> Result<(), NetError> {
            self.ask(self.trusts(service, user))?;
            self.entries
                .lock()
                .unwrap()
                .remove(&(service, user.to_owned()));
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
        let seed = relay_seed_in(dir, "ep1", KeyStorage::OsKeystore, &fake.keystore()).unwrap();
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
        relay_seed_in(dir, "ep1", storage.unwrap(), &fake.keystore())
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
                let saved = record(&dir, store.file);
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
                    assert_eq!(mode(&dir.join(store.file_key_file)), 0o600);
                }
            }
            if build == Mode::Files || asked == KeyStorage::File {
                assert_eq!(fake.calls(), 0, "{row}: the keystore was asked");
            }
            assert_eq!(fake.prompts(), 0, "{row}");
            fs::remove_dir_all(&dir).unwrap();
        }
    }

    /// The case nightly users are in: an ad hoc nightly kept the keys and
    /// the relay seed in Keychain items only it was trusted for. The first
    /// team-signed build asks once per item, moves each to an item it makes
    /// itself, and from then on no build of the team asks again.
    #[test]
    fn a_team_signed_build_asks_once_per_old_item_and_never_again() {
        let fake = FakeKeystore::new(Mode::Shared);
        let dir = temp_dir("idown");
        let (public, seed) = made_by(&dir, &fake, Mode::Shared);
        fake.update_to(Mode::Own);
        assert_eq!(start(&dir, &fake).unwrap().as_slice(), seed.as_slice());
        // The identity key, the relay seed, the Plus key.
        assert_eq!(fake.prompts(), 3);
        for (store, user) in stores(&dir, &fake.keystore()) {
            let moved = record(&dir, store.file);
            assert_eq!(moved.storage, OWN_KEYCHAIN);
            assert_eq!(moved.keyring_user.as_deref(), Some(user));
            assert!(fake.holds(OWN, user));
            // Removing the old item could ask the user, so it stays.
            assert!(fake.holds(SHARED, user));
            assert!(!dir.join(store.file_key_file).exists());
        }
        assert_eq!(own_seed(&fake).as_deref(), Some(seed.as_slice()));
        assert!(fake.holds(SHARED, SEED));
        assert_eq!(seed_file(&dir), None);
        for _ in 0..3 {
            assert_eq!(start(&dir, &fake).unwrap().as_slice(), seed.as_slice());
        }
        assert_eq!(fake.prompts(), 3, "asked again after the move");
        // The next update: another build, same team.
        fake.update_to(Mode::Own);
        assert_eq!(start(&dir, &fake).unwrap().as_slice(), seed.as_slice());
        assert_eq!(load_identity(&dir, &fake).public_key(), public);
        assert_eq!(fake.prompts(), 0, "a later team build was asked");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Refusing the prompt for the key fails the load and changes nothing;
    /// refusing it for the seed leaves the record on the old item and makes
    /// no new seed. Once the user allows it, the same key and seed move.
    #[test]
    fn a_refused_prompt_makes_no_new_identity_and_no_new_seed() {
        // Rows: which prompt is refused: the key's (0) or the seed's (1).
        for refused in [0, 1] {
            let fake = FakeKeystore::new(Mode::Shared);
            let dir = temp_dir("idrefuse");
            let (public, seed) = made_by(&dir, &fake, Mode::Shared);
            let store = IdentityStore::new(&dir).with_keystore(fake.keystore());
            let before = fs::read(dir.join(IDENTITY_FILE)).unwrap();
            fake.update_to(Mode::Own);
            fake.refuse_after.store(refused, Ordering::SeqCst);
            let loaded = store.load(false);
            assert_eq!(fs::read(dir.join(IDENTITY_FILE)).unwrap(), before);
            assert!(!fake.holds(OWN, SEED));
            if refused == 0 {
                assert!(loaded.is_err());
                assert!(!fake.holds(OWN, "endpoint-ep1"));
            } else {
                let loaded = loaded.unwrap();
                assert_eq!(loaded.public_key(), public);
                assert!(loaded.move_failed().is_some());
                // The seed is not given out this start, and none is made.
                let now = relay_seed_in(&dir, "ep1", loaded.storage(), &fake.keystore());
                assert!(now.is_err());
                assert!(!fake.holds(OWN, SEED));
            }
            assert!(!dir.join(FILE_KEY_FILE).exists());
            assert_eq!(seed_file(&dir), None);
            // The next start is allowed: only what hadn't moved is asked for.
            fake.update_to(Mode::Own);
            fake.refuse_after.store(usize::MAX, Ordering::SeqCst);
            assert_eq!(start(&dir, &fake).unwrap().as_slice(), seed.as_slice());
            assert_eq!(load_identity(&dir, &fake).public_key(), public);
            assert_eq!(fake.prompts(), 3 - refused, "refused={refused}");
            assert_eq!(record(&dir, IDENTITY_FILE).storage, OWN_KEYCHAIN);
            fs::remove_dir_all(&dir).unwrap();
        }
    }

    /// Keys and a seed an ad hoc or unsigned build kept in owner-only
    /// files, made there or moved there from an older build's items, move
    /// into the team-signed build's own items without asking, and the files
    /// go.
    #[test]
    fn files_from_a_build_without_a_team_move_to_own_items_without_asking() {
        // Rows: the build before the unsigned one, if any.
        for older in [None, Some(Mode::Shared)] {
            let fake = FakeKeystore::new(Mode::Files);
            let dir = temp_dir("idfiles");
            let (public, seed) = match older {
                None => made_by(&dir, &fake, Mode::Files),
                Some(older) => {
                    let made = made_by(&dir, &fake, older);
                    fake.update_to(Mode::Files);
                    start(&dir, &fake).unwrap();
                    made
                }
            };
            assert_eq!(seed_file(&dir).as_deref(), Some(seed.as_slice()));
            fake.update_to(Mode::Own);
            assert_eq!(start(&dir, &fake).unwrap().as_slice(), seed.as_slice());
            assert_eq!(fake.prompts(), 0, "{older:?}");
            assert_eq!(load_identity(&dir, &fake).public_key(), public);
            for (store, user) in stores(&dir, &fake.keystore()) {
                assert_eq!(record(&dir, store.file).storage, OWN_KEYCHAIN);
                assert!(fake.holds(OWN, user));
                assert!(!dir.join(store.file_key_file).exists());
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
            let seed = relay_seed_in(&dir, "ep1", storage, &fake.keystore()).unwrap();
            for later in [Mode::Own, Mode::Files, Mode::Shared] {
                fake.update_to(later);
                assert_eq!(start(&dir, &fake).unwrap().as_slice(), seed.as_slice());
                assert_eq!(fake.calls(), 0, "{build:?} then {later:?}");
                assert_eq!(record(&dir, IDENTITY_FILE).storage, "file");
            }
            fs::remove_dir_all(&dir).unwrap();
        }
    }

    /// An ad hoc or unsigned build keeps everything in owner-only files: a
    /// key and seed an earlier build kept in Keychain items move to files,
    /// asked for once, and are never asked for again.
    #[test]
    fn without_a_team_keychain_secrets_move_to_files_once() {
        // Rows: the earlier build, and the prompts its items cost.
        for (earlier, prompts) in [(Mode::Shared, 3), (Mode::Own, 3)] {
            let fake = FakeKeystore::new(earlier);
            let dir = temp_dir("idmove");
            let (_, seed) = made_by(&dir, &fake, earlier);
            fake.update_to(Mode::Files);
            assert_eq!(start(&dir, &fake).unwrap().as_slice(), seed.as_slice());
            assert_eq!(fake.prompts(), prompts, "{earlier:?}");
            for (store, user) in stores(&dir, &fake.keystore()) {
                let moved = record(&dir, store.file);
                assert_eq!(moved.storage, "file");
                assert_eq!(moved.keyring_user.as_deref(), Some(user));
                assert_eq!(mode(&dir.join(store.file_key_file)), 0o600);
            }
            assert_eq!(seed_file(&dir).as_deref(), Some(seed.as_slice()));
            assert_eq!(mode(&dir.join(RELAY_SEED_FILE)), 0o600);
            let calls = fake.calls();
            for _ in 0..3 {
                assert_eq!(start(&dir, &fake).unwrap().as_slice(), seed.as_slice());
            }
            assert_eq!(fake.calls(), calls, "asked again after the move");
            // Removing the old items could ask the user, so they stay.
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

    /// Linux and Windows keep using the keystore as before: nothing moves.
    #[test]
    fn on_other_systems_keys_stay_in_the_keystore() {
        let fake = FakeKeystore::new(Mode::Shared);
        let dir = temp_dir("idshared");
        let (_, seed) = made_by(&dir, &fake, Mode::Shared);
        fake.update_to(Mode::Shared);
        assert_eq!(start(&dir, &fake).unwrap().as_slice(), seed.as_slice());
        for (store, _) in stores(&dir, &fake.keystore()) {
            assert_eq!(record(&dir, store.file).storage, "os-keystore");
            assert!(!dir.join(store.file_key_file).exists());
        }
        assert_eq!(seed_file(&dir), None);
        assert!(!fake.holds(OWN, "endpoint-ep1"));
        IdentityStore::new(&dir)
            .with_keystore(fake.keystore())
            .delete()
            .unwrap();
        assert!(!fake.holds(SHARED, "endpoint-ep1"));
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Deleting removes the build's own item; an older build's item stays,
    /// since removing it can ask the user.
    #[test]
    fn deleting_removes_only_items_that_dont_ask() {
        let fake = FakeKeystore::new(Mode::Shared);
        let dir = temp_dir("iddelete");
        made_by(&dir, &fake, Mode::Shared);
        fake.update_to(Mode::Own);
        start(&dir, &fake).unwrap();
        fake.update_to(Mode::Own);
        let store = IdentityStore::new(&dir).with_keystore(fake.keystore());
        store.delete().unwrap();
        assert!(!store.exists());
        assert_eq!(fake.prompts(), 0);
        assert!(!fake.holds(OWN, "endpoint-ep1"));
        assert!(fake.holds(SHARED, "endpoint-ep1"));
        fs::remove_dir_all(&dir).unwrap();
    }

    /// After the seed was refused, every later build, of any kind, still
    /// gets the original seed.
    #[test]
    fn a_refused_seed_is_never_replaced_by_a_later_build() {
        for first in [Mode::Own, Mode::Files] {
            for later in [Mode::Own, Mode::Files] {
                let fake = FakeKeystore::new(Mode::Shared);
                let dir = temp_dir("seedleft");
                let (_, earlier) = made_by(&dir, &fake, Mode::Shared);
                fake.update_to(first);
                fake.refuse_after.store(1, Ordering::SeqCst);
                assert!(start(&dir, &fake).is_err());
                fake.refuse_after.store(usize::MAX, Ordering::SeqCst);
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
        // made, nothing asks the user and nothing is written.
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
            let first = relay_seed_in(&dir, "ep1", asked, &fake.keystore());
            assert_eq!(fake.prompts(), 0, "{row}");
            if made {
                let again = relay_seed_in(&dir, "ep1", asked, &fake.keystore()).unwrap();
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
    /// failed write, a refused seed): the next load takes the key from
    /// there and doesn't ask for it, so a refusal then can't block a key
    /// that has moved.
    #[test]
    fn a_move_cut_short_finishes_without_asking_for_the_key_again() {
        for build in [Mode::Own, Mode::Files] {
            let fake = FakeKeystore::new(Mode::Shared);
            let dir = temp_dir("idcut");
            let (public, seed) = made_by(&dir, &fake, Mode::Shared);
            // The seed's prompt is refused: the key is moved, the record is
            // not switched.
            fake.update_to(build);
            fake.refuse_after.store(1, Ordering::SeqCst);
            assert!(load_identity(&dir, &fake).move_failed().is_some());
            // Next start: every prompt is refused; the key still loads.
            fake.update_to(build);
            fake.refuse_after.store(0, Ordering::SeqCst);
            let loaded = load_identity(&dir, &fake);
            assert_eq!(loaded.public_key(), public);
            assert!(loaded.move_failed().is_some());
            assert_eq!(fake.prompts(), 1, "{build:?}: only the seed was asked for");
            // The start after: the seed is allowed, and the move finishes.
            fake.update_to(build);
            fake.refuse_after.store(usize::MAX, Ordering::SeqCst);
            let loaded = load_identity(&dir, &fake);
            assert_eq!(loaded.move_failed(), None);
            assert_eq!(fake.prompts(), 1);
            assert_eq!(
                record(&dir, IDENTITY_FILE).storage,
                Place::home(build).record()
            );
            let now = relay_seed_in(&dir, "ep1", loaded.storage(), &fake.keystore()).unwrap();
            assert_eq!(now.as_slice(), seed.as_slice());
            fs::remove_dir_all(&dir).unwrap();
        }

        // Control: a key file with another key is not used; the old item is
        // asked for the key, and its refusal fails the load.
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
        fake.refuse_after.store(0, Ordering::SeqCst);
        let store = IdentityStore::new(&dir).with_keystore(fake.keystore());
        assert!(store.load(false).is_err());
        assert_eq!(fake.prompts(), 1);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// The record can't be switched (here: the state folder is read-only):
    /// the key still loads and says why the move failed, and the next load
    /// finishes it without asking for anything again.
    #[cfg(unix)]
    #[test]
    fn a_record_that_cant_be_switched_still_loads_and_finishes_later() {
        use std::os::unix::fs::PermissionsExt;
        for build in [Mode::Own, Mode::Files] {
            let fake = FakeKeystore::new(Mode::Shared);
            let dir = temp_dir("idro");
            let (public, seed) = made_by(&dir, &fake, Mode::Shared);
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
            let now = relay_seed_in(&dir, "ep1", loaded.storage(), &fake.keystore()).unwrap();
            assert_eq!(now.as_slice(), seed.as_slice(), "{build:?}");
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
            let again = store.load(false).unwrap();
            assert_eq!(again.move_failed(), None);
            assert_eq!(
                record(&dir, IDENTITY_FILE).storage,
                Place::home(build).record()
            );
            let now = relay_seed_in(&dir, "ep1", again.storage(), &fake.keystore()).unwrap();
            assert_eq!(now.as_slice(), seed.as_slice(), "{build:?}");
            assert_eq!(fake.prompts(), 0, "{build:?}");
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
        let seed_now = |build: Mode| {
            fake.update_to(build);
            let endpoint = Endpoint::open(&dir).unwrap();
            let key = endpoint.load_identity(false).unwrap();
            relay_seed(endpoint.dir(), &id, key.storage())
        };

        // The first team-signed build: the seed's prompt is refused, so
        // relays are off this start, with no new seed.
        fake.refuse_after.store(1, Ordering::SeqCst);
        assert!(seed_now(Mode::Own).is_err());
        fake.refuse_after.store(usize::MAX, Ordering::SeqCst);
        // Later builds: same seed every time.
        for build in [Mode::Own, Mode::Own, Mode::Files, Mode::Own] {
            let seed = seed_now(build).unwrap();
            assert_eq!(seed.as_slice(), earlier.as_slice(), "{build:?}");
        }
        assert_eq!(record(&dir, IDENTITY_FILE).storage, OWN_KEYCHAIN);
        THREAD_KEYSTORE.with(|k| *k.borrow_mut() = None);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn each_endpoint_has_its_own_keystore_entry() {
        assert_eq!(keyring_user("ab12"), "endpoint-ab12");
        assert_ne!(keyring_user("a"), keyring_user("b"));
    }

    /// The real Keychain, as a build of the kind `mode` is, under test
    /// service names, so the user's own items are never touched.
    #[cfg(all(target_os = "macos", feature = "os-keystore"))]
    fn real_keychain_as(mode: Mode) -> Keystore {
        Keystore {
            fake: None,
            real_as: Some(mode),
        }
    }

    /// Removes the named items of the test services when dropped.
    #[cfg(all(target_os = "macos", feature = "os-keystore"))]
    struct TestItems(Keystore, Vec<(Service, String)>);

    #[cfg(all(target_os = "macos", feature = "os-keystore"))]
    impl Drop for TestItems {
        fn drop(&mut self) {
            for (service, user) in &self.1 {
                let _ = self.0.delete(*service, user);
            }
        }
    }

    /// What an earlier build left in the real Keychain (test service
    /// names): an identity key and a relay seed for a new endpoint, under
    /// the old service. The test binary writes them itself, so the Keychain
    /// trusts it and nothing asks the user.
    #[cfg(all(target_os = "macos", feature = "os-keystore"))]
    fn earlier_items(
        dir: &Path,
        keystore: &Keystore,
    ) -> (String, SoftwareKey, [u8; 32], TestItems) {
        let id = hex(&random_bytes::<16>());
        let items = TestItems(
            keystore.clone(),
            [SHARED, OWN]
                .into_iter()
                .flat_map(|s| [(s, keyring_user(&id)), (s, relay_seed_user(&id))])
                .collect(),
        );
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
        (id, key, seed, items)
    }

    /// With this Mac's real Keychain, as a team-signed build: a key and a
    /// relay seed an earlier build kept under the old service move into
    /// items under the build's own service, and keep working once the old
    /// items are gone. Run by hand on a Mac:
    /// `cargo test -p mousse-net-io -- --ignored real_keychain`.
    #[cfg(all(target_os = "macos", feature = "os-keystore"))]
    #[test]
    #[ignore]
    fn real_keychain_items_move_to_own_items_on_a_team_signed_build() {
        let keystore = real_keychain_as(Mode::Own);
        let dir = temp_dir("idkeychain-own");
        let (id, key, seed, items) = earlier_items(&dir, &keystore);
        let store = IdentityStore::new(&dir).with_keystore(keystore.clone());
        let loaded = store.load(false).unwrap();
        assert_eq!(loaded.public_key(), key.public_key());
        assert_eq!(loaded.move_failed(), None);
        assert_eq!(loaded.storage(), KeyStorage::OsKeystore);
        assert_eq!(record(&dir, IDENTITY_FILE).storage, OWN_KEYCHAIN);
        assert_eq!(
            keystore.get(OWN, &relay_seed_user(&id)).unwrap().as_slice(),
            seed
        );
        // From now on only the own items are used.
        keystore.delete(SHARED, &keyring_user(&id)).unwrap();
        keystore.delete(SHARED, &relay_seed_user(&id)).unwrap();
        assert_eq!(store.load(false).unwrap().public_key(), key.public_key());
        let again = relay_seed_in(&dir, &id, KeyStorage::OsKeystore, &keystore).unwrap();
        assert_eq!(again.as_slice(), seed);
        assert!(!dir.join(FILE_KEY_FILE).exists() && !dir.join(RELAY_SEED_FILE).exists());
        drop(items);
        assert!(keystore
            .get_if_any(OWN, &keyring_user(&id))
            .unwrap()
            .is_none());
        fs::remove_dir_all(&dir).unwrap();
    }

    /// The same, as an ad hoc build: the secrets move to owner-only files.
    /// Run by hand on a Mac, as above.
    #[cfg(all(target_os = "macos", feature = "os-keystore"))]
    #[test]
    #[ignore]
    fn real_keychain_items_move_to_files_on_an_ad_hoc_build() {
        let keystore = real_keychain_as(Mode::Files);
        let dir = temp_dir("idkeychain-files");
        let (id, key, seed, items) = earlier_items(&dir, &keystore);
        let store = IdentityStore::new(&dir).with_keystore(keystore.clone());
        let loaded = store.load(false).unwrap();
        assert_eq!(loaded.public_key(), key.public_key());
        assert_eq!(loaded.storage(), KeyStorage::File);
        assert_eq!(record(&dir, IDENTITY_FILE).storage, "file");
        drop(items);
        assert_eq!(store.load(false).unwrap().public_key(), key.public_key());
        let again = relay_seed_in(&dir, &id, KeyStorage::File, &keystore).unwrap();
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
}
