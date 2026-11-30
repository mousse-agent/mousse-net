//! An endpoint: one Mousse profile's helper on one device.
//!
//! Each endpoint has its own state directory, identity key (its own keystore
//! entry), grant and denial table, peer pins and listener. Two profiles on
//! one computer are two endpoints; nothing here is shared between them.
//!
//! - **Lock:** an endpoint is locked in two places: a file in its state
//!   directory, and one keyed by its identity in the per-user temp
//!   directory, so a copied state directory can't run the same identity
//!   twice either. The process that runs the endpoint (its host) holds
//!   both exclusively: a second one for the same endpoint refuses to
//!   start, while another endpoint on the same machine starts normally.
//!   Short-lived caller commands (join, terminals) share the lock with
//!   each other but not with a running host. The locks go away with the
//!   process.
//! - **Port:** the first start binds a port the OS picks and keeps it in
//!   `endpoint.json`; later starts reuse it. A fixed port (for port
//!   forwarding) can be set per endpoint instead.
//! - **Profile id:** an opaque value recorded at creation. It becomes the
//!   authorizing owner of grants made here.

use std::fs::{self, File, TryLockError};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use mousse_net_core::grants::OwnerRef;
use mousse_net_core::identity::IdentityPublicKey;
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;

use crate::error::NetError;
use crate::keystore::{IdentityStore, KeyStorage, StoredIdentity};
use crate::rng::random_bytes;
use crate::store::{hex, write_atomic};

const ENDPOINT_FILE: &str = "endpoint.json";
/// Written first by [`Endpoint::create`], naming the endpoint id it makes,
/// and removed after the identity record (or by the next open): an
/// endpoint file without a record is an init cut short only while this
/// names that endpoint.
const INIT_MARKER: &str = "endpoint.init";

/// The endpoint id an init marker in `dir` names: `None` when there is no
/// marker. A file there that is not one (not an endpoint id) is an error,
/// and it is left as it is.
fn read_marker(dir: &Path) -> Result<Option<String>, NetError> {
    let path = dir.join(INIT_MARKER);
    match fs::read(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(NetError::Store(format!("{}: {e}", path.display()))),
        Ok(bytes) => String::from_utf8(bytes)
            .ok()
            .filter(|id| id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()))
            .map(Some)
            .ok_or_else(|| {
                NetError::Store(format!(
                    "{} is not an init marker; it is left as it is",
                    path.display()
                ))
            }),
    }
}

/// Write the init marker naming `endpoint_id`; never over a file there,
/// staged in a new file of its own.
fn write_marker(dir: &Path, endpoint_id: &str) -> Result<(), NetError> {
    use std::io::Write;
    let path = dir.join(INIT_MARKER);
    let staged = dir.join(format!("{INIT_MARKER}.new-{}", hex(&random_bytes::<8>())));
    let failed = |p: &Path, e: io::Error| NetError::Store(format!("{}: {e}", p.display()));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&staged)
        .map_err(|e| failed(&staged, e))?;
    let written = file
        .write_all(endpoint_id.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|e| failed(&staged, e))
        .and_then(|()| fs::hard_link(&staged, &path).map_err(|e| failed(&path, e)));
    drop(file);
    let _ = fs::remove_file(&staged);
    written
}

/// Remove the init marker of an endpoint whose identity record is written.
fn remove_marker(dir: &Path) -> Result<(), NetError> {
    let path = dir.join(INIT_MARKER);
    match fs::remove_file(&path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(NetError::Store(format!(
            "{}: the endpoint is made but its init marker can't be removed: {e}",
            path.display()
        ))),
        _ => Ok(()),
    }
}
const DIR_LOCK_FILE: &str = "endpoint.lock";
const ID_LOCK_DIR: &str = "mousse-net-endpoints";

fn write_endpoint_file(dir: &Path, file: &EndpointFile) -> Result<(), NetError> {
    let bytes = serde_json::to_vec_pretty(file).map_err(|e| NetError::Store(e.to_string()))?;
    write_atomic(&dir.join(ENDPOINT_FILE), &bytes)
}

/// Copy the owner's listener settings from the endpoint folder `aside`
/// into `dir`: `routes.json`, if it has one, and its fixed port, which is
/// returned. A setting that can't be read fails: an endpoint must not start
/// listening where its owner did not choose.
fn take_settings(aside: &Path, dir: &Path) -> Result<Option<u16>, NetError> {
    let failed = |e: String| NetError::Store(format!("settings from {}: {e}", aside.display()));
    if let Some(config) = crate::routes::RoutesStore::in_dir(aside)
        .load()
        .map_err(|e| failed(e.to_string()))?
    {
        crate::routes::RoutesStore::in_dir(dir).save(&config)?;
    }
    #[derive(Deserialize)]
    struct Ports {
        #[serde(default)]
        fixed_port: Option<u16>,
    }
    let path = aside.join(ENDPOINT_FILE);
    let bytes = fs::read(&path).map_err(|e| failed(format!("{}: {e}", path.display())))?;
    let ports: Ports =
        serde_json::from_slice(&bytes).map_err(|e| failed(format!("{}: {e}", path.display())))?;
    Ok(ports.fixed_port.filter(|port| *port != 0))
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct EndpointFile {
    version: u32,
    endpoint_id: String,
    profile_id: String,
    port: Option<u16>,
    fixed_port: Option<u16>,
    /// The loopback `ws` listener's kept port (Phase 1b §4.1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ws_port: Option<u16>,
}

/// Which port to listen on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PortChoice {
    /// The fixed port if one is set, else the kept port (a new one if it is
    /// taken), else a new one.
    Kept,
    /// Use this port from now on. Fails if it is taken.
    Fixed(u16),
    /// Drop any fixed port and let the OS pick a new one to keep.
    Auto,
}

/// A new random profile id (128 bits, hex).
pub fn new_profile_id() -> String {
    hex(&random_bytes::<16>())
}

/// The authorizing owner for grants made by `profile_id`. The one place
/// that turns the stored profile id into the core's owner value.
pub fn owner_for_profile(profile_id: &str) -> Result<OwnerRef, NetError> {
    crate::store::owner_from_hex(profile_id)
        .ok_or_else(|| NetError::Store("a profile id is 32 hex digits".into()))
}

/// The exclusive locks of an open endpoint. Released on drop.
#[derive(Debug)]
pub struct EndpointLock {
    _dir: File,
    _identity: File,
}

fn lock_file(path: &Path, shared: bool) -> Result<File, NetError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| NetError::Store(format!("{}: {e}", parent.display())))?;
    }
    let file = File::options()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(path)
        .map_err(|e| NetError::Store(format!("{}: {e}", path.display())))?;
    // The `no-endpoint-lock` control build (tests only) takes no lock, so a
    // second process runs the same endpoint.
    if cfg!(mousse_control = "no-endpoint-lock") {
        return Ok(file);
    }
    let locked = if shared {
        file.try_lock_shared()
    } else {
        file.try_lock()
    };
    match locked {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => Err(NetError::Refused(
            "another process is already running this endpoint".into(),
        )),
        Err(TryLockError::Error(e)) => Err(NetError::Store(format!("{}: {e}", path.display()))),
    }
}

/// Where an endpoint's key and grant table live: its own state directory.
fn lock_file_blocking(path: &Path) -> Result<File, NetError> {
    let err = |e: std::io::Error| NetError::Store(format!("{}: {e}", path.display()));
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(err)?;
    }
    let file = File::options()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(path)
        .map_err(err)?;
    file.lock().map_err(err)?;
    Ok(file)
}

/// The `shared-endpoint-state` control build (tests only) puts every
/// endpoint's key and grants in one machine-wide folder instead.
fn private_state_dir(dir: &Path) -> PathBuf {
    if cfg!(mousse_control = "shared-endpoint-state") {
        std::env::temp_dir().join("mousse-net-control-shared-state")
    } else {
        dir.to_path_buf()
    }
}

fn identity_lock_path(dir: &Path, identity: &IdentityPublicKey) -> PathBuf {
    if cfg!(mousse_control = "shared-endpoint-state") {
        return dir.join("control-identity.lock");
    }
    std::env::temp_dir()
        .join(ID_LOCK_DIR)
        .join(format!("{}.lock", hex(&identity.fingerprint())))
}

/// An open endpoint. Holds its locks for as long as it lives.
#[derive(Debug)]
pub struct Endpoint {
    dir: PathBuf,
    file: EndpointFile,
    identity: IdentityPublicKey,
    shared: bool,
    _lock: EndpointLock,
}

impl Endpoint {
    /// Whether `dir` holds an endpoint: its endpoint file, unless that was
    /// left by a creation cut short (no identity record, the last thing
    /// [`Endpoint::create`] writes, and a marker naming that endpoint). A
    /// file that can't be looked at counts as there.
    pub fn exists(dir: &Path) -> bool {
        let cut_short = || {
            let path = dir.join(ENDPOINT_FILE);
            let file = fs::read(&path)
                .ok()
                .and_then(|bytes| serde_json::from_slice::<EndpointFile>(&bytes).ok());
            matches!((read_marker(dir), file), (Ok(Some(id)), Some(file)) if id == file.endpoint_id)
        };
        crate::keystore::present(&dir.join(ENDPOINT_FILE)).unwrap_or(true)
            && (cfg!(mousse_control = "shared-endpoint-state")
                || IdentityStore::new(&private_state_dir(dir)).exists()
                || !cut_short())
    }

    /// Create a new endpoint in `dir` with a new identity key. `profile_id`
    /// is the opaque profile id; `None` makes a new random one.
    pub fn create(
        dir: &Path,
        profile_id: Option<&str>,
        storage: KeyStorage,
    ) -> Result<(Self, StoredIdentity), NetError> {
        Self::create_with(dir, profile_id, storage, None)
    }

    /// [`Endpoint::create`], taking the owner's listener settings from
    /// `settings_from`, the folder of an endpoint set aside because its key
    /// was lost: its `routes.json` (read as a start reads it) and its fixed
    /// port, nothing else. Settings that can't be read fail the creation.
    ///
    /// Nothing is written over. A folder with an endpoint, or with an
    /// identity record, is refused before anything is written. In any other
    /// folder a marker is written first; then the files this creation
    /// writes that are already there (left by a creation cut short) are
    /// renamed aside, bytes kept: `endpoint.json.init-<time>`, the key files
    /// as `<name>.lost-<time>`, and `routes.json.init-<time>` when settings
    /// are taken. The identity record is written last and the marker then
    /// removed; until the record is there, the folder is no endpoint and a
    /// creation runs again in full.
    pub fn create_with(
        dir: &Path,
        profile_id: Option<&str>,
        storage: KeyStorage,
        settings_from: Option<&Path>,
    ) -> Result<(Self, StoredIdentity), NetError> {
        // Nothing in an existing folder is touched before the lock is held:
        // another process may be writing in it.
        crate::private::ensure_dir_for_lock(dir)
            .map_err(|e| NetError::Store(format!("{}: {e}", dir.display())))?;
        let dir_lock = lock_file(&dir.join(DIR_LOCK_FILE), false)?;
        crate::private::make_private_dir(dir)
            .map_err(|e| NetError::Store(format!("{}: {e}", dir.display())))?;
        if Self::exists(dir) {
            return Err(NetError::Store(format!(
                "an endpoint already exists in {}",
                dir.display()
            )));
        }
        let profile_id = match profile_id {
            Some(p) => p.to_owned(),
            None => new_profile_id(),
        };
        owner_for_profile(&profile_id)?;
        let key_store = IdentityStore::new(&private_state_dir(dir));
        let endpoint_id = hex(&random_bytes::<16>());
        if !cfg!(mousse_control = "shared-endpoint-state") {
            if key_store.exists() {
                return Err(NetError::Store(format!(
                    "an identity already exists in {}",
                    dir.display()
                )));
            }
            // A marker here is an earlier init's that was cut short (one
            // naming another endpoint than the file here was refused
            // above); anything else stops this one, nothing written. That
            // init's files go aside before its marker goes, so a retry
            // cut short anywhere here is still taken for one.
            let earlier = read_marker(dir)?;
            let at = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos() as u64);
            key_store.set_aside(at)?;
            let mut names = vec![ENDPOINT_FILE];
            if settings_from.is_some() {
                names.push("routes.json");
            }
            for name in names {
                let path = dir.join(name);
                if crate::keystore::present(&path)? {
                    fs::rename(&path, dir.join(format!("{name}.init-{at}")))
                        .map_err(|e| NetError::Store(format!("{}: {e}", path.display())))?;
                }
            }
            if earlier.is_some() {
                remove_marker(dir)?;
            }
            write_marker(dir, &endpoint_id)?;
        }
        let fixed_port = match settings_from {
            Some(aside) => take_settings(aside, dir)?,
            None => None,
        };
        let file = EndpointFile {
            version: 1,
            endpoint_id,
            profile_id,
            port: None,
            fixed_port,
            ws_port: None,
        };
        write_endpoint_file(dir, &file)?;
        let endpoint_id = &file.endpoint_id;
        let identity = if cfg!(mousse_control = "shared-endpoint-state") {
            // One process at a time creates or reuses the shared key, so
            // the control breaks separation and nothing else.
            let guard = lock_file_blocking(&private_state_dir(dir).join("create.lock"))?;
            let key = if key_store.exists() {
                key_store.load(true)?
            } else {
                key_store.create(storage, endpoint_id)?
            };
            drop(guard);
            key
        } else {
            key_store.create(storage, endpoint_id)?
        };
        remove_marker(dir)?;
        let public = mousse_net_core::identity::IdentitySigner::public_key(&identity);
        let id_lock = lock_file(&identity_lock_path(dir, &public), false)?;
        let endpoint = Self {
            dir: dir.to_path_buf(),
            file,
            identity: public,
            shared: false,
            _lock: EndpointLock {
                _dir: dir_lock,
                _identity: id_lock,
            },
        };
        Ok((endpoint, identity))
    }

    /// Open the endpoint in `dir` to run it, taking its locks
    /// exclusively. Refuses if another process has it open.
    pub fn open(dir: &Path) -> Result<Self, NetError> {
        Self::open_with(dir, false)
    }

    /// Open the endpoint in `dir` for a short-lived caller command. Several
    /// may run at once, but not while the endpoint's host runs. Such an
    /// endpoint can't bind a listener or change its settings.
    pub fn open_shared(dir: &Path) -> Result<Self, NetError> {
        Self::open_with(dir, true)
    }

    fn open_with(dir: &Path, shared: bool) -> Result<Self, NetError> {
        if !Self::exists(dir) {
            return Err(NetError::Store(format!(
                "no endpoint in {} (run init first)",
                dir.display()
            )));
        }
        // Owner-only, also for a folder made before this was enforced; but
        // only once the lock is held, so a process that is refused never
        // touches files the running one is writing.
        crate::private::ensure_dir_for_lock(dir)
            .map_err(|e| NetError::Store(format!("{}: {e}", dir.display())))?;
        let dir_lock = lock_file(&dir.join(DIR_LOCK_FILE), shared)?;
        crate::private::make_private_dir(dir)
            .map_err(|e| NetError::Store(format!("{}: {e}", dir.display())))?;
        let path = dir.join(ENDPOINT_FILE);
        let bytes =
            fs::read(&path).map_err(|e| NetError::Store(format!("{}: {e}", path.display())))?;
        let file: EndpointFile = serde_json::from_slice(&bytes)
            .map_err(|e| NetError::Store(format!("{}: {e}", path.display())))?;
        if file.version != 1 {
            return Err(NetError::Store("unsupported endpoint file version".into()));
        }
        owner_for_profile(&file.profile_id)?;
        let identity = IdentityStore::new(&private_state_dir(dir)).public_key()?;
        let id_lock = lock_file(&identity_lock_path(dir, &identity), shared)?;
        // An init that ended after the identity record left its marker: it
        // means nothing now. Anything else there (not a marker, or one
        // naming another endpoint) stays.
        if !shared && matches!(read_marker(dir), Ok(Some(id)) if id == file.endpoint_id) {
            remove_marker(dir)?;
        }
        Ok(Self {
            dir: dir.to_path_buf(),
            file,
            identity,
            shared,
            _lock: EndpointLock {
                _dir: dir_lock,
                _identity: id_lock,
            },
        })
    }

    fn save(&self) -> Result<(), NetError> {
        write_endpoint_file(&self.dir, &self.file)
    }

    /// The state directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Where this endpoint's grant table lives.
    pub fn grants_dir(&self) -> PathBuf {
        private_state_dir(&self.dir)
    }

    /// Where this endpoint keeps its joiner flow records (owner-only).
    pub fn flow_records(&self) -> crate::store::FlowRecordStore {
        crate::store::FlowRecordStore::in_dir(&private_state_dir(&self.dir))
    }

    /// This endpoint's random id (hex). Names its keystore entry.
    pub fn endpoint_id(&self) -> &str {
        &self.file.endpoint_id
    }

    /// The opaque profile id.
    pub fn profile_id(&self) -> &str {
        &self.file.profile_id
    }

    /// The authorizing owner for grants made here.
    pub fn owner(&self) -> Result<OwnerRef, NetError> {
        owner_for_profile(&self.file.profile_id)
    }

    /// The identity public key.
    pub fn identity(&self) -> IdentityPublicKey {
        self.identity
    }

    /// Load the identity key. A plain-file key loads only with
    /// `allow_insecure_file`.
    pub fn load_identity(&self, allow_insecure_file: bool) -> Result<StoredIdentity, NetError> {
        let key = IdentityStore::new(&private_state_dir(&self.dir)).load(allow_insecure_file)?;
        if mousse_net_core::identity::IdentitySigner::public_key(&key) != self.identity {
            return Err(NetError::Store("identity changed while open".into()));
        }
        Ok(key)
    }

    /// The store of this endpoint's Plus key (Phase 4), next to the
    /// identity key.
    pub fn plus_key_store(&self) -> IdentityStore {
        IdentityStore::plus_key(&private_state_dir(&self.dir))
    }

    /// The kept port, if any.
    pub fn kept_port(&self) -> Option<u16> {
        self.file.port
    }

    /// The fixed port, if one is set.
    pub fn fixed_port(&self) -> Option<u16> {
        self.file.fixed_port
    }

    /// Keep `port` as this endpoint's port from now on, as a bind that got
    /// it would: the Mousse app's front found the kept one taken and
    /// listens on `port` instead. A fixed port is never replaced.
    pub fn keep_port(&mut self, port: u16) -> Result<(), NetError> {
        if self.shared {
            return Err(NetError::Refused(
                "this endpoint is open for a caller command only".into(),
            ));
        }
        if self.file.fixed_port.is_some() {
            return Err(NetError::Refused("the port is fixed".into()));
        }
        if self.file.port == Some(port) {
            return Ok(());
        }
        let before = self.file.clone();
        self.file.port = Some(port);
        if let Err(e) = self.save() {
            self.file = before;
            return Err(e);
        }
        Ok(())
    }

    /// Bind this endpoint's listener on `ip`, and keep the port it got.
    pub async fn bind(&mut self, ip: IpAddr, choice: PortChoice) -> Result<TcpListener, NetError> {
        if self.shared {
            return Err(NetError::Refused(
                "this endpoint is open for a caller command only".into(),
            ));
        }
        let before = self.file.clone();
        let listener = match choice {
            PortChoice::Fixed(port) if port != 0 => {
                self.file.fixed_port = Some(port);
                bind_exact(ip, port).await?
            }
            PortChoice::Fixed(_) | PortChoice::Auto => {
                self.file.fixed_port = None;
                bind_exact(ip, 0).await?
            }
            PortChoice::Kept => match (self.file.fixed_port, self.file.port) {
                (Some(port), _) => bind_exact(ip, port).await?,
                (None, Some(port)) => match bind_exact(ip, port).await {
                    Ok(listener) => listener,
                    Err(NetError::Io(e)) if e.kind() == io::ErrorKind::AddrInUse => {
                        bind_exact(ip, 0).await?
                    }
                    Err(e) => return Err(e),
                },
                (None, None) => bind_exact(ip, 0).await?,
            },
        };
        self.file.port = Some(listener.local_addr()?.port());
        if self.file != before {
            self.save()?;
        }
        Ok(listener)
    }
}

impl Endpoint {
    /// Bind the loopback `ws` listener (Phase 1b §4.1): on `port` if one
    /// is given (0: any), else on the kept ws port (a new one if it is
    /// taken), and keep the port it got.
    pub async fn bind_ws(&mut self, port: Option<u16>) -> Result<TcpListener, NetError> {
        if self.shared {
            return Err(NetError::Refused(
                "this endpoint is open for a caller command only".into(),
            ));
        }
        let loopback = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        let listener = match (port, self.file.ws_port) {
            (Some(port), _) if port != 0 => bind_exact(loopback, port).await?,
            (Some(_), _) | (None, None) => bind_exact(loopback, 0).await?,
            (None, Some(kept)) => match bind_exact(loopback, kept).await {
                Ok(listener) => listener,
                Err(NetError::Io(e)) if e.kind() == io::ErrorKind::AddrInUse => {
                    bind_exact(loopback, 0).await?
                }
                Err(e) => return Err(e),
            },
        };
        let got = Some(listener.local_addr()?.port());
        if self.file.ws_port != got {
            self.file.ws_port = got;
            self.save()?;
        }
        Ok(listener)
    }

    /// The kept `ws` port, if any.
    pub fn ws_port(&self) -> Option<u16> {
        self.file.ws_port
    }
}

async fn bind_exact(ip: IpAddr, port: u16) -> Result<TcpListener, NetError> {
    Ok(TcpListener::bind(SocketAddr::new(ip, port)).await?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn temp_dir(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!("mousse-net-io-{tag}-{}", hex(&random_bytes::<6>())))
    }

    const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

    #[test]
    fn a_second_open_of_the_same_endpoint_is_refused_and_another_endpoint_opens() {
        let a_dir = temp_dir("ep-a");
        let b_dir = temp_dir("ep-b");
        let (a, _) = Endpoint::create(&a_dir, None, KeyStorage::InsecureFile).unwrap();
        assert!(matches!(Endpoint::open(&a_dir), Err(NetError::Refused(_))));
        let (b, _) = Endpoint::create(&b_dir, None, KeyStorage::InsecureFile).unwrap();
        assert_ne!(a.identity(), b.identity());
        assert_ne!(a.endpoint_id(), b.endpoint_id());
        assert_ne!(a.profile_id(), b.profile_id());
        drop(a);
        let a = Endpoint::open(&a_dir).unwrap();
        a.load_identity(true).unwrap();
        drop((a, b));
        fs::remove_dir_all(&a_dir).unwrap();
        fs::remove_dir_all(&b_dir).unwrap();
    }

    #[tokio::test]
    async fn caller_commands_share_the_lock_but_not_with_a_running_host() {
        let dir = temp_dir("ep-shared");
        let (ep, _) = Endpoint::create(&dir, None, KeyStorage::InsecureFile).unwrap();
        assert!(matches!(
            Endpoint::open_shared(&dir),
            Err(NetError::Refused(_))
        ));
        drop(ep);
        let mut first = Endpoint::open_shared(&dir).unwrap();
        let second = Endpoint::open_shared(&dir).unwrap();
        assert!(matches!(Endpoint::open(&dir), Err(NetError::Refused(_))));
        assert!(first.bind(LOOPBACK, PortChoice::Kept).await.is_err());
        drop((first, second));
        drop(Endpoint::open(&dir).unwrap());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_copied_state_directory_cannot_run_the_same_identity_twice() {
        let a_dir = temp_dir("ep-orig");
        let copy = temp_dir("ep-copy");
        let (a, _) = Endpoint::create(&a_dir, None, KeyStorage::InsecureFile).unwrap();
        fs::create_dir_all(&copy).unwrap();
        for name in ["endpoint.json", "identity.json", "identity.key"] {
            fs::copy(a_dir.join(name), copy.join(name)).unwrap();
        }
        assert!(matches!(Endpoint::open(&copy), Err(NetError::Refused(_))));
        drop(a);
        drop(Endpoint::open(&copy).unwrap());
        fs::remove_dir_all(&a_dir).unwrap();
        fs::remove_dir_all(&copy).unwrap();
    }

    #[test]
    fn the_profile_id_is_kept_opaque() {
        let dir = temp_dir("ep-prof");
        let profile = "0123456789abcdef0123456789abcdef";
        assert!(Endpoint::create(&dir, Some("p-42"), KeyStorage::InsecureFile).is_err());
        let (ep, _) = Endpoint::create(&dir, Some(profile), KeyStorage::InsecureFile).unwrap();
        assert_eq!(hex(ep.owner().unwrap().as_bytes()), profile);
        drop(ep);
        assert_eq!(Endpoint::open(&dir).unwrap().profile_id(), profile);
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!(new_profile_id().len(), 32);
    }

    #[tokio::test]
    async fn the_port_is_picked_once_and_kept() {
        let dir = temp_dir("ep-port");
        let (mut ep, _) = Endpoint::create(&dir, None, KeyStorage::InsecureFile).unwrap();
        let first = ep.bind(LOOPBACK, PortChoice::Kept).await.unwrap();
        let port = first.local_addr().unwrap().port();
        assert_ne!(port, 0);
        drop(first);
        drop(ep);
        let mut ep = Endpoint::open(&dir).unwrap();
        assert_eq!(ep.kept_port(), Some(port));
        let again = ep.bind(LOOPBACK, PortChoice::Kept).await.unwrap();
        assert_eq!(again.local_addr().unwrap().port(), port);
        // Taken by someone else: a new port is picked and kept.
        let new = ep.bind(LOOPBACK, PortChoice::Kept).await.unwrap();
        let new_port = new.local_addr().unwrap().port();
        assert_ne!(new_port, port);
        assert_eq!(ep.kept_port(), Some(new_port));
        drop((again, new));
        fs::remove_dir_all(&dir).unwrap();
    }

    /// The files of `dir` whose names start with `prefix`, with their bytes.
    fn files_from(dir: &Path, prefix: &str) -> Vec<Vec<u8>> {
        let mut found: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with(prefix))
            .map(|e| fs::read(e.path()).unwrap())
            .collect();
        found.sort();
        found
    }

    /// A creation cut short before the identity record was written (its
    /// marker still there) is no endpoint yet: creating it again works, and
    /// what it had written is set aside, not written over.
    #[test]
    fn a_creation_cut_short_is_made_again_without_writing_over_it() {
        let dir = temp_dir("ep-half");
        let (ep, _) = Endpoint::create(&dir, None, KeyStorage::InsecureFile).unwrap();
        drop(ep);
        assert!(!dir.join(INIT_MARKER).exists());
        let endpoint = fs::read(dir.join(ENDPOINT_FILE)).unwrap();
        let key = fs::read(dir.join("identity.key")).unwrap();
        fs::remove_file(dir.join("identity.json")).unwrap();
        fs::write(dir.join(INIT_MARKER), endpoint_id(&dir)).unwrap();
        assert!(!Endpoint::exists(&dir));
        assert!(Endpoint::open(&dir).is_err());
        let (ep, _) = Endpoint::create(&dir, None, KeyStorage::InsecureFile).unwrap();
        drop(ep);
        assert!(Endpoint::exists(&dir));
        assert!(!dir.join(INIT_MARKER).exists());
        assert!(Endpoint::open(&dir).is_ok());
        assert_eq!(files_from(&dir, "endpoint.json.init-"), vec![endpoint]);
        assert_eq!(files_from(&dir, "identity.key.lost-"), vec![key]);
        let _ = fs::remove_dir_all(&dir);
    }

    fn endpoint_id(dir: &Path) -> String {
        let file: EndpointFile =
            serde_json::from_slice(&fs::read(dir.join(ENDPOINT_FILE)).unwrap()).unwrap();
        file.endpoint_id
    }

    /// The files `init` could touch in `dir`, with their bytes.
    fn snapshot(dir: &Path) -> Vec<Option<Vec<u8>>> {
        ["identity.json", "identity.key", ENDPOINT_FILE, INIT_MARKER]
            .map(|name| fs::read(dir.join(name)).ok())
            .into()
    }

    /// An init that ended after its identity record left its marker: the
    /// next open removes it, so an identity record lost later is not taken
    /// for a creation cut short.
    #[test]
    fn a_marker_left_after_the_identity_record_means_nothing() {
        let dir = temp_dir("ep-stale");
        let (ep, _) = Endpoint::create(&dir, None, KeyStorage::InsecureFile).unwrap();
        drop(ep);
        fs::write(dir.join(INIT_MARKER), endpoint_id(&dir)).unwrap();
        assert!(Endpoint::exists(&dir));
        drop(Endpoint::open(&dir).unwrap());
        assert!(!dir.join(INIT_MARKER).exists());
        fs::remove_file(dir.join("identity.json")).unwrap();
        let before = snapshot(&dir);
        assert!(Endpoint::create(&dir, None, KeyStorage::InsecureFile).is_err());
        assert_eq!(snapshot(&dir), before);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A file named like the marker that init did not write (here with
    /// other bytes in it) stops init, and nothing is written or removed,
    /// in a new folder or in an endpoint that lost its identity record.
    #[test]
    fn a_marker_init_did_not_write_is_left_as_it_is() {
        for made in [false, true] {
            let dir = temp_dir("ep-foreign");
            if made {
                let (ep, _) = Endpoint::create(&dir, None, KeyStorage::InsecureFile).unwrap();
                drop(ep);
                fs::remove_file(dir.join("identity.json")).unwrap();
            } else {
                fs::create_dir_all(&dir).unwrap();
            }
            fs::write(dir.join(INIT_MARKER), b"someone else's notes").unwrap();
            let before = snapshot(&dir);
            assert!(
                Endpoint::create(&dir, None, KeyStorage::InsecureFile).is_err(),
                "{made}"
            );
            assert_eq!(snapshot(&dir), before, "{made}");
            let _ = fs::remove_dir_all(&dir);
        }
    }

    /// A retry of an init cut short that fails while setting the earlier
    /// files aside (here a key file it can't look at) leaves that init's
    /// marker as it was, so the next retry still runs.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_retry_that_fails_setting_files_aside_can_run_again() {
        let dir = temp_dir("ep-retry");
        let (ep, _) = Endpoint::create(&dir, None, KeyStorage::InsecureFile).unwrap();
        drop(ep);
        fs::remove_file(dir.join("identity.json")).unwrap();
        fs::write(dir.join(INIT_MARKER), endpoint_id(&dir)).unwrap();
        let key = dir.join("identity.key");
        let chmod = |args: &[&str]| {
            let ok = std::process::Command::new("/bin/chmod")
                .args(args)
                .arg(&key)
                .status()
                .unwrap()
                .success();
            assert!(ok, "chmod {args:?}");
        };
        chmod(&["+a", "everyone deny readattr"]);
        let failed = Endpoint::create(&dir, None, KeyStorage::InsecureFile);
        chmod(&["-N"]);
        assert!(failed.is_err());
        assert!(!Endpoint::exists(&dir));
        let (ep, _) = Endpoint::create(&dir, None, KeyStorage::InsecureFile).unwrap();
        drop(ep);
        assert!(Endpoint::exists(&dir));
        let _ = fs::remove_dir_all(&dir);
    }

    /// A file at a name the marker could be staged under is not written
    /// over or removed.
    #[test]
    fn the_marker_is_staged_in_a_file_of_its_own() {
        let dir = temp_dir("ep-staged");
        fs::create_dir_all(&dir).unwrap();
        let other = dir.join(format!("{INIT_MARKER}.new"));
        fs::write(&other, b"not the helper's").unwrap();
        let (ep, _) = Endpoint::create(&dir, None, KeyStorage::InsecureFile).unwrap();
        drop(ep);
        assert_eq!(fs::read(&other).unwrap(), b"not the helper's");
        let _ = fs::remove_dir_all(&dir);
    }

    /// An open removes only the marker naming its own endpoint.
    #[test]
    fn an_open_leaves_a_marker_naming_another_endpoint() {
        let dir = temp_dir("ep-othermark");
        let (ep, _) = Endpoint::create(&dir, None, KeyStorage::InsecureFile).unwrap();
        drop(ep);
        let other = "0123456789abcdef0123456789abcdef";
        assert_ne!(endpoint_id(&dir), other);
        fs::write(dir.join(INIT_MARKER), other).unwrap();
        drop(Endpoint::open(&dir).unwrap());
        assert_eq!(fs::read(dir.join(INIT_MARKER)).unwrap(), other.as_bytes());
        let _ = fs::remove_dir_all(&dir);
    }

    /// An endpoint that lost only one of its records is not a creation cut
    /// short: creating one there is refused and writes nothing.
    #[test]
    fn an_endpoint_missing_one_record_is_not_made_again() {
        for lost in ["identity.json", ENDPOINT_FILE] {
            let dir = temp_dir("ep-lost-one");
            let (ep, _) = Endpoint::create(&dir, None, KeyStorage::InsecureFile).unwrap();
            drop(ep);
            fs::remove_file(dir.join(lost)).unwrap();
            let before: Vec<_> = ["identity.json", "identity.key", ENDPOINT_FILE]
                .map(|name| fs::read(dir.join(name)).ok())
                .into();
            assert!(
                Endpoint::create(&dir, None, KeyStorage::InsecureFile).is_err(),
                "{lost}"
            );
            let after: Vec<_> = ["identity.json", "identity.key", ENDPOINT_FILE]
                .map(|name| fs::read(dir.join(name)).ok())
                .into();
            assert_eq!(after, before, "{lost}");
            assert!(!dir.join(INIT_MARKER).exists(), "{lost}");
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[tokio::test]
    async fn a_fixed_port_is_used_and_not_replaced() {
        let dir = temp_dir("ep-fixed");
        let (mut ep, _) = Endpoint::create(&dir, None, KeyStorage::InsecureFile).unwrap();
        let probe = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        let fixed = ep.bind(LOOPBACK, PortChoice::Fixed(port)).await.unwrap();
        assert_eq!(fixed.local_addr().unwrap().port(), port);
        assert_eq!(ep.fixed_port(), Some(port));
        // While it is taken, a kept start fails rather than moving.
        assert!(ep.bind(LOOPBACK, PortChoice::Kept).await.is_err());
        drop(fixed);
        let auto = ep.bind(LOOPBACK, PortChoice::Auto).await.unwrap();
        assert_eq!(ep.fixed_port(), None);
        assert_eq!(ep.kept_port(), Some(auto.local_addr().unwrap().port()));
        drop((auto, ep));
        fs::remove_dir_all(&dir).unwrap();
    }
}
