//! Local state files: the host's grant table, the caller's paired hosts and
//! the destinations approved for them, and the joiner's flow records and
//! completion records.
//!
//! Every write goes to a temporary file in the same directory, is flushed to
//! disk, then renamed over the old file, so a crash leaves either the old or
//! the new contents. On Unix the files are readable by the owner only.
//!
//! Files that several processes on one endpoint update (`peers.json`, the
//! joiner's flow records) are read, changed and written under an OS file
//! lock, which the OS releases when the process holding it dies.
//!
//! An enrollment is saved in three steps. First `grants-pending.json`
//! records it with the table in force before it, then the table holding it
//! replaces `grants.json`, then the record is cleared. While a record is
//! there, loading returns the table it holds, so a failure before the
//! clear lands leaves the old table in force, also after a restart: the
//! enrollment's grant is not honored and a grant it replaced comes back.
//! A clear that landed but could not be made durable leaves the new table
//! in force (that is what every reader sees); the host treats it as
//! unsettled until a save works, and loading syncs the folder, so what a
//! load returns stays in force.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use mousse_net_core::account::{AccountId, EndpointId};
use mousse_net_core::grants::{
    AccountChoice, ComputerWays, Denial, Grant, GrantId, GrantSource, GrantTable, OwnerRef, Role,
};
use mousse_net_core::identity::IdentityPublicKey;
use mousse_net_core::pairing::{InvitationId, JoinerRecord};
use mousse_net_core::route_select::WaySet;
use mousse_net_core::UnixTime;
use serde::{Deserialize, Serialize};

use crate::error::NetError;
use crate::rng::random_bytes;

/// Lowercase hex.
pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(DIGITS[usize::from(b >> 4)] as char);
        out.push(DIGITS[usize::from(b & 0x0f)] as char);
    }
    out
}

/// The grants file format. Version 2 added `next_grant_id`.
const GRANT_FILE_VERSION: u32 = 2;

const LEGACY_AUTO_ALLOW_KEY: &str = concat!("account_", "auto_allow");

/// The grants file format of a table holding a grant whose role is not
/// `owner`. Version 3 adds nothing a version 2 reader could not parse; it
/// exists so a helper that reads version 2 only refuses the file instead of
/// serving every grant in it as `owner`. A table of owner grants only is
/// still written as version 2.
const RESTRICTED_GRANT_FILE_VERSION: u32 = 3;

/// The grants file format of a table where the owner narrowed a device's
/// ways: a grant or provisional grant on fewer than every way, an account
/// choice whose ways the owner edited, or the owner's ways for an automatic
/// computer link (defaults stay readable by older helpers). Version 4
/// carries `ways`, which a helper that reads versions 2 and 3 only would
/// drop: it would serve such a device on every way, and lose its ways on
/// its next save. So such a helper refuses the file instead. Any other
/// table is still written as version 3 or 2.
const WAYS_GRANT_FILE_VERSION: u32 = 4;

/// A 16-byte owner (profile id) from hex.
pub fn owner_from_hex(text: &str) -> Option<OwnerRef> {
    let bytes: [u8; OwnerRef::LEN] = unhex(text).ok()?.try_into().ok()?;
    Some(OwnerRef::from_bytes(bytes))
}

/// Parse lowercase or uppercase hex.
pub fn unhex(text: &str) -> Result<Vec<u8>, NetError> {
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(NetError::Store("odd-length hex".into()));
    }
    let digit = |c: u8| -> Result<u8, NetError> {
        match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            b'A'..=b'F' => Ok(c - b'A' + 10),
            _ => Err(NetError::Store("bad hex digit".into())),
        }
    };
    bytes
        .chunks(2)
        .map(|pair| Ok((digit(pair[0])? << 4) | digit(pair[1])?))
        .collect()
}

/// Parse a hex identity key.
pub fn identity_from_hex(text: &str) -> Result<IdentityPublicKey, NetError> {
    IdentityPublicKey::from_sec1(&unhex(text)?).map_err(|e| NetError::Store(e.to_string()))
}

/// A short display form of an identity: the first 8 bytes of its fingerprint.
pub fn short_id(identity: &IdentityPublicKey) -> String {
    hex(&identity.fingerprint()[..8])
}

/// Write `bytes` to `path` atomically (temp file, flush, rename).
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), NetError> {
    write_atomic_checked(path, bytes).map_err(|f| f.error)
}

/// A failed [`write_atomic_checked`].
#[derive(Debug)]
pub struct WriteFailure {
    /// What failed.
    pub error: NetError,
    /// The rename was made and only making it durable failed: the new
    /// content is at the path now and may or may not survive a power loss.
    /// Otherwise the file is as it was.
    pub in_place: bool,
}

/// [`write_atomic`], telling a failure that left the file as it was from
/// one after the rename, whose outcome is not known.
pub fn write_atomic_checked(path: &Path, bytes: &[u8]) -> Result<(), WriteFailure> {
    let failed = |error| WriteFailure {
        error,
        in_place: false,
    };
    let dir = path
        .parent()
        .ok_or_else(|| failed(NetError::Store(format!("{} has no parent", path.display()))))?;
    fs::create_dir_all(dir).map_err(|e| failed(store_err(dir, e)))?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| failed(NetError::Store(format!("bad file name {}", path.display()))))?;
    let tmp = dir.join(format!(".{name}.tmp-{}", hex(&random_bytes::<6>())));
    let mut renaming = false;
    let result = (|| -> std::io::Result<()> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp)?;
        // Owner-only before any byte is written, wherever the folder is.
        crate::private::restrict_file(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        renaming = true;
        crate::private::replace_durably(&tmp, path)
    })();
    match result {
        Ok(()) => Ok(()),
        Err(e) => {
            // The temporary file is gone only if the rename was made.
            let in_place = renaming && !tmp.exists();
            if !in_place {
                let _ = fs::remove_file(&tmp);
            }
            Err(WriteFailure {
                error: store_err(path, e),
                in_place,
            })
        }
    }
}

pub(crate) fn store_err(path: &Path, e: std::io::Error) -> NetError {
    NetError::Store(format!("{}: {e}", path.display()))
}

/// Open (creating it if needed) the lock file at `path`.
fn open_lock(path: &Path) -> Result<File, NetError> {
    File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(path)
        .map_err(|e| store_err(path, e))
}

/// Hold the lock file at `path`, waiting for any other holder.
pub(crate) fn hold_lock(path: &Path) -> Result<File, NetError> {
    let file = open_lock(path)?;
    file.lock().map_err(|e| store_err(path, e))?;
    Ok(file)
}

pub(crate) fn read_optional(path: &Path) -> Result<Option<Vec<u8>>, NetError> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(store_err(path, e)),
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct GrantRecord {
    id: u64,
    identity: String,
    name: String,
    role: String,
    source: String,
    authorizing_owner: String,
    granted_at: u64,
    expires_at: Option<u64>,
    /// The enrollment receipt: the hex id of the invitation whose pairing
    /// made this grant (wire.md 7). Absent for a grant made another way,
    /// and in files written before receipts were kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    enrolled_by: Option<String>,
    /// The receipt names a Pair with IP invitation (wire.md 10.9). Absent
    /// when false.
    #[serde(default, skip_serializing_if = "is_false")]
    direct: bool,
    /// The role's revision, one higher after each edit. Absent in files
    /// written before roles could be edited, and for revision 1.
    #[serde(default = "first_revision", skip_serializing_if = "is_first_revision")]
    revision: u64,
    /// The ways the device may come in on (`Way::name`s, in order).
    /// Absent in files written before grants had ways: such a grant loads
    /// with every way.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ways: Option<Vec<String>>,
}

/// The ways of a stored list; `None` when it is not a valid one.
fn ways_of(names: &[String]) -> Option<WaySet> {
    WaySet::from_names(names.iter().map(String::as_str)).ok()
}

fn first_revision() -> u64 {
    1
}

fn is_false(b: &bool) -> bool {
    !*b
}

fn is_first_revision(revision: &u64) -> bool {
    *revision == 1
}

#[derive(Clone, Serialize, Deserialize)]
struct DenialRecord {
    identity: String,
    denied_at: u64,
}

#[derive(Clone, Serialize, Deserialize)]
struct GrantFile {
    version: u32,
    /// Grant ids are never reused: the next id survives restarts even when
    /// the grant that last used an id was removed.
    next_grant_id: u64,
    grants: Vec<GrantRecord>,
    /// Pair with IP grants that have not committed (wire.md 10.9). Absent
    /// when there are none; a helper that does not know them drops them,
    /// which grants nothing.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    provisional: Vec<GrantRecord>,
    denials: Vec<DenialRecord>,
    /// The owner's choices for account phones (account trust §15): the
    /// only account state kept here. An older helper ignores them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    account_choices: Vec<AccountChoiceRecord>,
    /// The owner's ways for automatic links to the account's other
    /// computers ([`mousse_net_core::grants::ComputerWays`]). Absent when
    /// there are none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    computer_ways: Vec<ComputerWaysRecord>,
    /// Detect the retired automatic approval setting when loading older files.
    #[serde(flatten, skip_serializing)]
    legacy_fields: HashMap<String, serde_json::Value>,
    /// `account_accept_shared` (§16): whether approvals from the account's
    /// other computers allow a phone here. Absent means `true` (the
    /// default); only `false` is written. An older helper ignores it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    account_accept_shared: Option<bool>,
}

#[derive(Clone, Serialize, Deserialize)]
struct AccountChoiceRecord {
    identity: String,
    account: String,
    /// The membership (the phone's endpoint on the account) it is for.
    endpoint: String,
    role: String,
    chosen_at: u64,
    /// The other computer (endpoint id, hex) whose approval allowed it
    /// here (§16); absent when the owner allowed it on this computer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    via: Option<String>,
    /// The shared Allow it came from (16 bytes, hex; §16); absent for an
    /// Allow not shared. An older helper ignores it and drops it on save.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    intent: Option<String>,
    /// The id of the grant this choice holds (kept across restarts and
    /// lists, so the app's grant check stays stable). Absent until its
    /// first grant, and in files of older helpers, which drop it on save.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    grant: Option<u64>,
    /// The ways the device may come in on here. Absent in files written
    /// before choices had ways: its kind's default, decided at each list
    /// (lan, quic and relay for a phone; lan, tailnet, public, quic and
    /// relay for a computer).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ways: Option<Vec<String>>,
}

#[derive(Clone, Serialize, Deserialize)]
struct ComputerWaysRecord {
    identity: String,
    account: String,
    /// The other computer's endpoint on the account.
    endpoint: String,
    ways: Vec<String>,
}

/// An enrollment the host is saving.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingEnrollment {
    /// The new grant.
    pub grant: GrantId,
    /// The enrolled device.
    pub identity: IdentityPublicKey,
    /// The invitation that enrolled it.
    pub invitation: InvitationId,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
struct PendingRecord {
    grant: u64,
    identity: String,
    invitation: String,
}

impl PendingRecord {
    fn of(e: &PendingEnrollment) -> Self {
        Self {
            grant: e.grant.0,
            identity: hex(e.identity.as_bytes()),
            invitation: hex(&e.invitation.0),
        }
    }
}

/// The pending record format.
const PENDING_FILE_VERSION: u32 = 2;

/// `grants-pending.json`: the enrollments being saved and the table in
/// force without them.
#[derive(Serialize, Deserialize)]
struct PendingFile {
    version: u32,
    enrollments: Vec<PendingRecord>,
    /// What a load returns while `enrollments` is not empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    in_force: Option<GrantFile>,
}

impl PendingFile {
    fn cleared() -> Self {
        Self {
            version: PENDING_FILE_VERSION,
            enrollments: Vec::new(),
            in_force: None,
        }
    }
}

/// How a failed [`GrantStore::save_enrollment`] left things.
#[derive(Debug)]
pub enum EnrollmentSaveError {
    /// The table from before the enrollments is in force, now and after a
    /// restart: none of them is.
    NotSaved(NetError),
    /// The enrollments are in force (a load returns them), but the last
    /// step could not be made durable; a save that works settles it.
    Unsettled(NetError),
}

impl EnrollmentSaveError {
    /// What failed.
    pub fn error(&self) -> &NetError {
        match self {
            Self::NotSaved(e) | Self::Unsettled(e) => e,
        }
    }
}

fn file_of(table: &GrantTable) -> GrantFile {
    // A grant not `owner`, or one whose role was ever edited: an older
    // helper would serve the first as owner, and would drop the revision
    // of the second on its next save (back to 1, so a stale edit made
    // against an older revision could apply again after an upgrade).
    // Account grants are never stored here: an older helper refuses any
    // source but `local`, and they are rebuilt from the stored device list
    // at start (docs/account-trust-design.md §5.2).
    let local = || {
        table.grants().filter(|g| {
            g.source == GrantSource::Local || cfg!(mousse_control = "account-grants-stored")
        })
    };
    let restricted = local().any(|g| g.role.as_str() != Role::OWNER || g.revision > 1);
    // A grant on fewer than every way, provisional or not, or an account
    // device's ways the owner edited: a helper from before ways (versions 2
    // and 3) would serve the device on every way and drop its ways on its
    // next save.
    let narrowed = local()
        .chain(table.provisional_grants())
        .any(|g| g.ways != WaySet::ALL)
        || table.account_choices().any(|c| c.ways.is_some())
        || table.computer_ways().next().is_some();
    // Must-fail control (tests only): the version is not raised, so an
    // older helper loads a restricted grant and serves it as owner, or a
    // narrowed one on every way.
    let version = if cfg!(mousse_control = "restricted-store-readable-by-old-helper") {
        GRANT_FILE_VERSION
    } else if narrowed {
        WAYS_GRANT_FILE_VERSION
    } else if restricted {
        RESTRICTED_GRANT_FILE_VERSION
    } else {
        GRANT_FILE_VERSION
    };
    GrantFile {
        version,
        next_grant_id: table.next_grant_id(),
        grants: local().map(record_of).collect(),
        provisional: table.provisional_grants().map(record_of).collect(),
        denials: table
            .denials()
            .map(|d| DenialRecord {
                identity: hex(d.identity.as_bytes()),
                denied_at: d.denied_at.secs(),
            })
            .collect(),
        account_choices: table
            .account_choices()
            .map(|c| AccountChoiceRecord {
                identity: hex(c.identity.as_bytes()),
                account: hex(&c.account.0),
                endpoint: hex(&c.endpoint.0),
                role: c.role.as_str().to_owned(),
                chosen_at: c.chosen_at.secs(),
                via: c.via.map(|v| hex(&v.0)),
                intent: c.intent.map(|i| hex(&i)),
                grant: c.grant.map(|g| g.0),
                ways: c.ways.map(names_of),
            })
            .collect(),
        computer_ways: table
            .computer_ways()
            .map(|c| ComputerWaysRecord {
                identity: hex(c.identity.as_bytes()),
                account: hex(&c.account.0),
                endpoint: hex(&c.endpoint.0),
                ways: names_of(c.ways),
            })
            .collect(),
        legacy_fields: HashMap::new(),
        account_accept_shared: (!table.account_accept_shared()).then_some(false),
    }
}

/// The host's grant table on disk, with the record of the enrollments
/// being saved.
#[derive(Clone, Debug)]
pub struct GrantStore {
    path: PathBuf,
    pending: PathBuf,
}

impl GrantStore {
    /// `grants.json` in `dir`.
    pub fn in_dir(dir: &Path) -> Self {
        Self {
            path: dir.join("grants.json"),
            pending: dir.join("grants-pending.json"),
        }
    }

    /// The file path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Where the enrollments being saved are recorded.
    pub fn pending_path(&self) -> &Path {
        &self.pending
    }

    /// The pending record, if it names any enrollment.
    fn load_pending(&self) -> Result<Option<PendingFile>, NetError> {
        let Some(bytes) = read_optional(&self.pending)? else {
            return Ok(None);
        };
        let file: PendingFile =
            serde_json::from_slice(&bytes).map_err(|e| store_err(&self.pending, e.into()))?;
        if file.enrollments.is_empty() {
            return Ok(None);
        }
        if file.version != PENDING_FILE_VERSION || file.in_force.is_none() {
            return Err(NetError::Store(format!(
                "{}: pending enrollments without the table in force",
                self.pending.display()
            )));
        }
        Ok(Some(file))
    }

    fn write_pending(&self, file: &PendingFile) -> Result<(), WriteFailure> {
        let bytes = serde_json::to_vec_pretty(file).map_err(|e| WriteFailure {
            error: store_err(&self.pending, e.into()),
            in_place: false,
        })?;
        write_atomic_checked(&self.pending, &bytes)
    }

    fn write_table(&self, table: &GrantTable) -> Result<(), WriteFailure> {
        let bytes = serde_json::to_vec_pretty(&file_of(table)).map_err(|e| WriteFailure {
            error: store_err(&self.path, e.into()),
            in_place: false,
        })?;
        write_atomic_checked(&self.path, &bytes)
    }

    /// Load the table in force: the one the pending record holds while it
    /// names an enrollment, else `grants.json` (a missing file is an empty
    /// table). The folder is synced first, so what this returns survives a
    /// power loss.
    pub fn load(&self) -> Result<GrantTable, NetError> {
        let current = match read_optional(&self.path)? {
            Some(bytes) => Some(
                serde_json::from_slice::<GrantFile>(&bytes)
                    .map_err(|e| store_err(&self.path, e.into()))?,
            ),
            None => None,
        };
        let pending = self.load_pending()?;
        if current.is_some() || pending.is_some() {
            if let Some(dir) = self.path.parent() {
                crate::private::sync_dir(dir).map_err(|e| store_err(dir, e))?;
            }
        }
        // Strip the retired automatic approval setting now,
        // atomically, unless an enrollment's table is in force (its own
        // save drops the field).
        let legacy = pending.as_ref().is_none_or(|p| p.in_force.is_none())
            && current
                .as_ref()
                .is_some_and(|c| c.legacy_fields.contains_key(LEGACY_AUTO_ALLOW_KEY));
        let (file, origin) = match pending.and_then(|p| p.in_force) {
            Some(mut held) => {
                // Ids are never given out twice, also not those of the
                // table that did not stay in force.
                if let Some(c) = &current {
                    held.next_grant_id = held.next_grant_id.max(c.next_grant_id);
                }
                (held, &self.pending)
            }
            None => match current {
                Some(c) => (c, &self.path),
                None => return Ok(GrantTable::new()),
            },
        };
        let table = table_of(file, origin)?;
        if legacy {
            self.save(&table)?;
        }
        Ok(table)
    }

    /// Save the table atomically.
    pub fn save(&self, table: &GrantTable) -> Result<(), NetError> {
        self.save_checked(table).map_err(|f| f.error)
    }

    /// [`GrantStore::save`], telling whether a failure may have left the
    /// new table in force (see [`WriteFailure`]). While a pending record
    /// names an enrollment, it is made to hold `table` first, so a load
    /// returns `table` from then on, and it is cleared after.
    pub fn save_checked(&self, table: &GrantTable) -> Result<(), WriteFailure> {
        let pending = self.load_pending().map_err(|error| WriteFailure {
            error,
            in_place: false,
        })?;
        let Some(pending) = pending else {
            return self.write_table(table);
        };
        self.write_pending(&PendingFile {
            in_force: Some(file_of(table)),
            ..pending
        })?;
        // `table` is in force from here, whatever fails.
        self.write_table(table).map_err(|f| WriteFailure {
            in_place: true,
            ..f
        })?;
        // Cleared or not, the record now holds the table saved.
        let _ = self.write_pending(&PendingFile::cleared());
        Ok(())
    }

    /// Save `table`, which holds `enrollments` made on `before`, the table
    /// in force. The enrollments are in force only if this returns `Ok`,
    /// or [`EnrollmentSaveError::Unsettled`].
    pub fn save_enrollment(
        &self,
        before: &GrantTable,
        table: &GrantTable,
        enrollments: &[PendingEnrollment],
    ) -> Result<(), EnrollmentSaveError> {
        let not_saved = |f: WriteFailure| EnrollmentSaveError::NotSaved(f.error);
        let mut in_force = file_of(before);
        // The new ids are not given out again.
        in_force.next_grant_id = in_force.next_grant_id.max(table.next_grant_id());
        self.write_pending(&PendingFile {
            version: PENDING_FILE_VERSION,
            enrollments: enrollments.iter().map(PendingRecord::of).collect(),
            in_force: Some(in_force),
        })
        .map_err(not_saved)?;
        self.write_table(table).map_err(not_saved)?;
        match self.write_pending(&PendingFile::cleared()) {
            Ok(()) => Ok(()),
            Err(f) if f.in_place => Err(EnrollmentSaveError::Unsettled(f.error)),
            Err(f) => Err(not_saved(f)),
        }
    }
}

fn record_of(g: &Grant) -> GrantRecord {
    GrantRecord {
        id: g.id.0,
        identity: hex(g.identity.as_bytes()),
        name: g.name.clone(),
        role: g.role.as_str().to_owned(),
        source: "local".into(),
        authorizing_owner: hex(g.authorizing_owner.as_bytes()),
        granted_at: g.granted_at.secs(),
        expires_at: g.expires_at.map(|t| t.secs()),
        enrolled_by: g.enrolled_by.map(|i| hex(&i.0)),
        direct: g.direct,
        revision: g.revision,
        ways: Some(names_of(g.ways)),
    }
}

fn names_of(ways: WaySet) -> Vec<String> {
    ways.names().into_iter().map(str::to_owned).collect()
}

/// The table in `file`, read from `origin`.
fn table_of(file: GrantFile, origin: &Path) -> Result<GrantTable, NetError> {
    if ![
        GRANT_FILE_VERSION,
        RESTRICTED_GRANT_FILE_VERSION,
        WAYS_GRANT_FILE_VERSION,
    ]
    .contains(&file.version)
    {
        return Err(NetError::Store(format!(
            "{}: unsupported version {}",
            origin.display(),
            file.version
        )));
    }
    let bad = |what: &str| NetError::Store(format!("{}: bad {what}", origin.display()));
    let grant_of = |g: GrantRecord| -> Result<Grant, NetError> {
        if g.source != "local" {
            return Err(bad("grant source"));
        }
        Ok(Grant {
            id: GrantId(g.id),
            identity: identity_from_hex(&g.identity)?,
            name: g.name,
            role: Role::new(&g.role).map_err(|_| bad("role"))?,
            ways: match &g.ways {
                // A grant stored before grants had ways: every way.
                None => WaySet::ALL,
                Some(names) => ways_of(names).ok_or_else(|| bad("grant ways"))?,
            },
            // Revision 0 is refused by `GrantTable::restore`.
            revision: g.revision,
            source: GrantSource::Local,
            authorizing_owner: owner_from_hex(&g.authorizing_owner).ok_or_else(|| bad("owner"))?,
            adopted_into: None,
            granted_at: UnixTime(g.granted_at),
            expires_at: g.expires_at.map(UnixTime),
            enrolled_by: match g.enrolled_by {
                Some(text) => Some(InvitationId(
                    unhex(&text)
                        .ok()
                        .and_then(|b| b.try_into().ok())
                        .ok_or_else(|| bad("enrollment receipt"))?,
                )),
                None => None,
            },
            direct: g.direct,
        })
    };
    let grants = file
        .grants
        .into_iter()
        .map(grant_of)
        .collect::<Result<Vec<_>, _>>()?;
    let provisional = file
        .provisional
        .into_iter()
        .map(grant_of)
        .collect::<Result<Vec<_>, _>>()?;
    let mut denials = Vec::with_capacity(file.denials.len());
    for d in file.denials {
        denials.push(Denial {
            identity: identity_from_hex(&d.identity)?,
            denied_at: UnixTime(d.denied_at),
        });
    }
    let mut choices = Vec::with_capacity(file.account_choices.len());
    for c in file.account_choices {
        choices.push(AccountChoice {
            identity: identity_from_hex(&c.identity)?,
            account: AccountId(
                unhex(&c.account)
                    .ok()
                    .and_then(|b| b.try_into().ok())
                    .ok_or_else(|| bad("account choice"))?,
            ),
            endpoint: EndpointId(
                unhex(&c.endpoint)
                    .ok()
                    .and_then(|b| b.try_into().ok())
                    .ok_or_else(|| bad("account choice endpoint"))?,
            ),
            role: Role::new(&c.role).map_err(|_| bad("account choice role"))?,
            ways: match &c.ways {
                // A choice stored before choices had ways: its kind's
                // default, decided at each list.
                None => None,
                Some(names) => Some(ways_of(names).ok_or_else(|| bad("account choice ways"))?),
            },
            chosen_at: UnixTime(c.chosen_at),
            via: match c.via {
                None => None,
                Some(v) => Some(EndpointId(
                    unhex(&v)
                        .ok()
                        .and_then(|b| b.try_into().ok())
                        .ok_or_else(|| bad("account choice via"))?,
                )),
            },
            intent: match c.intent {
                None => None,
                Some(i) => Some(
                    unhex(&i)
                        .ok()
                        .and_then(|b| b.try_into().ok())
                        .ok_or_else(|| bad("account choice intent"))?,
                ),
            },
            grant: c.grant.map(GrantId),
        });
    }
    let mut table = GrantTable::restore(grants, denials, file.next_grant_id)
        .map_err(|e| NetError::Store(format!("{}: {e}", origin.display())))?;
    table
        .restore_provisional(provisional)
        .map_err(|e| NetError::Store(format!("{}: {e}", origin.display())))?;
    table
        .restore_account(choices)
        .map_err(|e| NetError::Store(format!("{}: {e}", origin.display())))?;
    let mut computer_ways = Vec::with_capacity(file.computer_ways.len());
    for c in file.computer_ways {
        let id16 = |text: &str| -> Option<[u8; 16]> { unhex(text).ok()?.try_into().ok() };
        computer_ways.push(ComputerWays {
            identity: identity_from_hex(&c.identity)?,
            account: AccountId(id16(&c.account).ok_or_else(|| bad("computer ways account"))?),
            endpoint: EndpointId(id16(&c.endpoint).ok_or_else(|| bad("computer ways endpoint"))?),
            ways: ways_of(&c.ways).ok_or_else(|| bad("computer ways"))?,
        });
    }
    table
        .restore_computer_ways(computer_ways)
        .map_err(|e| NetError::Store(format!("{}: {e}", origin.display())))?;
    table.set_account_accept_shared(file.account_accept_shared.unwrap_or(true));
    Ok(table)
}

/// A host this device paired with.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerRecord {
    /// The host's display name, from `PAIRED`.
    pub name: String,
    /// The host's identity key (hex SEC1). This is the pin.
    pub identity: String,
    /// The role the host granted.
    pub role: String,
    /// Route hints from the ticket, or from the host when it paired back.
    pub routes: Vec<String>,
    /// The route that last worked.
    pub last_route: Option<String>,
    /// Addresses the owner added for this host (Phase 1a
    /// `peer.addresses.set`), tried before the hints.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addresses: Vec<String>,
    /// Routes the host offered when it paired back that the automatic rule
    /// does not cover (Phase 1b §1.3): kept as suggestions and never
    /// dialled; the owner's Use moves one to `addresses`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub offered: Vec<String>,
    /// When pairing finished (local clock).
    pub paired_at: u64,
}

impl PeerRecord {
    /// The pinned identity.
    pub fn pin(&self) -> Result<IdentityPublicKey, NetError> {
        identity_from_hex(&self.identity)
    }

    /// Routes to try: the last working one, then the addresses the owner
    /// added, then the hints (Phase 1a §6).
    pub fn routes_to_try(&self) -> Vec<String> {
        let mut out: Vec<String> = self.last_route.iter().cloned().collect();
        for r in self.addresses.iter().chain(&self.routes) {
            if !out.contains(r) {
                out.push(r.clone());
            }
        }
        out
    }
}

#[derive(Serialize, Deserialize, Default)]
struct PeerFile {
    version: u32,
    peers: Vec<PeerRecord>,
}

/// The caller's paired hosts on disk. Every change reads, changes and
/// writes the file under an exclusive lock on `peers.lock` in the same
/// folder, so processes on one endpoint (a join storing a pin, a dial
/// noting the route that worked) never undo each other's writes.
#[derive(Clone, Debug)]
pub struct PeerStore {
    path: PathBuf,
    lock_path: PathBuf,
}

impl PeerStore {
    /// `peers.json` in `dir`.
    pub fn in_dir(dir: &Path) -> Self {
        Self {
            path: dir.join("peers.json"),
            lock_path: dir.join("peers.lock"),
        }
    }

    /// The folder `peers.json` is in.
    pub fn dir(&self) -> &Path {
        self.path.parent().unwrap_or(Path::new("."))
    }

    /// All paired hosts.
    pub fn load(&self) -> Result<Vec<PeerRecord>, NetError> {
        let Some(bytes) = read_optional(&self.path)? else {
            return Ok(Vec::new());
        };
        let file: PeerFile =
            serde_json::from_slice(&bytes).map_err(|e| store_err(&self.path, e.into()))?;
        for p in &file.peers {
            p.pin()?;
        }
        Ok(file.peers)
    }

    /// Note that `route` reached the host pinned as `identity`: set
    /// `last_route` on its record as stored now, under the lock, and
    /// change nothing else, so a re-pair of the same host meanwhile keeps
    /// its name, role and routes. With no record for it, nothing changes.
    pub fn note_route(&self, identity: &IdentityPublicKey, route: String) -> Result<(), NetError> {
        self.update(|peers| {
            if let Some(p) = peers
                .iter_mut()
                .find(|p| p.pin().ok().as_ref() == Some(identity))
            {
                p.last_route = Some(route);
            }
        })
    }

    /// Insert or replace (by identity) one host.
    pub fn upsert(&self, record: PeerRecord) -> Result<(), NetError> {
        self.update(|peers| {
            peers.retain(|p| p.identity != record.identity);
            peers.push(record);
        })
    }

    /// Change the list with `change` and write it, all under the lock: no
    /// other writer runs between the read and the write.
    pub fn update(&self, change: impl FnOnce(&mut Vec<PeerRecord>)) -> Result<(), NetError> {
        self.lock()?.update(change)
        // The lock goes with the guard.
    }

    /// Hold the lock on `peers.json` until the guard drops, for changes
    /// that go with it: `approvals.json` and the completion records in
    /// `joins/` change only under it.
    pub fn lock(&self) -> Result<PeersLock<'_>, NetError> {
        if let Some(dir) = self.lock_path.parent() {
            fs::create_dir_all(dir).map_err(|e| store_err(dir, e))?;
        }
        Ok(PeersLock {
            store: self,
            _file: hold_lock(&self.lock_path)?,
        })
    }

    fn write(&self, peers: Vec<PeerRecord>) -> Result<(), NetError> {
        let file = PeerFile { version: 1, peers };
        let bytes =
            serde_json::to_vec_pretty(&file).map_err(|e| store_err(&self.path, e.into()))?;
        write_atomic(&self.path, &bytes)
    }
}

pub(crate) mod sealed {
    pub trait Sealed {}
}

/// Proof that the caller holds the exclusive OS lock on `peers.lock`.
/// Implemented only by [`PeersLock`] and [`crate::peer_state::PeerStateLock`].
pub trait PeersLockHold: sealed::Sealed {
    /// Path of the held `peers.lock` file.
    fn lock_path(&self) -> &Path;

    /// Ensure this lock guards `dir`'s `peers.lock` before reading or mutating
    /// companion stores (`approvals.json`, `joins/`, `direct-joins/`).
    fn check_dir(&self, dir: &Path) -> Result<(), NetError> {
        let held_path = self.lock_path();
        if held_path.file_name().and_then(|n| n.to_str()) != Some("peers.lock") {
            return Err(NetError::Store(format!(
                "held lock {} is not a peers.lock file",
                held_path.display()
            )));
        }
        let held_dir = held_path.parent().unwrap_or(Path::new("."));
        let canon = |p: &Path| fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
        let expected = canon(dir);
        let actual = canon(held_dir);
        if expected != actual {
            return Err(NetError::Store(format!(
                "held lock for {} does not guard {}",
                actual.display(),
                expected.display()
            )));
        }
        Ok(())
    }
}

/// `peers.json` held under its lock ([`PeerStore::lock`]).
pub struct PeersLock<'a> {
    store: &'a PeerStore,
    _file: File,
}

impl sealed::Sealed for PeersLock<'_> {}
impl PeersLockHold for PeersLock<'_> {
    fn lock_path(&self) -> &Path {
        &self.store.lock_path
    }
}

impl PeersLock<'_> {
    /// All paired hosts.
    pub fn load(&self) -> Result<Vec<PeerRecord>, NetError> {
        self.store.load()
    }

    /// Change the list with `change` and write it.
    pub fn update(&self, change: impl FnOnce(&mut Vec<PeerRecord>)) -> Result<(), NetError> {
        let mut peers = self.store.load()?;
        change(&mut peers);
        self.store.write(peers)
    }
}

/// Where an approval came from (Phase 1b §1.3): approved at Connect.
pub const APPROVAL_SOURCE_TICKET: &str = "ticket";
/// Where an approval came from: an address the owner set
/// (`peer.addresses.set`).
pub const APPROVAL_SOURCE_OWNER: &str = "owner";
/// `source` of a tombstone: the owner removed this destination, so it is
/// never dialled again for that peer, whoever offers it.
pub const APPROVAL_SOURCE_REMOVED: &str = "removed";

/// A destination the owner approved for a peer (Phase 1b §1.3).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Approval {
    /// The peer's identity (hex SEC1).
    pub identity: String,
    /// The destination, canonical (scheme, lower-case host, explicit port).
    pub destination: String,
    /// `ticket` (approved at Connect) or `owner` (an address the owner set).
    pub source: String,
    /// When it was approved (Unix seconds).
    pub at: u64,
}

#[derive(Serialize, Deserialize, Default)]
struct ApprovalFile {
    version: u32,
    approvals: Vec<Approval>,
}

/// `approvals.json`: the destinations approved per peer, owner-only. It is
/// changed only while `peers.json` is locked ([`PeerStore::lock`]), so a
/// peer and its approvals change together.
#[derive(Clone, Debug)]
pub struct ApprovalStore {
    path: PathBuf,
}

/// Told the approvals list each time it is saved (and when
/// [`ApprovalStore::publish`] asks), while the saver still holds the peers
/// lock every change of the list is made under.
pub type ApprovalsFollower = Arc<dyn Fn(&[Approval]) + Send + Sync>;

/// The follower of each state folder's approvals, by folder.
fn approval_followers() -> &'static Mutex<HashMap<PathBuf, ApprovalsFollower>> {
    static FOLLOWERS: std::sync::OnceLock<Mutex<HashMap<PathBuf, ApprovalsFollower>>> =
        std::sync::OnceLock::new();
    FOLLOWERS.get_or_init(|| Mutex::new(HashMap::new()))
}

impl ApprovalStore {
    /// `approvals.json` in `dir`.
    pub fn in_dir(dir: &Path) -> Self {
        Self {
            path: dir.join("approvals.json"),
        }
    }

    /// Whether the file exists. A store from before approvals existed has
    /// none, so nothing in it counts as approved.
    pub fn exists(&self) -> bool {
        self.path.exists()
    }

    /// Have `follower` told the list as each change of it is saved, and on
    /// [`ApprovalStore::publish`]: the one way the list leaves the store to
    /// be acted on, always in the order the changes were made (each under
    /// the peers lock). `None` stops it.
    pub fn set_follower(&self, follower: Option<ApprovalsFollower>) {
        let key = self.follower_key();
        let mut followers = approval_followers()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        match follower {
            Some(follower) => followers.insert(key, follower),
            None => followers.remove(&key),
        };
    }

    /// Tell the follower the list as it is now, under the peers lock (so
    /// no change is saved meanwhile).
    pub fn publish(&self, held: &PeersLock<'_>) -> Result<(), NetError> {
        held.check_dir(self.dir())?;
        let list = self.load()?;
        self.tell_follower(&list);
        Ok(())
    }

    /// The folder's key: its canonical path where it has one, so every
    /// spelling of the folder reaches one follower.
    fn follower_key(&self) -> PathBuf {
        let dir = self.dir();
        fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf())
    }

    fn tell_follower(&self, list: &[Approval]) {
        let follower = approval_followers()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&self.follower_key())
            .cloned();
        if let Some(follower) = follower {
            follower(list);
        }
    }

    /// Every approval; none when there is no file.
    pub fn load(&self) -> Result<Vec<Approval>, NetError> {
        let Some(bytes) = read_optional(&self.path)? else {
            return Ok(Vec::new());
        };
        let file: ApprovalFile =
            serde_json::from_slice(&bytes).map_err(|e| store_err(&self.path, e.into()))?;
        Ok(file.approvals)
    }

    /// Add `entries`, skipping any already there for the same peer and
    /// destination. Writes only if something was added.
    pub fn add(&self, held: &PeersLock<'_>, entries: &[Approval]) -> Result<(), NetError> {
        held.check_dir(self.dir())?;
        let mut list = self.load()?;
        let before = list.len();
        for e in entries {
            if !list
                .iter()
                .any(|a| a.identity == e.identity && a.destination == e.destination)
            {
                list.push(e.clone());
            }
        }
        if list.len() == before {
            return Ok(());
        }
        self.write(list)
    }

    /// Change the list with `change`; written only if it changed.
    /// Returns whether it did.
    pub fn update(
        &self,
        held: &PeersLock<'_>,
        change: impl FnOnce(&mut Vec<Approval>),
    ) -> Result<bool, NetError> {
        held.check_dir(self.dir())?;
        let before = self.load()?;
        let mut list = before.clone();
        change(&mut list);
        if list == before {
            return Ok(false);
        }
        self.write(list)?;
        Ok(true)
    }

    /// Remove every approval for the peer `identity` (hex). Its tombstones
    /// stay: a route the owner removed stays removed if the peer is paired
    /// again.
    pub fn remove_identity(
        &self,
        held: &impl PeersLockHold,
        identity: &str,
    ) -> Result<(), NetError> {
        held.check_dir(self.dir())?;
        let mut list = self.load()?;
        let before = list.len();
        list.retain(|a| a.identity != identity || a.source == APPROVAL_SOURCE_REMOVED);
        if list.len() == before {
            return Ok(());
        }
        self.write(list)
    }

    fn dir(&self) -> &Path {
        self.path.parent().unwrap_or(Path::new("."))
    }

    /// Save the list and tell the follower (every change is saved here,
    /// under the peers lock its callers hold). A save that renamed the file
    /// and then failed to make it durable still tells it: the file has
    /// the new list.
    fn write(&self, approvals: Vec<Approval>) -> Result<(), NetError> {
        let file = ApprovalFile {
            version: 1,
            approvals,
        };
        let bytes =
            serde_json::to_vec_pretty(&file).map_err(|e| store_err(&self.path, e.into()))?;
        let written = write_atomic_checked(&self.path, &bytes);
        if written.as_ref().map_or_else(|f| f.in_place, |()| true) {
            self.tell_follower(&file.approvals);
        }
        written.map_err(|f| f.error)
    }
}

/// The outcome a [`CompletionRecord`] holds: the ticket's own `PAIRED`.
pub const COMPLETION_PAIRED: &str = "paired";

/// A "Send link" join that ended with a `PAIRED` for its ticket (Phase 1b
/// §5.4), kept in `joins/<ticket hash>.done` before the pin is saved. It
/// holds every write the join makes after it, so a helper that stopped
/// part way can make them again ([`CompletionStore`]).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CompletionRecord {
    /// The ticket hash (hex).
    pub ticket_hash: String,
    /// The host's identity (hex SEC1).
    pub host_identity: String,
    /// Always [`COMPLETION_PAIRED`].
    pub outcome: String,
    /// The host as the join stores it in `peers.json`.
    pub peer: PeerRecord,
    /// The approvals the join stores in `approvals.json`.
    pub approvals: Vec<Approval>,
    /// The ticket's expiry (Unix seconds): a record the app never
    /// acknowledges is dropped `JOIN_DONE_KEEP_SECS` after it.
    pub expires_at: u64,
    /// When the join finished (Unix seconds).
    pub at: u64,
    /// What the join keeps for the ticket's relay routes the owner
    /// approved (pairing-flow design §9). Absent when there were none,
    /// and in records from before it; a helper from before it ignores it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<CompletionRelay>,
}

/// The relay part of a [`CompletionRecord`]: the writes a "Send link" join
/// makes for the ticket's approved relay routes, so a relay-only pairing
/// that stopped part way can still be reached again.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CompletionRelay {
    /// The ticket's approved `relay://` hints, kept with the host.
    pub routes: Vec<String>,
    /// Their destinations (`relay://<endpoint>`), approved for the host.
    pub destinations: Vec<String>,
    /// The ticket's invitation tag, sealed for this endpoint (hex), when
    /// the join went through a relay: the way back through it until the
    /// host answers `mousse-keys`. Never stored in the clear.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub join_tag: Option<String>,
    /// After this (Unix seconds) the tag is not restored.
    #[serde(default)]
    pub tag_expires_at: u64,
    /// The pairing's number with its host, kept on the host's relay entry
    /// too: a record of an older pairing, or of one that ended, never
    /// replaces what a newer one stored.
    #[serde(default)]
    pub pairing: u64,
}

/// The completion records in the `joins` folder, beside the flow records.
/// Deleting one for a removal, and replaying one, happen under
/// `peers.json`'s lock, so the two never interleave.
#[derive(Clone, Debug)]
pub struct CompletionStore {
    dir: PathBuf,
}

impl CompletionStore {
    /// The `joins` folder in `dir`.
    pub fn in_dir(dir: &Path) -> Self {
        Self {
            dir: dir.join("joins"),
        }
    }

    /// The file for `ticket_hash`.
    pub fn path(&self, ticket_hash: &[u8; 32]) -> PathBuf {
        self.dir.join(format!("{}.done", hex(ticket_hash)))
    }

    /// Write `record` durably, replacing any for its ticket.
    pub fn save(&self, record: &CompletionRecord) -> Result<(), NetError> {
        let hash = record_hash(record)?;
        crate::private::make_private_dir_durably(&self.dir).map_err(|e| store_err(&self.dir, e))?;
        let path = self.path(&hash);
        let bytes = serde_json::to_vec_pretty(record).map_err(|e| store_err(&path, e.into()))?;
        write_atomic(&path, &bytes)
    }

    /// The record for `ticket_hash`, if any. One that does not parse, or
    /// is filed under another ticket's name, is an error.
    pub fn load(&self, ticket_hash: &[u8; 32]) -> Result<Option<CompletionRecord>, NetError> {
        let path = self.path(ticket_hash);
        let Some(bytes) = read_optional(&path)? else {
            return Ok(None);
        };
        let record: CompletionRecord =
            serde_json::from_slice(&bytes).map_err(|e| store_err(&path, e.into()))?;
        if record_hash(&record)? != *ticket_hash {
            return Err(NetError::Store(format!(
                "{}: the record is for another ticket",
                path.display()
            )));
        }
        Ok(Some(record))
    }

    /// Delete the record for `ticket_hash`. Returns whether there was one.
    pub fn remove(&self, ticket_hash: &[u8; 32]) -> Result<bool, NetError> {
        let path = self.path(ticket_hash);
        match fs::remove_file(&path) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(store_err(&path, e)),
        }
    }

    /// Every record that parses, with its ticket hash.
    pub fn list(&self) -> Result<Vec<([u8; 32], CompletionRecord)>, NetError> {
        let entries = match fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(store_err(&self.dir, e)),
        };
        let mut out = Vec::new();
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(stem) = name.to_str().and_then(|n| n.strip_suffix(".done")) else {
                continue;
            };
            let Some(hash) = unhex(stem).ok().and_then(|b| <[u8; 32]>::try_from(b).ok()) else {
                continue;
            };
            if let Ok(Some(record)) = self.load(&hash) {
                out.push((hash, record));
            }
        }
        Ok(out)
    }

    /// Delete every record naming the host `identity` (hex): it was
    /// removed, and no replay may bring it back. Returns their tickets.
    pub fn remove_naming(
        &self,
        held: &impl PeersLockHold,
        identity: &str,
    ) -> Result<Vec<[u8; 32]>, NetError> {
        held.check_dir(self.state_dir())?;
        let mut removed = Vec::new();
        for (hash, record) in self.list()? {
            if record.host_identity == identity && self.remove(&hash)? {
                removed.push(hash);
            }
        }
        // The deletions survive a power loss before the removal answers.
        if !removed.is_empty() {
            crate::private::sync_dir(&self.dir).map_err(|e| store_err(&self.dir, e))?;
        }
        Ok(removed)
    }

    /// The owner disallowed `destination` for the host `identity` (hex):
    /// take it out of that host's records, so no replay approves it again.
    pub fn drop_destination(
        &self,
        held: &impl PeersLockHold,
        identity: &str,
        destination: &str,
    ) -> Result<(), NetError> {
        held.check_dir(self.state_dir())?;
        for (_, mut record) in self.list()? {
            if record.host_identity != identity {
                continue;
            }
            let before = record.clone();
            record.approvals.retain(|a| a.destination != destination);
            if let Some(relay) = &mut record.relay {
                relay.destinations.retain(|d| d != destination);
            }
            if record != before {
                self.save(&record)?;
            }
        }
        Ok(())
    }

    fn state_dir(&self) -> &Path {
        self.dir.parent().unwrap_or(Path::new("."))
    }

    /// Delete the records whose ticket expired more than `keep_secs`
    /// before `now` (Unix seconds). Returns how many went.
    pub fn prune(&self, now: u64, keep_secs: u64) -> Result<usize, NetError> {
        let mut pruned = 0;
        for (hash, record) in self.list()? {
            if is_stale(&record, now, keep_secs) && self.remove(&hash)? {
                pruned += 1;
            }
        }
        Ok(pruned)
    }
}

/// A completion record kept past its time: more than `keep_secs` after
/// its ticket expired.
pub fn is_stale(record: &CompletionRecord, now: u64, keep_secs: u64) -> bool {
    record.expires_at.saturating_add(keep_secs) < now
}

fn record_hash(record: &CompletionRecord) -> Result<[u8; 32], NetError> {
    <[u8; 32]>::try_from(unhex(&record.ticket_hash)?)
        .map_err(|_| NetError::Store("a completion record's ticket hash is not 32 bytes".into()))
}

/// Where a joiner keeps its flow records (wire.md 10.7): per ticket hash,
/// the code attempts left and whether an outcome is pending. Reopening a
/// link or restarting the app loads them, so neither resets the count.
pub trait FlowRecords: Send + Sync {
    /// The record kept for `ticket_hash`, if any. One that cannot be read
    /// is an error, never "none", which would reset the count.
    fn load(&self, ticket_hash: &[u8; 32]) -> Result<Option<JoinerRecord>, NetError>;
    /// Keep `record` in place of the one for its ticket hash, durably and
    /// atomically, but only if the stored record is still `expected`
    /// (`None`: no record yet). If it is not, write nothing and return an
    /// error: another flow on the same ticket wrote first, and two flows
    /// must never spend the same attempt.
    fn swap(&self, expected: Option<&JoinerRecord>, record: &JoinerRecord) -> Result<(), NetError>;
    /// Make this flow the only one on `ticket_hash` until the returned hold
    /// is dropped, or refuse at once if another flow (in this process or
    /// another) has it. A join holds it from loading the record until the
    /// outcome is settled and the pin stored; a store kept on disk must use
    /// a lock the OS releases when the holding process dies. Without it, a
    /// second flow could read the first one's pending mark and clear it
    /// before the first sent its confirmation.
    fn hold(&self, ticket_hash: &[u8; 32]) -> Result<FlowHold, NetError>;
}

/// A flow's hold on its ticket ([`FlowRecords::hold`]); released on drop.
pub struct FlowHold {
    _guard: Box<dyn Send + Sync>,
}

impl FlowHold {
    /// A hold that lasts as long as `guard` does.
    pub fn new(guard: impl Send + Sync + 'static) -> Self {
        Self {
            _guard: Box::new(guard),
        }
    }
}

/// A file lock released explicitly on drop, not only when the file closes.
///
/// A lock belongs to the open file, and a child process forked by any
/// thread shares that open file until it execs. Closing our copy then
/// leaves the lock held for a moment, and a new hold on the same ticket is
/// refused. Unlocking releases it for every copy at once.
pub(crate) struct UnlockOnDrop(pub(crate) File);

impl Drop for UnlockOnDrop {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

impl std::fmt::Debug for FlowHold {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FlowHold")
    }
}

fn flow_in_progress() -> NetError {
    NetError::Refused("another pairing with this link is in progress on this device".into())
}

fn changed_under_us() -> NetError {
    NetError::Store("another pairing with the same link changed its record first".into())
}

/// Flow records kept in memory, for as long as the process runs.
#[derive(Debug, Default)]
pub struct MemoryFlowRecords {
    records: Mutex<HashMap<[u8; 32], JoinerRecord>>,
    held: Arc<Mutex<HashSet<[u8; 32]>>>,
}

/// Releases a [`MemoryFlowRecords`] hold.
struct MemoryHold {
    held: Arc<Mutex<HashSet<[u8; 32]>>>,
    ticket_hash: [u8; 32],
}

impl Drop for MemoryHold {
    fn drop(&mut self) {
        self.held
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.ticket_hash);
    }
}

impl FlowRecords for MemoryFlowRecords {
    fn load(&self, ticket_hash: &[u8; 32]) -> Result<Option<JoinerRecord>, NetError> {
        let map = self.records.lock().unwrap_or_else(|e| e.into_inner());
        Ok(map.get(ticket_hash).copied())
    }

    fn swap(&self, expected: Option<&JoinerRecord>, record: &JoinerRecord) -> Result<(), NetError> {
        let mut map = self.records.lock().unwrap_or_else(|e| e.into_inner());
        if map.get(&record.ticket_hash) != expected {
            return Err(changed_under_us());
        }
        map.insert(record.ticket_hash, *record);
        Ok(())
    }

    fn hold(&self, ticket_hash: &[u8; 32]) -> Result<FlowHold, NetError> {
        let mut held = self.held.lock().unwrap_or_else(|e| e.into_inner());
        if !held.insert(*ticket_hash) {
            return Err(flow_in_progress());
        }
        Ok(FlowHold::new(MemoryHold {
            held: self.held.clone(),
            ticket_hash: *ticket_hash,
        }))
    }
}

/// Flow records on disk: one canonical CBOR file per ticket hash in a
/// `joins` folder that only the owner can read, each written atomically.
/// A swap holds an exclusive lock on `joins/flows.lock` while it reads,
/// compares and writes, so flows in this process and in other processes on
/// the same endpoint state take turns. A flow's hold is an exclusive lock
/// on `joins/<ticket hash>.lock`, which the OS releases if the process
/// dies.
#[derive(Clone, Debug)]
pub struct FlowRecordStore {
    dir: PathBuf,
}

impl FlowRecordStore {
    /// The `joins` folder in `dir`.
    pub fn in_dir(dir: &Path) -> Self {
        Self {
            dir: dir.join("joins"),
        }
    }

    /// The file for `ticket_hash`.
    pub fn path(&self, ticket_hash: &[u8; 32]) -> PathBuf {
        self.dir.join(format!("{}.cbor", hex(ticket_hash)))
    }

    /// Make the folder, durably: a debit saved in a new folder must
    /// survive a power loss with it. Its parent is synced on this
    /// process's first use of the folder, whoever made it, and again after
    /// a failed sync, until one works.
    fn make_dir(&self) -> Result<(), NetError> {
        static READY: Mutex<Option<HashSet<PathBuf>>> = Mutex::new(None);
        let mut ready = READY.lock().unwrap_or_else(|e| e.into_inner());
        let ready = ready.get_or_insert_with(HashSet::new);
        if ready.contains(&self.dir) && self.dir.is_dir() {
            return Ok(());
        }
        crate::private::make_private_dir_durably(&self.dir).map_err(|e| store_err(&self.dir, e))?;
        ready.insert(self.dir.clone());
        Ok(())
    }
}

impl FlowRecords for FlowRecordStore {
    fn load(&self, ticket_hash: &[u8; 32]) -> Result<Option<JoinerRecord>, NetError> {
        let path = self.path(ticket_hash);
        let Some(bytes) = read_optional(&path)? else {
            return Ok(None);
        };
        let record = JoinerRecord::from_bytes(&bytes)
            .map_err(|e| NetError::Store(format!("{}: {e}", path.display())))?;
        if record.ticket_hash != *ticket_hash {
            return Err(NetError::Store(format!(
                "{}: the record is for another ticket",
                path.display()
            )));
        }
        Ok(Some(record))
    }

    fn swap(&self, expected: Option<&JoinerRecord>, record: &JoinerRecord) -> Result<(), NetError> {
        self.make_dir()?;
        let _lock = hold_lock(&self.dir.join("flows.lock"))?;
        if self.load(&record.ticket_hash)?.as_ref() != expected {
            return Err(changed_under_us());
        }
        write_atomic(&self.path(&record.ticket_hash), &record.to_bytes())
        // The lock goes with `_lock`.
    }

    fn hold(&self, ticket_hash: &[u8; 32]) -> Result<FlowHold, NetError> {
        self.make_dir()?;
        let path = self.dir.join(format!("{}.lock", hex(ticket_hash)));
        let file = open_lock(&path)?;
        match file.try_lock() {
            Ok(()) => Ok(FlowHold::new(UnlockOnDrop(file))),
            Err(TryLockError::WouldBlock) => Err(flow_in_progress()),
            Err(TryLockError::Error(e)) => Err(store_err(&path, e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::os_rng;
    use mousse_net_core::grants::NewGrant;
    use mousse_net_core::identity::SoftwareKey;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("mousse-net-io-{tag}-{}", hex(&random_bytes::<6>())));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_flow_record_is_kept_owner_only_and_never_read_for_another_ticket() {
        let dir = temp_dir("joins");
        let store = FlowRecordStore::in_dir(&dir);
        let record = JoinerRecord {
            ticket_hash: [3; 32],
            attempts_left: 1,
            outcome_pending: true,
        };
        assert_eq!(store.load(&[3; 32]).unwrap(), None);
        store.swap(None, &record).unwrap();
        assert_eq!(store.load(&[3; 32]).unwrap(), Some(record));
        // A swap from a record that is no longer stored writes nothing.
        let spent = JoinerRecord {
            attempts_left: 0,
            ..record
        };
        assert!(store.swap(None, &spent).is_err());
        assert_eq!(store.load(&[3; 32]).unwrap(), Some(record));
        store.swap(Some(&record), &spent).unwrap();
        assert_eq!(store.load(&[3; 32]).unwrap(), Some(spent));
        assert!(crate::private::is_owner_only(&store.path(&[3; 32])).unwrap());
        assert!(crate::private::is_owner_only(&dir.join("joins")).unwrap());

        // A record filed under another ticket's name is refused, and so is
        // one that does not parse: neither reads as "no record".
        fs::copy(store.path(&[3; 32]), store.path(&[4; 32])).unwrap();
        assert!(store.load(&[4; 32]).is_err());
        fs::write(store.path(&[5; 32]), b"junk").unwrap();
        assert!(store.load(&[5; 32]).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Pair with IP (wire.md 10.9): a provisional grant, and the mark that
    /// a direct invitation made a grant, are stored with the table.
    #[test]
    fn provisional_and_direct_grants_survive_a_save_and_load() {
        let dir = temp_dir("provisional");
        let store = GrantStore::in_dir(&dir);
        let mut table = GrantTable::new();
        let a = SoftwareKey::generate(&mut os_rng()).public_key();
        let b = SoftwareKey::generate(&mut os_rng()).public_key();
        let direct = |identity| NewGrant {
            identity,
            name: "phone".into(),
            role: Role::new("viewer").unwrap(),
            ways: mousse_net_core::route_select::WaySet::ALL,
            authorizing_owner: OwnerRef::from_bytes([7; 16]),
            expires_at: None,
            enrolled_by: Some(InvitationId([9; 16])),
        };
        let (committed, _) = table
            .add_provisional(
                direct(a),
                mousse_net_core::ConnectionId(1),
                mousse_net_core::route_select::Way::Lan,
                UnixTime(100),
            )
            .unwrap();
        table.commit(committed, UnixTime(100)).unwrap();
        let (provisional, _) = table
            .add_provisional(
                direct(b),
                mousse_net_core::ConnectionId(2),
                mousse_net_core::route_select::Way::Lan,
                UnixTime(100),
            )
            .unwrap();
        store.save(&table).unwrap();
        let back = store.load().unwrap();
        assert_eq!(back.get(committed), table.get(committed));
        assert!(back.get(committed).unwrap().direct);
        assert_eq!(
            back.provisional(provisional),
            table.provisional(provisional)
        );
        assert!(back.live_grant(&b, UnixTime(100)).is_none());
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A `grants.json` of an older helper with automatic approval loads,
    /// and is saved again at once without it: nothing allows an account
    /// phone but an explicit Allow.
    #[test]
    fn a_legacy_auto_allow_setting_is_stripped_at_load() {
        let dir = temp_dir("legacy-auto-allow");
        let store = GrantStore::in_dir(&dir);
        store.save(&GrantTable::new()).unwrap();
        let path = dir.join("grants.json");
        let mut file: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        file[LEGACY_AUTO_ALLOW_KEY] = serde_json::json!("owner");
        fs::write(&path, serde_json::to_vec(&file).unwrap()).unwrap();
        let loaded = store.load().unwrap();
        assert!(loaded.account_choices().next().is_none());
        let text = fs::read_to_string(&path).unwrap();
        assert!(!text.contains(LEGACY_AUTO_ALLOW_KEY), "{text}");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn hex_round_trips_and_rejects_junk() {
        assert_eq!(hex(&[0x00, 0xab, 0xff]), "00abff");
        assert_eq!(unhex("00abFF").unwrap(), vec![0x00, 0xab, 0xff]);
        assert!(unhex("0").is_err());
        assert!(unhex("zz").is_err());
    }

    #[test]
    fn account_grants_are_never_written_to_grants_json() {
        // Control `account-grants-stored` writes them as local grants, so
        // an unlinked phone would keep access after a restart.
        use mousse_net_core::account::{
            AccountId, AccountKind, EndpointId, ListMember, Me, MemberStatement, Order,
            SignedMember, VerifiedList,
        };
        let dir = temp_dir("account-grants");
        let store = GrantStore::in_dir(&dir);
        let member = |seed: u8, kind: AccountKind| {
            let id = SoftwareKey::from_secret_bytes(&[seed; 32]).unwrap();
            let statement = MemberStatement {
                account: AccountId([1; 16]),
                endpoint: EndpointId([seed; 16]),
                plus_key: id.public_key(),
                identity: id.public_key(),
                agreement: id.public_key(),
                kind,
                issued_at: UnixTime(100),
            };
            SignedMember::sign(statement, &id).unwrap()
        };
        let (computer, phone) = (
            member(3, AccountKind::Computer),
            member(4, AccountKind::ClientApp),
        );
        let me = {
            let s = computer.statement();
            Me {
                account: s.account,
                endpoint: s.endpoint,
                identity: s.identity,
                agreement: s.agreement,
                kind: s.kind,
            }
        };
        let list = VerifiedList {
            order: Order {
                epoch: 1,
                sequence: 1,
            },
            issued_at: UnixTime(100),
            not_after: UnixTime(10_000),
            list_not_after: UnixTime(10_000),
            members: [computer, phone.clone()]
                .into_iter()
                .map(|member| ListMember {
                    member,
                    platform: "Android".into(),
                })
                .collect(),
            members_digest: [0; 32],
        };
        let mut table = GrantTable::new();
        table.sync_account(&list, &me, UnixTime(200));
        let ps = phone.statement();
        let gid = table
            .allow_account(&ps.identity, &ps.endpoint, Role::owner(), UnixTime(200))
            .unwrap();
        assert!(table
            .live_grant(&phone.statement().identity, UnixTime(200))
            .is_some());
        store.save(&table).unwrap();
        let loaded = store.load().unwrap();
        assert!(loaded
            .live_grant(&phone.statement().identity, UnixTime(200))
            .is_none());
        // The choice is kept with its grant id, the grant is not.
        assert_eq!(loaded.account_choices().next().unwrap().grant, Some(gid));
        assert_eq!(loaded.next_grant_id(), table.next_grant_id());
        // Approvals from other computers are accepted by default, and the
        // key is written only when they are not (§16).
        assert!(loaded.account_accept_shared());
        let text = fs::read_to_string(dir.join("grants.json")).unwrap();
        assert!(!text.contains("account_accept_shared"));

        // A choice made through another computer keeps its approver.
        let mut table = GrantTable::new();
        table.sync_account(&list, &me, UnixTime(200));
        let via = EndpointId([0x77; 16]);
        table
            .allow_account_via(
                &phone.statement().identity,
                &phone.statement().endpoint,
                Role::new("work").unwrap(),
                Some(via),
                UnixTime(200),
            )
            .unwrap();
        table.set_account_accept_shared(false);
        store.save(&table).unwrap();
        let loaded = store.load().unwrap();
        assert!(!loaded.account_accept_shared());
        let choice = loaded.account_choices().next().unwrap();
        assert_eq!(choice.via, Some(via));
        assert_eq!(choice.role.as_str(), "work");
        assert_eq!(choice.intent, None);

        // A shared Allow made here keeps its intent.
        let mut table = GrantTable::new();
        table.sync_account(&list, &me, UnixTime(200));
        table
            .allow_account_intent(
                &phone.statement().identity,
                &phone.statement().endpoint,
                Role::new("view").unwrap(),
                Some([0x42; 16]),
                UnixTime(200),
            )
            .unwrap();
        store.save(&table).unwrap();
        let text = fs::read_to_string(dir.join("grants.json")).unwrap();
        assert!(text.contains(&hex(&[0x42; 16])));
        let loaded = store.load().unwrap();
        let choice = loaded.account_choices().next().unwrap();
        assert_eq!((choice.intent, choice.via), (Some([0x42; 16]), None));
        // A field this helper does not know (a newer one's) is tolerated,
        // as an older helper tolerates `via` and `intent`.
        let newer = text.replacen("\"intent\"", "\"later_field\": 1, \"intent\"", 1);
        assert_ne!(newer, text);
        fs::write(dir.join("grants.json"), newer).unwrap();
        assert!(store.load().unwrap().account_choices().next().is_some());
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Ways are stored with grants, account choices and automatic
    /// computer links. A file from before ways loads its grants with every
    /// way and its account choices with the phone default.
    #[test]
    fn ways_survive_a_save_and_load_and_old_files_get_defaults() {
        use mousse_net_core::account::{AccountId, EndpointId};
        use mousse_net_core::route_select::{Way, WaySet};
        let dir = temp_dir("ways");
        let store = GrantStore::in_dir(&dir);
        let phone = SoftwareKey::generate(&mut os_rng()).public_key();
        let computer = SoftwareKey::generate(&mut os_rng()).public_key();
        let laptop = SoftwareKey::generate(&mut os_rng()).public_key();
        let tunnel = WaySet::only(Way::Tunnel);
        let edited = WaySet::of(&[Way::Lan, Way::Tunnel, Way::Relay]);
        let mut table = GrantTable::new();
        let (gid, _) = table
            .add(
                NewGrant {
                    identity: laptop,
                    name: "laptop".into(),
                    role: Role::owner(),
                    ways: tunnel,
                    authorizing_owner: OwnerRef::from_bytes([7; 16]),
                    expires_at: None,
                    enrolled_by: None,
                },
                UnixTime(100),
            )
            .unwrap();
        table
            .restore_account(vec![AccountChoice {
                identity: phone,
                account: AccountId([1; 16]),
                endpoint: EndpointId([2; 16]),
                role: Role::owner(),
                ways: Some(edited),
                chosen_at: UnixTime(100),
                via: None,
                intent: None,
                grant: None,
            }])
            .unwrap();
        table
            .restore_computer_ways(vec![ComputerWays {
                identity: computer,
                account: AccountId([1; 16]),
                endpoint: EndpointId([3; 16]),
                ways: WaySet::of(&[Way::Lan, Way::Ssh]),
            }])
            .unwrap();
        store.save(&table).unwrap();
        let loaded = store.load().unwrap();
        assert_eq!(loaded.get(gid).unwrap().ways, tunnel);
        assert_eq!(loaded.account_choices().next().unwrap().ways, Some(edited));
        assert_eq!(
            loaded.computer_ways().next().unwrap().ways,
            WaySet::of(&[Way::Lan, Way::Ssh])
        );
        let text = fs::read_to_string(dir.join("grants.json")).unwrap();
        let mut file: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(file["grants"][0]["ways"], serde_json::json!(["tunnel"]));
        // An older file: no ways anywhere.
        for g in file["grants"].as_array_mut().unwrap() {
            g.as_object_mut().unwrap().remove("ways");
        }
        for c in file["account_choices"].as_array_mut().unwrap() {
            c.as_object_mut().unwrap().remove("ways");
        }
        fs::write(dir.join("grants.json"), file.to_string()).unwrap();
        let old = store.load().unwrap();
        assert_eq!(old.get(gid).unwrap().ways, WaySet::ALL);
        // A choice from before ways keeps none: its kind's default is
        // decided at each list (a computer's is wider than a phone's), and
        // a save writes none either.
        assert_eq!(old.account_choices().next().unwrap().ways, None);
        store.save(&old).unwrap();
        let saved: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(dir.join("grants.json")).unwrap()).unwrap();
        assert!(saved["account_choices"][0].get("ways").is_none());
        // A list that is not one of ways is refused.
        file["grants"][0]["ways"] = serde_json::json!(["wifi"]);
        fs::write(dir.join("grants.json"), file.to_string()).unwrap();
        assert!(store.load().is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A computer allowed here before choices had ways: its stored choice
    /// has none, and at the next list it gets a computer's ways (every
    /// direct way, QUIC and the relay), not a phone's.
    #[test]
    fn an_old_computer_choice_gets_a_computers_ways_at_the_next_list() {
        use mousse_net_core::account::{
            AccountId, AccountKind, EndpointId, ListMember, Me, MemberStatement, Order,
            SignedMember, VerifiedList,
        };
        use mousse_net_core::route_select::WaySet;
        let dir = temp_dir("old-computer-choice");
        let store = GrantStore::in_dir(&dir);
        let member = |seed: u8| {
            let id = SoftwareKey::from_secret_bytes(&[seed; 32]).unwrap();
            let statement = MemberStatement {
                account: AccountId([1; 16]),
                endpoint: EndpointId([seed; 16]),
                plus_key: id.public_key(),
                identity: id.public_key(),
                agreement: id.public_key(),
                kind: AccountKind::Computer,
                issued_at: UnixTime(100),
            };
            SignedMember::sign(statement, &id).unwrap()
        };
        let (me, other) = (member(3), member(5));
        let o = other.statement().clone();
        let mut table = GrantTable::new();
        table
            .restore_account(vec![AccountChoice {
                identity: o.identity,
                account: o.account,
                endpoint: o.endpoint,
                role: Role::owner(),
                ways: Some(WaySet::ACCOUNT_COMPUTER),
                chosen_at: UnixTime(100),
                via: None,
                intent: None,
                grant: None,
            }])
            .unwrap();
        store.save(&table).unwrap();
        // As a helper from before ways wrote it.
        let mut file: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(dir.join("grants.json")).unwrap()).unwrap();
        file["account_choices"][0]
            .as_object_mut()
            .unwrap()
            .remove("ways");
        fs::write(dir.join("grants.json"), file.to_string()).unwrap();
        let mut loaded = store.load().unwrap();
        let s = me.statement();
        let me_now = Me {
            account: s.account,
            endpoint: s.endpoint,
            identity: s.identity,
            agreement: s.agreement,
            kind: s.kind,
        };
        let list = VerifiedList {
            order: Order {
                epoch: 1,
                sequence: 1,
            },
            issued_at: UnixTime(100),
            not_after: UnixTime(10_000),
            list_not_after: UnixTime(10_000),
            members: [me.clone(), other.clone()]
                .into_iter()
                .map(|member| ListMember {
                    member,
                    platform: "Desk".into(),
                })
                .collect(),
            members_digest: [0; 32],
        };
        loaded.sync_account(&list, &me_now, UnixTime(200));
        let g = loaded.live_grant(&o.identity, UnixTime(200)).unwrap();
        assert_eq!(g.ways, WaySet::ACCOUNT_COMPUTER);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn grants_survive_a_save_and_load() {
        let dir = temp_dir("grants");
        let store = GrantStore::in_dir(&dir);
        assert_eq!(store.load().unwrap().grants().count(), 0);
        let mut table = GrantTable::new();
        let a = SoftwareKey::generate(&mut os_rng()).public_key();
        let b = SoftwareKey::generate(&mut os_rng()).public_key();
        let (id, _) = table
            .add(
                NewGrant {
                    identity: a,
                    name: "laptop".into(),
                    role: Role::owner(),
                    ways: mousse_net_core::route_select::WaySet::ALL,
                    authorizing_owner: OwnerRef::from_bytes([7; 16]),
                    expires_at: Some(UnixTime(9_999)),
                    enrolled_by: Some(InvitationId([9; 16])),
                },
                UnixTime(100),
            )
            .unwrap();
        table.deny(b, UnixTime(200));
        store.save(&table).unwrap();
        let loaded = store.load().unwrap();
        let g = loaded.get(id).unwrap();
        assert_eq!(g.identity, a);
        assert_eq!(g.name, "laptop");
        assert_eq!(g.expires_at, Some(UnixTime(9_999)));
        assert_eq!(g.authorizing_owner, OwnerRef::from_bytes([7; 16]));
        assert_eq!(g.enrolled_by, Some(InvitationId([9; 16])));
        assert!(loaded.is_denied(&b));
        // No temporary files are left behind.
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp-"))
            .collect();
        assert!(leftovers.is_empty());
        fs::remove_dir_all(&dir).unwrap();
    }

    /// What a helper that reads version 2 only does with the grant store
    /// in `dir`, frozen from the loader before roles could be chosen: it
    /// reads the table an enrollment journal holds while one is pending,
    /// else `grants.json`, and refuses any version but 2. `true` if it
    /// would load the table.
    fn version_2_loader_accepts(dir: &Path) -> bool {
        loader_accepts(dir, &[2])
    }

    /// Whether a helper that reads grants files of `versions` only loads
    /// the table in `dir`: the one in force of a pending enrollment
    /// journal, or `grants.json`. A helper from before ways reads 2 and 3.
    fn loader_accepts(dir: &Path, versions: &[u32]) -> bool {
        #[derive(Deserialize)]
        struct File {
            version: u32,
        }
        #[derive(Deserialize)]
        struct Pending {
            version: u32,
            enrollments: Vec<serde_json::Value>,
            #[serde(default)]
            in_force: Option<File>,
        }
        let pending: Option<Pending> = fs::read(dir.join("grants-pending.json"))
            .ok()
            .map(|b| serde_json::from_slice(&b).unwrap());
        let file = match pending.filter(|p| !p.enrollments.is_empty()) {
            Some(p) if p.version == 2 => match p.in_force {
                Some(file) => file,
                None => return false,
            },
            Some(_) => return false,
            None => match fs::read(dir.join("grants.json")) {
                Ok(bytes) => serde_json::from_slice(&bytes).unwrap(),
                Err(_) => return true,
            },
        };
        versions.contains(&file.version)
    }

    fn grant_with(table: &mut GrantTable, role: &str) -> GrantId {
        let identity = SoftwareKey::generate(&mut os_rng()).public_key();
        let new = NewGrant {
            identity,
            name: "tablet".into(),
            role: Role::new(role).unwrap(),
            ways: mousse_net_core::route_select::WaySet::ALL,
            authorizing_owner: OwnerRef::from_bytes([1; 16]),
            expires_at: None,
            enrolled_by: None,
        };
        table.add(new, UnixTime(1)).unwrap().0
    }

    /// Owner grants only: still version 2, which an older helper reads.
    #[test]
    fn a_table_of_owner_grants_stays_readable_by_an_older_helper() {
        let dir = temp_dir("owner-only");
        let store = GrantStore::in_dir(&dir);
        let mut table = GrantTable::new();
        grant_with(&mut table, Role::OWNER);
        store.save(&table).unwrap();
        assert!(version_2_loader_accepts(&dir));
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Once a grant's role is not owner, an older helper (which would serve
    /// it as owner) refuses the file; this helper reads it, with the role
    /// and revision.
    #[test]
    fn a_restricted_grant_makes_the_file_unreadable_by_an_older_helper() {
        let dir = temp_dir("restricted");
        let store = GrantStore::in_dir(&dir);
        let mut table = GrantTable::new();
        let id = grant_with(&mut table, Role::OWNER);
        table
            .set_role(id, 1, Role::new("viewer").unwrap(), UnixTime(2))
            .unwrap();
        store.save(&table).unwrap();
        assert!(!version_2_loader_accepts(&dir));
        let loaded = store.load().unwrap();
        let g = loaded.get(id).unwrap();
        assert_eq!((g.role.as_str(), g.revision), ("viewer", 2));
        fs::remove_dir_all(&dir).unwrap();
    }

    /// An owner grant at revision 1 that allows fewer than every way (a
    /// pairing's one way, say), committed or provisional, makes the file
    /// one a helper from before ways refuses: it would serve the grant on
    /// every way. Its ways come back.
    #[test]
    fn a_grant_on_fewer_ways_makes_the_file_unreadable_by_an_older_helper() {
        // Control `restricted-store-readable-by-old-helper` keeps version 2.
        // A helper from before ways reads versions 2 and 3: neither may
        // carry a narrowed grant.
        use mousse_net_core::route_select::{Way, WaySet};
        let dir = temp_dir("narrow-ways");
        let store = GrantStore::in_dir(&dir);
        let mut table = GrantTable::new();
        let (id, _) = table
            .add(
                NewGrant {
                    identity: SoftwareKey::generate(&mut os_rng()).public_key(),
                    name: "phone".into(),
                    role: Role::owner(),
                    ways: WaySet::only(Way::Tunnel),
                    authorizing_owner: OwnerRef::from_bytes([1; 16]),
                    expires_at: None,
                    enrolled_by: None,
                },
                UnixTime(1),
            )
            .unwrap();
        store.save(&table).unwrap();
        assert!(!loader_accepts(&dir, &[2, 3]));
        assert_eq!(
            store.load().unwrap().get(id).unwrap().ways,
            WaySet::only(Way::Tunnel)
        );
        // A provisional grant alone (Pair with IP over the LAN).
        let mut table = GrantTable::new();
        table
            .add_provisional(
                NewGrant {
                    identity: SoftwareKey::generate(&mut os_rng()).public_key(),
                    name: "laptop".into(),
                    role: Role::owner(),
                    ways: WaySet::only(Way::Lan),
                    authorizing_owner: OwnerRef::from_bytes([1; 16]),
                    expires_at: None,
                    enrolled_by: Some(InvitationId([3; 16])),
                },
                mousse_net_core::ConnectionId(1),
                Way::Lan,
                UnixTime(1),
            )
            .unwrap();
        store.save(&table).unwrap();
        assert!(!loader_accepts(&dir, &[2, 3]));
        fs::remove_dir_all(&dir).unwrap();
    }

    /// An account device's ways the owner edited (`grant.set_ways`) make
    /// the file one a helper from before ways refuses, also when the edit
    /// equals a default: an automatic computer link's stored ways, or an
    /// allowed device's choice. A choice on its kind's default does not.
    #[test]
    fn an_owners_ways_edit_on_an_account_device_makes_the_file_unreadable_by_an_older_helper() {
        // Control `restricted-store-readable-by-old-helper` keeps version 2.
        use mousse_net_core::account::{AccountId, EndpointId};
        use mousse_net_core::route_select::WaySet;
        let dir = temp_dir("account-ways");
        let store = GrantStore::in_dir(&dir);
        let choice = |ways: Option<WaySet>| AccountChoice {
            identity: SoftwareKey::generate(&mut os_rng()).public_key(),
            account: AccountId([1; 16]),
            endpoint: EndpointId([2; 16]),
            role: Role::owner(),
            ways,
            chosen_at: UnixTime(1),
            via: None,
            intent: None,
            grant: None,
        };
        // On its kind's default: readable by a helper from before ways.
        let mut table = GrantTable::new();
        table.restore_account(vec![choice(None)]).unwrap();
        store.save(&table).unwrap();
        assert!(loader_accepts(&dir, &[2, 3]));
        // Edited, to exactly the phone default (a computer narrowed to it).
        let mut table = GrantTable::new();
        table
            .restore_account(vec![choice(Some(WaySet::ACCOUNT_PHONE))])
            .unwrap();
        store.save(&table).unwrap();
        assert!(!loader_accepts(&dir, &[2, 3]));
        assert_eq!(
            store.load().unwrap().account_choices().next().unwrap().ways,
            Some(WaySet::ACCOUNT_PHONE)
        );
        // An automatic computer link's edited ways alone.
        let mut table = GrantTable::new();
        table
            .restore_computer_ways(vec![ComputerWays {
                identity: SoftwareKey::generate(&mut os_rng()).public_key(),
                account: AccountId([1; 16]),
                endpoint: EndpointId([3; 16]),
                ways: WaySet::ACCOUNT_COMPUTER,
            }])
            .unwrap();
        store.save(&table).unwrap();
        assert!(!loader_accepts(&dir, &[2, 3]));
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A grant edited back to owner keeps a revision above 1, which an
    /// older helper would drop on its next save: owner rev 1, viewer rev 2,
    /// owner rev 3. The file stays one an older helper refuses, in
    /// `grants.json` and in an enrollment journal's table, and the
    /// revision comes back.
    #[test]
    fn an_owner_grant_edited_back_keeps_the_file_unreadable_by_an_older_helper() {
        use crate::private::faults::{plan_replaces, Fault};
        let dir = temp_dir("edited-back");
        let store = GrantStore::in_dir(&dir);
        let mut table = GrantTable::new();
        let id = grant_with(&mut table, Role::OWNER);
        table
            .set_role(id, 1, Role::new("viewer").unwrap(), UnixTime(2))
            .unwrap();
        table.set_role(id, 2, Role::owner(), UnixTime(3)).unwrap();
        assert!(table.grants().all(|g| g.role.as_str() == Role::OWNER));
        store.save(&table).unwrap();
        assert!(!version_2_loader_accepts(&dir));
        let loaded = store.load().unwrap();
        let g = loaded.get(id).unwrap();
        assert_eq!((g.role.as_str(), g.revision), (Role::OWNER, 3));

        // The same table kept in force by an enrollment journal.
        let mut next = table.clone();
        let new = grant_with(&mut next, Role::OWNER);
        let identity = next.get(new).unwrap().identity;
        plan_replaces(store.path(), &[Fault::BeforeRename]);
        let pending = PendingEnrollment {
            grant: new,
            identity,
            invitation: InvitationId([3; 16]),
        };
        assert!(store.save_enrollment(&table, &next, &[pending]).is_err());
        assert!(store.load_pending().unwrap().is_some());
        assert!(!version_2_loader_accepts(&dir));
        fs::remove_dir_all(&dir).unwrap();
    }

    /// The table an enrollment journal keeps in force is versioned the
    /// same way: an older helper refuses a restricted one there too.
    #[test]
    fn a_restricted_table_in_an_enrollment_journal_is_unreadable_by_an_older_helper() {
        use crate::private::faults::{plan_replaces, Fault};
        let dir = temp_dir("restricted-pending");
        let store = GrantStore::in_dir(&dir);
        let mut before = GrantTable::new();
        grant_with(&mut before, "member");
        store.save(&before).unwrap();
        let mut table = before.clone();
        let id = grant_with(&mut table, Role::OWNER);
        let identity = table.get(id).unwrap().identity;
        // The table's write fails: the journal stays, holding `before`.
        plan_replaces(store.path(), &[Fault::BeforeRename]);
        let pending = PendingEnrollment {
            grant: id,
            identity,
            invitation: InvitationId([2; 16]),
        };
        assert!(store.save_enrollment(&before, &table, &[pending]).is_err());
        assert!(store.load_pending().unwrap().is_some());
        assert!(!version_2_loader_accepts(&dir));
        assert_eq!(store.load().unwrap().grants().count(), 1);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A file written before revisions were kept loads with revision 1.
    #[test]
    fn a_grant_from_a_file_without_revisions_has_revision_1() {
        let dir = temp_dir("migrated");
        let store = GrantStore::in_dir(&dir);
        let mut table = GrantTable::new();
        let id = grant_with(&mut table, Role::OWNER);
        store.save(&table).unwrap();
        let text = fs::read_to_string(store.path()).unwrap();
        assert!(!text.contains("revision"));
        let loaded = store.load().unwrap();
        assert_eq!(loaded.get(id).unwrap().revision, 1);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_removed_grant_id_is_not_reused_after_a_restart() {
        let dir = temp_dir("grant-ids");
        let store = GrantStore::in_dir(&dir);
        let new = |identity| NewGrant {
            identity,
            name: "phone".into(),
            role: Role::owner(),
            ways: mousse_net_core::route_select::WaySet::ALL,
            authorizing_owner: OwnerRef::from_bytes([1; 16]),
            expires_at: None,
            enrolled_by: None,
        };
        let mut table = GrantTable::new();
        let a = SoftwareKey::generate(&mut os_rng()).public_key();
        let (first, _) = table.add(new(a), UnixTime(1)).unwrap();
        table.remove(first);
        store.save(&table).unwrap();
        let mut loaded = store.load().unwrap();
        assert_eq!(loaded.grants().count(), 0);
        let b = SoftwareKey::generate(&mut os_rng()).public_key();
        let (second, _) = loaded.add(new(b), UnixTime(2)).unwrap();
        assert!(second.0 > first.0, "grant id {first:?} was reused");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_tampered_grant_file_is_refused() {
        let dir = temp_dir("tampered");
        let store = GrantStore::in_dir(&dir);
        fs::write(
            store.path(),
            br#"{"version":2,"next_grant_id":1,"grants":[{"id":0,"identity":"04ff","name":"x","role":"owner","source":"local","authorizing_owner":"o","granted_at":1,"expires_at":null}],"denials":[]}"#,
        )
        .unwrap();
        assert!(store.load().is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_flow_hold_is_exclusive_until_dropped() {
        let dir = temp_dir("holds");
        let disk = FlowRecordStore::in_dir(&dir);
        let memory = MemoryFlowRecords::default();
        let stores: [&dyn FlowRecords; 2] = [&disk, &memory];
        for store in stores {
            let first = store.hold(&[1; 32]).unwrap();
            let err = store.hold(&[1; 32]).unwrap_err();
            assert!(matches!(err, NetError::Refused(_)), "{err:?}");
            // Another ticket is not held.
            let other = store.hold(&[2; 32]).unwrap();
            drop(first);
            let again = store.hold(&[1; 32]).unwrap();
            drop((again, other));
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Writers that run at once each keep their change: none writes back a
    /// list it read before another's write.
    #[test]
    fn concurrent_peer_writers_lose_nothing() {
        let dir = temp_dir("peers-race");
        let ids: Vec<String> = (0..24)
            .map(|_| hex(SoftwareKey::generate(&mut os_rng()).public_key().as_bytes()))
            .collect();
        let start = std::sync::Barrier::new(ids.len());
        std::thread::scope(|scope| {
            for id in &ids {
                let (dir, start) = (&dir, &start);
                scope.spawn(move || {
                    // Its own store value, as another process would have.
                    let store = PeerStore::in_dir(dir);
                    start.wait();
                    store
                        .upsert(PeerRecord {
                            name: "host".into(),
                            identity: id.clone(),
                            role: "owner".into(),
                            routes: Vec::new(),
                            last_route: None,
                            addresses: Vec::new(),
                            offered: Vec::new(),
                            paired_at: 1,
                        })
                        .unwrap();
                });
            }
        });
        let mut kept: Vec<String> = PeerStore::in_dir(&dir)
            .load()
            .unwrap()
            .into_iter()
            .map(|p| p.identity)
            .collect();
        kept.sort();
        let mut want = ids.clone();
        want.sort();
        assert_eq!(kept, want);
        fs::remove_dir_all(&dir).unwrap();
    }

    fn peer(id: &str, name: &str, role: &str) -> PeerRecord {
        PeerRecord {
            name: name.into(),
            identity: id.into(),
            role: role.into(),
            routes: vec!["tcp://10.0.0.2:7443".into()],
            last_route: None,
            addresses: Vec::new(),
            offered: Vec::new(),
            paired_at: 1,
        }
    }

    /// A dial that read the host's record before the host was paired
    /// again notes its route on the record as it is now: the re-pair's
    /// name and role stay, also when the two run at once.
    #[test]
    fn a_dial_never_undoes_a_re_pair_of_the_same_host() {
        let dir = temp_dir("repair-dial");
        let store = PeerStore::in_dir(&dir);
        let key = SoftwareKey::generate(&mut os_rng()).public_key();
        let id = hex(key.as_bytes());
        store.upsert(peer(&id, "old", "member")).unwrap();

        // In turn: the dial's copy is stale by the time it notes the route.
        let stale = store.load().unwrap().remove(0);
        store.upsert(peer(&id, "new", "owner")).unwrap();
        store
            .note_route(&stale.pin().unwrap(), "tcp://10.0.0.9:7443".into())
            .unwrap();
        let now = store.load().unwrap();
        assert_eq!(now.len(), 1);
        assert_eq!(
            (now[0].name.as_str(), now[0].role.as_str()),
            ("new", "owner")
        );
        assert_eq!(now[0].last_route.as_deref(), Some("tcp://10.0.0.9:7443"));

        // At once: one re-pair and several dials of the same host.
        let start = std::sync::Barrier::new(5);
        std::thread::scope(|scope| {
            let (dir, start, id) = (&dir, &start, &id);
            scope.spawn(move || {
                let store = PeerStore::in_dir(dir);
                start.wait();
                for i in 0..40 {
                    store
                        .upsert(peer(id, &format!("repair-{i}"), "owner"))
                        .unwrap();
                }
            });
            for d in 0..4 {
                scope.spawn(move || {
                    let store = PeerStore::in_dir(dir);
                    start.wait();
                    for _ in 0..40 {
                        store
                            .note_route(&key, format!("tcp://10.0.1.{d}:7443"))
                            .unwrap();
                    }
                });
            }
        });
        let now = store.load().unwrap();
        assert_eq!(now.len(), 1);
        assert_eq!(now[0].name, "repair-39");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// The folder for flow records gets its parent synced on first use in
    /// a process even when another process made it, and again after every
    /// sync that failed, until one works.
    #[test]
    fn the_flow_record_folder_is_synced_on_first_use_and_after_a_failed_sync() {
        let dir = temp_dir("joins-sync");
        let store = FlowRecordStore::in_dir(&dir);
        // Made by someone else, without a sync here.
        fs::create_dir_all(dir.join("joins")).unwrap();
        crate::private::faults::fail_syncs(&dir, 2);
        let record = JoinerRecord {
            ticket_hash: [9; 32],
            attempts_left: 3,
            outcome_pending: false,
        };
        // The first use syncs, and the failed sync fails the write; so does
        // the next, which syncs again rather than skipping it.
        for _ in 0..2 {
            assert!(store.swap(None, &record).is_err());
            assert_eq!(store.load(&[9; 32]).unwrap(), None);
        }
        // The sync works now, and the write lands.
        store.swap(None, &record).unwrap();
        assert_eq!(store.load(&[9; 32]).unwrap(), Some(record));
        fs::remove_dir_all(&dir).unwrap();
    }

    fn new_grant(identity: IdentityPublicKey, name: &str, invitation: u8) -> NewGrant {
        NewGrant {
            identity,
            name: name.into(),
            role: Role::owner(),
            ways: mousse_net_core::route_select::WaySet::ALL,
            authorizing_owner: OwnerRef::from_bytes([1; 16]),
            expires_at: None,
            enrolled_by: Some(InvitationId([invitation; 16])),
        }
    }

    /// A saved table holding a grant for `identity`, and the table after
    /// pairing that device again, which replaces its grant.
    fn re_pair(
        store: &GrantStore,
        identity: IdentityPublicKey,
    ) -> (GrantTable, GrantTable, GrantId, Vec<PendingEnrollment>) {
        let mut before = GrantTable::new();
        let (old, _) = before
            .add(new_grant(identity, "old", 1), UnixTime(1))
            .unwrap();
        store.save(&before).unwrap();
        let mut after = before.clone();
        let (new, _) = after
            .add(new_grant(identity, "new", 2), UnixTime(2))
            .unwrap();
        assert!(after.get(old).is_none());
        let pending = vec![PendingEnrollment {
            grant: new,
            identity,
            invitation: InvitationId([2; 16]),
        }];
        (before, after, old, pending)
    }

    fn names(table: &GrantTable) -> Vec<String> {
        table.grants().map(|g| g.name.clone()).collect()
    }

    /// Pairing a device again replaces its grant. When saving that fails
    /// at any step short of the clear landing (the record written or
    /// landed without its sync, the table not written or landed without
    /// its sync, the clear not written), the old grant is what a restart
    /// loads, under its own id.
    #[test]
    fn a_failed_re_pair_leaves_the_old_grant_in_force() {
        use crate::private::faults::{plan_replaces, Fault};
        let cases: [(&[Fault], &[Fault]); 5] = [
            (&[Fault::BeforeRename], &[]),
            (&[Fault::AfterRename], &[]),
            (&[Fault::None], &[Fault::BeforeRename]),
            (&[Fault::None], &[Fault::AfterRename]),
            (&[Fault::None, Fault::BeforeRename], &[]),
        ];
        for (pending_faults, table_faults) in cases {
            let dir = temp_dir("re-pair");
            let store = GrantStore::in_dir(&dir);
            let identity = SoftwareKey::generate(&mut os_rng()).public_key();
            let (before, after, old, pending) = re_pair(&store, identity);
            plan_replaces(store.pending_path(), pending_faults);
            plan_replaces(store.path(), table_faults);
            let result = store.save_enrollment(&before, &after, &pending);
            assert!(
                matches!(result, Err(EnrollmentSaveError::NotSaved(_))),
                "{pending_faults:?} {table_faults:?}: {result:?}"
            );
            let loaded = store.load().unwrap();
            assert_eq!(
                names(&loaded),
                ["old"],
                "{pending_faults:?} {table_faults:?}"
            );
            assert!(loaded.get(old).is_some());

            // A later save is what a restart loads, the record still there
            // or not: removing the old grant sticks.
            let mut later = loaded;
            later.remove(old);
            store.save(&later).unwrap();
            assert!(names(&store.load().unwrap()).is_empty());
            fs::remove_dir_all(&dir).unwrap();
        }
    }

    /// The clear landed but its sync failed: every reader sees the new
    /// table, so it is in force, and the save says it is unsettled. A save
    /// that works later keeps it.
    #[test]
    fn an_enrollment_whose_clear_landed_unsynced_is_in_force_and_unsettled() {
        use crate::private::faults::{plan_replaces, Fault};
        let dir = temp_dir("unsettled");
        let store = GrantStore::in_dir(&dir);
        let identity = SoftwareKey::generate(&mut os_rng()).public_key();
        let (before, after, _, pending) = re_pair(&store, identity);
        plan_replaces(store.pending_path(), &[Fault::None, Fault::AfterRename]);
        let result = store.save_enrollment(&before, &after, &pending);
        assert!(
            matches!(result, Err(EnrollmentSaveError::Unsettled(_))),
            "{result:?}"
        );
        assert_eq!(names(&store.load().unwrap()), ["new"]);
        store.save(&after).unwrap();
        assert_eq!(names(&store.load().unwrap()), ["new"]);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A saved enrollment is in force and the record is cleared.
    #[test]
    fn a_saved_enrollment_is_in_force() {
        let dir = temp_dir("enrolled");
        let store = GrantStore::in_dir(&dir);
        let identity = SoftwareKey::generate(&mut os_rng()).public_key();
        let (before, after, _, pending) = re_pair(&store, identity);
        store.save_enrollment(&before, &after, &pending).unwrap();
        assert_eq!(names(&store.load().unwrap()), ["new"]);
        assert!(store.load_pending().unwrap().is_none());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn peers_upsert_by_identity() {
        let dir = temp_dir("peers");
        let store = PeerStore::in_dir(&dir);
        let id = hex(SoftwareKey::generate(&mut os_rng()).public_key().as_bytes());
        let mut record = PeerRecord {
            name: "mac".into(),
            identity: id.clone(),
            role: "owner".into(),
            routes: vec!["tcp://10.0.0.2:7443".into()],
            last_route: None,
            addresses: Vec::new(),
            offered: Vec::new(),
            paired_at: 1,
        };
        store.upsert(record.clone()).unwrap();
        record.last_route = Some("tcp://10.0.0.3:7443".into());
        store.upsert(record.clone()).unwrap();
        let peers = store.load().unwrap();
        assert_eq!(peers, vec![record.clone()]);
        assert_eq!(
            record.routes_to_try(),
            vec!["tcp://10.0.0.3:7443", "tcp://10.0.0.2:7443"]
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    fn completion(
        hash: u8,
        host: &str,
        at: u64,
        relay: Option<CompletionRelay>,
    ) -> CompletionRecord {
        CompletionRecord {
            ticket_hash: hex(&[hash; 32]),
            host_identity: host.into(),
            outcome: COMPLETION_PAIRED.into(),
            peer: PeerRecord {
                name: "hostB".into(),
                identity: host.into(),
                role: "owner".into(),
                routes: vec!["tcp://10.0.0.2:7443".into()],
                last_route: Some("tcp://10.0.0.2:7443".into()),
                addresses: Vec::new(),
                offered: Vec::new(),
                paired_at: at,
            },
            approvals: Vec::new(),
            expires_at: at + 900,
            at,
            relay,
        }
    }

    fn relay_part() -> CompletionRelay {
        CompletionRelay {
            routes: vec!["relay://relay.example:443/AAAA/BBBB".into()],
            destinations: vec!["relay://relay.example:443".into()],
            join_tag: Some("5ea1ed".into()),
            tag_expires_at: 1_700_000_600,
            pairing: 1_700_000_000,
        }
    }

    /// A completion record as a helper from before the relay part writes
    /// and reads it.
    #[derive(Serialize, Deserialize)]
    struct CompletionBefore {
        ticket_hash: String,
        host_identity: String,
        outcome: String,
        peer: PeerRecord,
        approvals: Vec<Approval>,
        expires_at: u64,
        at: u64,
    }

    #[test]
    fn a_completion_record_keeps_its_relay_part_through_a_save() {
        let dir = temp_dir("done-relay");
        let store = CompletionStore::in_dir(&dir);
        let record = completion(5, "ab", 1_700_000_000, Some(relay_part()));
        store.save(&record).unwrap();
        assert_eq!(store.load(&[5; 32]).unwrap(), Some(record));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_completion_record_from_before_the_relay_part_still_loads() {
        let dir = temp_dir("done-old");
        let store = CompletionStore::in_dir(&dir);
        let record = completion(6, "ab", 1_700_000_000, None);
        let old = CompletionBefore {
            ticket_hash: record.ticket_hash.clone(),
            host_identity: record.host_identity.clone(),
            outcome: record.outcome.clone(),
            peer: record.peer.clone(),
            approvals: Vec::new(),
            expires_at: record.expires_at,
            at: record.at,
        };
        fs::create_dir_all(dir.join("joins")).unwrap();
        fs::write(store.path(&[6; 32]), serde_json::to_vec(&old).unwrap()).unwrap();
        assert_eq!(store.load(&[6; 32]).unwrap(), Some(record));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_helper_from_before_reads_a_record_with_the_relay_part() {
        let dir = temp_dir("done-new");
        let store = CompletionStore::in_dir(&dir);
        let record = completion(7, "ab", 1_700_000_000, Some(relay_part()));
        store.save(&record).unwrap();
        let bytes = fs::read(store.path(&[7; 32])).unwrap();
        let old: CompletionBefore = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(old.peer, record.peer);
        assert_eq!((old.at, old.expires_at), (record.at, record.expires_at));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_record_with_no_relay_part_is_written_as_before() {
        let dir = temp_dir("done-same");
        let store = CompletionStore::in_dir(&dir);
        store
            .save(&completion(8, "ab", 1_700_000_000, None))
            .unwrap();
        let bytes = fs::read(store.path(&[8; 32])).unwrap();
        let fields: serde_json::Map<String, serde_json::Value> =
            serde_json::from_slice(&bytes).unwrap();
        assert!(!fields.contains_key("relay"), "{fields:?}");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn deleting_a_hosts_records_is_an_error_until_the_folder_is_synced() {
        let dir = temp_dir("done-sync");
        let store = CompletionStore::in_dir(&dir);
        store
            .save(&completion(1, "ab", 100, Some(relay_part())))
            .unwrap();
        let peers = PeerStore::in_dir(&dir);
        let held = peers.lock().unwrap();
        crate::private::faults::fail_syncs(&dir.join("joins"), 1);
        assert!(store.remove_naming(&held, "ab").is_err());
        drop(held);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_disallowed_destination_leaves_only_that_hosts_records() {
        let dir = temp_dir("done-disallow");
        let store = CompletionStore::in_dir(&dir);
        let destination = "relay://relay.example:443";
        let approval = |host: &str| Approval {
            identity: host.into(),
            destination: destination.into(),
            source: "ticket".into(),
            at: 100,
        };
        let mut mine = completion(1, "ab", 100, Some(relay_part()));
        mine.approvals = vec![approval("ab")];
        let mut other = completion(2, "cd", 100, Some(relay_part()));
        other.approvals = vec![approval("cd")];
        store.save(&mine).unwrap();
        store.save(&other).unwrap();
        let peers = PeerStore::in_dir(&dir);
        let held = peers.lock().unwrap();
        store.drop_destination(&held, "ab", destination).unwrap();
        drop(held);
        let mine = store.load(&[1; 32]).unwrap().unwrap();
        assert!(mine.approvals.is_empty());
        assert!(mine.relay.unwrap().destinations.is_empty());
        assert_eq!(store.load(&[2; 32]).unwrap(), Some(other));
        fs::remove_dir_all(&dir).unwrap();
    }
}
