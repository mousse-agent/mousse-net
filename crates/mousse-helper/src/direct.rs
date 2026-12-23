//! Pair with IP on this helper (`docs/pair-with-ip-design.md` §1.4 step 9,
//! §1.6 and §4): what a joiner stores when the host's `PAIRED` arrives,
//! and the completion records `join.status` lists by invitation.
//!
//! - **Pins** ([`DirectStore`], the io joiner's `DirectPins`): under the
//!   peers lock, the completion record keyed by the invitation, which holds
//!   the whole pairing, then the host's own record (its pin, name and role,
//!   and the typed address in use as the owner's), each written durably
//!   before the join is reported paired. A crash between the two is
//!   finished at the next start, once: a pairing has a number, and one
//!   already in the host's record is never applied again.
//! - **Completion records** in `direct-joins/<invitation>.done`: listed by
//!   `join.status {}`, dropped by `join.ack {invitation}` and by a removal
//!   of the host.
//! - **The code** is never logged and never put in an error message: store
//!   errors of the joiner's records name files after the code's lookup, so
//!   they are reported in fixed words, never by their text.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use mousse_net_core::identity::IdentityPublicKey;
use mousse_net_core::pairing::{DirectAddress, DirectPaired, InvitationId};
use mousse_net_core::time::UnixTime;
use mousse_net_io::peer_state::{
    PairedPeer, PairedRoute, PeerStateLock, PeerStateStore, RouteSource,
};
use mousse_net_io::pipe::{AddrPolicy, LocalRoute};
use mousse_net_io::store::{from_versioned, hex, to_versioned, unhex, write_atomic, PeersLockHold};
use mousse_net_io::tls::DeniedCheck;
use mousse_net_io::{DirectPins, DirectRecordStore, DirectRecords, DirectSetup, NetError};
use serde::{Deserialize, Serialize};

/// The typed address as the owner route it is stored as: `tcp://<address>`.
/// `None` when the address policy never dials it (unspecified, multicast,
/// reserved and documentation ranges, loopback outside tests).
pub fn owner_route(policy: &AddrPolicy, address: &DirectAddress) -> Option<LocalRoute> {
    let route = LocalRoute::parse(&format!("tcp://{address}")).ok()?;
    (!policy.names_forbidden(&route)).then_some(route)
}

/// The typed address, parsed with the route grammar and checked against
/// the address policy as an owner route is (`peer.route.add`): what the
/// person typed counts as approved, unless it is never dialled. A name is
/// checked when it is dialled, address by address, against the policy then.
pub fn typed_address(policy: &AddrPolicy, text: &str) -> Result<DirectAddress, &'static str> {
    let address = DirectAddress::parse(text)
        .ok_or("the address is not a name or an IP address and a port")?;
    match owner_route(policy, &address) {
        Some(_) => Ok(address),
        None => Err("that address is never dialled"),
    }
}

/// This computer's name as the operating system has it, when a joiner can
/// type it ([`typable_host_name`]); whether it resolves is up to the
/// joiner's network. A failed lookup leaves it out: the pinned
/// `gethostname` panics when the Windows call fails, and the invitation
/// must still reach the app.
pub fn host_name() -> Option<String> {
    let os = std::panic::catch_unwind(gethostname::gethostname).ok()?;
    typable_host_name(os.to_str()?)
}

/// `os`, lowercased, when `join.direct` reads it as a name (`<name>:<port>`
/// by the route grammar), unless it names the joiner's own computer by
/// definition: `localhost`, `localhost.localdomain`, or a name under either
/// (RFC 6761 §6.3). Must-fail control (tests only): those are given too.
pub fn typable_host_name(os: &str) -> Option<String> {
    let address = DirectAddress::parse(&format!("{os}:1"))?;
    let name = address.name()?;
    let own = ["localhost", "localhost.localdomain"]
        .iter()
        .any(|l| name == *l || name.strip_suffix(*l).is_some_and(|n| n.ends_with('.')));
    if own && !cfg!(mousse_control = "direct-host-name-localhost") {
        return None;
    }
    Some(name.to_owned())
}

/// The version written to a completion record. A later format gets a new
/// number and reads this one.
const COMPLETION_VERSION: u32 = 1;

/// One completed Pair with IP join, kept until the app acknowledges it.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DirectCompletion {
    pub version: u32,
    /// The invitation id `I` (hex).
    pub invitation: String,
    /// The typed address, in use as the owner's.
    pub route: String,
    /// The pairing, applied to the host's record at most once.
    pub peer: PairedPeer,
}

impl DirectCompletion {
    /// As `join.status` lists it.
    pub fn json(&self) -> serde_json::Value {
        serde_json::json!({
            "invitation": self.invitation,
            "identity": self.peer.identity,
            "name": self.peer.name,
            "role": self.peer.role,
            "route": self.route,
        })
    }
}

/// The completion records in `direct-joins/` of one state directory.
#[derive(Clone, Debug)]
pub struct Completions {
    dir: PathBuf,
}

impl Completions {
    pub fn in_dir(dir: &Path) -> Self {
        Self {
            dir: dir.join("direct-joins"),
        }
    }

    fn path(&self, invitation: &InvitationId) -> PathBuf {
        self.dir.join(format!("{}.done", hex(&invitation.0)))
    }

    /// Every record that reads, oldest first.
    pub fn list(&self) -> Result<Vec<DirectCompletion>, NetError> {
        self.read(false)
    }

    /// [`Completions::list`], or an error when a file is there that cannot
    /// be read now.
    pub fn list_all(&self) -> Result<Vec<DirectCompletion>, NetError> {
        self.read(true)
    }

    fn read(&self, all: bool) -> Result<Vec<DirectCompletion>, NetError> {
        let entries = match fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(store_err(&self.dir, e)),
        };
        let mut out = Vec::new();
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(e) if all => return Err(store_err(&self.dir, e)),
                Err(_) => continue,
            };
            let name = entry.file_name();
            let Some(stem) = name.to_str().and_then(|n| n.strip_suffix(".done")) else {
                continue;
            };
            let bytes = match fs::read(entry.path()) {
                Ok(bytes) => bytes,
                Err(e) if all => return Err(store_err(&entry.path(), e)),
                Err(_) => continue,
            };
            match serde_json::from_slice::<DirectCompletion>(&bytes) {
                Ok(record) if record.version == COMPLETION_VERSION && record.invitation == stem => {
                    out.push(record)
                }
                _ => continue,
            }
        }
        out.sort_by_key(|r| r.peer.at);
        Ok(out)
    }

    /// Write `record` durably, replacing any for its invitation.
    fn save(&self, invitation: &InvitationId, record: &DirectCompletion) -> Result<(), NetError> {
        mousse_net_io::private::make_private_dir_durably(&self.dir)
            .map_err(|e| store_err(&self.dir, e))?;
        let path = self.path(invitation);
        let bytes = serde_json::to_vec_pretty(record).map_err(|e| store_err(&path, e))?;
        write_atomic(&path, &bytes)
    }

    /// Drop the record of `invitation`, durably. Returns whether there was
    /// one.
    pub fn remove(&self, invitation: &InvitationId) -> Result<bool, NetError> {
        let path = self.path(invitation);
        match fs::remove_file(&path) {
            Ok(()) => {
                mousse_net_io::private::sync_dir(&self.dir).map_err(|e| store_err(&self.dir, e))?;
                Ok(true)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(store_err(&path, e)),
        }
    }

    /// Drop every record naming the host `identity` (hex), under the peers
    /// lock: the host was removed, and `join.status` must not list it.
    pub fn remove_naming(&self, held: &impl PeersLockHold, identity: &str) -> Result<(), NetError> {
        held.check_dir(self.dir.parent().unwrap_or(Path::new(".")))?;
        for record in self.list()? {
            if record.peer.identity == identity {
                if let Some(invitation) = parse_invitation(&record.invitation) {
                    self.remove(&invitation)?;
                }
            }
        }
        Ok(())
    }
}

/// Why a fenced write was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fenced {
    /// The host was removed since the join started (`peer.forget`, or a
    /// removal of its grant here), or its removal still waits to drop its
    /// records.
    Removed,
    /// Networking is paused.
    Paused,
}

/// A fenced write's failure.
pub enum FenceError {
    /// Refused: nothing was written.
    Fenced(Fenced),
    /// Allowed, and the write itself failed.
    Write(NetError),
}

/// Decides whether a Pair with IP join may still make a durable write
/// naming a host: its pending receipt or its pin. Called under the peers
/// lock, which a removal holds while it marks the host and drops its
/// records, so every such write lands before the removal (which then drops
/// it) or is refused.
pub trait WriteFence: Send + Sync {
    /// Run `write` if the join may still write for `host`, and return
    /// `host`'s peer generation at the write (the one a path it publishes
    /// must still match).
    fn write(
        &self,
        host: &IdentityPublicKey,
        write: &mut dyn FnMut() -> Result<(), NetError>,
    ) -> Result<u64, FenceError>;
}

/// One flow's view of its fence: every durable write naming a host goes
/// through [`FlowFence::write`], and the flow remembers whether one was
/// refused and the host's generation at its last write.
pub struct FlowFence {
    fence: Option<Arc<dyn WriteFence>>,
    refused: Mutex<Option<Fenced>>,
    gens: Mutex<HashMap<IdentityPublicKey, u64>>,
}

impl FlowFence {
    pub fn new(fence: Option<Arc<dyn WriteFence>>) -> Self {
        Self {
            fence,
            refused: Mutex::new(None),
            gens: Mutex::new(HashMap::new()),
        }
    }

    /// Run `write`, naming `host`, under the peers lock `held` and the
    /// fence.
    fn write(
        &self,
        _held: &PeerStateLock<'_>,
        host: &IdentityPublicKey,
        mut write: impl FnMut() -> Result<(), NetError>,
    ) -> Result<(), NetError> {
        let Some(fence) = &self.fence else {
            return write();
        };
        match fence.write(host, &mut write) {
            Ok(gen) => {
                self.gens
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(*host, gen);
                Ok(())
            }
            Err(FenceError::Write(e)) => Err(e),
            Err(FenceError::Fenced(why)) => {
                *self.refused.lock().unwrap_or_else(|e| e.into_inner()) = Some(why);
                Err(NetError::Refused(match why {
                    Fenced::Removed => "the host was removed while the join ran".into(),
                    Fenced::Paused => "networking is paused".into(),
                }))
            }
        }
    }

    /// Why a write of this flow was refused, if one was.
    pub fn refused(&self) -> Option<Fenced> {
        *self.refused.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// `host`'s peer generation at this flow's last write naming it.
    pub fn gen_of(&self, host: &IdentityPublicKey) -> Option<u64> {
        self.gens
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(host)
            .copied()
    }
}

/// The joiner's records in one state directory, with every write of a
/// pending receipt through its flow's fence. Deleting a receipt is never
/// fenced; neither is the ledger, which names no host.
pub struct FencedRecords {
    dir: PathBuf,
    inner: DirectRecordStore,
    fence: Arc<FlowFence>,
}

impl DirectRecords for FencedRecords {
    fn hold(
        &self,
        lookup: &mousse_net_core::pairing::DirectLookup,
    ) -> Result<Option<mousse_net_io::store::FlowHold>, NetError> {
        self.inner.hold(lookup)
    }

    fn load(
        &self,
        lookup: &mousse_net_core::pairing::DirectLookup,
        address: &DirectAddress,
    ) -> Result<
        (
            Option<mousse_net_core::pairing::DirectLedger>,
            Option<mousse_net_core::pairing::DirectPending>,
        ),
        NetError,
    > {
        self.inner.load(lookup, address)
    }

    fn swap_ledger(
        &self,
        expected: Option<&mousse_net_core::pairing::DirectLedger>,
        record: &mousse_net_core::pairing::DirectLedger,
    ) -> Result<(), NetError> {
        self.inner.swap_ledger(expected, record)
    }

    fn swap_pending(
        &self,
        lookup: &mousse_net_core::pairing::DirectLookup,
        address: &DirectAddress,
        expected: Option<&mousse_net_core::pairing::DirectPending>,
        record: Option<&mousse_net_core::pairing::DirectPending>,
    ) -> Result<(), NetError> {
        // Must-fail control (tests only): receipts are written unfenced.
        let Some(r) = record.filter(|_| !cfg!(mousse_control = "direct-receipt-unfenced")) else {
            return self.inner.swap_pending(lookup, address, expected, record);
        };
        let peers = PeerStateStore::in_dir(&self.dir);
        let held = peers.lock()?;
        self.fence.write(&held, &r.host, || {
            self.inner.swap_pending(lookup, address, expected, Some(r))
        })
    }

    fn pending_slots(&self) -> Result<mousse_net_io::PendingSlots, NetError> {
        self.inner.pending_slots()
    }
}

/// The joiner's Pair with IP writes in one state directory.
pub struct DirectStore {
    dir: PathBuf,
    policy: AddrPolicy,
    fence: Arc<FlowFence>,
}

impl DirectStore {
    fn store_paired(&self, paired: &DirectPaired) -> Result<(), NetError> {
        let route = owner_route(&self.policy, &paired.address)
            .ok_or_else(|| NetError::Store("the typed address is never dialled".into()))?;
        let peers = PeerStateStore::in_dir(&self.dir);
        let held = peers.lock()?;
        let write = || self.write_paired(&held, paired, &route);
        // Must-fail control (tests only): the pin is written unfenced.
        if cfg!(mousse_control = "direct-pin-after-removal") {
            return write();
        }
        self.fence.write(&held, &paired.identity, write)
    }

    /// The completion record, then the host's record.
    fn write_paired(
        &self,
        held: &PeerStateLock<'_>,
        paired: &DirectPaired,
        route: &LocalRoute,
    ) -> Result<(), NetError> {
        let identity = hex(paired.identity.as_bytes());
        let invitation = hex(&paired.invitation.0);
        let completions = Completions::in_dir(&self.dir);
        // Stored before a crash: the same pairing, with the number it has.
        let before = completions
            .list()?
            .into_iter()
            .find(|r| r.invitation == invitation && r.peer.identity == identity);
        let record = match before {
            Some(record) => record,
            None => {
                let destination = PairedRoute {
                    ssh: None,
                    destination: route.uri(),
                    way: crate::peer::route_way(&self.policy, route),
                    active: true,
                };
                DirectCompletion {
                    version: COMPLETION_VERSION,
                    route: route.uri(),
                    peer: PairedPeer {
                        number: crate::peer::next_number(&self.dir, held, &identity)?,
                        invitation: Some(invitation.clone()),
                        identity,
                        name: paired.name.clone(),
                        role: paired.role.as_str().to_owned(),
                        at: crate::peer::now_secs(),
                        // The person typed the address: that approves it.
                        source: RouteSource::Owner,
                        routes: vec![destination.clone()],
                        reached: Some(destination),
                    },
                    invitation,
                }
            }
        };
        // Must-fail control (tests only): the pin alone, with no completion
        // record for `join.status`.
        if !cfg!(mousse_control = "direct-done-pin-only") {
            completions.save(&paired.invitation, &record)?;
        }
        crate::peer::crash_point("direct-done-saved");
        held.apply_pairing(&record.peer)?;
        Ok(())
    }
}

/// Apply every completed Pair with IP join to its host's record, under the
/// peers lock: one that stopped between the two writes is finished, and
/// the others change nothing. A host whose removal still has records to
/// drop is left out.
pub fn replay_completions(dir: &Path, held: &PeerStateLock<'_>) -> Result<(), NetError> {
    held.check_dir(dir)?;
    let leaving = ForgetJournal::in_dir(dir).load()?;
    for record in Completions::in_dir(dir).list()? {
        if !leaving.contains(&record.peer.identity) {
            held.apply_pairing(&record.peer)?;
        }
    }
    Ok(())
}

impl DirectPins for DirectStore {
    fn store(&self, paired: &DirectPaired) -> Result<(), NetError> {
        self.store_paired(paired)
    }
}

/// What one Pair with IP flow uses in `dir`: the records on disk and the
/// pins, each write naming a host through the flow's own fence (returned
/// too, for what it refused and the host's generation), the profile's
/// denied identities, and whether it may contact a host now.
pub fn setup(
    dir: &Path,
    policy: AddrPolicy,
    denied: DeniedCheck,
    fence: Option<Arc<dyn WriteFence>>,
    may_contact: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
) -> (DirectSetup, Arc<FlowFence>) {
    let fence = Arc::new(FlowFence::new(fence));
    let setup = DirectSetup {
        records: Arc::new(FencedRecords {
            dir: dir.to_path_buf(),
            inner: DirectRecordStore::in_dir(dir),
            fence: fence.clone(),
        }),
        pins: Arc::new(DirectStore {
            dir: dir.to_path_buf(),
            policy,
            fence: fence.clone(),
        }),
        denied,
        may_contact,
    };
    (setup, fence)
}

/// The hosts whose removal still has to drop their kept pending records,
/// in `direct-forget.json`: written before the drop, cleared after it. A
/// host listed here is fenced like a removed one, so a record the drop
/// could not delete pairs with nobody, also after a restart, until a retry
/// deletes it.
pub struct ForgetJournal {
    path: PathBuf,
}

/// The format of `direct-forget.json`. A later one gets a new number and
/// reads this one.
const FORGET_VERSION: u32 = 1;

#[derive(Default, Serialize, Deserialize)]
struct ForgetFile {
    hosts: Vec<String>,
}

impl ForgetJournal {
    pub fn in_dir(dir: &Path) -> Self {
        Self {
            path: dir.join("direct-forget.json"),
        }
    }

    /// The hosts listed (hex identities).
    pub fn load(&self) -> Result<Vec<String>, NetError> {
        match fs::read(&self.path) {
            Ok(bytes) => from_versioned::<ForgetFile>(FORGET_VERSION, &bytes)
                .map(|f| f.hosts)
                .map_err(|e| store_err(&self.path, e)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(store_err(&self.path, e)),
        }
    }

    fn save(&self, hosts: Vec<String>) -> Result<(), NetError> {
        let bytes = to_versioned(FORGET_VERSION, &ForgetFile { hosts })
            .map_err(|e| store_err(&self.path, e))?;
        write_atomic(&self.path, &bytes)
    }

    fn add(&self, identity: &str) -> Result<(), NetError> {
        let mut hosts = self.load()?;
        if !hosts.iter().any(|h| h == identity) {
            hosts.push(identity.to_owned());
            self.save(hosts)?;
        }
        Ok(())
    }

    fn remove(&self, identity: &str) -> Result<(), NetError> {
        let mut hosts = self.load()?;
        let before = hosts.len();
        hosts.retain(|h| h != identity);
        if hosts.len() != before {
            self.save(hosts)?;
        }
        Ok(())
    }
}

/// Delete, durably, every Pair with IP record naming the host `identity`
/// (hex): its completions and the kept pending records of joins to it,
/// under the peers lock. The host was removed, and no recovery, now or
/// after a restart, may pair with it again. The host is journaled first
/// and stays journaled, so fenced (no join stores it), until every record
/// that may name it is gone: a record that cannot be read or deleted is
/// an error, never skipped, and the drop is retried with every later one
/// and at each start.
pub fn forget_pending(
    dir: &Path,
    held: &impl PeersLockHold,
    identity: &str,
) -> Result<(), NetError> {
    held.check_dir(dir)?;
    ForgetJournal::in_dir(dir).add(identity)?;
    retry_forgets(dir, held)
}

/// Finish the drops of every journaled host (see [`forget_pending`]). The
/// hosts still journaled after an error stay fenced. Must-fail control
/// (tests only): the pending records stay.
pub fn retry_forgets(dir: &Path, held: &impl PeersLockHold) -> Result<(), NetError> {
    held.check_dir(dir)?;
    let journal = ForgetJournal::in_dir(dir);
    for identity in journal.load()? {
        Completions::in_dir(dir).remove_naming(held, &identity)?;
        if !cfg!(mousse_control = "direct-pending-outlives-removal") {
            purge_pending(dir, held, &identity)?;
        }
        journal.remove(&identity)?;
    }
    Ok(())
}

fn purge_pending(dir: &Path, held: &impl PeersLockHold, identity: &str) -> Result<(), NetError> {
    held.check_dir(dir)?;
    let records = DirectRecordStore::in_dir(dir);
    let found = records.pending_slots()?;
    if !found.unreadable.is_empty() || found.slots.iter().any(|s| s.attempt.is_none()) {
        return Err(NetError::Store(
            "a kept Pair with IP record does not read, so it may name the removed host".into(),
        ));
    }
    for slot in found.slots {
        let (_, pending) = records.load(&slot.lookup, &slot.address)?;
        if let Some(p) = pending.filter(|p| hex(p.host.as_bytes()) == identity) {
            records.swap_pending(&slot.lookup, &slot.address, Some(&p), None)?;
        }
    }
    Ok(())
}

/// Wipe the `code` field of an app or control message (a Pair with IP
/// code, or a link's 6-digit code) once it was serialized or read: the
/// string's bytes are overwritten before it is freed. Copies serde made
/// while parsing (its scratch buffer for escaped strings) are out of
/// reach.
pub fn wipe_code(value: &mut serde_json::Value) {
    use zeroize::Zeroize;
    if let Some(serde_json::Value::String(code)) = value.get_mut("code") {
        code.zeroize();
    }
}

/// A request map whose `code` field is wiped when it is dropped, however
/// the request was answered.
pub struct WipeCode(pub serde_json::Map<String, serde_json::Value>);

impl std::ops::Deref for WipeCode {
    type Target = serde_json::Map<String, serde_json::Value>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl WipeCode {
    /// The map, for a request handled on a task of its own (one with no
    /// code to wipe).
    pub fn take(mut self) -> serde_json::Map<String, serde_json::Value> {
        std::mem::take(&mut self.0)
    }
}

impl Drop for WipeCode {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        if let Some(serde_json::Value::String(code)) = self.0.get_mut("code") {
            code.zeroize();
        }
    }
}

/// An invitation id given in hex.
pub fn parse_invitation(text: &str) -> Option<InvitationId> {
    let bytes = unhex(text).ok()?;
    Some(InvitationId(bytes.try_into().ok()?))
}

fn store_err(path: &Path, e: impl std::fmt::Display) -> NetError {
    NetError::Store(format!("{}: {e}", path.display()))
}

/// Read the code from a prompt on this terminal, never from an argument or
/// the environment, so it does not land in shell history. `None` at the end
/// of input.
fn prompt_code() -> Option<zeroize::Zeroizing<String>> {
    use std::io::{BufRead, Write};
    print!("Type the code shown on the host: ");
    let _ = std::io::stdout().flush();
    let mut line = zeroize::Zeroizing::new(String::new());
    match std::io::stdin().lock().read_line(&mut line) {
        Ok(0) | Err(_) => None,
        Ok(_) => Some(line),
    }
}

/// `mousse-helper join-direct <address>`: pair with the host at the typed
/// address, the code read from a prompt. Prints where it stands, this
/// device's short id while it waits for Allow, and the host once paired;
/// a first stream (the host's build) commits the host's grant.
pub async fn join_cli(
    side: &crate::peer::CallerSide,
    address: &str,
    name: &str,
) -> Result<String, String> {
    use mousse_net_core::pairing::{DirectEnd, DirectJoinerState};
    use mousse_net_io::store::{short_id, GrantStore};
    use mousse_net_io::{DirectDialFailure, DirectJoinEvent};

    let dir = side.endpoint.dir().to_path_buf();
    let policy = side.caller.addr_policy().clone();
    let address = typed_address(&policy, address).map_err(str::to_owned)?;
    // A far end this profile denied is refused before this device's
    // certificate goes out, so a deny list that does not read stops the
    // join before anything is asked or dialled. Must-fail control (tests
    // only): taken as empty.
    let denied = match GrantStore::in_dir(&dir).load() {
        Ok(table) => Some(table),
        Err(_) if cfg!(mousse_control = "direct-cli-denied-unread") => None,
        Err(_) => {
            return Err(
                "this device's grant list could not be read, so the join was not started".into(),
            )
        }
    };
    let code = tokio::task::spawn_blocking(prompt_code)
        .await
        .ok()
        .flatten()
        .ok_or("no code was typed")?;
    // One denied before is what the owner pairs with again.
    let asked = UnixTime(crate::peer::now_secs());
    let denied: DeniedCheck = Arc::new(move |identity| {
        denied
            .as_ref()
            .is_some_and(|table| table.is_denied_since(identity, asked))
    });
    let (setup, _) = setup(&dir, policy, denied, None, None);
    let started = side
        .caller
        .join_direct(&setup, &address.to_string(), code.trim(), name);
    drop(code);
    let mut join = started.map_err(|e| e.to_string())?;
    let mine = short_id(&side.caller.identity());
    let mut watch = join.state();
    let mut shown: Option<DirectJoinerState> = None;
    let mut watching = true;
    let mut paired = None;
    loop {
        tokio::select! {
            event = join.event() => match event {
                Some(DirectJoinEvent::Paired(p)) => paired = Some(p),
                Some(DirectJoinEvent::Away) => println!("the connection dropped; reconnecting"),
                Some(_) => {}
                None => break,
            },
            changed = watch.changed(), if watching => {
                if changed.is_err() {
                    watching = false;
                    continue;
                }
                let now = *watch.borrow_and_update();
                if shown == Some(now) {
                    continue;
                }
                shown = Some(now);
                match now {
                    DirectJoinerState::Connecting => println!("connecting to {address}"),
                    DirectJoinerState::Exchanging => println!("checking the code"),
                    DirectJoinerState::AwaitingAllow => println!(
                        "waiting for Allow on the host; this device is {mine}"
                    ),
                    _ => {}
                }
            }
        }
    }
    let joined = join.finish().await.map_err(|_| {
        "a Pair with IP record could not be read or stored; nothing was paired".to_string()
    })?;
    let attempts = |left: u8| format!("{left} {} left", if left == 1 { "try" } else { "tries" });
    let text = match joined.end {
        DirectEnd::Paired => {
            let p = paired.ok_or("the pairing was not stored")?;
            let who = format!("{} ({})", crate::printable(&p.name), short_id(&p.identity));
            return Ok(match &joined.connection {
                Some(conn) => match crate::peer::host_build(conn).await {
                    Ok(build) => format!("paired with {who}, build {build}"),
                    Err(e) => format!("paired with {who} (its build: {e})"),
                },
                None => format!("paired with {who}"),
            });
        }
        DirectEnd::CodeFailed { attempts_left } => {
            format!("the code didn't work ({})", attempts(attempts_left))
        }
        DirectEnd::NotReceived { attempts_left } => format!(
            "the connection dropped before the code arrived; connect again ({})",
            attempts(attempts_left)
        ),
        DirectEnd::AttemptsExhausted => "no tries left for this code; ask for a new one".into(),
        DirectEnd::NeedsUpdate => "that computer runs an older Mousse; update it".into(),
        DirectEnd::OwnDevice => "that address is this device".into(),
        DirectEnd::Cancelled => "cancelled".into(),
        DirectEnd::Busy => "another join with this code is running on this device".into(),
        DirectEnd::Closed(Some(code)) => match code {
            mousse_net_core::ErrorCode::InvitationInvalid => {
                "no open invitation at that address; check the address and code, or ask for a new code".into()
            }
            mousse_net_core::ErrorCode::PairingDeclined => "the host owner declined".into(),
            mousse_net_core::ErrorCode::InternalError => "that computer is busy; try again".into(),
            other => format!("the connection closed ({})", other.name()),
        },
        DirectEnd::Closed(None) => match joined.dial {
            Some(DirectDialFailure::NotMousse) => "can't reach Mousse at that address".into(),
            Some(DirectDialFailure::NeedsUpdate) => {
                "that computer runs another Mousse version; update it".into()
            }
            Some(DirectDialFailure::NotFound) => {
                "can't find that computer by name; try its IP address".into()
            }
            _ => "can't reach that address".into(),
        },
        other => format!("pairing ended: {other:?}"),
    };
    Err(text)
}

#[cfg(test)]
mod tests {
    /// The name given next to the address: the OS name lowercased when a
    /// joiner can type it, never one that means the joiner's own computer,
    /// a numeric spelling or a label the route grammar refuses.
    #[test]
    fn the_host_name_is_given_only_when_it_names_this_computer_to_a_joiner() {
        use super::typable_host_name as name;
        assert_eq!(name("Office-PC").as_deref(), Some("office-pc"));
        assert_eq!(
            name("studio.example.lan").as_deref(),
            Some("studio.example.lan")
        );
        assert_eq!(name("localhostbox").as_deref(), Some("localhostbox"));
        assert_eq!(name("mylocalhost").as_deref(), Some("mylocalhost"));
        for own in [
            "localhost",
            "LocalHost",
            "box.localhost",
            "localhost.localdomain",
            "a.localhost.localdomain",
        ] {
            assert_eq!(name(own), None, "{own}");
        }
        let long_label = "a".repeat(64);
        for bad in [
            "0x7f000001",
            "127.1",
            "desk_1",
            "",
            "localhost.",
            long_label.as_str(),
        ] {
            assert_eq!(name(bad), None, "{bad}");
        }
    }

    use super::*;

    /// What the person types is a name or an IP address and a port; an IP
    /// address the policy never dials is refused at once, a name only when
    /// what it resolves to is.
    #[test]
    fn a_typed_address_is_a_name_or_an_ip_address() {
        let policy = AddrPolicy::release();
        assert_eq!(
            typed_address(&policy, " 192.168.1.20:47100 ").map(|a| a.to_text()),
            Ok("192.168.1.20:47100".to_owned())
        );
        assert_eq!(
            typed_address(&policy, "Office-PC.home.arpa:47100").map(|a| a.to_text()),
            Ok("office-pc.home.arpa:47100".to_owned())
        );
        assert!(typed_address(&policy, "office_pc:47100").is_err());
        assert!(typed_address(&policy, "0.0.0.0:47100").is_err());
    }
}
