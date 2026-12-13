//! Hosted relays from Plus (Phase 4: §B.4, §B.10, §B.11, A.7, A.8): this
//! computer as a target on the relay fleet Plus runs, beside the owner's
//! own relays.
//!
//! **Home relay.** While this endpoint is linked to Plus, the helper reads
//! the fleet (`/v1/relays`, every `MOUSSE_NET_PLUS_FLEET_REFRESH_SECS` and at
//! once when its relay cannot be reached) and keeps one home relay: a
//! registration key per handle derived from the relay seed with a salt in
//! `hosted.json`, an admission token for each handle, `REGISTER` with the
//! token and the prefetch threshold, the same allow-set as the own relays,
//! and accept legs for `INCOMING`. The newest handle on the home relay is
//! the one Plus funds: its lease driver ([`crate::plus::lease`]) asks Plus
//! for blocks, presents them with `LEASE`, and follows `LEASE_STATUS`. The
//! token is renewed with `ADMIT` halfway through its window.
//!
//! **First pick (N4).** With no home yet, the helper times TCP connects
//! (three tries each) to up to eight fleet candidates, all at once, and the
//! lowest median wins, except that a candidate Plus lists earlier whose
//! median is within max(15 ms, 20 %) of it wins instead (Plus orders about
//! as near relays by headroom). Relays Plus marks full are not candidates
//! (with every relay full, no home is taken until a fleet read lists one
//! with room), and busy ones only when no normal one connects; when none
//! connects it takes Plus's order. The samples are kept for the path
//! report.
//!
//! **Re-homing.** About every `MOUSSE_NET_PLUS_REHOME_CHECK_SECS`
//! (jittered), and at least `MOUSSE_NET_PLUS_REHOME_COOLDOWN_SECS` after
//! the last home change, a helper with no app stream open measures its
//! home and the other candidates the same way and moves (the staged move
//! below) when Plus asks it to move off its home (the `/v1/relays` hint:
//! the home is busy or full, Plus asks only a share of its hosts) and a
//! normal relay connects, or when a normal relay is nearer than the home
//! by more than max(20 ms, 30 %) on two checks in a row. An older Plus
//! sends no hints, so only the second applies.
//!
//! **Path reports (N5).** While linked, outbound paths that end are counted
//! by kind ([`crate::app::path_report`]); once per
//! `MOUSSE_NET_PLUS_PATH_REPORT_SECS` the counters and the first pick's
//! connect times go to `POST /v1/paths/report`, retried with the same
//! request id until Plus takes them (a Plus without minor 1 drops them).
//!
//! **Handle rotation (§B.4).** Every `MOUSSE_NET_HANDLE_ROTATE_SECS` a new
//! key registers with its own token; the old one stays registered and in
//! the manifest for `MOUSSE_NET_MANIFEST_OVERLAP_SECS`, keeping what it
//! holds but asking for nothing, then sends `RELEASE` and ends.
//!
//! **Moving (§B.11).** When the home relay leaves the fleet, the first other
//! relay is staged (registered, no blocks, in the manifest); the cutover
//! comes after `MOUSSE_NET_VIA_RELAY_MOVE_STAGE_SECS`, or at once if the old
//! relay is gone: the old registrations `RELEASE` and end, the old route
//! leaves the manifest, and only then is the new relay funded
//! ([`crate::plus::relay_move`]). From the cutover no new app stream opens
//! on the old relay's circuits ([`AppGates`]): a re-home cuts over only
//! with no app stream open, and none starts on a path being released.
//!
//! **Directory slots (§B.12).** A caller whose routes all fail reads the
//! host's directory slot (at most once per `MOUSSE_NET_PLUS_SLOT_READ_SECS`)
//! and keeps the manifest in it if the pinned host signed it and it is
//! newer: rotated and moved routes reach a caller that was offline through
//! the whole overlap.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use mousse_net_core::identity::{IdentityPublicKey, SoftwareKey};
use mousse_net_core::manifest::{ManifestRoute, MANIFEST_ENDPOINTS_MAX};
use mousse_net_core::relay::{RefuseReason, RelayClientKey, RelayId};
use mousse_net_core::relay_endpoint::{derive_key, RelayEndpoint, REGISTRATION_KEY_INFO};
use mousse_net_io::relay::{Proof, RelayError, TargetCommand, TargetEvent, TargetLink};
use mousse_net_io::rng::random_bytes;
use mousse_net_io::store::{hex, identity_from_hex, unhex, write_atomic, write_atomic_checked};
use mousse_net_io::{AppGate, SystemClock};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::{mpsc, watch};

use super::super::relay_store::{fixed, OldKey};
use super::{guard, limits, now, resolve, Run, Shared};
use crate::app::path_report::PathStats;
use crate::applog;
use crate::plus::client::Link;
use crate::plus::lease::{self, Registration, RelayCommand, RelayEvent, StatusEntry};
use crate::plus::relay_move::{MoveAction, RelayMove};
use crate::plus::{Failure, Plus};
use mousse_net_core::plus::{
    AdmissionToken, Block, Class, FleetLoad, PathKind, PathReport, RelayRtt,
};

/// The hosted relay state, in the endpoint's folder.
pub const HOSTED_FILE: &str = "hosted.json";

/// One hosted relay this endpoint registers on.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostedRelay {
    /// Relay id (hex).
    pub relay: String,
    /// The relay's identity key (hex, 65 bytes), from Plus's fleet.
    pub relay_key: String,
    /// Where it listens (`host:port`), from the fleet.
    pub endpoints: Vec<String>,
    /// Its region label.
    #[serde(default)]
    pub region: String,
    /// The current registration key's salt (hex).
    pub salt: String,
    /// When the current key started (rotation), or the relay was staged.
    pub since: u64,
    /// Older keys still in their overlap.
    #[serde(default)]
    pub old: Vec<OldKey>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
struct HostedFile {
    version: u32,
    /// The funded relay.
    #[serde(default)]
    home: Option<HostedRelay>,
    /// A move's new relay, while staged.
    #[serde(default)]
    staged: Option<HostedRelay>,
    /// The staged move (the new relay's id and when staging began), so a
    /// restart within the stage window still cuts over.
    #[serde(default)]
    moving: Option<MoveRecord>,
    /// When the home relay last changed (a first pick, or the cutover of a
    /// drain's move or a re-home; a cancelled move does not count):
    /// re-homes keep `PLUS_REHOME_COOLDOWN_SECS` from it. Absent in an
    /// older file: no change on record.
    #[serde(default)]
    rehomed_at: Option<u64>,
    /// The new home handle until its move event is queued. A restart
    /// before the next journal write can repeat that event.
    #[serde(default)]
    moved_for: Option<String>,
}

/// A staged relay move, as kept on disk.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
struct MoveRecord {
    /// The new relay's id (hex).
    to: String,
    /// When staging began.
    since: u64,
}

/// The hosted relays' held blocks and admission tokens, by registration
/// salt, in the endpoint's folder: what a restart needs to `RELEASE` blocks
/// from before it and to count them for prefetch.
pub const HOSTED_LEASES_FILE: &str = "hosted-leases.json";

/// One handle's held blocks.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
struct LeaseEntry {
    /// The relay (id, key and endpoints), to register there again.
    relay: String,
    relay_key: String,
    endpoints: Vec<String>,
    /// The relay boot the blocks name (hex).
    #[serde(default)]
    boot: String,
    /// The last admission token (hex): a handle holding a usable block may
    /// register again with it, also past its window (A.9 duty 10).
    #[serde(default)]
    token: Option<String>,
    /// The held blocks' signed envelopes (hex).
    #[serde(default)]
    blocks: Vec<String>,
    /// Lease ids (hex) without a confirmed local write. Re-present on the same boot.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    unsent: Vec<String>,
    /// Refused duplicates can still need release. They cannot fund new traffic.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    uncertain: Vec<String>,
    /// Lease request ids (hex) whose block was kept but that the Plus
    /// client may still store, by class code: forgotten before that class
    /// asks again on the same boot.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    settle: Vec<(u64, String)>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct LeasesFile {
    version: u32,
    #[serde(default)]
    handles: std::collections::BTreeMap<String, LeaseEntry>,
}

/// Each hosted registration's gate for app streams on the circuits it
/// brings ([`AppGate`]), by its salt: a registration is one key on one
/// relay, and a relay that is home or staged again registers with a new
/// salt, so a new gate. A cutover closes the old home's registrations'
/// gates under the admission hold that decided it, so no app stream opens
/// on a path being released (a proactive move happens only with none
/// open); its circuits keep their other streams until the release ends
/// them, and callers reach this host over its other routes. A registration
/// takes its gate when it registers and hands it to each circuit it
/// brings, so a circuit accepted late still has its own registration's.
#[derive(Default)]
pub struct AppGates(std::sync::Mutex<HashMap<String, AppGate>>);

impl AppGates {
    /// The gate of the registration with `salt` (open if it has none).
    fn of(&self, salt: &str) -> AppGate {
        guard(&self.0).entry(salt.to_owned()).or_default().clone()
    }

    /// No app stream opens on the circuits of the registration with `salt`
    /// from now on, also of one that starts later with it.
    fn retire(&self, salt: &str) {
        guard(&self.0).entry(salt.to_owned()).or_default().close();
    }

    /// The registration with `salt` ended: its circuits keep the gate they
    /// were given.
    fn forget(&self, salt: &str) {
        guard(&self.0).remove(salt);
    }
}

/// Read-change-write steps on the leases file run one at a time.
static LEASES_IO: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn leases_path(shared: &Shared) -> std::path::PathBuf {
    shared.info.state_dir.join(HOSTED_LEASES_FILE)
}

fn leases_load(shared: &Shared) -> LeasesFile {
    std::fs::read(leases_path(shared))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

/// Change the leases file; whether the change was saved.
fn leases_update(shared: &Shared, change: impl FnOnce(&mut LeasesFile)) -> bool {
    let _io = LEASES_IO.lock().unwrap_or_else(|e| e.into_inner());
    let mut file = leases_load(shared);
    change(&mut file);
    file.version = 1;
    match serde_json::to_vec(&file) {
        Ok(bytes) => match write_atomic(&leases_path(shared), &bytes) {
            Ok(()) => true,
            Err(e) => {
                applog::line(format!("hosted relays: saving held blocks failed: {e}"));
                false
            }
        },
        Err(e) => {
            applog::line(format!("hosted relays: {e}"));
            false
        }
    }
}

/// The blocks of `entry` still usable (not past their expiry, wall time).
fn live_blocks(entry: &LeaseEntry) -> Vec<Block> {
    let t = crate::peer::now_secs();
    entry
        .blocks
        .iter()
        .filter_map(|h| unhex(h).ok())
        .filter_map(|e| Block::parse(&e).ok())
        .filter(|b| b.expires_at > t)
        .collect()
}

/// The hex lease ids of stored envelopes.
fn stored_ids(list: &[String]) -> Vec<String> {
    list.iter()
        .filter_map(|h| unhex(h).ok())
        .filter_map(|b| Block::parse(&b).ok())
        .map(|b| hex(&b.lease_id))
        .collect()
}

/// Store the driver's held `blocks`. A block new here is unsent until the
/// registration reports its `LEASE` written. A block no longer held is gone
/// from both lists.
fn store_blocks(e: &mut LeaseEntry, blocks: &[Vec<u8>]) {
    let blocks: Vec<String> = blocks.iter().map(|b| hex(b)).collect();
    let before = stored_ids(&e.blocks);
    let now = stored_ids(&blocks);
    e.unsent.retain(|u| now.contains(u));
    for id in now {
        if !before.contains(&id) && !e.unsent.contains(&id) {
            e.unsent.push(id);
        }
    }
    e.blocks = blocks;
}

/// The lease request ids `stored` left to forget, for a run on `boot`:
/// on the same boot only (they name its blocks).
fn settle_marks(stored: Option<&LeaseEntry>, boot: &str) -> Vec<(Class, [u8; 16])> {
    stored
        .filter(|e| e.boot == boot)
        .map(|e| {
            e.settle
                .iter()
                .filter_map(|(c, id)| Some((Class::from_code(*c)?, fixed::<16>(id)?)))
                .collect()
        })
        .unwrap_or_default()
}

fn matching_ids(ids: &[String], adopted: &[Block]) -> Vec<[u8; 16]> {
    adopted
        .iter()
        .filter(|b| ids.contains(&hex(&b.lease_id)))
        .map(|b| b.lease_id)
        .collect()
}

/// `envelope`'s `LEASE` was written to the relay connection.
fn sent(e: &mut LeaseEntry, envelope: &[u8]) {
    if let Ok(block) = Block::parse(envelope) {
        let id = hex(&block.lease_id);
        e.unsent.retain(|u| *u != id);
    }
}

/// [`sent`] on `salt`'s stored entry.
fn mark_sent(shared: &Shared, salt: &str, envelope: &[u8]) {
    leases_update(shared, |f| {
        if let Some(e) = f.handles.get_mut(salt) {
            sent(e, envelope);
        }
    });
}

fn entry_for(relay: &HostedRelay) -> LeaseEntry {
    LeaseEntry {
        relay: relay.relay.clone(),
        relay_key: relay.relay_key.clone(),
        endpoints: relay.endpoints.clone(),
        ..LeaseEntry::default()
    }
}

/// What a registration does with blocks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Role {
    /// The newest handle on the home relay: Plus funds it.
    Funded,
    /// An older handle, or a staged relay: keeps what it holds.
    Unfunded,
    /// `RELEASE` what it holds and end.
    Release,
}

/// One relay of the fleet, as Plus lists it.
#[derive(Clone, Debug)]
struct FleetRelay {
    relay: String,
    relay_key: String,
    region: String,
    endpoints: Vec<String>,
    /// Plus's load hint (normal from an older Plus).
    load: FleetLoad,
    /// Plus asks this helper to move off this relay if it is its home.
    rehome: bool,
}

/// The hosted client's memory, in the relay state.
#[derive(Default)]
pub struct Runtime {
    /// Only after a rename whose directory sync failed. While disk may
    /// show the proposed change, all readers use the last durable state.
    before_failed_sync: Option<HostedFile>,
    /// Each running registration's role, by salt, with its relay.
    roles: HashMap<String, (String, watch::Sender<Role>)>,
    /// Salts whose registration is live.
    live: HashSet<String>,
    /// Salts whose registration has had a try since this start (whatever
    /// came of it): until then a relay is not taken for gone.
    tried: HashSet<String>,
    fleet: Option<Vec<FleetRelay>>,
    fleet_at: Option<u64>,
    /// The Plus link that read `fleet`: it vouches for nothing under
    /// another (see [`Runtime::bind_fleet`]).
    fleet_link: Option<Link>,
    /// Read the fleet again at the next step (a registration failed).
    refresh: bool,
    moving: Option<RelayMove>,
    /// Announce a live cutover once the replacement handle receives a block.
    /// A later cutover replaces this target. Unlinking clears it.
    moved_for: Option<String>,
    /// `moved_for` was taken from `hosted.json` since this start.
    moved_loaded: bool,
    /// When each host's slot was last read (caller side).
    slot_reads: HashMap<String, u64>,
    /// Path counters of the current report window (N5).
    paths: PathStats,
    /// A report not yet taken by Plus, and when to try again.
    report: Option<(PathReport, u64)>,
    /// The Plus link `paths` and `report` were counted for: none of
    /// them is sent under another (see [`Runtime::bind_report`]).
    report_link: Option<Link>,
    /// When the next re-home check is due (unset until the first fleet).
    rehome_next: Option<u64>,
    /// A nearer relay seen at the last re-home check, and on how many
    /// checks in a row.
    nearer: Option<(String, u32)>,
}

impl Runtime {
    /// Bind the report state to `link`, the current Plus link: what was
    /// counted for another link (or none) is dropped. Whether linked.
    fn bind_report(&mut self, link: Option<Link>) -> bool {
        if self.report_link != link {
            self.paths = PathStats::default();
            self.report = None;
            self.report_link = link;
        }
        link.is_some()
    }

    /// Bind the fleet to `link`, the current Plus link: a fleet read under
    /// another link (or none) is dropped, and read again for this one.
    fn bind_fleet(&mut self, link: Option<Link>) {
        if self.fleet_link != link {
            self.fleet = None;
            self.fleet_at = None;
            self.fleet_link = link;
        }
    }

    /// The fleet, if read under `link`.
    fn fleet_for(&self, link: Option<Link>) -> Option<&[FleetRelay]> {
        self.fleet
            .as_deref()
            .filter(|_| link.is_some() && self.fleet_link == link)
    }
}

/// One lease driver per handle calls this synchronously. Leave the marker
/// visible to journal writers until the event is queued. Enqueuing takes
/// the app core lock, so release the hosted lock first.
fn announce_move(hosted: &std::sync::Mutex<Runtime>, salt: &str, queue: impl FnOnce()) {
    if guard(hosted).moved_for.as_deref() != Some(salt) {
        return;
    }
    queue();
    let mut rt = guard(hosted);
    // A newer cutover may have replaced this marker while we queued.
    if rt.moved_for.as_deref() == Some(salt) {
        rt.moved_for = None;
    }
}

/// Whether this helper is linked to Plus now and its fleet, read within
/// two refresh periods, lists the relay `relay` at `destination`
/// (`relay://…`): N6's approval of a host's hosted relay, checked when the
/// manifest comes and again on every dial, so it ends with the link, with
/// the relay leaving the fleet, and with another relay key at that
/// address. Read-only.
///
/// The fleet must have been read under the current link (generation
/// included), so a relink, even to the same endpoint id, ends it at once.
pub fn fleet_lists(shared: &Shared, relay: &RelayId, destination: &str) -> bool {
    let rt = guard(&shared.relay.hosted);
    // Read under the hosted lock: ordered with every bind of the fleet.
    let link = plus_link(shared);
    let fresh = rt.fleet_at.is_some_and(|at| {
        now() <= at.saturating_add(limits().plus_fleet_refresh_secs().saturating_mul(2))
    });
    fresh
        && rt
            .fleet_for(link)
            .is_some_and(|f| fleet_has(f, &hex(&relay.0), destination))
}

/// Whether `fleet` lists the relay `relay` (its id, hex) at `destination`.
fn fleet_has(fleet: &[FleetRelay], relay: &str, destination: &str) -> bool {
    fleet.iter().any(|f| {
        f.relay == relay
            && f.endpoints
                .iter()
                .filter_map(|e| RelayEndpoint::parse(e))
                .any(|e| e.destination() == destination)
    })
}

/// How long a path report waits after a failed send.
const REPORT_RETRY_SECS: u64 = 300;

/// The current Plus link, for [`path_ended`]: taken when a path opens.
/// Report, fleet and RTT state read it while holding the hosted lock (the
/// Plus file lock is taken under it, never the other way), so the links
/// they bind to only move forward.
pub fn plus_link(shared: &Shared) -> Option<Link> {
    shared.engine.plus().and_then(|p| p.link())
}

/// An outbound path opened under Plus link `opened` ended (N5): count it
/// while still under that link. A relayed path counts as hosted when its
/// relay is in this helper's Plus fleet.
pub fn path_ended(
    shared: &Shared,
    opened: Option<Link>,
    via: Option<&mousse_net_core::relay_endpoint::RelayRoute>,
    quic: bool,
    class: Option<&str>,
    (up, down): (u64, u64),
    cause: &str,
) {
    let mut rt = guard(&shared.relay.hosted);
    let link = plus_link(shared);
    if !rt.bind_report(link) || opened != link {
        return;
    }
    let kind = if quic {
        PathKind::DirectQuic
    } else if let Some(route) = via {
        let relay = hex(&route.relay.0);
        let hosted = rt
            .fleet_for(link)
            .is_some_and(|f| f.iter().any(|r| r.relay == relay));
        if hosted {
            PathKind::HostedRelay
        } else {
            PathKind::OwnRelay
        }
    } else {
        match class {
            Some("lan") => PathKind::Lan,
            Some("tailnet") => PathKind::Tailnet,
            _ => PathKind::UserRoute,
        }
    };
    // Connect times are not measured per path yet; the report sends 0.
    rt.paths.record(now(), kind, up, down, cause, None);
}

/// Send the path report when one is due (N5).
async fn report_paths(shared: &Shared, plus: &Plus) {
    let t = now();
    let report = {
        let mut rt = guard(&shared.relay.hosted);
        let link = plus.link();
        let Some(link) = link.filter(|_| rt.bind_report(link)) else {
            return;
        };
        if rt.report.is_none() {
            let due = rt
                .paths
                .take_due(t, limits().plus_path_report_secs(), random_bytes::<32>());
            if let Some(r) = due {
                rt.report = Some((r, t));
            }
        }
        match &rt.report {
            Some((r, at)) if t >= *at => (link, r.clone()),
            _ => return,
        }
    };
    let (link, report) = report;
    let keep = match plus.paths_report(link, &report).await {
        Ok(()) => false,
        // An older Plus (minor 0) or a refusal: not worth sending again.
        Err(Failure::Plus(e)) if !e.is_transient() => {
            applog::line(format!("path report dropped: {e}"));
            false
        }
        Err(e) => {
            applog::line(format!("path report not sent yet: {e}"));
            true
        }
    };
    let mut rt = guard(&shared.relay.hosted);
    // Only the same link's same report: a relink meanwhile dropped it.
    if rt.report_link == Some(link)
        && rt
            .report
            .as_ref()
            .is_some_and(|(r, _)| r.request_id == report.request_id)
    {
        rt.report = keep.then(|| (report, t.saturating_add(REPORT_RETRY_SECS)));
    }
}

/// Fleet candidates the first home pick measures (N4).
const PICK_CANDIDATES: usize = 8;
/// TCP connects per candidate.
const PICK_TRIES: usize = 3;
/// Longest wait for one connect.
const PICK_CONNECT_TIMEOUT: Duration = Duration::from_millis(2_000);

/// One relay's measured TCP connect time (N4), for the path report (N5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RttSample {
    /// The relay id.
    pub relay: [u8; 32],
    /// Median connect time, milliseconds.
    pub median_ms: u64,
    /// Connects that succeeded.
    pub samples: u64,
}

/// The lower median of `times`.
fn median(mut times: Vec<u64>) -> Option<u64> {
    times.sort_unstable();
    times.get(times.len().checked_sub(1)? / 2).copied()
}

/// Relays about as near as the nearest: within the larger of this and
/// [`NEAR_BAND_PERCENT`] of its median, in ms. Plus lists such relays by
/// headroom, so the earliest listed of them wins.
const NEAR_BAND_MS: u64 = 15;
/// See [`NEAR_BAND_MS`].
const NEAR_BAND_PERCENT: u64 = 20;
/// A relay is clearly nearer than the home when lower by more than the
/// larger of this and [`NEARER_PERCENT`] of the home's median, in ms.
const NEARER_MS: u64 = 20;
/// See [`NEARER_MS`].
const NEARER_PERCENT: u64 = 30;
/// Checks in a row that must find the same clearly nearer relay.
const NEARER_CHECKS: u32 = 2;
/// A re-home check put off for open app streams is tried again after this.
const REHOME_BUSY_RETRY_SECS: u64 = 600;

/// Within the near band of `best` (ms).
fn near(m: u64, best: u64) -> bool {
    m <= best.saturating_add(NEAR_BAND_MS.max(best.saturating_mul(NEAR_BAND_PERCENT) / 100))
}

/// The candidate to take, in Plus's order with its medians and load
/// hints: never a full one; busy ones only when no normal one was
/// measured; among those the lowest median, unless one listed earlier is
/// within the near band of it. With none measured, the first that is not
/// full (else the first).
fn pick_index(medians: &[Option<u64>], loads: &[FleetLoad]) -> usize {
    let load = |i: usize| loads.get(i).copied().unwrap_or_default();
    let measured = |want: FleetLoad| {
        medians
            .iter()
            .enumerate()
            .filter_map(|(i, m)| m.map(|m| (i, m)))
            .filter(|(i, _)| load(*i) == want)
            .collect::<Vec<_>>()
    };
    let normal = measured(FleetLoad::Normal);
    let pool = if normal.is_empty() {
        measured(FleetLoad::Busy)
    } else {
        normal
    };
    if let Some(best) = pool.iter().map(|(_, m)| *m).min() {
        if let Some((i, _)) = pool.iter().find(|(_, m)| near(*m, best)) {
            return *i;
        }
    }
    (0..medians.len())
        .find(|i| load(*i) != FleetLoad::Full)
        .unwrap_or(0)
}

/// Whether `other` (ms) is clearly nearer than the home's `home` (ms).
fn clearly_nearer(other: u64, home: u64) -> bool {
    other < home && home - other > NEARER_MS.max(home.saturating_mul(NEARER_PERCENT) / 100)
}

/// Why a helper moves its home on its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Rehome {
    /// Plus asked it to move off its busy or full home.
    Overload,
    /// Another relay is clearly nearer.
    Nearer,
}

impl Rehome {
    fn name(self) -> &'static str {
        match self {
            Self::Overload => "overload",
            Self::Nearer => "nearer",
        }
    }
}

/// What a re-home check found: move for this reason (`target` is the best
/// normal candidate, if one connected), or not. The home's own median is
/// `home_ms`, `target_ms` the target's.
fn rehome_reason(asked: bool, home_ms: Option<u64>, target_ms: Option<u64>) -> Option<Rehome> {
    let target = target_ms?;
    if asked {
        return Some(Rehome::Overload);
    }
    home_ms
        .is_some_and(|h| clearly_nearer(target, h))
        .then_some(Rehome::Nearer)
}

/// Apply the gain threshold before breaking near ties in fleet order.
/// Otherwise a marginal candidate can hide one that clears the threshold.
fn rehome_target(
    asked: bool,
    home: Option<u64>,
    others: impl Iterator<Item = (Option<u64>, FleetLoad)>,
) -> Option<(usize, Rehome)> {
    let eligible: Vec<_> = others
        .map(|(ms, load)| {
            ms.filter(|_| load == FleetLoad::Normal && rehome_reason(asked, home, ms).is_some())
        })
        .collect();
    let i = pick_index(&eligible, &[]);
    Some((i, rehome_reason(asked, home, *eligible.get(i)?)?))
}

/// The next re-home check after `t`: between half and all of `period`.
fn rehome_after(t: u64, period: u64) -> u64 {
    let half = period.div_ceil(2);
    let r = u64::from_le_bytes(random_bytes::<8>());
    t.saturating_add(half + r % (period - half + 1))
}

/// Debug-build test hook: connect times from the JSON file
/// `MOUSSE_HELPER_TEST_RTT_FILE` names (`{"host:port": ms}`), read on every
/// measure, so a test can make one relay nearer than another on loopback.
fn test_rtt(addr: std::net::SocketAddr) -> Option<u64> {
    if !cfg!(debug_assertions) {
        return None;
    }
    let path = std::env::var_os("MOUSSE_HELPER_TEST_RTT_FILE")?;
    let map: HashMap<String, u64> = serde_json::from_slice(&std::fs::read(path).ok()?).ok()?;
    map.get(&addr.to_string()).copied()
}

/// Time up to [`PICK_TRIES`] TCP connects to `addr`; a failed connect ends
/// the tries (an unreachable relay costs one timeout, not three).
async fn connect_times(addr: std::net::SocketAddr) -> Vec<u64> {
    if let Some(ms) = test_rtt(addr) {
        return vec![ms; PICK_TRIES];
    }
    let mut out = Vec::new();
    for _ in 0..PICK_TRIES {
        let start = std::time::Instant::now();
        match tokio::time::timeout(PICK_CONNECT_TIMEOUT, tokio::net::TcpStream::connect(addr)).await
        {
            Ok(Ok(_stream)) => {
                out.push(u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX));
            }
            _ => break,
        }
    }
    out
}

/// N4: measure the first candidates of `fleet` that are not full and
/// return the index (in `fleet`) of the one to take as home; none while
/// every relay is full (a full relay takes no new homes, A.7), so the
/// helper stays without one until a fleet read lists a relay with room.
/// The samples are kept for the path report of `link`, the link `fleet`
/// was read under.
async fn pick_home(shared: &Shared, fleet: &[FleetRelay], link: Option<Link>) -> Option<usize> {
    let idx: Vec<usize> = (0..fleet.len())
        .filter(|i| fleet[*i].load != FleetLoad::Full)
        .take(PICK_CANDIDATES)
        .collect();
    if idx.is_empty() {
        applog::line("hosted relays: every relay in the fleet is full; no home yet");
        return None;
    }
    let candidates: Vec<&FleetRelay> = idx.iter().map(|i| &fleet[*i]).collect();
    let medians = measure(shared, &candidates, link).await;
    let loads: Vec<FleetLoad> = candidates.iter().map(|f| f.load).collect();
    let i = pick_index(&medians, &loads);
    applog::line(format!(
        "hosted relays: first home pick measured {} of {} candidates; took {}",
        medians.iter().filter(|m| m.is_some()).count(),
        candidates.len(),
        candidates.get(i).map_or("none", |f| f.relay.as_str())
    ));
    idx.get(i).or(idx.first()).copied()
}

/// Whether first-pick samples measured on the fleet read under
/// `fleet_link` go into the path report of `now`, the current link: only
/// when it is that same link, whatever link was current when measuring
/// began.
fn samples_belong(fleet_link: Option<Link>, now: Option<Link>) -> bool {
    fleet_link.is_some() && fleet_link == now
}

/// Time connects to each of `candidates` at once: their medians, in
/// order. With `keep` (the first pick: the link the candidates' fleet was
/// read under) the samples replace those kept for the path report, when
/// that link is still the current one: a report only carries relays of
/// its own link's fleet. A re-home check's (`None`) leave them until
/// reported.
async fn measure(
    shared: &Shared,
    candidates: &[&FleetRelay],
    keep: Option<Link>,
) -> Vec<Option<u64>> {
    let mut tasks = tokio::task::JoinSet::new();
    for (i, f) in candidates.iter().enumerate() {
        // The same address rules as registering there (§B.4).
        let mut addr = None;
        for e in f.endpoints.iter().filter_map(|e| RelayEndpoint::parse(e)) {
            if let Ok(a) = resolve(shared.caller.addr_policy(), &e, false).await {
                if let Some(first) = a.first() {
                    addr = Some(first.addr);
                    break;
                }
            }
        }
        if let Some(addr) = addr {
            tasks.spawn(async move { (i, connect_times(addr).await) });
        }
    }
    let mut medians = vec![None; candidates.len()];
    let mut samples = Vec::new();
    while let Some(done) = tasks.join_next().await {
        let Ok((i, times)) = done else { continue };
        let n = times.len() as u64;
        if let Some(m) = median(times) {
            medians[i] = Some(m);
            if let Some(relay) = fixed::<32>(&candidates[i].relay) {
                samples.push(RttSample {
                    relay,
                    median_ms: m,
                    samples: n,
                });
            }
        }
    }
    let mut rt = guard(&shared.relay.hosted);
    let link = plus_link(shared);
    // A measurement of an earlier link's fleet is dropped.
    if samples_belong(keep, link) && rt.bind_report(link) {
        let relays: Vec<RelayRtt> = samples
            .into_iter()
            .map(|s| RelayRtt {
                relay_id: s.relay,
                rtt_ms_median: s.median_ms,
                samples: s.samples,
            })
            .collect();
        // Into the window of the day they were measured.
        if !relays.is_empty() {
            rt.paths.set_relays(now(), relays);
        }
    }
    medians
}

/// A re-home check, when one is due (outside the lock: it measures): the
/// fleet index to move to and why. Not while a move is staged, within the
/// cooldown since the last home change, or while app streams are open
/// (then tried again shortly). A home missing from the fleet is the drain
/// path's.
async fn rehome_check(
    shared: &Shared,
    fleet: &[FleetRelay],
    file: &HostedFile,
    t: u64,
) -> Option<(usize, Rehome)> {
    let h = limits();
    let period = h.plus_rehome_check_secs();
    let home = file.home.as_ref()?;
    if period == 0 || file.staged.is_some() || file.moving.is_some() {
        return None;
    }
    let home_i = fleet.iter().position(|f| f.relay == home.relay)?;
    // Read before the hosted lock: `step` takes admission, then that lock.
    let streams_open = shared.admission.open_streams() > 0;
    {
        let mut rt = guard(&shared.relay.hosted);
        if rt.moving.is_some() {
            return None;
        }
        match rt.rehome_next {
            // The first check after a start comes a jittered period later.
            None => {
                rt.rehome_next = Some(rehome_after(t, period));
                return None;
            }
            Some(next) if t < next => return None,
            Some(_) => {}
        }
        rt.rehome_next = Some(rehome_after(t, period));
        if file
            .rehomed_at
            .is_some_and(|at| t < at.saturating_add(h.plus_rehome_cooldown_secs()))
        {
            return None;
        }
        if streams_open {
            rt.rehome_next = Some(t.saturating_add(REHOME_BUSY_RETRY_SECS));
            return None;
        }
    }
    // The home, then the first other candidates that are not full.
    let mut idx = vec![home_i];
    idx.extend(
        (0..fleet.len())
            .filter(|i| *i != home_i && fleet[*i].load != FleetLoad::Full)
            .take(PICK_CANDIDATES - 1),
    );
    if idx.len() < 2 {
        return None;
    }
    let candidates: Vec<&FleetRelay> = idx.iter().map(|i| &fleet[*i]).collect();
    let medians = measure(shared, &candidates, None).await;
    let target = rehome_target(
        fleet[home_i].rehome,
        medians[0],
        medians[1..]
            .iter()
            .copied()
            .zip(candidates[1..].iter().map(|f| f.load)),
    )
    .map(|(j, reason)| (idx[j + 1], reason));
    let mut rt = guard(&shared.relay.hosted);
    match target {
        Some((to, Rehome::Nearer)) => {
            let relay = fleet[to].relay.clone();
            let seen = match &rt.nearer {
                Some((r, n)) if *r == relay => n + 1,
                _ => 1,
            };
            if seen < NEARER_CHECKS {
                rt.nearer = Some((relay, seen));
                return None;
            }
            rt.nearer = None;
            Some((to, Rehome::Nearer))
        }
        Some((to, r)) => {
            rt.nearer = None;
            Some((to, r))
        }
        _ => {
            rt.nearer = None;
            None
        }
    }
}

fn file_path(shared: &Shared) -> std::path::PathBuf {
    shared.info.state_dir.join(HOSTED_FILE)
}

fn load(shared: &Shared) -> HostedFile {
    // Serialize disk reads with save and publication of the fallback.
    let rt = guard(&shared.relay.hosted);
    if let Some(previous) = &rt.before_failed_sync {
        return previous.clone();
    }
    std::fs::read(file_path(shared))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

/// How a `hosted.json` write ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Saved {
    /// Durable: readers see it now.
    Committed,
    /// Not written: the file is as it was.
    Failed,
    /// Renamed, but not made durable: readers keep the previous state and
    /// the next pass writes again.
    InPlace,
}

/// Write `hosted.json`. Nothing that depends on a change (roles, routes,
/// move events) may act on it unless it is committed.
fn save(shared: &Shared, file: &HostedFile) -> Saved {
    let mut f = file.clone();
    f.version = 1;
    let path = file_path(shared);
    let bytes = match serde_json::to_vec(&f) {
        Ok(b) => b,
        Err(e) => {
            applog::line(format!("hosted relays: {e}"));
            return Saved::Failed;
        }
    };
    let hook = shared.info.state_dir.join(SAVE_FAIL_HOOK);
    let result = if cfg!(debug_assertions) && hook.exists() {
        // Debug-build test hook: "in-place" renames and then fails the
        // sync, anything else fails before writing.
        let in_place = std::fs::read(&hook).is_ok_and(|b| b.starts_with(b"in-place"));
        if in_place {
            let _ = write_atomic(&path, &bytes);
        }
        Err(mousse_net_io::store::WriteFailure {
            error: mousse_net_io::NetError::Store("test hook".into()),
            in_place,
        })
    } else {
        write_atomic_checked(&path, &bytes)
    };
    match result {
        Ok(()) => Saved::Committed,
        Err(e) => {
            applog::line(format!("hosted relays: saving failed: {}", e.error));
            if e.in_place {
                Saved::InPlace
            } else {
                Saved::Failed
            }
        }
    }
}

/// Debug builds: while this file is in the state folder, `hosted.json`
/// writes fail (a test of the journal guard). If it reads `in-place`, the
/// rename is made and only its sync fails.
const SAVE_FAIL_HOOK: &str = "hosted.save-fails";

fn new_salt() -> String {
    hex(&random_bytes::<16>())
}

fn registration_key(shared: &Shared, salt: &str) -> Result<SoftwareKey, String> {
    let salt = unhex(salt).map_err(|e| e.to_string())?;
    derive_key(shared.relay.seed()?, REGISTRATION_KEY_INFO, &salt).map_err(|e| e.to_string())
}

fn endpoints(relay: &HostedRelay) -> Vec<RelayEndpoint> {
    relay
        .endpoints
        .iter()
        .filter_map(|e| RelayEndpoint::parse(e))
        .take(MANIFEST_ENDPOINTS_MAX)
        .collect()
}

/// The routes the hosted relays add to this host's manifest: the home
/// relay's current handle and those still in their overlap, and a staged
/// relay's handle.
pub fn manifest_routes(shared: &Shared) -> Vec<ManifestRoute> {
    let file = load(shared);
    let t = now();
    let mut routes = Vec::new();
    for relay in file.home.iter().chain(file.staged.iter()) {
        let Ok(key) = identity_from_hex(&relay.relay_key) else {
            continue;
        };
        let eps = endpoints(relay);
        if eps.is_empty() {
            continue;
        }
        let id = RelayId::of(&key);
        let salts = std::iter::once(relay.salt.clone()).chain(
            relay
                .old
                .iter()
                .filter(|o| o.until > t)
                .map(|o| o.salt.clone()),
        );
        for salt in salts {
            let Ok(reg) = registration_key(shared, &salt) else {
                continue;
            };
            routes.push(ManifestRoute {
                relay_key: key,
                endpoints: eps.clone(),
                handle: RelayClientKey::new(reg).handle(&id),
                region: relay.region.clone(),
            });
        }
    }
    routes
}

/// The approved destination of a hosted relay, by id.
pub fn destination_of(shared: &Shared, relay: &str) -> Option<String> {
    let file = load(shared);
    file.home
        .iter()
        .chain(file.staged.iter())
        .find(|r| r.relay == relay)
        .and_then(|r| endpoints(r).into_iter().next())
        .map(|e| e.destination())
}

/// Keep the hosted relays while Plus is set up and linked. Runs for the
/// life of the channel.
pub async fn run(shared: Arc<Shared>) {
    if shared.relay.seed().is_err() {
        return;
    }
    let mut tick = tokio::time::interval(crate::limits::ms(limits().via_relay_check_ms()));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Recheck stored approvals on a new fleet, expiry or unlink. Most
    // registration ticks need no peer-file reads or signature checks.
    let mut checked = None;
    loop {
        tick.tick().await;
        let plus = shared.engine.plus().filter(|p| p.is_linked());
        let current = if let Some(plus) = plus {
            // A relink since the last tick (even to the same id) drops the
            // old fleet before anything reads it; `step` reads it again.
            let link = {
                let mut rt = guard(&shared.relay.hosted);
                let link = plus.link();
                rt.bind_fleet(link);
                link
            };
            step(&shared, plus).await;
            let Some(at) = ({
                let rt = guard(&shared.relay.hosted);
                rt.fleet_at.filter(|_| rt.fleet_link == link)
            }) else {
                // Before the first fleet read, membership is unknown.
                continue;
            };
            let until = at.saturating_add(limits().plus_fleet_refresh_secs().saturating_mul(2));
            (now() <= until).then_some((link, at))
        } else {
            stop_all(&shared);
            None
        };
        // Checked only once it went through: a file that could not be
        // read or saved is tried again next tick.
        if checked != Some(current) && super::fleet_transition(&shared) {
            checked = Some(current);
        }
        if let Some(plus) = plus {
            report_paths(&shared, plus).await;
        }
    }
}

fn stop_all(shared: &Shared) {
    let mut rt = guard(&shared.relay.hosted);
    for (_, role) in rt.roles.values() {
        role.send_replace(Role::Release);
    }
    rt.bind_fleet(None);
    rt.moved_for = None;
    rt.bind_report(None);
}

async fn read_fleet(shared: &Shared, plus: &Plus) {
    let t = now();
    let due = {
        let rt = guard(&shared.relay.hosted);
        rt.refresh
            || rt
                .fleet_at
                .is_none_or(|at| t >= at.saturating_add(limits().plus_fleet_refresh_secs()))
    };
    if !due {
        return;
    }
    let Some(link) = ({
        let mut rt = guard(&shared.relay.hosted);
        let link = plus.link();
        rt.bind_fleet(link);
        link
    }) else {
        return;
    };
    match plus.relays(link).await {
        Ok(list) => {
            let fleet = list
                .into_iter()
                .filter_map(|e| {
                    let key = identity_from_hex(&hex(&e.identity_key)).ok()?;
                    Some(FleetRelay {
                        relay: hex(&RelayId::of(&key).0),
                        relay_key: hex(key.as_bytes()),
                        region: e.region,
                        endpoints: e.endpoints,
                        load: e.load,
                        rehome: e.rehome,
                    })
                })
                .collect();
            let mut rt = guard(&shared.relay.hosted);
            // A fleet read under an earlier link vouches for nothing now.
            let now_link = plus.link();
            rt.bind_fleet(now_link);
            if now_link != Some(link) {
                return;
            }
            rt.fleet = Some(fleet);
            rt.fleet_at = Some(t);
            rt.refresh = false;
        }
        Err(e) => applog::line(format!("hosted relays: reading the fleet failed: {e}")),
    }
}

fn new_relay(f: &FleetRelay, t: u64) -> HostedRelay {
    HostedRelay {
        relay: f.relay.clone(),
        relay_key: f.relay_key.clone(),
        endpoints: f.endpoints.clone(),
        region: f.region.clone(),
        salt: new_salt(),
        since: t,
        old: Vec::new(),
    }
}

/// Stage a move of the home relay to `next` (§B.11): registered, no
/// blocks, in the manifest; funded only after the cutover, once the old
/// relay released what it holds. The re-home cooldown starts at the
/// cutover, not here: a cancelled move does not count.
fn stage_move(file: &mut HostedFile, rt: &mut Runtime, next: &FleetRelay, t: u64, stage_secs: u64) {
    let staged = new_relay(next, t);
    let mut mv = RelayMove::new(stage_secs);
    let to = fixed::<32>(&staged.relay).unwrap_or_default();
    mv.staged(to, t);
    rt.moving = Some(mv);
    file.moving = Some(MoveRecord {
        to: staged.relay.clone(),
        since: t,
    });
    file.staged = Some(staged);
}

/// Whether the staged move's target is no longer good: not in the fleet,
/// listed with another key or endpoints, or full. A drain can keep
/// a full target when there is no other relay with room.
fn staged_target_failed(
    fleet: &[FleetRelay],
    home: Option<&HostedRelay>,
    staged: &HostedRelay,
) -> bool {
    let Some(entry) = fleet.iter().find(|f| f.relay == staged.relay) else {
        return true;
    };
    // Another key or other endpoints than were staged and advertised: the
    // staged route is not what Plus lists now. A load hint alone is not this.
    if entry.relay_key != staged.relay_key || entry.endpoints != staged.endpoints {
        return true;
    }
    if entry.load != FleetLoad::Full {
        return false;
    }
    let home = home.map(|h| h.relay.as_str());
    let home_listed = fleet.iter().any(|f| Some(f.relay.as_str()) == home);
    home_listed
        || fleet.iter().any(|f| {
            f.relay != staged.relay && Some(f.relay.as_str()) != home && f.load != FleetLoad::Full
        })
}

/// Replay a pending notification when the current home acquires or adopts
/// blocks. Stored blocks alone cannot tell us whether the event was queued.
fn pending_moved(file: &HostedFile) -> Option<String> {
    file.moved_for
        .clone()
        .filter(|salt| file.home.as_ref().is_some_and(|h| &h.salt == salt))
}

/// Whether a staged move may advance now. Only on a fleet read within the
/// refresh period (the target was checked against it above). A drain (the
/// home left the fleet) goes on once the target is live, or at once when
/// the old relay is gone. A proactive re-home (the home still listed) waits
/// for a live target and for app streams to close. A listed home that only
/// lost its registration for a while is not a failover.
fn may_advance(
    fleet_current: bool,
    home_listed: bool,
    home_gone: bool,
    target_ready: bool,
    streams_open: bool,
) -> bool {
    if !fleet_current {
        return false;
    }
    if home_listed {
        target_ready && !streams_open
    } else {
        target_ready || home_gone
    }
}

/// One pass: the fleet, the home relay, a move, rotation and overlaps,
/// then the registrations that should run.
async fn step(shared: &Arc<Shared>, plus: &Arc<Plus>) {
    read_fleet(shared, plus).await;
    let (link, fleet) = {
        let rt = guard(&shared.relay.hosted);
        let link = plus.link();
        let Some(fleet) = rt.fleet_for(link) else {
            return;
        };
        (link, fleet.to_vec())
    };
    let t = now();
    let h = limits();
    let mut file = load(shared);
    // N4: no home yet, so measure the candidates (outside the lock).
    let first_pick = match file.home {
        None if !fleet.is_empty() => pick_home(shared, &fleet, link).await,
        _ => None,
    };
    // Re-homing, when a check is due (it measures too).
    let rehome = rehome_check(shared, &fleet, &file, t).await;
    // Measurements may have spanned a fleet refresh deadline.
    let t = now();
    let before = file.clone();
    let mut events = Vec::new();
    let mut cut_over = false;
    // With a move staged, hold app stream admission until this pass is
    // committed, so the zero-stream test of a proactive cutover still holds
    // when the routes change. Lock order: admission, then hosted. Nothing
    // below awaits while it is held.
    let hold = file
        .staged
        .is_some()
        .then(|| shared.admission.hold_app_streams());
    let streams_open = match &hold {
        Some(h) => h.app_streams() > 0,
        None => shared.admission.open_streams() > 0,
    };
    let committed = {
        let mut rt = guard(&shared.relay.hosted);
        // A relink during measurement invalidates this fleet decision.
        if plus.link() != link || rt.fleet_link != link {
            return;
        }
        // After a start: a pending "moved" carries on while its handle is
        // still the home's.
        if !std::mem::replace(&mut rt.moved_loaded, true) {
            rt.moved_for = pending_moved(&file);
        }
        let undo = (rt.moving.clone(), rt.moved_for.clone());
        if file.home.is_none() {
            file.home = first_pick
                .and_then(|i| fleet.get(i))
                .map(|f| new_relay(f, t));
            if file.home.is_some() {
                file.rehomed_at = Some(t);
            }
        }
        // A move staged before a restart carries on where it was.
        if rt.moving.is_none() {
            if let (Some(m), Some(_)) = (&file.moving, &file.staged) {
                if let Some(to) = fixed::<32>(&m.to) {
                    rt.moving = Some(RelayMove::resume(
                        h.via_relay_move_stage_secs(),
                        to,
                        m.since,
                    ));
                }
            }
        }
        // A staged target no longer good is not moved to: gone from the
        // fleet, or full (for a drain, only while a relay that is not full
        // could take its place). The move is cancelled (its registration
        // holds no blocks; it ends) and the old relay stays home; the
        // drain below or the next re-home check picks again.
        if let Some(staged) = file.staged.clone() {
            if staged_target_failed(&fleet, file.home.as_ref(), &staged) {
                applog::line(format!(
                    "hosted relays: the move to {} is cancelled (no longer in the fleet, or full)",
                    staged.relay
                ));
                events.push(json!({"ev": "plus.relay.move_cancelled", "to": staged.relay}));
                file.staged = None;
                file.moving = None;
                rt.moving = None;
                // A re-home looks again soon (a drain restages below).
                rt.rehome_next = Some(t);
            }
        }
        // The home relay left the fleet: stage the first other one that
        // is not full (else the first other one).
        if let Some(home) = file.home.clone() {
            let listed = fleet.iter().any(|f| f.relay == home.relay);
            if !listed && file.staged.is_none() {
                let others = || fleet.iter().filter(|f| f.relay != home.relay);
                if let Some(next) = others()
                    .find(|f| f.load != FleetLoad::Full)
                    .or_else(|| others().next())
                {
                    stage_move(&mut file, &mut rt, next, t, h.via_relay_move_stage_secs());
                }
            }
            // A re-home: the same staged move, with the old relay still
            // listed (it keeps its registrations until the cutover).
            // App streams opened while the check measured: later.
            let rehome = rehome.filter(|_| {
                if streams_open {
                    rt.rehome_next = Some(t.saturating_add(REHOME_BUSY_RETRY_SECS));
                }
                !streams_open
            });
            if let Some((i, why)) = rehome {
                let next = fleet.get(i).filter(|f| f.relay != home.relay);
                if let (Some(next), true) = (next, listed && file.staged.is_none()) {
                    applog::line(format!(
                        "hosted relays: re-homing from {} to {} ({})",
                        home.relay,
                        next.relay,
                        why.name()
                    ));
                    events.push(json!({
                        "ev": "plus.relay.rehoming",
                        "from": home.relay,
                        "to": next.relay,
                        "reason": why.name(),
                    }));
                    stage_move(&mut file, &mut rt, next, t, h.via_relay_move_stage_secs());
                }
            }
        }
        // Cut over when the stage ends, or at once if the old relay is gone:
        // none of its registrations is live, and one has had a try since
        // this start (after a restart nothing is live yet).
        let home_listed = file
            .home
            .as_ref()
            .is_some_and(|home| fleet.iter().any(|f| f.relay == home.relay));
        let home_gone = !home_listed
            && file.home.as_ref().is_some_and(|home| {
                let salts = || std::iter::once(&home.salt).chain(home.old.iter().map(|o| &o.salt));
                !salts().any(|s| rt.live.contains(s)) && salts().any(|s| rt.tried.contains(s))
            });
        // While the old relay is up, the timer cuts over only to a target
        // whose registration is live: a target that is down keeps the old
        // relay home (and funded) until it is back or Plus drops it.
        let target_ready = file
            .staged
            .as_ref()
            .is_some_and(|s| rt.live.contains(&s.salt));
        let fleet_current = rt
            .fleet_at
            .is_some_and(|at| t < at.saturating_add(h.plus_fleet_refresh_secs()));
        if file.staged.is_some() && !fleet_current {
            rt.refresh = true;
        }
        let may_tick = may_advance(
            fleet_current,
            home_listed,
            home_gone,
            target_ready,
            streams_open,
        );
        if let (Some(home), Some(mv), true) = (file.home.clone(), rt.moving.as_mut(), may_tick) {
            for action in mv.tick(t, home_gone) {
                match action {
                    // The old relay's handles are no longer wanted: their
                    // registrations release what they hold (kept on disk,
                    // so a restart now still releases it) and end.
                    MoveAction::ReleaseOld => {}
                    MoveAction::DropOldRoute => {
                        if let Some(mut staged) = file.staged.take() {
                            staged.since = t;
                            file.home = Some(staged);
                            // The re-home cooldown runs from a done move.
                            file.rehomed_at = Some(t);
                        }
                        file.moving = None;
                        cut_over = true;
                    }
                    MoveAction::Interrupted => {
                        events.push(json!({"ev": "plus.relay.moving", "from": home.relay}));
                    }
                    // Plus funds the new home once no other relay holds
                    // unfinished blocks (`ensure_runs`).
                    MoveAction::FundNew(_) => {}
                    #[cfg(test)]
                    MoveAction::Done(_) => {}
                }
            }
            if cut_over {
                rt.moving = None;
                // Say "moved" at the new home's first block (see `hold`).
                rt.moved_for = file.home.as_ref().map(|h| h.salt.clone());
            }
        }
        // Rotation, and the end of old handles' overlaps.
        if let Some(home) = file.home.as_mut() {
            if file.staged.is_none() && t >= home.since.saturating_add(h.handle_rotate_secs()) {
                let old = std::mem::replace(&mut home.salt, new_salt());
                // A rotation before the move is funded: the newest handle
                // is the one Plus funds, so it carries the announcement.
                if rt.moved_for.as_deref() == Some(old.as_str()) {
                    rt.moved_for = Some(home.salt.clone());
                }
                home.old.push(OldKey {
                    salt: old,
                    until: t.saturating_add(h.manifest_overlap_secs()),
                });
                home.since = t;
            }
            // Overlap over: the old handle leaves the manifest; its
            // registration releases what it holds and ends.
            home.old.retain(|o| o.until > t);
        }
        file.moved_for = rt.moved_for.clone();
        // Keep the old state visible to grant callbacks until the move
        // is durable. A failed write cannot publish a new target.
        let saved = if file == before && rt.before_failed_sync.is_none() {
            Saved::Committed
        } else {
            save(shared, &file)
        };
        if saved == Saved::Committed {
            rt.before_failed_sync = None;
            // Still under the hold: the old home's circuits take no new
            // app stream from here on (see `AppGates`).
            if cut_over {
                if let Some(old) = before.home.as_ref() {
                    for salt in std::iter::once(&old.salt).chain(old.old.iter().map(|o| &o.salt)) {
                        shared.relay.gates.retire(salt);
                    }
                }
            }
            true
        } else {
            if saved == Saved::InPlace {
                rt.before_failed_sync = Some(before);
            }
            (rt.moving, rt.moved_for) = undo;
            if rehome.is_some() {
                rt.rehome_next = Some(t);
            }
            false
        }
    };
    drop(hold);
    if !committed {
        // `load` gives the last committed state, also after an in-place
        // write, so roles and routes stay as they were.
        ensure_runs(shared, plus, &load(shared));
        return;
    }
    if cut_over
        && cfg!(debug_assertions)
        && std::env::var("MOUSSE_HELPER_TEST_EXIT_AT_CUTOVER").as_deref() == Ok("1")
    {
        // Debug-build test hook: stop as a crash would, right after the
        // cutover is on disk and before any `RELEASE` is sent.
        applog::line("test hook: exiting at the cutover");
        std::process::exit(0);
    }
    for e in events {
        shared.event(e);
    }
    ensure_runs(shared, plus, &file);
    super::rebuild_manifest(shared);
}

/// The salts a hosted run is wanted for now: the home relay's current and
/// overlapping handles and a staged relay's.
fn wanted_salts(file: &HostedFile) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(home) = &file.home {
        out.push(home.salt.clone());
        out.extend(home.old.iter().map(|o| o.salt.clone()));
    }
    if let Some(staged) = &file.staged {
        out.push(staged.salt.clone());
    }
    out
}

/// The salts of registrations kept only to release what they hold: no
/// longer the home's (current or in its rotation overlap) nor the staged
/// one's. Classified by salt, not relay: a relay that is home or staged
/// again under a new salt does not reopen an old registration there.
fn release_only_salts(file: &HostedFile, wanted: &[(HostedRelay, String, Role)]) -> Vec<String> {
    let live = wanted_salts(file);
    wanted
        .iter()
        .filter(|(_, salt, role)| *role == Role::Release && !live.contains(salt))
        .map(|(_, salt, _)| salt.clone())
        .collect()
}

/// Start the registrations that should run and give each its role. A
/// handle no longer wanted that still holds blocks (an old relay after a
/// cutover, an old handle after its overlap, also from before a restart)
/// registers to `RELEASE` them; any other run no longer wanted releases
/// and ends. The home relay always asks for blocks, and Plus funds it
/// only once no other relay holds unfinished ones (A.8: one funded relay).
fn ensure_runs(shared: &Arc<Shared>, plus: &Arc<Plus>, file: &HostedFile) {
    let wanted_now = wanted_salts(file);
    let leases = leases_load(shared);
    // Forget handles that hold nothing and are not wanted.
    let gone: Vec<String> = leases
        .handles
        .iter()
        .filter(|(salt, e)| !wanted_now.contains(salt) && live_blocks(e).is_empty())
        .map(|(salt, _)| salt.clone())
        .collect();
    if !gone.is_empty() {
        let running: HashSet<String> = guard(&shared.relay.hosted).roles.keys().cloned().collect();
        leases_update(shared, |f| {
            for salt in &gone {
                if !running.contains(salt) {
                    f.handles.remove(salt);
                }
            }
        });
    }
    let mut wanted: Vec<(HostedRelay, String, Role)> = Vec::new();
    for (salt, e) in &leases.handles {
        if !wanted_now.contains(salt) && !live_blocks(e).is_empty() {
            let relay = HostedRelay {
                relay: e.relay.clone(),
                relay_key: e.relay_key.clone(),
                endpoints: e.endpoints.clone(),
                region: String::new(),
                salt: salt.clone(),
                since: 0,
                old: Vec::new(),
            };
            wanted.push((relay, salt.clone(), Role::Release));
        }
    }
    if let Some(home) = &file.home {
        // A retired relay can leave locally valid blocks on disk. Ask now
        // and let Plus enforce the one-relay limit with `cap_reached`.
        wanted.push((home.clone(), home.salt.clone(), Role::Funded));
        for o in &home.old {
            wanted.push((home.clone(), o.salt.clone(), Role::Unfunded));
        }
    }
    if let Some(staged) = &file.staged {
        let role = if RelayMove::fund_while_staged() {
            Role::Funded
        } else {
            Role::Unfunded
        };
        wanted.push((staged.clone(), staged.salt.clone(), role));
    }
    // Gates live in memory: after a restart a registration kept only to
    // release its blocks is closed again before it serves a circuit.
    for salt in release_only_salts(file, &wanted) {
        shared.relay.gates.retire(&salt);
    }
    let mut start = Vec::new();
    {
        let rt = guard(&shared.relay.hosted);
        for (salt, (_, role)) in rt.roles.iter() {
            let next = match wanted.iter().find(|(_, s, _)| s == salt) {
                Some((_, _, r)) => *r,
                None => Role::Release,
            };
            if *role.borrow() != Role::Release {
                role.send_if_modified(|r| {
                    let changed = *r != next;
                    *r = next;
                    changed
                });
            }
        }
        for (relay, salt, role) in wanted {
            if !rt.roles.contains_key(&salt) {
                start.push((relay, salt, role));
            }
        }
    }
    for (relay, salt, role) in start {
        start_run(shared, plus, &relay, salt, role);
    }
}

fn start_run(
    shared: &Arc<Shared>,
    plus: &Arc<Plus>,
    relay: &HostedRelay,
    salt: String,
    role: Role,
) {
    let Ok(key) = registration_key(shared, &salt) else {
        return;
    };
    let (role_tx, role_rx) = watch::channel(role);
    let (commands, commands_rx) = mpsc::unbounded_channel();
    let task = tokio::spawn(registration(
        shared.clone(),
        plus.clone(),
        relay.clone(),
        salt.clone(),
        key,
        role_rx,
        commands_rx,
    ));
    guard(&shared.relay.runs)
        .entry(relay.relay.clone())
        .or_default()
        .push(Run {
            salt: salt.clone(),
            commands,
            task: task.abort_handle(),
        });
    guard(&shared.relay.hosted)
        .roles
        .insert(salt, (relay.relay.clone(), role_tx));
}

/// One hosted registration (one key on one relay), kept up until it
/// releases or its role sender goes.
async fn registration(
    shared: Arc<Shared>,
    plus: Arc<Plus>,
    relay: HostedRelay,
    salt: String,
    key: SoftwareKey,
    mut role: watch::Receiver<Role>,
    mut commands: mpsc::UnboundedReceiver<TargetCommand>,
) {
    let h = limits();
    let first_wait = crate::limits::ms(h.via_relay_retry_first_ms());
    let longest = crate::limits::ms(h.via_relay_retry_max_ms());
    let mut wait = first_wait;
    let reg_key = Arc::new(RelayClientKey::new(key.clone()));
    let id = fixed::<32>(&relay.relay).map(RelayId);
    let kept = leases_load(&shared).handles.get(&salt).cloned();
    let mut token: Option<AdmissionToken> = kept
        .as_ref()
        .and_then(|e| e.token.as_deref())
        .and_then(|t| unhex(t).ok())
        .and_then(|t| AdmissionToken::parse(&t).ok());
    while let Some(id) = id {
        let releasing = *role.borrow() == Role::Release;
        let holds = leases_load(&shared)
            .handles
            .get(&salt)
            .is_some_and(|e| !live_blocks(e).is_empty());
        if releasing && !holds {
            break;
        }
        let t = crate::peer::now_secs();
        // A handle that holds a usable block may register with its token
        // past the window (A.9 duty 10): enough to release.
        let usable = token
            .as_ref()
            .is_some_and(|tk| tk.not_after > t || (releasing && holds));
        if !usable {
            match plus.admission(&id.0, &key).await {
                Ok(tk) => {
                    keep_token(&shared, &relay, &salt, &tk);
                    token = Some(tk);
                }
                Err(e) => {
                    applog::line(format!("hosted relay: no admission token: {e}"));
                    guard(&shared.relay.hosted).tried.insert(salt.clone());
                    let pause = e.retry_after().unwrap_or(wait);
                    tokio::time::sleep(pause).await;
                    wait = (wait * 2).min(longest);
                    continue;
                }
            }
        }
        let Some(tk) = token.clone() else { continue };
        match register(&shared, &relay, id, reg_key.clone(), tk.envelope.clone()).await {
            Ok(link) => {
                wait = first_wait;
                guard(&shared.relay.hosted).tried.insert(salt.clone());
                let end = hold(
                    &shared,
                    &plus,
                    &relay,
                    &salt,
                    &key,
                    link,
                    &mut role,
                    &mut commands,
                    &mut token,
                )
                .await;
                applog::line(format!("hosted relay registration ended: {end}"));
                if *role.borrow() == Role::Release
                    && leases_load(&shared)
                        .handles
                        .get(&salt)
                        .is_none_or(|e| live_blocks(e).is_empty())
                {
                    break;
                }
                // Closed unfunded past the token's window: a new token.
                if matches!(end, RelayError::Closed(Some(4004))) {
                    token = None;
                }
            }
            // Refused for `not before`, or before the relay's first Plus
            // answer: the same token a moment later (A.9 duty 9).
            Err(RelayError::Refused(RefuseReason::Admission)) => {
                tokio::time::sleep(crate::limits::ms(h.plus_not_before_retry_ms())).await;
                continue;
            }
            Err(e) => {
                applog::line(format!("hosted relay {}: {e}", relay.relay));
                let mut rt = guard(&shared.relay.hosted);
                rt.refresh = true;
                rt.tried.insert(salt.clone());
            }
        }
        tokio::time::sleep(wait).await;
        wait = (wait * 2).min(longest);
    }
    // Gone: forget the run.
    shared.relay.gates.forget(&salt);
    {
        let mut rt = guard(&shared.relay.hosted);
        rt.live.remove(&salt);
        rt.roles.remove(&salt);
    }
    let mut runs = guard(&shared.relay.runs);
    if let Some(list) = runs.get_mut(&relay.relay) {
        list.retain(|r| r.salt != salt);
        if list.is_empty() {
            runs.remove(&relay.relay);
        }
    }
}

/// Keep `token` as `salt`'s last admission token.
fn keep_token(shared: &Shared, relay: &HostedRelay, salt: &str, token: &AdmissionToken) {
    leases_update(shared, |f| {
        let e = f
            .handles
            .entry(salt.to_owned())
            .or_insert_with(|| entry_for(relay));
        e.token = Some(hex(&token.envelope));
    });
}

async fn register(
    shared: &Shared,
    relay: &HostedRelay,
    id: RelayId,
    key: Arc<RelayClientKey>,
    token: Vec<u8>,
) -> Result<TargetLink, RelayError> {
    let threshold = u8::try_from(limits().plus_prefetch_percent()).unwrap_or(50);
    let mut last = RelayError::Unreachable;
    for endpoint in endpoints(relay) {
        // A Plus relay is a peer-supplied destination for nobody: the host
        // registers there, so only public or tailnet addresses (debug
        // builds also take loopback).
        let addrs = match resolve(shared.caller.addr_policy(), &endpoint, false).await {
            Ok(a) => a,
            Err(e) => {
                last = e;
                continue;
            }
        };
        for addr in addrs {
            let proof = Proof::Hosted {
                token: token.clone(),
                threshold,
            };
            match super::register_target(shared, &addr, id, key.clone(), proof).await {
                Ok(link) => return Ok(link),
                Err(e) => last = e,
            }
        }
    }
    Err(last)
}

fn status_entry(e: &mousse_net_core::relay::msg::LeaseStatusEntry) -> Option<StatusEntry> {
    Some(StatusEntry {
        lease_id: e.lease,
        class: Class::from_code(e.class as u64)?,
        used: e.used,
        bytes: e.bytes,
        state: e.state,
    })
}

/// When to renew a token: halfway through its window.
fn renew_in(token: &AdmissionToken) -> Duration {
    let t = crate::peer::now_secs();
    let at = token.not_before + token.not_after.saturating_sub(token.not_before) / 2;
    Duration::from_secs(at.saturating_sub(t).max(1))
}

/// Keep one live hosted registration until it ends, or until it released
/// what it held.
#[allow(clippy::too_many_arguments)]
async fn hold(
    shared: &Arc<Shared>,
    plus: &Arc<Plus>,
    relay: &HostedRelay,
    salt: &str,
    key: &SoftwareKey,
    link: TargetLink,
    role: &mut watch::Receiver<Role>,
    commands: &mut mpsc::UnboundedReceiver<TargetCommand>,
    token: &mut Option<AdmissionToken>,
) -> RelayError {
    let h = limits();
    let id = link.handle();
    let reg = Registration {
        relay_id: fixed::<32>(&relay.relay).unwrap_or_default(),
        boot_id: link.boot_id(),
        handle: id,
    };
    guard(&shared.relay.hosted).live.insert(salt.to_owned());
    // This registration's gate, handed to every circuit it brings.
    let gate = shared.relay.gates.of(salt);
    let (events_tx, mut events) = mpsc::unbounded_channel();
    let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
    let run = link.run(
        shared.relay.allow.subscribe(),
        cmd_rx,
        events_tx,
        crate::limits::ms(h.via_relay_keepalive_ms()),
        crate::limits::ms(h.via_relay_idle_ms()),
        h.via_relay_accept_legs() as usize,
    );
    tokio::pin!(run);
    let (lease_tx, lease_rx) = mpsc::unbounded_channel();
    let (lcmd_tx, mut lcmd_rx) = mpsc::unbounded_channel();
    let now_role = *role.borrow_and_update();
    let boot = hex(&reg.boot_id);
    // Blocks held before (a restart, a dropped registration) on this boot
    // are still the relay's; on another boot it finalized them at its stop.
    let stored = leases_load(shared).handles.get(salt).cloned();
    let adopted: Vec<Block> = stored
        .as_ref()
        .filter(|e| e.boot == boot)
        .map(live_blocks)
        .unwrap_or_default()
        .into_iter()
        .filter(|b| b.boot_id == reg.boot_id && b.handle == reg.handle)
        .collect();
    let settle = settle_marks(stored.as_ref(), &boot);
    let (unsent, uncertain) = stored
        .map(|e| {
            (
                matching_ids(&e.unsent, &adopted),
                matching_ids(&e.uncertain, &adopted),
            )
        })
        .unwrap_or_default();
    let keep = {
        let shared = shared.clone();
        let relay = relay.clone();
        let salt = salt.to_owned();
        let boot = boot.clone();
        Box::new(move |snapshot: lease::Snapshot| {
            let saved = leases_update(&shared, |f| {
                let e = f
                    .handles
                    .entry(salt.clone())
                    .or_insert_with(|| entry_for(&relay));
                e.boot = boot.clone();
                store_blocks(e, &snapshot.envelopes);
                e.uncertain = snapshot.uncertain.iter().map(|id| hex(id)).collect();
                e.settle = snapshot
                    .settle
                    .iter()
                    .map(|(c, id)| (c.code(), hex(id)))
                    .collect();
                // A refused block waiting to be presented again is not the
                // relay's: a restart presents it again.
                for id in snapshot.retry.iter().map(|id| hex(id)) {
                    if !e.unsent.contains(&id) {
                        e.unsent.push(id);
                    }
                }
            });
            if saved && snapshot.envelopes.len() > snapshot.uncertain.len() {
                announce_move(&shared.relay.hosted, &salt, || {
                    shared.event(json!({"ev": "plus.relay.moved"}));
                });
            }
            saved
        })
    };
    let driver = tokio::spawn(lease::run_funded(
        plus.clone(),
        reg,
        now_role == Role::Funded,
        lease::HeldBlocks {
            adopted,
            unsent,
            uncertain,
            settle,
            keep,
        },
        lease_rx,
        lcmd_tx,
        shared.engine.events(),
        Arc::new(SystemClock::new()),
    ));
    let mut releasing = now_role == Role::Release;
    if releasing {
        let _ = lease_tx.send(RelayEvent::ReleaseAll);
    }
    let (renewed_tx, mut renewed) = mpsc::unbounded_channel::<Result<AdmissionToken, Failure>>();
    let mut renew_at =
        tokio::time::Instant::now() + token.as_ref().map_or(Duration::from_secs(60), renew_in);
    let mut renewing = false;
    let mut lease_done = false;
    let mut role_gone = false;
    let mut done_at: Option<tokio::time::Instant> = None;
    let end = loop {
        tokio::select! {
            end = &mut run => break end,
            Some(cmd) = commands.recv() => {
                let _ = cmd_tx.send(cmd);
            }
            Some(event) = events.recv() => match event {
                TargetEvent::Incoming { circuit, class, caller, pipe } => {
                    tokio::spawn(super::accept_incoming(
                        shared.clone(),
                        relay.relay.clone(),
                        salt.to_owned(),
                        circuit,
                        caller.is_none(),
                        class,
                        pipe,
                        gate.clone(),
                    ));
                }
                TargetEvent::AcceptFailed { error, .. } => {
                    applog::line(format!("hosted relay accept leg failed: {error}"));
                }
                // Hosted relays rotate handles, not by SUCCESSOR.
                TargetEvent::AllowSetOk { .. } | TargetEvent::ChainFull => {}
                TargetEvent::LeaseStatus(entries) => {
                    let entries = entries.iter().filter_map(status_entry).collect();
                    let _ = lease_tx.send(RelayEvent::Status(entries));
                }
                // Sent is not settled: the relay ignores ids it does not
                // hold. The driver drops each block once the relay reports
                // it final or refused.
                TargetEvent::Released(_) => {}
                // Written to the relay connection: no longer unsent.
                TargetEvent::Leased(block) => mark_sent(shared, salt, &block),
            },
            lc = lcmd_rx.recv(), if !lease_done => match lc {
                // Unsent until the registration reports it written.
                Some(RelayCommand::Lease(block)) => {
                    let _ = cmd_tx.send(TargetCommand::Lease(block));
                }
                Some(RelayCommand::Release(ids)) => {
                    let _ = cmd_tx.send(TargetCommand::Release(ids));
                }
                // The lease driver ended: after a release, give the
                // registration a moment to send it, then end.
                None => {
                    lease_done = true;
                    if releasing {
                        done_at = Some(tokio::time::Instant::now() + Duration::from_millis(500));
                    }
                }
            },
            changed = role.changed(), if !role_gone => {
                let next = if changed.is_ok() { *role.borrow_and_update() } else { Role::Release };
                match next {
                    Role::Funded => { let _ = lease_tx.send(RelayEvent::Funded(true)); }
                    Role::Unfunded => { let _ = lease_tx.send(RelayEvent::Funded(false)); }
                    Role::Release => {
                        if !releasing {
                            releasing = true;
                            let _ = lease_tx.send(RelayEvent::ReleaseAll);
                        }
                    }
                }
                if changed.is_err() {
                    // Nobody keeps this run: it releases and ends.
                    role_gone = true;
                }
            }
            () = tokio::time::sleep_until(renew_at), if !renewing => {
                renewing = true;
                let plus = plus.clone();
                let key = key.clone();
                let relay_id = reg.relay_id;
                let tx = renewed_tx.clone();
                tokio::spawn(async move {
                    let _ = tx.send(plus.admission(&relay_id, &key).await);
                });
            }
            Some(got) = renewed.recv() => {
                renewing = false;
                match got {
                    Ok(tk) => {
                        let _ = cmd_tx.send(TargetCommand::Admit(tk.envelope.clone()));
                        renew_at = tokio::time::Instant::now() + renew_in(&tk);
                        keep_token(shared, relay, salt, &tk);
                        *token = Some(tk);
                    }
                    Err(e) => {
                        applog::line(format!("hosted relay: renewing the token failed: {e}"));
                        renew_at = tokio::time::Instant::now()
                            + e.retry_after().unwrap_or(crate::limits::ms(h.plus_retry_first_ms()));
                    }
                }
            }
            () = async {
                match done_at {
                    Some(at) => tokio::time::sleep_until(at).await,
                    None => std::future::pending().await,
                }
            } => break RelayError::Closed(None),
        }
    };
    // Notes the registration made before it ended: a LEASE it wrote, and
    // statuses the driver should still see.
    while let Ok(event) = events.try_recv() {
        match event {
            TargetEvent::Leased(block) => mark_sent(shared, salt, &block),
            TargetEvent::LeaseStatus(entries) => {
                let entries = entries.iter().filter_map(status_entry).collect();
                let _ = lease_tx.send(RelayEvent::Status(entries));
            }
            _ => {}
        }
    }
    let _ = lease_tx.send(RelayEvent::Closed);
    guard(&shared.relay.hosted).live.remove(salt);
    // The Plus client bounds each exchange (including token renewal).
    // Drain those requests before the next registration reads its blocks.
    if driver.await.is_err() {
        applog::line("hosted relay: lease driver stopped unexpectedly");
    }
    end
}

// ---------------------------------------------------------------------------
// Caller: a host's directory slot

/// No route reached `pin`: read its directory slot and keep the manifest in
/// it if the pinned host signed it and it is newer. Returns whether a newer
/// manifest came. At most once per `MOUSSE_NET_PLUS_SLOT_READ_SECS` a host.
pub async fn from_slot(shared: &Shared, pin: &IdentityPublicKey) -> bool {
    let Some(plus) = shared.engine.plus().cloned() else {
        return false;
    };
    let Some(secret) = super::caller_pair_secret(shared, pin) else {
        return false;
    };
    let key = hex(pin.as_bytes());
    let t = now();
    {
        let mut rt = guard(&shared.relay.hosted);
        if rt
            .slot_reads
            .get(&key)
            .is_some_and(|at| t < at.saturating_add(limits().plus_slot_read_secs()))
        {
            return false;
        }
        rt.slot_reads.insert(key, t);
    }
    match crate::engine::mailbox::read_slot(&plus, pin, &secret).await {
        Ok((manifest, _inbox)) => super::take_manifest(shared, pin, &manifest),
        Err(e) => {
            applog::line(format!("no manifest from the directory slot: {e}"));
            false
        }
    }
}

#[cfg(test)]
mod pick_tests {
    /// Request ids left to forget survive in `hosted-leases.json` for a
    /// later run on the same boot; another boot's are not carried over,
    /// and a file an older helper wrote (no such field) has none.
    #[test]
    fn request_ids_to_forget_carry_over_on_the_same_boot() {
        let id = [7u8; 16];
        let entry = LeaseEntry {
            boot: "b1".into(),
            settle: vec![(Class::Bulk.code(), hex(&id))],
            ..LeaseEntry::default()
        };
        let text = serde_json::to_string(&entry).unwrap();
        let read: LeaseEntry = serde_json::from_str(&text).unwrap();
        assert_eq!(settle_marks(Some(&read), "b1"), vec![(Class::Bulk, id)]);
        assert!(settle_marks(Some(&read), "b2").is_empty());
        assert!(settle_marks(None, "b1").is_empty());
        let older: LeaseEntry =
            serde_json::from_str(r#"{"relay":"r","relay_key":"k","endpoints":[],"boot":"b1"}"#)
                .unwrap();
        assert!(settle_marks(Some(&older), "b1").is_empty());
        assert!(!serde_json::to_string(&older).unwrap().contains("settle"));
    }

    use super::*;

    fn envelope(id: u8) -> Vec<u8> {
        use mousse_net_core::relay_hosted::{LeaseBlock, SignedEnvelope};
        let record = LeaseBlock {
            issuer_key_id: [0; 8],
            lease_id: [id; 16],
            relay_id: [1; 32],
            boot_id: [2; 16],
            handle: [3; 32],
            class: mousse_net_core::plus::Class::Interactive,
            sequence: u64::from(id),
            rate_cap: 65_536,
            bytes: 1 << 20,
            not_before: 0,
            expires_at: 3_600,
            rate_group: [4; 16],
        };
        let key = SoftwareKey::generate(&mut mousse_net_io::rng::os_rng());
        SignedEnvelope::sign(record.encode(), &key).encode()
    }

    /// A block granted while the registration was down stays stored and
    /// unsent, and the next registration on the same boot presents only
    /// that one. A block the relay already got is adopted, not presented.
    #[test]
    fn a_block_granted_after_close_is_presented_on_the_same_boot() {
        let (a, b) = (envelope(1), envelope(2));
        let mut e = LeaseEntry::default();
        store_blocks(&mut e, std::slice::from_ref(&a));
        assert_eq!(e.unsent, vec![hex(&[1u8; 16])]);
        sent(&mut e, &a);
        assert!(e.unsent.is_empty());
        // Granted, stored and queued, but the registration closed before
        // it reported the LEASE written: still unsent.
        store_blocks(&mut e, &[a.clone(), b.clone()]);
        assert_eq!(e.unsent, vec![hex(&[2u8; 16])]);
        // The file survives a restart.
        let e: LeaseEntry = serde_json::from_value(serde_json::to_value(&e).unwrap()).unwrap();
        let adopted: Vec<Block> = [&a, &b].iter().map(|x| Block::parse(x).unwrap()).collect();
        let present = matching_ids(&e.unsent, &adopted);
        assert_eq!(present, vec![[2u8; 16]]);
        // A RELEASE sent changes nothing: only the relay's final status,
        // through the driver's next store, drops a block.
        let mut e = e;
        store_blocks(&mut e, std::slice::from_ref(&b));
        assert_eq!(e.blocks, vec![hex(&b)]);
        assert_eq!(e.unsent, vec![hex(&[2u8; 16])]);
        // Older files have no unsent list: nothing is presented again.
        let old: LeaseEntry = serde_json::from_value(json!({
            "relay": "", "relay_key": "", "endpoints": [], "blocks": [hex(&a)]
        }))
        .unwrap();
        assert!(matching_ids(&old.unsent, &adopted).is_empty());
    }

    #[test]
    fn only_the_replacement_handle_completes_a_move_once() {
        let hosted = std::sync::Mutex::new(Runtime {
            moved_for: Some("new".into()),
            ..Runtime::default()
        });
        announce_move(&hosted, "old", || panic!("old handle"));
        announce_move(&hosted, "new", || {
            assert_eq!(guard(&hosted).moved_for.as_deref(), Some("new"));
        });
        assert!(guard(&hosted).moved_for.is_none());
        announce_move(&hosted, "new", || panic!("repeated event"));
    }

    #[test]
    fn a_newer_cutover_keeps_its_marker_while_an_event_is_queued() {
        let hosted = std::sync::Mutex::new(Runtime {
            moved_for: Some("first".into()),
            ..Runtime::default()
        });
        announce_move(&hosted, "first", || {
            guard(&hosted).moved_for = Some("second".into());
        });
        assert_eq!(guard(&hosted).moved_for.as_deref(), Some("second"));
    }

    fn counted(link: Link) -> Runtime {
        let mut rt = Runtime::default();
        assert!(rt.bind_report(Some(link)));
        rt.paths.set_relays(
            1_790_000_000,
            vec![RelayRtt {
                relay_id: [1; 32],
                rtt_ms_median: 5,
                samples: 3,
            }],
        );
        rt.paths
            .record(1_790_000_000, PathKind::Lan, 1, 1, "closed", None);
        rt.report = Some((
            rt.paths
                .clone()
                .take_due(1_790_086_400, 60, [4; 32])
                .unwrap(),
            0,
        ));
        rt
    }

    fn empty(rt: &Runtime) -> bool {
        let mut paths = rt.paths.clone();
        rt.report.is_none() && paths.take_due(u64::MAX / 2, 0, [0; 32]).is_none()
    }

    /// Totals, RTT samples and a pending retry of one link are dropped by
    /// an unlink or any relink, even to the same endpoint; the same link
    /// keeps them (and the retry's request id).
    #[test]
    fn report_state_is_bound_to_one_link() {
        let a = crate::plus::client::Plus::test_link([1; 16], 2);
        let a_again = crate::plus::client::Plus::test_link([1; 16], 4);
        let b = crate::plus::client::Plus::test_link([2; 16], 6);

        let mut rt = counted(a);
        assert!(rt.bind_report(Some(a)));
        assert!(!empty(&rt), "control: the same link keeps its counts");
        assert_eq!(rt.report.as_ref().unwrap().0.request_id, [4; 32]);

        assert!(!rt.bind_report(None));
        assert!(empty(&rt), "an unlink drops them");
        assert!(rt.bind_report(Some(a)), "and they do not come back");
        assert!(empty(&rt));

        let mut rt = counted(a);
        assert!(rt.bind_report(Some(a_again)));
        assert!(empty(&rt), "a fast relink to the same endpoint drops them");

        let mut rt = counted(a);
        assert!(rt.bind_report(Some(b)));
        assert!(empty(&rt), "another endpoint's link drops them");
        assert_eq!(rt.report_link, Some(b));
    }

    /// A fleet read under one link vouches for nothing under the next,
    /// even a fast relink to the same endpoint id, and is dropped on bind.
    #[test]
    fn the_fleet_is_bound_to_the_link_that_read_it() {
        let a = crate::plus::client::Plus::test_link([1; 16], 2);
        let a_again = crate::plus::client::Plus::test_link([1; 16], 4);
        let mut rt = Runtime::default();
        rt.bind_fleet(Some(a));
        rt.fleet = Some(vec![FleetRelay {
            relay: "ab".into(),
            relay_key: "04ab".into(),
            region: "eu".into(),
            endpoints: vec!["relay-1.example:443".into()],
            load: FleetLoad::Normal,
            rehome: false,
        }]);
        rt.fleet_at = Some(1);
        assert!(rt.fleet_for(Some(a)).is_some(), "control: same link");
        assert!(rt.fleet_for(Some(a_again)).is_none());
        assert!(rt.fleet_for(None).is_none());
        rt.bind_fleet(Some(a));
        assert!(rt.fleet.is_some(), "the same link keeps it");
        rt.bind_fleet(Some(a_again));
        assert!(rt.fleet.is_none() && rt.fleet_at.is_none());
        assert_eq!(rt.fleet_link, Some(a_again));
        assert!(rt.fleet_for(Some(a)).is_none(), "and A's never comes back");
    }

    #[test]
    fn only_a_listed_key_at_a_listed_endpoint_is_in_the_fleet() {
        let fleet = vec![FleetRelay {
            relay: "ab".into(),
            relay_key: "04ab".into(),
            region: "eu".into(),
            endpoints: vec!["relay-1.example:443".into()],
            load: FleetLoad::Normal,
            rehome: false,
        }];
        assert!(fleet_has(&fleet, "ab", "relay://relay-1.example:443"));
        // Another relay at that endpoint, or that relay elsewhere: no.
        assert!(!fleet_has(&fleet, "cd", "relay://relay-1.example:443"));
        assert!(!fleet_has(&fleet, "ab", "relay://relay-2.example:443"));
        assert!(!fleet_has(&[], "ab", "relay://relay-1.example:443"));
    }

    #[test]
    fn the_lowest_median_wins_and_ties_and_no_samples_keep_plus_order() {
        assert_eq!(median(vec![30, 10, 20]), Some(20));
        assert_eq!(median(vec![40, 10]), Some(10));
        assert_eq!(median(Vec::new()), None);
        let n = [FleetLoad::Normal; 4];
        assert_eq!(pick_index(&[Some(50), None, Some(12), Some(40)], &n), 2);
        assert_eq!(pick_index(&[Some(12), Some(12)], &n), 0);
        assert_eq!(pick_index(&[None, None], &n), 0);
        assert_eq!(pick_index(&[], &n), 0);
    }

    /// First-pick samples go only into the report of the link whose fleet
    /// named the relays: a relink after the fleet was read (even before
    /// measuring began) drops them, as does an unlink.
    #[test]
    fn first_pick_samples_belong_only_to_the_fleet_s_link() {
        let a = Link::for_test([1; 16], 1);
        let b = Link::for_test([1; 16], 2);
        assert!(samples_belong(Some(a), Some(a)));
        assert!(
            !samples_belong(Some(a), Some(b)),
            "relinked: another report"
        );
        assert!(!samples_belong(Some(a), None), "unlinked");
        assert!(!samples_belong(None, None), "a re-home check keeps none");
        assert!(!samples_belong(None, Some(b)));
    }

    /// After a restart, a registration kept only to release its blocks is
    /// gated again before it serves a circuit, also on a relay that is the
    /// home or staged again under another salt; the home's current and
    /// in-overlap handles and the staged one are not.
    #[test]
    fn release_only_relays_are_gated_again_after_a_restart() {
        let hosted = |relay: &str, salt: &str| HostedRelay {
            relay: relay.into(),
            relay_key: String::new(),
            endpoints: Vec::new(),
            region: String::new(),
            salt: salt.into(),
            since: 0,
            old: Vec::new(),
        };
        let mut home = hosted("home", "h2");
        home.old.push(OldKey {
            salt: "h1".into(),
            until: 10,
        });
        let file = HostedFile {
            home: Some(home.clone()),
            // "next" is staged again: it was the home before, and its old
            // registration "n0" still releases its blocks.
            staged: Some(hosted("next", "n1")),
            ..HostedFile::default()
        };
        let wanted = vec![
            (hosted("old", "o1"), "o1".to_owned(), Role::Release),
            (hosted("old", "o2"), "o2".to_owned(), Role::Release),
            (hosted("next", "n0"), "n0".to_owned(), Role::Release),
            (hosted("home", "h0"), "h0".to_owned(), Role::Release),
            (home.clone(), "h2".to_owned(), Role::Funded),
            (home, "h1".to_owned(), Role::Unfunded),
            (hosted("next", "n1"), "n1".to_owned(), Role::Unfunded),
        ];
        assert_eq!(
            release_only_salts(&file, &wanted),
            ["o1", "o2", "n0", "h0"].map(String::from).to_vec()
        );
        // A fresh process: every gate starts open until ensure_runs closes
        // the release-only registrations' (before they start).
        let gates = AppGates::default();
        for salt in release_only_salts(&file, &wanted) {
            gates.retire(&salt);
        }
        for salt in ["o1", "o2", "n0", "h0"] {
            assert!(gates.of(salt).is_closed(), "{salt} reopened");
        }
        for salt in ["h2", "h1", "n1"] {
            assert!(!gates.of(salt).is_closed(), "{salt} gated");
        }
    }

    /// The review's case: the host cut over from relay R (registration
    /// "a"), and R is staged again (registration "b") while "a" still
    /// releases. A circuit "a" brings, also one accepted late, has "a"'s
    /// gate, closed; "b"'s circuits take app streams; another relay's
    /// registration is untouched. When "a" ends its entry goes, and its
    /// circuits keep their closed gate.
    #[test]
    fn a_late_circuit_of_a_retired_registration_never_gets_a_successor_s_gate() {
        let gates = AppGates::default();
        // "a" registered on R: its circuits get this gate.
        let a = gates.of("a");
        let other = gates.of("x");
        // Cutover, under the admission hold.
        gates.retire("a");
        assert!(a.is_closed(), "an open circuit of the old home");
        // R staged again: a new registration, a new salt.
        let b = gates.of("b");
        assert!(!b.is_closed(), "the successor's circuits");
        // A circuit of "a" accepted only now still has "a"'s gate, as does
        // "a" registering again to release.
        let late = a.clone();
        assert!(late.is_closed(), "a late circuit took the successor's gate");
        assert!(gates.of("a").is_closed());
        assert!(!other.is_closed());
        gates.forget("a");
        assert!(late.is_closed());
        assert!(
            !gates.0.lock().unwrap().contains_key("a"),
            "kept after it ended"
        );
    }

    #[test]
    fn an_earlier_listed_relay_about_as_near_wins_and_full_ones_never() {
        use FleetLoad::*;
        let n = [Normal; 4];
        // Within max(15 ms, 20 %) of the lowest: Plus's order decides.
        assert_eq!(pick_index(&[Some(25), Some(12), Some(40)], &n), 0);
        assert_eq!(pick_index(&[Some(28), Some(12)], &n), 1);
        assert_eq!(pick_index(&[Some(115), Some(100)], &n), 0);
        assert_eq!(pick_index(&[Some(121), Some(100)], &n), 1);
        // A full relay is never taken; a busy one only without a normal one.
        assert_eq!(pick_index(&[Some(1), Some(90)], &[Full, Normal]), 1);
        assert_eq!(pick_index(&[Some(1), Some(90)], &[Busy, Normal]), 1);
        assert_eq!(pick_index(&[Some(1), None], &[Busy, Normal]), 0);
        assert_eq!(pick_index(&[None, None], &[Full, Busy]), 1);
        // An older Plus: no hints, so all normal (the plain N4 rule plus
        // the band).
        assert_eq!(pick_index(&[Some(9), Some(3)], &[]), 0);
    }

    #[test]
    fn a_near_tie_cannot_hide_a_clear_gain() {
        use FleetLoad::{Busy, Normal};
        let candidates = [(Some(70), Normal), (Some(60), Normal), (Some(10), Busy)];
        assert_eq!(
            rehome_target(false, Some(100), candidates.into_iter()),
            Some((1, Rehome::Nearer))
        );
        assert_eq!(
            rehome_target(true, Some(100), candidates.into_iter()),
            Some((0, Rehome::Overload))
        );
    }

    #[test]
    fn a_re_home_needs_a_target_and_either_plus_s_ask_or_a_clear_gain() {
        assert_eq!(
            rehome_reason(true, Some(5), Some(80)),
            Some(Rehome::Overload)
        );
        assert_eq!(rehome_reason(true, Some(5), None), None, "nowhere to go");
        // Lower by more than max(20 ms, 30 %).
        assert_eq!(
            rehome_reason(false, Some(100), Some(69)),
            Some(Rehome::Nearer)
        );
        assert_eq!(rehome_reason(false, Some(100), Some(70)), None);
        assert_eq!(
            rehome_reason(false, Some(50), Some(29)),
            Some(Rehome::Nearer)
        );
        assert_eq!(
            rehome_reason(false, Some(50), Some(30)),
            None,
            "20 ms is marginal"
        );
        assert_eq!(rehome_reason(false, Some(10), Some(1)), None);
        // The home did not connect: the drain path, not a re-home.
        assert_eq!(rehome_reason(false, None, Some(1)), None);
    }

    #[test]
    fn a_staged_target_fails_when_unlisted_or_full_with_somewhere_better() {
        let r = |id: &str, load: FleetLoad| FleetRelay {
            relay: id.into(),
            relay_key: String::new(),
            region: String::new(),
            endpoints: Vec::new(),
            load,
            rehome: false,
        };
        let hr = |id: &str| HostedRelay {
            relay: id.into(),
            relay_key: String::new(),
            endpoints: Vec::new(),
            region: String::new(),
            salt: String::new(),
            since: 0,
            old: Vec::new(),
        };
        use FleetLoad::*;
        let (a, b) = (hr("a"), hr("b"));
        // A re-home (home listed): unlisted or full fails, busy does not.
        assert!(staged_target_failed(&[r("a", Full)], Some(&a), &b));
        assert!(staged_target_failed(
            &[r("a", Full), r("b", Full)],
            Some(&a),
            &b
        ));
        assert!(!staged_target_failed(
            &[r("a", Full), r("b", Busy)],
            Some(&a),
            &b
        ));
        // A drain (home unlisted): a full target stays unless another
        // relay that is not full is there.
        assert!(!staged_target_failed(&[r("b", Full)], Some(&a), &b));
        assert!(staged_target_failed(
            &[r("b", Full), r("c", Normal)],
            Some(&a),
            &b
        ));
        assert!(staged_target_failed(&[r("c", Normal)], Some(&a), &b));
    }

    #[test]
    fn a_staged_target_fails_on_other_endpoints_or_key_but_not_on_a_load_hint() {
        let listed = |key: &str, ep: &str, load| FleetRelay {
            relay: "b".into(),
            relay_key: key.into(),
            region: String::new(),
            endpoints: vec![ep.into()],
            load,
            rehome: false,
        };
        let home = FleetRelay {
            relay: "a".into(),
            ..listed("k", "a:1", FleetLoad::Normal)
        };
        let staged = HostedRelay {
            relay: "b".into(),
            relay_key: "k".into(),
            endpoints: vec!["b:1".into()],
            region: String::new(),
            salt: String::new(),
            since: 0,
            old: Vec::new(),
        };
        let a = HostedRelay {
            relay: "a".into(),
            ..staged.clone()
        };
        let f = |b: FleetRelay| staged_target_failed(&[home.clone(), b], Some(&a), &staged);
        assert!(!f(listed("k", "b:1", FleetLoad::Normal)));
        assert!(!f(listed("k", "b:1", FleetLoad::Busy)), "a load hint");
        assert!(f(listed("k", "b:2", FleetLoad::Normal)), "endpoints moved");
        assert!(f(listed("j", "b:1", FleetLoad::Normal)), "another key");
    }

    #[test]
    fn a_move_advances_only_on_a_current_fleet_and_proactive_ones_wait() {
        // (fleet current, home listed, home gone, target live, streams)
        assert!(!may_advance(false, false, true, true, false), "stale fleet");
        // A drain: a live target, or at once when the old relay is gone,
        // open streams or not.
        assert!(may_advance(true, false, false, true, true));
        assert!(may_advance(true, false, true, false, true));
        assert!(!may_advance(true, false, false, false, false));
        // A re-home: a live target and no open streams. A listed home that
        // lost its registration is no failover (`home_gone` is only ever
        // set for an unlisted home, and is ignored here).
        assert!(may_advance(true, true, false, true, false));
        assert!(!may_advance(true, true, false, true, true), "open streams");
        assert!(!may_advance(true, true, true, false, false));
    }

    #[test]
    fn a_pending_moved_survives_a_restart_for_the_home_handle_only() {
        let home = HostedRelay {
            relay: "b".into(),
            relay_key: String::new(),
            endpoints: Vec::new(),
            region: String::new(),
            salt: "new".into(),
            since: 0,
            old: Vec::new(),
        };
        let file = |m: &str| HostedFile {
            home: Some(home.clone()),
            moved_for: Some(m.into()),
            ..HostedFile::default()
        };
        // Kept even if the handle already holds blocks: a crash after the
        // block was kept and before the event must still say it.
        assert_eq!(pending_moved(&file("new")).as_deref(), Some("new"));
        assert_eq!(pending_moved(&file("old")), None, "a stale handle");
        assert_eq!(pending_moved(&HostedFile::default()), None);
    }

    #[test]
    fn re_home_checks_are_jittered_within_the_period() {
        for _ in 0..200 {
            let at = rehome_after(1_000, 21_600);
            assert!((1_000 + 10_800..=1_000 + 21_600).contains(&at), "{at}");
        }
        assert_eq!(rehome_after(5, 1), 6);
    }

    #[tokio::test]
    async fn connects_are_timed_and_a_refused_one_ends_the_tries() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move {
            for _ in 0..PICK_TRIES {
                let _ = listener.accept().await;
            }
        });
        let times = connect_times(addr).await;
        assert_eq!(times.len(), PICK_TRIES);
        accept.await.unwrap();
        // Nothing listens there now.
        assert!(connect_times(addr).await.len() < PICK_TRIES);
    }
}
