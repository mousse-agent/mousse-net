//! Hosted relays from Plus (Phase 4: §B.4, §B.10, §B.11, A.7, A.8): this
//! computer as a target on the relay fleet Plus runs, beside the owner's
//! own relays.
//!
//! **Primary and backup.** While this endpoint is linked to Plus, the
//! helper reads the fleet (`/v1/relays`, every
//! `MOUSSE_NET_PLUS_FLEET_REFRESH_SECS` and at once when a registration
//! drops) and holds two relays: a primary, which callers reach first and
//! Plus funds fully (a block per class and the next one at the threshold),
//! and, when the fleet lists another relay, a backup on a distinct relay,
//! registered and holding one block per class with no prefetch. Both are in
//! the manifest, so callers race both. Each is a registration key per
//! handle derived from the relay seed with a salt in `hosted.json`, an
//! admission token per handle, `REGISTER` with the token and the prefetch
//! threshold, the same allow-set as the own relays, and accept legs for
//! `INCOMING`. The token is renewed with `ADMIT` halfway through its window.
//!
//! **Choosing.** An empty place is filled by timing up to
//! [`PROBES`] listed relays at once (TCP, the pinned TLS and `RELAY_HELLO`
//! through the relay dialer, at most [`PROBE_WITHIN`]); the one with the
//! lowest `rtt_ms * (1 + load_pct / 50)` is primary, the next the backup.
//! A primary stays while it is listed and its registration is up: a better
//! score elsewhere never moves it. When it leaves the fleet or drops, a
//! backup that is up takes over at once, funded fully from then on, and a
//! new backup is chosen. The old primary's handles release what they hold.
//!
//! **Handle rotation (§B.4).** Every `MOUSSE_NET_HANDLE_ROTATE_SECS` a new
//! key registers on each relay with its own token; the old one stays
//! registered and in the manifest for `MOUSSE_NET_MANIFEST_OVERLAP_SECS`,
//! keeping what it holds but asking for nothing, then sends `RELEASE` and
//! ends.
//!
//! **One link.** The state is kept for the Plus link it was made under
//! (`link` in both files: the link's own id, new at every approval, also
//! one that names the same endpoint again, and kept across restarts). A
//! link gets its own handles, tokens and blocks. So when this computer is
//! linked again, or finds at a start that the files name another link or
//! none, both files start over: a new registration key, a new token and new
//! blocks, never the old link's handle.
//!
//! **Release records.** `hosted-leases.json` holds each handle's token and
//! the blocks it holds on a relay. An entry with blocks is owed a release,
//! whatever became of the handle: rotated out, refused by Plus, or left
//! from an ended link or an earlier run. It leaves the file, token and all,
//! only when the relay confirmed the release, the blocks expired, or the
//! relay started again (its blocks went with the earlier boot). A refusal
//! says none of these. A handle that is hosted releases on its own
//! registration when it stops being hosted; any other record is released
//! by [`release_run`], over a registration that only releases: with the
//! kept token and no Plus request, no lease driver, an empty allow-set and
//! no accept legs, so it lets nobody in.
//!
//! **The end of a link.** When the link ends (signed out here, removed on
//! the website, or found signed out at a restart) the hosted loop acts at
//! once, also when the link changed while a check ran: every registration
//! releases what it holds and ends, closing its relay connection; sessions
//! through the hosted relays close; `hosted.json` goes and the manifest
//! drops the hosted routes. `hosted-leases.json` keeps only its release
//! records, and goes with the last of them. In a running helper both files
//! are also bound to the link's generation, so a renewal or lease write
//! still under way for an ended link lands nowhere.
//!
//! **Refusals.** Every admission and renewal is bound to the Plus link
//! generation the registration was made under: under a later link nothing
//! is sent. A registration ends for good, without trying again, when Plus
//! refuses it for good or its link is no longer the current one. It stops
//! renewing, releases what it holds and closes its relay connection. What
//! follows depends on the refusal ([`Refusal`]): a
//! handle another endpoint holds (`handle_taken`) is replaced by a new one
//! at once, and again after a wait from `MOUSSE_NET_PLUS_RETRY_FIRST_MS`,
//! doubling, if the new one is refused too; a refused endpoint (`revoked`,
//! `unlinked`, signed out) stops hosting until the link changes. Other
//! renewal failures retry from `MOUSSE_NET_PLUS_RETRY_FIRST_MS`, doubling
//! up to `MOUSSE_NET_PLUS_RETRY_MAX_MS` (or Plus's own `retry after`, if
//! longer).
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
use mousse_net_io::relay::{Proof, RelayError, RelayScope, TargetCommand, TargetEvent, TargetLink};
use mousse_net_io::rng::random_bytes;
use mousse_net_io::store::{hex, identity_from_hex, unhex, write_atomic};
use mousse_net_io::SystemClock;
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, watch};

use super::super::relay_store::{fixed, OldKey};
use super::{guard, limits, now, Run, Shared};
use crate::applog;
use crate::plus::lease::{self, Funding, Registration, RelayCommand, RelayEvent, StatusEntry};
use crate::plus::proto::{AdmissionToken, Block, Class, ClassCode, FleetEntry};
use crate::plus::{CurrentLink, Failure, Plus};

/// The hosted relay state, in the endpoint's folder.
pub const HOSTED_FILE: &str = "hosted.json";

/// How many listed relays are timed at once to fill an empty place.
pub const PROBES: usize = 3;

/// How long a relay's timing may take.
pub const PROBE_WITHIN: Duration = Duration::from_secs(2);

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
    pub region: String,
    /// The current registration key's salt (hex).
    pub salt: String,
    /// When the current key started (rotation).
    pub since: u64,
    /// Older keys still in their overlap.
    pub old: Vec<OldKey>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
struct HostedFile {
    version: u32,
    /// The Plus link this state was made under (its id, hex).
    link: Option<String>,
    /// The relay callers reach first; Plus funds it fully.
    primary: Option<HostedRelay>,
    /// A second, distinct relay, registered with one block per class, so
    /// losing the primary costs no wait.
    backup: Option<HostedRelay>,
}

impl HostedFile {
    fn relays(&self) -> impl Iterator<Item = &HostedRelay> {
        self.primary.iter().chain(self.backup.iter())
    }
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
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct LeasesFile {
    version: u32,
    /// The Plus link this file is kept for (its id, hex); none once the
    /// link ended. Release records of earlier links are in it too.
    #[serde(default)]
    link: Option<String>,
    #[serde(default)]
    handles: std::collections::BTreeMap<String, LeaseEntry>,
}

/// Read-change-write steps on both hosted files, binding them to a link
/// and removing them, run one at a time.
static HOSTED_IO: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Whether the files are bound to link generation `gen` now. With
/// [`HOSTED_IO`] held: a write for a link that ended, or was replaced,
/// never lands.
fn bound_to(shared: &Shared, gen: u64) -> bool {
    guard(&shared.relay.hosted).link == Some(gen)
}

fn leases_path(shared: &Shared) -> std::path::PathBuf {
    shared.info.state_dir.join(HOSTED_LEASES_FILE)
}

fn leases_load(shared: &Shared) -> LeasesFile {
    std::fs::read(leases_path(shared))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

/// Change the leases file for link generation `gen`; nothing happens once
/// that link ended or was replaced.
fn leases_update(shared: &Shared, gen: u64, change: impl FnOnce(&mut LeasesFile)) {
    #[cfg(debug_assertions)]
    leases_write_pause_for_tests();
    let _io = HOSTED_IO.lock().unwrap_or_else(|e| e.into_inner());
    if !bound_to(shared, gen) {
        return;
    }
    let mut file = leases_load(shared);
    change(&mut file);
    write_leases(shared, file);
}

/// Debug builds only: a write to the leases file waits here, before it
/// takes the files' lock, while the file named by
/// `MOUSSE_HELPER_TEST_LEASES_WRITE_PAUSE` exists (at most 20 s), and says
/// so by creating `<that file>.reached`. A test ends the link meanwhile.
#[cfg(debug_assertions)]
fn leases_write_pause_for_tests() {
    let Some(marker) = std::env::var_os("MOUSSE_HELPER_TEST_LEASES_WRITE_PAUSE") else {
        return;
    };
    let marker = std::path::PathBuf::from(marker);
    if !marker.exists() {
        return;
    }
    let mut reached = marker.clone().into_os_string();
    reached.push(".reached");
    let _ = std::fs::write(&reached, b"");
    let until = std::time::Instant::now() + Duration::from_secs(20);
    while marker.exists() && std::time::Instant::now() < until {
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Take blocks out of the leases file (released, or gone with a relay
/// boot), whichever link it is bound to, or none: a release record outlives
/// its link. Never creates the file. Once the link ended and no block is
/// left to release, the file goes.
fn leases_forget(shared: &Shared, change: impl FnOnce(&mut LeasesFile)) {
    let _io = HOSTED_IO.lock().unwrap_or_else(|e| e.into_inner());
    if !leases_path(shared).exists() {
        return;
    }
    let mut file = leases_load(shared);
    change(&mut file);
    let unbound = guard(&shared.relay.hosted).link.is_none();
    if unbound && file.handles.values().all(|e| live_blocks(e).is_empty()) {
        remove_quietly(&leases_path(shared));
    } else {
        write_leases(shared, file);
    }
}

fn remove_quietly(path: &std::path::Path) {
    if let Err(e) = std::fs::remove_file(path) {
        if e.kind() != std::io::ErrorKind::NotFound {
            applog::line(format!(
                "hosted relays: removing {} failed: {e}",
                path.display()
            ));
        }
    }
}

fn write_leases(shared: &Shared, mut file: LeasesFile) {
    file.version = 1;
    match serde_json::to_vec(&file) {
        Ok(bytes) => {
            if let Err(e) = write_atomic(&leases_path(shared), &bytes) {
                applog::line(format!("hosted relays: saving held blocks failed: {e}"));
            }
        }
        Err(e) => applog::line(format!("hosted relays: {e}")),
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

/// The relay confirmed it no longer holds the blocks `ids` of `salt`, a
/// handle that is not hosted any more. With none left, its token has
/// nothing more to do and the whole entry goes.
fn released(shared: &Shared, salt: &str, ids: &[[u8; 16]]) {
    leases_forget(shared, |f| {
        if let Some(e) = f.handles.get_mut(salt) {
            e.blocks.retain(|h| {
                unhex(h)
                    .ok()
                    .and_then(|b| Block::parse(&b).ok())
                    .is_some_and(|b| !ids.contains(&b.lease_id))
            });
            if live_blocks(e).is_empty() {
                f.handles.remove(salt);
            }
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

/// What a hosting registration is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Role {
    /// The primary's current handle: funded fully.
    Primary,
    /// The backup's current handle: one block per class, no prefetch.
    Backup,
    /// An older handle in its overlap: keeps what it holds.
    Old,
    /// Hosting is over: release what it holds and end.
    Release,
}

impl Role {
    fn funding(self) -> Funding {
        match self {
            Role::Primary => Funding::Full,
            Role::Backup => Funding::Single,
            Role::Old | Role::Release => Funding::Nothing,
        }
    }
}

/// One relay of the fleet, as Plus lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct FleetRelay {
    /// Relay id (hex).
    pub(super) relay: String,
    pub(super) relay_key: String,
    pub(super) region: String,
    endpoints: Vec<String>,
    pub(super) load_pct: u8,
}

impl FleetRelay {
    fn from_entry(e: FleetEntry) -> Option<Self> {
        let key = identity_from_hex(&hex(&e.identity_key)).ok()?;
        Some(Self {
            relay: hex(&RelayId::of(&key).0),
            relay_key: hex(key.as_bytes()),
            region: e.region,
            endpoints: e.endpoints,
            load_pct: e.load_pct,
        })
    }

    fn endpoints(&self) -> Vec<RelayEndpoint> {
        parse_endpoints(&self.endpoints)
    }
}

/// The hosted client's memory, in the relay state.
#[derive(Default)]
pub struct Runtime {
    /// Each hosting registration's role, by salt, with its relay.
    roles: HashMap<String, (String, watch::Sender<Role>)>,
    /// Salts whose record a [`release_run`] is releasing.
    releasing: HashSet<String>,
    /// Salts whose registration is live.
    live: HashSet<String>,
    /// Salts whose registration has had a try since this start (whatever
    /// came of it): until then a relay is not taken for down.
    tried: HashSet<String>,
    fleet: Option<Vec<FleetRelay>>,
    fleet_at: Option<u64>,
    /// Read the fleet again at the next step (a registration dropped).
    refresh: bool,
    /// When each host's slot was last read (caller side).
    slot_reads: HashMap<String, u64>,
    /// Runs the next step at once (a registration dropped).
    wake: Arc<tokio::sync::Notify>,
    /// Salts whose registration ended for good ([`refuse`]): never hosted
    /// again (only released). A current one gets a new salt when its
    /// relay's replacement is due.
    refused: HashSet<String>,
    /// When each relay (by id) may next replace a refused handle.
    replace: HashMap<String, Replace>,
    /// The link generation Plus refused as a whole: no hosting until the
    /// link changes.
    suspended: Option<u64>,
    /// The link generation both files are bound to ([`bind_to_link`]);
    /// `None` once the link ended ([`end_link`]).
    link: Option<u64>,
}

/// A relay's next handle replacement after a refused handle.
#[derive(Clone, Copy, Debug)]
struct Replace {
    /// Not before.
    at: tokio::time::Instant,
    /// The wait before the one after, if this one is refused too.
    wait: Duration,
}

/// Tell the Plus client whether a hosted registration is live (`plus.status`
/// is `connected` only then, `degraded` otherwise).
fn report_hosting(shared: &Shared) {
    if let Some(plus) = shared.engine.plus() {
        let live = !guard(&shared.relay.hosted).live.is_empty();
        plus.set_hosting(if live {
            mousse_plus_client::Hosting::Live
        } else {
            mousse_plus_client::Hosting::Down
        });
    }
}

/// A registration dropped or failed: read the fleet again and step at once,
/// so a backup takes over without waiting for the next check.
fn dropped(shared: &Shared, salt: &str) {
    let mut rt = guard(&shared.relay.hosted);
    rt.refresh = true;
    rt.tried.insert(salt.to_owned());
    rt.wake.notify_one();
}

fn file_path(shared: &Shared) -> std::path::PathBuf {
    shared.info.state_dir.join(HOSTED_FILE)
}

fn load(shared: &Shared) -> HostedFile {
    std::fs::read(file_path(shared))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

/// Save the hosted file for link generation `gen`; nothing happens once
/// that link ended or was replaced.
fn save(shared: &Shared, gen: u64, file: &HostedFile) {
    let _io = HOSTED_IO.lock().unwrap_or_else(|e| e.into_inner());
    if bound_to(shared, gen) {
        write_hosted(shared, file);
    }
}

fn write_hosted(shared: &Shared, file: &HostedFile) {
    let mut f = file.clone();
    f.version = 1;
    match serde_json::to_vec(&f) {
        Ok(bytes) => {
            if let Err(e) = write_atomic(&file_path(shared), &bytes) {
                applog::line(format!("hosted relays: saving failed: {e}"));
            }
        }
        Err(e) => applog::line(format!("hosted relays: {e}")),
    }
}

/// Bind both files to `link`, if it is still the current one: from then on
/// only that link's runs write them. Files of another link (or of none)
/// start over: its handles and tokens are not this link's; only its release
/// records stay. `None`: the link changed meanwhile, nothing was bound;
/// otherwise whether they started over.
fn bind_to_link(shared: &Shared, plus: &Plus, link: &CurrentLink) -> Option<bool> {
    let _io = HOSTED_IO.lock().unwrap_or_else(|e| e.into_inner());
    if plus.link_generation() != Some(link.gen) {
        return None;
    }
    guard(&shared.relay.hosted).link = Some(link.gen);
    if cfg!(mousse_control = "hosted-state-outlives-link") {
        // Must-fail control (tests only): a new link reuses the old state.
        return Some(false);
    }
    let id = Some(hex(&link.id));
    let leases = leases_load(shared);
    let fresh = load(shared).link != id || leases.link != id;
    if fresh {
        write_hosted(
            shared,
            &HostedFile {
                link: id.clone(),
                ..HostedFile::default()
            },
        );
        write_leases(
            shared,
            LeasesFile {
                version: 1,
                link: id,
                handles: release_records(leases),
            },
        );
    }
    Some(fresh)
}

/// The handles of `file` that still hold blocks: what is left to release.
fn release_records(file: LeasesFile) -> std::collections::BTreeMap<String, LeaseEntry> {
    file.handles
        .into_iter()
        .filter(|(_, e)| !live_blocks(e).is_empty())
        .collect()
}

/// Every relay (by id) the hosted files name.
fn named_relays(shared: &Shared) -> HashSet<String> {
    let mut relays: HashSet<String> = load(shared).relays().map(|r| r.relay.clone()).collect();
    relays.extend(leases_load(shared).handles.into_values().map(|e| e.relay));
    relays
}

/// The link ended: signed out here, removed on the website, or a restart
/// while signed out. Every registration releases what it holds and ends,
/// closing its relay connection; the sessions through the hosted relays
/// close; the hosted file goes, and the manifest drops the hosted routes.
/// The leases file keeps only its release records and goes with the last of
/// them. No other write for the ended link lands after this ([`bound_to`]).
/// Cheap when nothing is left, so it runs on every check while signed
/// out.
fn end_link(shared: &Arc<Shared>) {
    let (relays, had) = {
        let _io = HOSTED_IO.lock().unwrap_or_else(|e| e.into_inner());
        let relays = named_relays(shared);
        let mut rt = guard(&shared.relay.hosted);
        let had = rt.link.take().is_some() || file_path(shared).exists();
        rt.replace.clear();
        rt.suspended = None;
        drop(rt);
        // Must-fail control (tests only): the ended link's state stays for
        // the next link.
        if !cfg!(mousse_control = "hosted-state-outlives-link") {
            remove_quietly(&file_path(shared));
            if leases_path(shared).exists() {
                let records = release_records(leases_load(shared));
                if records.is_empty() {
                    remove_quietly(&leases_path(shared));
                } else {
                    write_leases(
                        shared,
                        LeasesFile {
                            version: 1,
                            link: None,
                            handles: records,
                        },
                    );
                }
            }
        }
        (relays, had)
    };
    stop_all(shared);
    for relay in &relays {
        super::close_sessions(shared, relay);
    }
    if had {
        applog::line("hosted relays: the Plus link ended, hosting stopped and its files removed");
        super::rebuild_manifest(shared);
    }
    report_hosting(shared);
}

/// Release every record whose handle is not hosted, each in a
/// [`release_run`] of its own.
fn drain(shared: &Arc<Shared>) {
    if cfg!(mousse_control = "hosted-state-outlives-link") {
        return;
    }
    let file = load(shared);
    let records = release_records(leases_load(shared));
    let mut start = Vec::new();
    {
        let mut rt = guard(&shared.relay.hosted);
        // With no link, or one Plus refused, nothing is hosted.
        let hosting = rt.link.is_some() && rt.suspended != rt.link;
        let hosted: HashSet<&String> = file
            .relays()
            .filter(|_| hosting)
            .flat_map(|r| std::iter::once(&r.salt).chain(r.old.iter().map(|o| &o.salt)))
            .collect();
        for (salt, e) in records {
            let kept = hosted.contains(&salt) && !rt.refused.contains(&salt);
            // A registration still hosting it releases it itself.
            if kept || rt.roles.contains_key(&salt) || e.token.is_none() {
                continue;
            }
            if rt.releasing.insert(salt.clone()) {
                start.push(salt);
            }
        }
    }
    for salt in start {
        let shared = shared.clone();
        tokio::spawn(async move {
            release_run(&shared, &salt).await;
            guard(&shared.relay.hosted).releasing.remove(&salt);
        });
    }
}

/// Release what `salt`'s record holds and end: register with its kept
/// token, give the blocks back, and drop the record once the relay
/// confirmed. This registration is for nothing else (the module docs).
///
/// Any refusal or failure is tried again, with a growing wait, until the
/// blocks expired. The relay refuses `Admission` for several reasons (a
/// token past its window with no usable block left, but also a relay that is
/// stopping, or does not know the issuer's key now) and does not say which.
async fn release_run(shared: &Shared, salt: &str) {
    let h = limits();
    let longest = crate::limits::ms(h.via_relay_retry_max_ms());
    let mut wait = crate::limits::ms(h.via_relay_retry_first_ms());
    let Ok(key) = registration_key(shared, salt) else {
        return;
    };
    let key = Arc::new(RelayClientKey::new(key));
    loop {
        let Some(e) = leases_load(shared).handles.remove(salt) else {
            return;
        };
        let blocks = live_blocks(&e);
        if blocks.is_empty() {
            released(shared, salt, &[]);
            return;
        }
        let mut relay = record_relay(&e, salt);
        let token = e.token.as_deref().and_then(|t| unhex(t).ok());
        let (Some(id), Some(token)) = (fixed::<32>(&relay.relay).map(RelayId), token) else {
            return;
        };
        current_endpoints(shared, &mut relay);
        if let Ok(registered) = register(shared, &relay, id, key.clone(), token).await {
            #[cfg(debug_assertions)]
            pause_for_tests("MOUSSE_HELPER_TEST_RELEASE_PAUSE").await;
            // Blocks of an earlier boot of the relay went with that boot.
            let boot = registered.link.boot_id();
            let held: Vec<[u8; 16]> = blocks
                .iter()
                .filter(|b| b.boot_id == boot)
                .map(|b| b.lease_id)
                .collect();
            let done = registered.link.release(&held, super::dial_within()).await;
            super::dialer(shared.caller.addr_policy()).ended(
                &registered.target,
                registered.established,
                done.as_ref()
                    .map_or_else(super::ended_by, |()| mousse_net_io::pool::Ended::Closed),
            );
            match done {
                Ok(()) => {
                    applog::line("hosted relay: released what an unused handle held");
                    let ids: Vec<[u8; 16]> = blocks.iter().map(|b| b.lease_id).collect();
                    released(shared, salt, &ids);
                    return;
                }
                Err(e) => applog::line(format!(
                    "hosted relay: releasing was not confirmed: {}",
                    e.word()
                )),
            }
        }
        applog::line(format!("hosted relay release retry in {wait:?}"));
        tokio::time::sleep(wait).await;
        wait = (wait * 2).min(longest);
    }
}

/// The relay a release record names, to register there and release.
fn record_relay(e: &LeaseEntry, salt: &str) -> HostedRelay {
    HostedRelay {
        relay: e.relay.clone(),
        relay_key: e.relay_key.clone(),
        endpoints: e.endpoints.clone(),
        region: String::new(),
        salt: salt.to_owned(),
        since: 0,
        old: Vec::new(),
    }
}

/// The Plus link this computer has now (its id, hex).
fn current_link(shared: &Shared) -> Option<String> {
    let link = shared.engine.plus()?.current_link()?;
    Some(hex(&link.id))
}

fn new_salt() -> String {
    hex(&random_bytes::<16>())
}

fn registration_key(shared: &Shared, salt: &str) -> Result<SoftwareKey, String> {
    key_from(shared.relay.seed()?, salt)
}

fn key_from(seed: &[u8; 32], salt: &str) -> Result<SoftwareKey, String> {
    let salt = unhex(salt).map_err(|e| e.to_string())?;
    derive_key(seed, REGISTRATION_KEY_INFO, &salt).map_err(|e| e.to_string())
}

fn parse_endpoints(list: &[String]) -> Vec<RelayEndpoint> {
    list.iter()
        .filter_map(|e| RelayEndpoint::parse(e))
        .take(MANIFEST_ENDPOINTS_MAX)
        .collect()
}

fn endpoints(relay: &HostedRelay) -> Vec<RelayEndpoint> {
    parse_endpoints(&relay.endpoints)
}

/// The routes the hosted relays add to this host's manifest: the primary's
/// and the backup's current handles and those still in their overlap, the
/// primary first.
pub fn manifest_routes(shared: &Shared) -> Vec<ManifestRoute> {
    let file = load(shared);
    // Another link's handles are not this one's routes (until the next
    // step starts the state over).
    if let Some(linked) = current_link(shared) {
        if file.link.as_deref() != Some(linked.as_str())
            && !cfg!(mousse_control = "hosted-state-outlives-link")
        {
            return Vec::new();
        }
    }
    match shared.relay.seed() {
        Ok(seed) => routes_of(seed, &file, now()),
        Err(_) => Vec::new(),
    }
}

fn routes_of(seed: &[u8; 32], file: &HostedFile, t: u64) -> Vec<ManifestRoute> {
    let mut routes = Vec::new();
    for relay in file.relays() {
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
            let Ok(reg) = key_from(seed, &salt) else {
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

/// The fleet as last read for this link (empty while not linked or not
/// read yet).
pub(super) fn fleet(shared: &Shared) -> Vec<FleetRelay> {
    let linked = shared.engine.plus().is_some_and(|p| p.is_linked());
    match &guard(&shared.relay.hosted).fleet {
        Some(fleet) if linked => fleet.clone(),
        _ => Vec::new(),
    }
}

/// Read the fleet now if it was not read yet for this link.
pub(super) async fn read_fleet_if_missing(shared: &Shared) {
    let Some(plus) = shared.engine.plus().cloned() else {
        return;
    };
    if plus.is_linked() && guard(&shared.relay.hosted).fleet.is_none() {
        read_fleet(shared, &plus).await;
    }
}

/// Whether the fleet lists `endpoint` for `relay`.
pub(super) fn fleet_lists(shared: &Shared, relay: &RelayId, endpoint: &RelayEndpoint) -> bool {
    lists(&fleet(shared), relay, endpoint)
}

/// Whether `fleet` lists `endpoint` for `relay`: the id alone is not enough.
fn lists(fleet: &[FleetRelay], relay: &RelayId, endpoint: &RelayEndpoint) -> bool {
    let id = hex(&relay.0);
    fleet
        .iter()
        .any(|f| f.relay == id && f.endpoints().contains(endpoint))
}

/// The relay the fleet lists `endpoint` for, if any.
pub(super) fn fleet_relay_at(shared: &Shared, endpoint: &RelayEndpoint) -> Option<RelayId> {
    fleet(shared)
        .iter()
        .find(|f| f.endpoints().contains(endpoint))
        .and_then(|f| fixed::<32>(&f.relay).map(RelayId))
}

/// Whether `(relay, endpoint)` is one of this computer's hosted
/// registrations (its primary or backup).
pub(super) fn hosts_at(shared: &Shared, relay: &RelayId, endpoint: &RelayEndpoint) -> bool {
    let id = hex(&relay.0);
    load(shared)
        .relays()
        .any(|r| r.relay == id && endpoints(r).contains(endpoint))
}

/// Every endpoint the fleet and this computer's hosted registrations list
/// for `relay`.
pub(super) fn endpoints_of(shared: &Shared, relay: &RelayId) -> Vec<RelayEndpoint> {
    let id = hex(&relay.0);
    let mut all: Vec<RelayEndpoint> = fleet(shared)
        .iter()
        .filter(|f| f.relay == id)
        .flat_map(FleetRelay::endpoints)
        .collect();
    for r in load(shared).relays().filter(|r| r.relay == id) {
        for e in endpoints(r) {
            if !all.contains(&e) {
                all.push(e);
            }
        }
    }
    all
}

/// The hosted relays and their places: `(relay id hex, "primary" |
/// "backup")`.
pub(super) fn roles(shared: &Shared) -> Vec<(String, &'static str)> {
    let file = load(shared);
    file.primary
        .iter()
        .map(|r| (r.relay.clone(), "primary"))
        .chain(file.backup.iter().map(|r| (r.relay.clone(), "backup")))
        .collect()
}

/// The approved destination of a hosted relay, by id.
pub fn destination_of(shared: &Shared, relay: &str) -> Option<String> {
    load(shared)
        .relays()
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
    let wake = guard(&shared.relay.hosted).wake.clone();
    // The link generation the last pass acted on.
    let mut seen: Option<u64> = None;
    loop {
        // A link that starts or ends is acted on at once, not at the next
        // check: also one that changed while the last pass ran.
        let plus = shared.engine.plus().cloned();
        let link_changes = async {
            match &plus {
                Some(p) => match seen {
                    Some(gen) => p.link_ended(gen).await,
                    None => {
                        if !p.wait_linked().await {
                            std::future::pending::<()>().await;
                        }
                    }
                },
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            _ = tick.tick() => {}
            () = wake.notified() => {}
            () = link_changes => {}
        }
        let Some(plus) = shared.engine.plus().cloned() else {
            continue;
        };
        seen = plus.link_generation();
        if plus.is_linked() {
            step(&shared, &plus).await;
        } else {
            end_link(&shared);
        }
        drain(&shared);
    }
}

fn stop_all(shared: &Shared) {
    let mut rt = guard(&shared.relay.hosted);
    for (_, role) in rt.roles.values() {
        role.send_replace(Role::Release);
    }
    rt.fleet = None;
    rt.fleet_at = None;
}

/// Why a registration ended for good.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Refusal {
    /// Plus refused this handle only (`handle_taken`: another endpoint
    /// holds it). The relay gets a new handle.
    Handle,
    /// Plus refused this endpoint (`revoked`, `unlinked`, signed out): no
    /// handle of it can be admitted, so hosting stops until the link
    /// changes.
    Endpoint,
    /// Made under a link that is no longer the current one.
    Stale,
}

/// Whether Plus refused a registration for good, and how far the refusal
/// reaches. `None`: asking again later may work.
fn refusal(e: &Failure) -> Option<Refusal> {
    if e.is_signed_out() {
        return Some(Refusal::Endpoint);
    }
    match e {
        Failure::Plus(p) if p.code == "handle_taken" => Some(Refusal::Handle),
        Failure::Plus(p) if p.code == "unlinked" || p.code == "revoked" => Some(Refusal::Endpoint),
        _ => None,
    }
}

/// The current Plus link generation.
fn link_generation(shared: &Shared) -> Option<u64> {
    shared.engine.plus().and_then(|p| p.link_generation())
}

/// End `salt`'s registration, made under link generation `gen`, for good:
/// it never hosts again. What it holds on the relay is still to be
/// released: a refusal from Plus says nothing about that. Logged once,
/// here. A refused handle is replaced at once (after a
/// doubling wait if its replacement was refused too); a refused endpoint
/// stops hosting until the link changes. A refusal under an earlier link
/// says nothing about the current one.
fn refuse(shared: &Shared, relay: &HostedRelay, salt: &str, gen: u64, kind: Refusal, why: &str) {
    applog::line(format!(
        "hosted relay: registration on relay {} ended for good: {why}",
        &relay.relay[..relay.relay.len().min(8)]
    ));
    let kind = if link_generation(shared) == Some(gen) {
        kind
    } else {
        Refusal::Stale
    };
    {
        let mut rt = guard(&shared.relay.hosted);
        rt.refused.insert(salt.to_owned());
        match kind {
            Refusal::Handle => {
                let now = tokio::time::Instant::now();
                let h = limits();
                let next = match rt.replace.get(&relay.relay) {
                    None => Replace {
                        at: now,
                        wait: crate::limits::ms(h.plus_retry_first_ms()),
                    },
                    Some(r) => Replace {
                        at: now + r.wait,
                        wait: (r.wait * 2).min(crate::limits::ms(h.plus_retry_max_ms())),
                    },
                };
                rt.replace.insert(relay.relay.clone(), next);
                let wake = rt.wake.clone();
                if next.at <= now {
                    wake.notify_one();
                } else {
                    tokio::spawn(async move {
                        tokio::time::sleep_until(next.at).await;
                        wake.notify_one();
                    });
                }
            }
            Refusal::Endpoint => {
                rt.suspended = Some(gen);
                rt.wake.notify_one();
            }
            Refusal::Stale => {}
        }
    }
}

/// The next wait after a failed renewal: Plus's `retry after` or `wait`,
/// whichever is longer; `wait` doubles up to `MOUSSE_NET_PLUS_RETRY_MAX_MS`.
fn renew_backoff(e: &Failure, wait: &mut Duration) -> Duration {
    let longest = crate::limits::ms(limits().plus_retry_max_ms());
    let now = *wait;
    *wait = (*wait * 2).min(longest);
    e.retry_after().map_or(now, |after| after.max(now))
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
    match plus.relays().await {
        Ok(list) => {
            let fleet = list
                .into_iter()
                .filter_map(FleetRelay::from_entry)
                .collect();
            let mut rt = guard(&shared.relay.hosted);
            rt.fleet = Some(fleet);
            rt.fleet_at = Some(t);
            rt.refresh = false;
        }
        Err(e) => applog::line(format!("hosted relays: reading the fleet failed: {e}")),
    }
}

fn sync_endpoints(relay: &mut HostedRelay, fleet: &[FleetRelay]) {
    if let Some(f) = fleet.iter().find(|f| f.relay == relay.relay) {
        if !f.endpoints.is_empty() && relay.endpoints != f.endpoints {
            relay.endpoints = f.endpoints.clone();
        }
        if relay.region != f.region {
            relay.region = f.region.clone();
        }
    }
}

fn current_endpoints(shared: &Shared, relay: &mut HostedRelay) {
    if let Some(fleet) = guard(&shared.relay.hosted).fleet.as_deref() {
        sync_endpoints(relay, fleet);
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

/// A relay's place in the order: lower is better.
fn score(rtt: Duration, load_pct: u8) -> u128 {
    rtt.as_millis().max(1) * (50 + u128::from(load_pct))
}

/// Whether a relay's registrations are up: one of its salts is live.
/// `None` until one had a try since this start (nothing is live then).
fn up(relay: &HostedRelay, live: &HashSet<String>, tried: &HashSet<String>) -> Option<bool> {
    let salts = || std::iter::once(&relay.salt).chain(relay.old.iter().map(|o| &o.salt));
    if salts().any(|s| live.contains(s)) {
        Some(true)
    } else if salts().any(|s| tried.contains(s)) {
        Some(false)
    } else {
        None
    }
}

/// What [`choose`] did.
#[derive(Debug, Default, PartialEq, Eq)]
struct Chosen {
    /// The backup took over from this primary (relay id hex).
    promoted_from: Option<String>,
    /// Relays to time to fill an empty place.
    to_probe: Vec<FleetRelay>,
}

/// Keep the primary while it is listed and up; when it is not, a backup
/// that is up takes over. A backup the fleet no longer lists goes. Says
/// which listed relays to time for the places left empty.
fn choose(
    file: &mut HostedFile,
    fleet: &[FleetRelay],
    live: &HashSet<String>,
    tried: &HashSet<String>,
) -> Chosen {
    let mut chosen = Chosen::default();
    let listed = |r: &HostedRelay| fleet.iter().any(|f| f.relay == r.relay);
    if file.backup.as_ref().is_some_and(|b| !listed(b)) {
        file.backup = None;
    }
    if let Some(primary) = &file.primary {
        let gone = !listed(primary) || up(primary, live, tried) == Some(false);
        let backup_up = file
            .backup
            .as_ref()
            .is_some_and(|b| up(b, live, tried) == Some(true));
        if gone && backup_up {
            chosen.promoted_from = Some(primary.relay.clone());
            file.primary = file.backup.take();
        } else if !listed(primary) {
            file.primary = file.backup.take();
        }
    }
    if file.primary.is_none() || file.backup.is_none() {
        let taken: Vec<&str> = file.relays().map(|r| r.relay.as_str()).collect();
        chosen.to_probe = fleet
            .iter()
            .filter(|f| !taken.contains(&f.relay.as_str()))
            .take(PROBES)
            .cloned()
            .collect();
    }
    chosen
}

/// Fill the empty places from timed relays: the lowest score is primary
/// (if that place is empty), the next the backup. A relay that did not
/// answer is not taken.
fn place(file: &mut HostedFile, mut timed: Vec<(FleetRelay, Duration)>, t: u64) {
    timed.sort_by_key(|(f, rtt)| score(*rtt, f.load_pct));
    let taken: Vec<String> = file.relays().map(|r| r.relay.clone()).collect();
    let mut next = timed
        .into_iter()
        .map(|(f, _)| f)
        .filter(|f| !taken.contains(&f.relay));
    if file.primary.is_none() {
        file.primary = next.next().map(|f| new_relay(&f, t));
    }
    if file.backup.is_none() {
        file.backup = next.next().map(|f| new_relay(&f, t));
    }
}

/// Time `relays` at once through the relay dialer (TCP, the pinned TLS and
/// `RELAY_HELLO`), each within [`PROBE_WITHIN`].
async fn probe(shared: &Shared, relays: Vec<FleetRelay>) -> Vec<(FleetRelay, Duration)> {
    let dialer = super::dialer(shared.caller.addr_policy()).clone();
    let mut set = tokio::task::JoinSet::new();
    for f in relays {
        let Some(id) = fixed::<32>(&f.relay).map(RelayId) else {
            continue;
        };
        let dialer = dialer.clone();
        set.spawn(async move {
            let rtt = dialer
                .probe(id, &f.endpoints(), RelayScope::Peer, PROBE_WITHIN)
                .await;
            (f, rtt)
        });
    }
    let mut out = Vec::new();
    while let Some(done) = set.join_next().await {
        match done {
            Ok((f, Ok(rtt))) => out.push((f, rtt)),
            Ok((f, Err(e))) => applog::line(format!(
                "hosted relays: relay {} did not answer: {}",
                &f.relay[..8],
                super::race_error(e).word()
            )),
            Err(_) => {}
        }
    }
    out
}

/// One pass: the fleet, the primary and backup, rotation and overlaps,
/// then the registrations that should run.
async fn step(shared: &Arc<Shared>, plus: &Arc<Plus>) {
    // The link's id (which the files are bound to) and its generation
    // (which every run started here is bound to) come from one read of the
    // link: a sign-out and back in between two reads would pair the old
    // link's handles with the new link.
    let Some(link) = plus.current_link() else {
        return;
    };
    let gen = link.gen;
    #[cfg(debug_assertions)]
    pause_for_tests("MOUSSE_HELPER_TEST_STEP_PAUSE").await;
    let old_relays = named_relays(shared);
    let Some(fresh) = bind_to_link(shared, plus, &link) else {
        return;
    };
    if fresh {
        // A new link: the old link's registrations release and end, the
        // sessions through its relays close, and nothing of their runtime
        // carries over.
        stop_all(shared);
        for relay in &old_relays {
            super::close_sessions(shared, relay);
        }
        let mut rt = guard(&shared.relay.hosted);
        rt.refused.clear();
        rt.replace.clear();
        rt.suspended = None;
        drop(rt);
        applog::line("hosted relays: a new Plus link, starting over");
        // The mailbox is the link's too: sync it now, not at the next poll.
        shared.engine.mail_kick();
    }
    {
        let mut rt = guard(&shared.relay.hosted);
        if rt.suspended.is_some_and(|g| g != gen) {
            // The link changed since Plus refused the endpoint.
            rt.suspended = None;
        }
        if rt.suspended == Some(gen) {
            // Plus refused this endpoint: nothing runs until the link
            // changes.
            drop(rt);
            stop_all(shared);
            report_hosting(shared);
            return;
        }
    }
    read_fleet(shared, plus).await;
    let Some(fleet) = guard(&shared.relay.hosted).fleet.clone() else {
        return;
    };
    let t = now();
    let h = limits();
    let mut file = load(shared);
    let before = file.clone();
    let chosen = {
        let rt = guard(&shared.relay.hosted);
        choose(&mut file, &fleet, &rt.live, &rt.tried)
    };
    if let Some(from) = &chosen.promoted_from {
        applog::line(format!(
            "hosted relays: the backup takes over from relay {}",
            &from[..from.len().min(8)]
        ));
    }
    if !chosen.to_probe.is_empty() {
        let timed = probe(shared, chosen.to_probe).await;
        place(&mut file, timed, t);
    }
    let (refused, replace) = {
        let rt = guard(&shared.relay.hosted);
        (rt.refused.clone(), rt.replace.clone())
    };
    let now_mono = tokio::time::Instant::now();
    // Keep stored endpoints and region in step with the refreshed fleet.
    for relay in file.primary.iter_mut().chain(file.backup.iter_mut()) {
        sync_endpoints(relay, &fleet);
        // A handle that ended for good is dropped, not kept in an overlap:
        // the relay gets a new one once its replacement is due.
        if refused.contains(&relay.salt)
            && replace.get(&relay.relay).is_none_or(|r| r.at <= now_mono)
        {
            relay.salt = new_salt();
            relay.since = t;
        }
        relay.old.retain(|o| !refused.contains(&o.salt));
        // Rotation, and the end of old handles' overlaps.
        if t >= relay.since.saturating_add(h.handle_rotate_secs()) {
            let old = std::mem::replace(&mut relay.salt, new_salt());
            relay.old.push(OldKey {
                salt: old,
                until: t.saturating_add(h.manifest_overlap_secs()),
            });
            relay.since = t;
        }
        // Overlap over: the old handle leaves the manifest; its
        // registration releases what it holds and ends.
        relay.old.retain(|o| o.until > t);
    }
    if file != before {
        save(shared, gen, &file);
    }
    ensure_runs(shared, plus, &file, gen);
    super::rebuild_manifest(shared);
    report_hosting(shared);
}

/// The registrations wanted now and their roles: the primary's and the
/// backup's current handles, and both relays' handles in their overlap.
/// `others_hold`: a relay that is neither still holds blocks (an old
/// primary releasing them); the primary is funded fully all the same.
fn wanted_roles(file: &HostedFile, others_hold: bool) -> Vec<(HostedRelay, String, Role)> {
    let mut out = Vec::new();
    for (relay, current) in file
        .primary
        .iter()
        .map(|r| (r, Role::Primary))
        .chain(file.backup.iter().map(|r| (r, Role::Backup)))
    {
        out.push((relay.clone(), relay.salt.clone(), current));
        for o in &relay.old {
            out.push((relay.clone(), o.salt.clone(), Role::Old));
        }
    }
    // Must-fail control (tests only): a promoted backup stays on one block
    // per class while the old primary's handles still hold blocks.
    if cfg!(mousse_control = "promotion-waits-for-release") && others_hold {
        for (_, _, role) in out.iter_mut() {
            if *role == Role::Primary {
                *role = Role::Backup;
            }
        }
    }
    out
}

/// Start the registrations that should run and give each its role; one no
/// longer wanted (a relay that is neither primary nor backup any more, an
/// old handle after its overlap) releases what it holds and ends.
fn ensure_runs(shared: &Arc<Shared>, plus: &Arc<Plus>, file: &HostedFile, gen: u64) {
    let leases = leases_load(shared);
    let others_hold = leases
        .handles
        .values()
        .any(|e| file.relays().all(|r| r.relay != e.relay) && !live_blocks(e).is_empty());
    let wanted = wanted_roles(file, others_hold);
    let wanted_salts: Vec<String> = wanted.iter().map(|(_, s, _)| s.clone()).collect();
    // Forget handles that hold nothing and are not wanted.
    let gone: Vec<String> = leases
        .handles
        .iter()
        .filter(|(salt, e)| !wanted_salts.contains(salt) && live_blocks(e).is_empty())
        .map(|(salt, _)| salt.clone())
        .collect();
    if !gone.is_empty() {
        let running: HashSet<String> = guard(&shared.relay.hosted).roles.keys().cloned().collect();
        leases_update(shared, gen, |f| {
            for salt in &gone {
                if !running.contains(salt) {
                    f.handles.remove(salt);
                }
            }
        });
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
            if !rt.roles.contains_key(&salt) && !rt.refused.contains(&salt) {
                start.push((relay, salt, role));
            }
        }
    }
    for (relay, salt, role) in start {
        start_run(shared, plus, &relay, salt, role, gen);
    }
}

fn start_run(
    shared: &Arc<Shared>,
    plus: &Arc<Plus>,
    relay: &HostedRelay,
    salt: String,
    role: Role,
    gen: u64,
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
        gen,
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

/// Wait `wait`, or until hosting is over ([`Role::Release`]).
async fn wait_hosting(role: &watch::Receiver<Role>, wait: Duration) {
    let mut role = role.clone();
    let _ = tokio::time::timeout(wait, role.wait_for(|r| *r == Role::Release)).await;
}

/// One hosting registration (one key on one relay, made under the Plus
/// link generation `gen`), kept up until its role is [`Role::Release`] or it
/// ends for good ([`refuse`]). It never registers only to release: what it
/// could not release itself is left to [`release_run`].
#[allow(clippy::too_many_arguments)]
async fn registration(
    shared: Arc<Shared>,
    plus: Arc<Plus>,
    mut relay: HostedRelay,
    salt: String,
    key: SoftwareKey,
    gen: u64,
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
        if *role.borrow() == Role::Release || guard(&shared.relay.hosted).refused.contains(&salt) {
            break;
        }
        // Its link ended or was replaced: that link's handle, never renewed
        // or registered again.
        if plus.link_generation() != Some(gen) {
            let why = "its Plus link ended";
            refuse(&shared, &relay, &salt, gen, Refusal::Stale, why);
            break;
        }
        let t = crate::peer::now_secs();
        if token.as_ref().is_none_or(|tk| tk.not_after <= t) {
            match plus.admission_for(gen, &id.0, &key).await {
                Ok(tk) => {
                    // A handle admitted: the relay's next refused handle is
                    // replaced at once again.
                    guard(&shared.relay.hosted).replace.remove(&relay.relay);
                    keep_token(&shared, gen, &relay, &salt, &tk);
                    token = Some(tk);
                }
                Err(e) if refusal(&e).is_some() => {
                    guard(&shared.relay.hosted).tried.insert(salt.clone());
                    let kind = refusal(&e).unwrap_or(Refusal::Stale);
                    refuse(
                        &shared,
                        &relay,
                        &salt,
                        gen,
                        kind,
                        &format!("no admission token: {e}"),
                    );
                    break;
                }
                Err(e) => {
                    applog::line(format!("hosted relay: no admission token: {e}"));
                    guard(&shared.relay.hosted).tried.insert(salt.clone());
                    wait_hosting(&role, e.retry_after().unwrap_or(wait)).await;
                    wait = (wait * 2).min(longest);
                    continue;
                }
            }
        }
        let Some(tk) = token.clone() else { continue };
        current_endpoints(&shared, &mut relay);
        match register(&shared, &relay, id, reg_key.clone(), tk.envelope.clone()).await {
            Ok(registered) => {
                wait = first_wait;
                guard(&shared.relay.hosted).tried.insert(salt.clone());
                let end = hold(
                    &shared,
                    &plus,
                    &relay,
                    &salt,
                    &key,
                    gen,
                    registered.link,
                    &mut role,
                    &mut commands,
                    &mut token,
                )
                .await;
                super::dialer(shared.caller.addr_policy()).ended(
                    &registered.target,
                    registered.established,
                    super::ended_by(&end),
                );
                applog::line(format!("hosted relay registration ended: {}", end.word()));
                dropped(&shared, &salt);
                // Closed unfunded past the token's window: a new token.
                if matches!(end, RelayError::Closed(Some(4004))) {
                    token = None;
                }
                // It ended itself: there is nothing to try again.
                if plus.link_generation() != Some(gen)
                    || guard(&shared.relay.hosted).refused.contains(&salt)
                {
                    continue;
                }
            }
            // Refused for `not before`, or before the relay's first Plus
            // answer: the same token a moment later (A.9 duty 9).
            Err(RelayError::Refused(RefuseReason::Admission)) => {
                let delay = crate::limits::ms(h.plus_not_before_retry_ms());
                applog::line(format!(
                    "hosted relay admission refused, retry in {delay:?}"
                ));
                wait_hosting(&role, delay).await;
                continue;
            }
            Err(e) => {
                applog::line(format!("hosted relay registration failed: {}", e.word()));
                dropped(&shared, &salt);
            }
        }
        applog::line(format!("hosted relay registration retry in {wait:?}"));
        wait_hosting(&role, wait).await;
        wait = (wait * 2).min(longest);
    }
    // Gone: forget the run. The next pass, now, releases what is left.
    let left = leases_load(&shared)
        .handles
        .get(&salt)
        .is_some_and(|e| !live_blocks(e).is_empty());
    {
        let mut rt = guard(&shared.relay.hosted);
        rt.live.remove(&salt);
        rt.roles.remove(&salt);
        if left {
            rt.wake.notify_one();
        }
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
fn keep_token(shared: &Shared, gen: u64, relay: &HostedRelay, salt: &str, token: &AdmissionToken) {
    leases_update(shared, gen, |f| {
        let e = f
            .handles
            .entry(salt.to_owned())
            .or_insert_with(|| entry_for(relay));
        e.token = Some(hex(&token.envelope));
    });
}

/// Register on a Plus relay with an admission token, racing its
/// endpoints' addresses. A Plus relay is a peer-supplied destination for
/// nobody: the host registers there, so only public or tailnet addresses
/// (debug builds also take loopback).
async fn register(
    shared: &Shared,
    relay: &HostedRelay,
    id: RelayId,
    key: Arc<RelayClientKey>,
    token: Vec<u8>,
) -> Result<super::Registered, RelayError> {
    let threshold = u8::try_from(limits().plus_prefetch_percent()).unwrap_or(50);
    let registered = super::register_on(
        shared,
        id,
        &endpoints(relay),
        RelayScope::Peer,
        key,
        Proof::Hosted { token, threshold },
    )
    .await;
    match &registered {
        Ok(r) => applog::line(format!(
            "hosted relay registration succeeded at {}",
            r.target.addr.addr
        )),
        Err(e) => applog::line(format!("hosted relay registration failed: {}", e.word())),
    }
    registered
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

/// Debug builds only: wait here while the file named by the variable
/// `name` exists (at most 20 s), and say so by creating `<that file>.reached`.
/// A test signs out and back in meanwhile. `MOUSSE_HELPER_TEST_RENEW_PAUSE`
/// holds a renewal after its link check, before it asks Plus;
/// `MOUSSE_HELPER_TEST_STEP_PAUSE` holds a hosted check after it read the
/// link; `MOUSSE_HELPER_TEST_LEASE_PAUSE` holds a registration after it
/// loaded the blocks it held before, before its lease driver starts;
/// `MOUSSE_HELPER_TEST_RELEASE_PAUSE` holds a cleanup registration before it
/// releases.
#[cfg(debug_assertions)]
async fn pause_for_tests(name: &str) {
    let Some(marker) = std::env::var_os(name) else {
        return;
    };
    let marker = std::path::PathBuf::from(marker);
    if !marker.exists() {
        return;
    }
    let mut reached = marker.clone().into_os_string();
    reached.push(".reached");
    let _ = std::fs::write(&reached, b"");
    let until = tokio::time::Instant::now() + Duration::from_secs(20);
    while marker.exists() && tokio::time::Instant::now() < until {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// When to renew a token: halfway through its window.
fn renew_in(token: &AdmissionToken) -> Duration {
    let t = crate::peer::now_secs();
    let at = token.not_before + token.not_after.saturating_sub(token.not_before) / 2;
    Duration::from_secs(at.saturating_sub(t).max(1))
}

/// Keep one live hosting registration until it ends. It ends itself, by
/// giving back what it holds ([`TargetLink::release`]), when its role is
/// [`Role::Release`], when its link ended (the lease driver says so), or
/// when Plus refuses a renewal for good ([`refuse`]). Renewals are bound to
/// `gen`, the link generation it was made under: none is sent under another
/// link.
#[allow(clippy::too_many_arguments)]
async fn hold(
    shared: &Arc<Shared>,
    plus: &Arc<Plus>,
    relay: &HostedRelay,
    salt: &str,
    key: &SoftwareKey,
    gen: u64,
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
    report_hosting(shared);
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
    let adopted = leases_load(shared)
        .handles
        .get(salt)
        .filter(|e| e.boot == boot)
        .map(live_blocks)
        .unwrap_or_default()
        .into_iter()
        .filter(|b| b.boot_id == reg.boot_id && b.handle == reg.handle)
        .collect();
    // Blocks of an earlier boot are no longer this handle's to release.
    leases_forget(shared, |f| {
        if let Some(e) = f.handles.get_mut(salt) {
            if e.boot != boot {
                e.blocks.clear();
            }
        }
    });
    let keep = {
        let shared = shared.clone();
        let relay = relay.clone();
        let salt = salt.to_owned();
        let boot = boot.clone();
        Box::new(move |blocks: Vec<Vec<u8>>| {
            leases_update(&shared, gen, |f| {
                let e = f
                    .handles
                    .entry(salt.clone())
                    .or_insert_with(|| entry_for(&relay));
                e.boot = boot.clone();
                e.blocks = blocks.iter().map(|b| hex(b)).collect();
            });
        })
    };
    #[cfg(debug_assertions)]
    pause_for_tests("MOUSSE_HELPER_TEST_LEASE_PAUSE").await;
    tokio::spawn(lease::run_funded(
        plus.clone(),
        gen,
        reg,
        now_role.funding(),
        lease::HeldBlocks { adopted, keep },
        lease_rx,
        lcmd_tx,
        shared.engine.events(),
        Arc::new(SystemClock::new()),
    ));
    // Hosting is over: nobody else is let in, nothing is renewed, and the
    // lease driver gives back what it holds.
    let mut releasing = now_role == Role::Release;
    if releasing {
        let _ = lease_tx.send(RelayEvent::ReleaseAll);
    }
    let (renewed_tx, mut renewed) = mpsc::unbounded_channel::<Result<AdmissionToken, Failure>>();
    let mut renew_at =
        tokio::time::Instant::now() + token.as_ref().map_or(Duration::from_secs(60), renew_in);
    let mut renewing = false;
    // The wait after the next failed renewal: doubles each time.
    let mut renew_wait = crate::limits::ms(h.plus_retry_first_ms());
    let mut lease_done = false;
    let end = loop {
        tokio::select! {
            end = &mut run => break end,
            Some(cmd) = commands.recv() => {
                let _ = cmd_tx.send(cmd);
            }
            Some(event) = events.recv() => match event {
                // An accept leg that was still under way.
                TargetEvent::Incoming { .. } if releasing => {}
                TargetEvent::Incoming { circuit, class, caller, pipe } => {
                    tokio::spawn(super::accept_incoming(
                        shared.clone(),
                        relay.relay.clone(),
                        salt.to_owned(),
                        circuit,
                        caller.is_none(),
                        class,
                        pipe,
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
                TargetEvent::Released(ids) => released(shared, salt, &ids),
            },
            lc = lcmd_rx.recv(), if !lease_done => match lc {
                Some(RelayCommand::Lease(block)) => {
                    let _ = cmd_tx.send(TargetCommand::Lease(block));
                }
                // `run` ends with it.
                Some(RelayCommand::Release(ids)) => {
                    releasing = true;
                    lease_done = true;
                    let _ = cmd_tx.send(TargetCommand::Release(ids));
                }
                // The driver is gone without a word: start over.
                None => break RelayError::Closed(None),
            },
            changed = role.changed(), if !releasing => {
                // Nobody keeps this run: it releases and ends.
                let next = if changed.is_ok() { *role.borrow_and_update() } else { Role::Release };
                let _ = lease_tx.send(if next == Role::Release {
                    releasing = true;
                    RelayEvent::ReleaseAll
                } else {
                    RelayEvent::Funding(next.funding())
                });
            }
            () = tokio::time::sleep_until(renew_at), if !renewing && !releasing => {
                renewing = true;
                let plus = plus.clone();
                let key = key.clone();
                let relay_id = reg.relay_id;
                let tx = renewed_tx.clone();
                tokio::spawn(async move {
                    #[cfg(debug_assertions)]
                    pause_for_tests("MOUSSE_HELPER_TEST_RENEW_PAUSE").await;
                    // Bound to the registration's link: after a sign-out
                    // and back in meanwhile, nothing goes to Plus.
                    let _ = tx.send(plus.admission_for(gen, &relay_id, &key).await);
                });
            }
            Some(got) = renewed.recv(), if !releasing => {
                renewing = false;
                match got {
                    Ok(tk) => {
                        let _ = cmd_tx.send(TargetCommand::Admit(tk.envelope.clone()));
                        renew_at = tokio::time::Instant::now() + renew_in(&tk);
                        renew_wait = crate::limits::ms(h.plus_retry_first_ms());
                        keep_token(shared, gen, relay, salt, &tk);
                        *token = Some(tk);
                    }
                    Err(e) if refusal(&e).is_some() => {
                        let kind = refusal(&e).unwrap_or(Refusal::Stale);
                        let why = format!("renewing the token failed: {e}");
                        refuse(shared, relay, salt, gen, kind, &why);
                        releasing = true;
                        let _ = lease_tx.send(RelayEvent::ReleaseAll);
                    }
                    Err(e) => {
                        let wait = renew_backoff(&e, &mut renew_wait);
                        applog::line(format!(
                            "hosted relay: renewing the token failed: {e}; retry in {wait:?}"
                        ));
                        renew_at = tokio::time::Instant::now() + wait;
                    }
                }
            }
        }
    };
    // A confirmed release is the registration's last event.
    while let Ok(event) = events.try_recv() {
        if let TargetEvent::Released(ids) = event {
            released(shared, salt, &ids);
        }
    }
    let _ = lease_tx.send(RelayEvent::Closed);
    guard(&shared.relay.hosted).live.remove(salt);
    report_hosting(shared);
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
    // The first lookup often races the other computer publishing its
    // slot. Retry at the account poll cadence until a manifest arrives.
    let interval = if super::super::paths::automatic(shared, pin)
        && super::peer_entry(shared, pin).is_ok_and(|p| p.manifest.is_none())
    {
        limits().plus_account_poll_secs()
    } else {
        limits().plus_slot_read_secs()
    };
    let t = now();
    {
        let mut rt = guard(&shared.relay.hosted);
        if rt
            .slot_reads
            .get(&key)
            .is_some_and(|at| t < at.saturating_add(interval))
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
mod tests {
    use super::*;

    fn fleet_relay(n: u8, load_pct: u8) -> FleetRelay {
        let key = SoftwareKey::from_secret_bytes(&[n; 32])
            .unwrap()
            .public_key();
        FleetRelay {
            relay: hex(&RelayId::of(&key).0),
            relay_key: hex(key.as_bytes()),
            region: format!("r{n}"),
            endpoints: vec![format!("relay-{n}.example:443")],
            load_pct,
        }
    }

    fn set(salts: &[&str]) -> HashSet<String> {
        salts.iter().map(|s| s.to_string()).collect()
    }

    fn role_of(roles: &[(HostedRelay, String, Role)], salt: &str) -> Option<Role> {
        roles.iter().find(|(_, s, _)| s == salt).map(|(_, _, r)| *r)
    }

    /// R1 at 90% load and R2 at 10%, timed the same: R2 is primary and
    /// funded fully, R1 the backup with one block per class, and both are
    /// in the manifest, the primary first.
    #[test]
    fn plus_hosted_the_less_loaded_of_two_equal_relays_is_primary_and_the_other_the_backup() {
        let (r1, r2) = (fleet_relay(1, 90), fleet_relay(2, 10));
        let fleet = vec![r2.clone(), r1.clone()];
        let mut file = HostedFile::default();
        let chosen = choose(&mut file, &fleet, &set(&[]), &set(&[]));
        assert_eq!(chosen.to_probe, fleet);
        let rtt = Duration::from_millis(40);
        place(&mut file, vec![(r1.clone(), rtt), (r2.clone(), rtt)], 7);
        let (primary, backup) = (file.primary.clone().unwrap(), file.backup.clone().unwrap());
        assert_eq!(
            (primary.relay.as_str(), backup.relay.as_str()),
            (r2.relay.as_str(), r1.relay.as_str())
        );
        let roles = wanted_roles(&file, false);
        assert_eq!(
            role_of(&roles, &primary.salt).map(Role::funding),
            Some(Funding::Full)
        );
        assert_eq!(
            role_of(&roles, &backup.salt).map(Role::funding),
            Some(Funding::Single)
        );
        let routes = routes_of(&[9; 32], &file, 7);
        assert_eq!(routes.len(), 2);
        assert_eq!(hex(&RelayId::of(&routes[0].relay_key).0), r2.relay);
        assert_eq!(hex(&RelayId::of(&routes[1].relay_key).0), r1.relay);
        // A lower RTT wins over a lower load only by the score.
        let mut near = HostedFile::default();
        place(
            &mut near,
            vec![(r1.clone(), Duration::from_millis(10)), (r2.clone(), rtt)],
            7,
        );
        assert_eq!(near.primary.unwrap().relay, r1.relay);
        // A relay that did not answer is not taken.
        let mut one = HostedFile::default();
        place(&mut one, vec![(r1.clone(), rtt)], 7);
        assert_eq!(one.primary.unwrap().relay, r1.relay);
        assert!(one.backup.is_none());
    }

    /// The primary's registration drops while the backup's is up: the
    /// backup is primary at once, funded fully even while the old primary
    /// still holds blocks, and a new backup is timed from the other listed
    /// relays.
    #[test]
    fn plus_hosted_a_dropped_primary_hands_over_to_the_backup_funded_at_once() {
        let (r1, r2, r3) = (fleet_relay(1, 90), fleet_relay(2, 10), fleet_relay(3, 50));
        let fleet = vec![r2.clone(), r3.clone(), r1.clone()];
        let mut file = HostedFile {
            primary: Some(new_relay(&r2, 1)),
            backup: Some(new_relay(&r1, 1)),
            ..HostedFile::default()
        };
        let (p, b) = (file.primary.clone().unwrap(), file.backup.clone().unwrap());
        let tried = set(&[&p.salt, &b.salt]);
        let chosen = choose(&mut file, &fleet, &set(&[&b.salt]), &tried);
        assert_eq!(chosen.promoted_from.as_deref(), Some(r2.relay.as_str()));
        assert_eq!(
            file.primary.as_ref().unwrap(),
            &b,
            "the same handle, now primary"
        );
        assert!(file.backup.is_none());
        assert_eq!(chosen.to_probe, vec![r2.clone(), r3.clone()]);
        let roles = wanted_roles(&file, true);
        assert_eq!(role_of(&roles, &b.salt), Some(Role::Primary));
        assert_eq!(role_of(&roles, &p.salt), None, "the old primary releases");
        place(&mut file, vec![(r3.clone(), Duration::from_millis(30))], 2);
        assert_eq!(file.backup.unwrap().relay, r3.relay);

        // The primary leaves the fleet: the backup takes its place too.
        let mut file = HostedFile {
            primary: Some(new_relay(&r2, 1)),
            backup: Some(new_relay(&r1, 1)),
            ..HostedFile::default()
        };
        let listed = vec![r1.clone(), r3.clone()];
        choose(&mut file, &listed, &set(&[]), &set(&[]));
        assert_eq!(file.primary.unwrap().relay, r1.relay);
    }

    /// No flapping: a primary that is listed and up stays, whatever the
    /// scores; one that is down stays while the backup is down too; before
    /// any try nothing moves; a backup the fleet no longer lists goes.
    #[test]
    fn plus_hosted_a_listed_primary_that_is_up_is_never_moved() {
        let (r1, r2, r3) = (fleet_relay(1, 90), fleet_relay(2, 10), fleet_relay(3, 0));
        let fleet = vec![r3.clone(), r2.clone(), r1.clone()];
        let start = HostedFile {
            primary: Some(new_relay(&r1, 1)),
            backup: Some(new_relay(&r2, 1)),
            ..HostedFile::default()
        };
        let (p, b) = (
            start.primary.clone().unwrap(),
            start.backup.clone().unwrap(),
        );
        let all = set(&[&p.salt, &b.salt]);
        // Up, with a far better relay listed: nothing changes.
        let mut file = start.clone();
        let chosen = choose(&mut file, &fleet, &all, &all);
        assert_eq!((file.clone(), chosen), (start.clone(), Chosen::default()));
        // Down, the backup down too: the primary stays.
        let mut file = start.clone();
        choose(&mut file, &fleet, &set(&[]), &all);
        assert_eq!(file, start);
        // Nothing tried yet (a start): nothing moves.
        let mut file = start.clone();
        choose(&mut file, &fleet, &set(&[]), &set(&[]));
        assert_eq!(file, start);
        // The backup leaves the fleet: it goes, and a new one is timed.
        let mut file = start.clone();
        let chosen = choose(&mut file, &[r1.clone(), r3.clone()], &all, &all);
        assert_eq!(file.primary, start.primary);
        assert!(file.backup.is_none());
        assert_eq!(chosen.to_probe, vec![r3.clone()]);
    }

    /// A fleet relay's id beside an address the fleet does not list is not
    /// that Mousse relay.
    #[test]
    fn plus_hosted_a_fleet_id_alone_does_not_make_a_mousse_relay() {
        let r = fleet_relay(1, 0);
        let id = RelayId(fixed::<32>(&r.relay).unwrap());
        let listed = RelayEndpoint::parse("relay-1.example:443").unwrap();
        let elsewhere = RelayEndpoint::parse("203.0.113.9:443").unwrap();
        assert!(lists(std::slice::from_ref(&r), &id, &listed));
        assert!(!lists(std::slice::from_ref(&r), &id, &elsewhere));
        assert!(!lists(&[r], &RelayId([7; 32]), &listed));
    }

    #[test]
    fn sync_endpoints_updates_matching_relay_only() {
        let mut relay = HostedRelay {
            relay: "aa".into(),
            relay_key: "bb".into(),
            endpoints: vec!["208.84.103.64:7443".into()],
            region: "old".into(),
            salt: "cc".into(),
            since: 1,
            old: Vec::new(),
        };
        let mut other = fleet_relay(4, 0);
        other.relay = "ff".into();
        sync_endpoints(&mut relay, &[other]);
        assert_eq!(relay.endpoints, vec!["208.84.103.64:7443"]);
        assert_eq!(relay.region, "old");

        let mut updated = fleet_relay(4, 0);
        updated.relay = "aa".into();
        updated.region = "us".into();
        updated.endpoints = vec!["208.84.103.64:7443".into(), "r.example:443".into()];
        sync_endpoints(&mut relay, std::slice::from_ref(&updated));
        assert_eq!(relay.endpoints, vec!["208.84.103.64:7443", "r.example:443"]);
        assert_eq!(relay.region, "us");

        updated.endpoints = Vec::new();
        sync_endpoints(&mut relay, &[updated]);
        assert_eq!(relay.endpoints, vec!["208.84.103.64:7443", "r.example:443"]);
    }
}
