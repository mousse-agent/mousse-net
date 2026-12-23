//! The one owner of what this computer knows about each device
//! (`peers.json`, [`mousse_net_io::peer_state`]).
//!
//! - **No half links.** A device is one only while something links it: its
//!   pairing, its grant here, or the account. [`Peers::settle`] compares
//!   every record with the grants and repairs or removes the ones that
//!   disagree. It runs before anything is served, and again after every
//!   change of the grants.
//! - **One mirror.** The host, and direct QUIC, hold copies of what the
//!   records say: the ways each device may use, for both directions. They
//!   are only ever set here, from the records, under the lock every change
//!   of the records is made under, so an older state never replaces a
//!   newer one. What links each device goes there too, so a refused one
//!   hears whether anything still does.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

use mousse_net_core::grants::GrantSource;
use mousse_net_core::identity::IdentityPublicKey;
use mousse_net_core::route_select::{Way, QUIC_ROUTE};
use mousse_net_io::peer_state::{PeerStateError, PeerStateLock, PeerStateRecord, PeerStateStore};
use mousse_net_io::punch::PeerBlock;
use mousse_net_io::store::{hex, identity_from_hex};
use mousse_net_io::{DeviceLinks, Host};

use crate::applog;
use crate::revoke::Removal;

/// Told which devices may not use direct QUIC, each time the records change.
type QuicOff = Box<dyn Fn(HashMap<IdentityPublicKey, PeerBlock>) + Send + Sync>;

/// The device records of one endpoint, and what follows them.
pub struct Peers {
    host: Host,
    store: PeerStateStore,
    quic_off: OnceLock<QuicOff>,
}

impl Peers {
    pub fn new(host: Host, dir: PathBuf) -> Self {
        Self {
            host,
            store: PeerStateStore::in_dir(&dir),
            quic_off: OnceLock::new(),
        }
    }

    /// The records' store. A change of the ways or the routes goes through
    /// [`Peers::change`] or [`Peers::locked`].
    pub fn store(&self) -> &PeerStateStore {
        &self.store
    }

    /// The record of `pin` as it is now.
    pub fn get(&self, pin: &IdentityPublicKey) -> Option<PeerStateRecord> {
        self.store.get(&hex(pin.as_bytes())).unwrap_or_else(|e| {
            applog::line(format!("reading peers.json failed: {e}"));
            None
        })
    }

    /// Every device this computer has, as listed.
    pub fn listed(&self) -> Result<Vec<PeerStateRecord>, PeerStateError> {
        let mut all = self.store.load()?;
        all.retain(PeerStateRecord::is_listed);
        Ok(all)
    }

    /// Tell `follow` which devices may not use direct QUIC, now and after
    /// every change.
    pub fn follow_quic(&self, follow: QuicOff) -> Result<(), PeerStateError> {
        let _ = self.quic_off.set(follow);
        let held = self.store.lock()?;
        self.mirror(&held.load()?);
        Ok(())
    }

    /// `serve` without an app: the device of a removal that was written down
    /// and not finished must not come in. Its grants end now; the rest
    /// waits for the next start with the app, which has the callers' side.
    pub fn end_pending(&self, removal: &Arc<Removal>) {
        let pending = match self.store.pending_unpairs() {
            Ok(pending) => pending,
            Err(e) => return applog::line(format!("reading peers.json failed: {e}")),
        };
        for (identity, intent) in pending {
            let Ok(pin) = identity_from_hex(&identity) else {
                continue;
            };
            for grant in self.host.grants() {
                if grant.identity == pin && grant.source == GrantSource::Local {
                    if let Err(e) = removal.remove_written_down(grant.id) {
                        applog::line(format!("ending a removed device's grant failed: {e}"));
                    }
                }
            }
            if intent.block {
                if let Err(e) = self.host.deny(pin) {
                    applog::line(format!("blocking a removed device failed: {e}"));
                }
            }
        }
    }

    /// Bring every record in line with what links the devices, and the
    /// host in line with the records. Returns the records.
    pub fn settle(&self) -> Result<Vec<PeerStateRecord>, PeerStateError> {
        let held = self.store.lock()?;
        self.settle_held(&held)
    }

    /// [`Peers::settle`], under the lock `held`.
    pub fn settle_held(
        &self,
        held: &PeerStateLock<'_>,
    ) -> Result<Vec<PeerStateRecord>, PeerStateError> {
        let (mut records, saved) = held.settled(&self.host.link_sources())?;
        // A block goes only once the pairing that lifts it is saved.
        let mut unblocked = false;
        for record in records.iter_mut().filter(|r| r.lift_block && saved.is_ok()) {
            let lifted = identity_from_hex(&record.identity)
                .and_then(|pin| self.host.undeny(&pin))
                .map_err(PeerStateError::from)
                .and_then(|_| held.block_lifted(&record.identity));
            match lifted {
                Ok(()) => {
                    record.lift_block = false;
                    unblocked = true;
                }
                Err(e) => applog::line(format!("lifting an old block failed: {e}")),
            }
        }
        // The account may link that device again: said in the same answer.
        if unblocked {
            let (again, saved) = held.settled(&self.host.link_sources())?;
            self.mirror(&again);
            return saved.map(|()| again);
        }
        // Also when they could not be saved: what links a device ended
        // whatever the file says.
        self.mirror(&records);
        saved.map(|()| records)
    }

    /// [`Peers::settle_held`] before a change that goes by what links the
    /// devices. What was settled is in the file also when the save failed
    /// late: the change goes on, and says itself how its own save went.
    pub fn settle_first(&self, held: &PeerStateLock<'_>) -> Result<(), PeerStateError> {
        match self.settle_held(held) {
            Ok(_) | Err(PeerStateError::Unsettled(_)) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Change the records with `change`, which takes the lock itself, then
    /// have the host follow what they say now, also when `change` failed.
    pub fn change<R, E: From<PeerStateError>>(
        &self,
        change: impl FnOnce(&PeerStateStore) -> Result<R, E>,
    ) -> Result<R, E> {
        let done = change(&self.store);
        let mirrored = self.store.lock().and_then(|held| {
            self.mirror(&held.load()?);
            Ok(())
        });
        let done = done?;
        mirrored?;
        Ok(done)
    }

    /// Change the records with `change` under one hold of the lock, and
    /// have the host follow before it is let go.
    pub fn locked<R, E: From<PeerStateError>>(
        &self,
        change: impl FnOnce(&PeerStateLock<'_>) -> Result<R, E>,
    ) -> Result<R, E> {
        let held = self.store.lock()?;
        let done = change(&held);
        let mirrored = held.load().map(|records| self.mirror(&records));
        let done = done?;
        mirrored?;
        Ok(done)
    }

    /// Set the host's and direct QUIC's copies from `records`. Call under
    /// the peers lock.
    fn mirror(&self, records: &[PeerStateRecord]) {
        let mut quic_off = HashMap::new();
        let mut limited = HashSet::new();
        let mut links = DeviceLinks::default();
        for record in records {
            let Ok(pin) = identity_from_hex(&record.identity) else {
                continue;
            };
            if record.is_listed() {
                links.linked.insert(pin);
            }
            if record.is_pairing_over() {
                links.pairing_over.insert(pin);
            }
            if record.account_over {
                links.account_over.insert(pin);
            }
            if let Some(ended) = &record.ended {
                links.ended.insert(pin, ended.end());
                let pairing = ended.can_dial || ended.grant.is_some();
                if pairing && ended.told_at.is_none() && !ended.pairing_told {
                    links.untold.insert(pin);
                }
            }
            let ways = record.enforced_ways();
            if ways.is_some() {
                limited.insert(pin);
                self.host.set_peer_ways(&pin, ways);
            }
            if !record.ways.contains(Way::Quic) {
                quic_off.insert(pin, PeerBlock::WayOff);
            } else if record.is_off(QUIC_ROUTE) {
                quic_off.insert(pin, PeerBlock::RouteRemoved);
            }
        }
        for pin in self.host.peers_with_ways() {
            if !limited.contains(&pin) {
                self.host.set_peer_ways(&pin, None);
            }
        }
        self.host.set_links(links);
        if let Some(follow) = self.quic_off.get() {
            follow(quic_off);
        }
    }
}
