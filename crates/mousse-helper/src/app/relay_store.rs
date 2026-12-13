//! The helper's relay state files (Phase 3 §B.4, §B.5, §B.11, §B.12), all
//! in the endpoint's private state folder and written with `write_atomic`.
//! No relay secret is in them in the clear: keys and this host's pair
//! secrets are derived from the relay seed (kept where the identity is
//! kept) with the salts stored here, and the two secrets a caller is given
//! (a host's pair secret, a ticket's invitation tag) are sealed under a key
//! derived from the same seed.
//!
//! - `relays.json`: this computer's own relays (pasted enrollment links):
//!   endpoint, relay id and key, the registration key's salt, old salts
//!   kept through a rotation's overlap, a rotation the relay has not taken
//!   yet, and the manifest sequence.
//! - `relay-grants.json` (host): per grant, the caller key fingerprint and
//!   the pair secret's salt from `mousse-keys`; and the recovery entries of
//!   consumed relay invitations (§B.7).
//! - `relay-peers.json` (caller): per paired host, the caller key's salt,
//!   the pair secret it sent (sealed), its newest manifest, the relay hints
//!   its ticket carried, and the ticket's invitation tag (sealed) until
//!   `mousse-keys` is answered.
//!
//! Relay approvals are Phase 1b's (`approvals.json`, `ApprovalStore`), with
//! `relay://host:port` destinations and the `manifest` source.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use mousse_net_io::store::{unhex, write_atomic, write_atomic_checked};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

/// An old registration key kept through a rotation's overlap.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct OldKey {
    /// Its salt (hex).
    pub salt: String,
    /// When it leaves the manifest and stops registering.
    pub until: u64,
}

/// A rotation the relay has not taken yet (§B.4): journaled before the
/// first `SUCCESSOR` is sent, and kept until the new key registers.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingKey {
    /// The new key's salt (hex).
    pub salt: String,
    /// When the rotation started, before any `SUCCESSOR`: the relay's
    /// overlap for the old key starts no earlier.
    pub since: u64,
    /// `relay.rotate {cancel}`: no more `SUCCESSOR`s. The key is dropped
    /// once the relay refuses it, which shows no `SUCCESSOR` was taken; if
    /// one was, the key registers and the rotation completes after all.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cancelled: bool,
}

/// One of this computer's own relays.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct OwnRelay {
    /// `host:port`.
    pub endpoint: String,
    /// The relay id (hex).
    pub relay: String,
    /// The relay's identity key (hex SEC1), from its pinned certificate.
    pub relay_key: Option<String>,
    /// The current registration key's salt (hex).
    pub salt: String,
    /// Keys being rotated out.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub old: Vec<OldKey>,
    /// When the link was pasted.
    pub added_at: u64,
    /// When the key last changed, if ever.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotated_at: Option<u64>,
    /// A rotation under way: the current key stays until the new one
    /// registers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending: Option<PendingKey>,
    /// The relay refused the last `SUCCESSOR` as `chain_full`: it holds as
    /// many of this computer's keys as it allows.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub chain_full: bool,
    /// When the relay drops each key this computer rotated out, at the
    /// latest, oldest first. A full chain has room again once the oldest
    /// leaves.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub chain_drops: Vec<u64>,
}

impl OwnRelay {
    /// A key was rotated out: the relay drops it by `dropped_by`. Keys
    /// already dropped by `now` are forgotten.
    pub fn rotated_out(&mut self, dropped_by: u64, now: u64) {
        self.chain_drops.retain(|t| *t > now);
        self.chain_drops.push(dropped_by);
    }

    /// The relay refused a `SUCCESSOR` as `chain_full` at `now`: the keys
    /// in its chain are those not dropped by now.
    pub fn chain_now_full(&mut self, now: u64) {
        self.chain_full = true;
        self.chain_drops.retain(|t| *t > now);
    }

    /// While the chain is known full: when the oldest key in it leaves,
    /// which frees a place.
    pub fn chain_full_until(&self, now: u64) -> Option<u64> {
        if !self.chain_full {
            return None;
        }
        self.chain_drops.iter().copied().min().filter(|t| *t > now)
    }
}

#[derive(Default, Serialize, Deserialize)]
pub struct RelaysFile {
    pub version: u32,
    #[serde(default)]
    pub relays: Vec<OwnRelay>,
    /// The last manifest sequence used.
    #[serde(default)]
    pub manifest_sequence: u64,
}

/// A caller key enrolled with a grant over `mousse-keys`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct GrantKey {
    pub grant: u64,
    /// The grant's identity (hex), so a replaced grant is never matched.
    pub identity: String,
    /// The caller key's fingerprint (hex).
    pub caller: String,
    /// The pair secret's salt (hex).
    pub salt: String,
    pub at: u64,
}

/// A consumed relay invitation's tag, kept listed until the grant it made
/// has its caller key (§B.7).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Recovery {
    pub invitation: String,
    pub tag_hash: String,
    pub grant: u64,
    pub expires_at: u64,
}

#[derive(Default, Serialize, Deserialize)]
pub struct GrantsFile {
    pub version: u32,
    #[serde(default)]
    pub keys: Vec<GrantKey>,
    #[serde(default)]
    pub recovery: Vec<Recovery>,
}

/// What a caller keeps about one paired host for relays.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerRelay {
    /// The host (hex SEC1).
    pub identity: String,
    /// The caller key's salt (hex).
    pub salt: String,
    /// The pair secret the host sent on `mousse-keys`, sealed (hex).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pair_secret: Option<String>,
    /// The newest manifest envelope (hex) and its sequence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest: Option<String>,
    #[serde(default)]
    pub sequence: u64,
    /// `relay://` hints from the ticket this device joined with.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ticket_routes: Vec<String>,
    /// The ticket's invitation tag, sealed (hex), until the host answers
    /// `mousse-keys`: the way back through the relay meanwhile (§B.7).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub join_tag: Option<String>,
    /// The newest pairing with the host this device made: a number that
    /// only grows (pairing-flow design §9). 0: none recorded.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub pairing: u64,
    /// The pairing `join_tag` is from.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub tag_pairing: u64,
    /// The pairing `pair_secret` was sent in: the newest when it came.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub keys_pairing: u64,
    /// Pairings up to this one ended with a removal of the host's grant
    /// here: their completion records restore no relay writes.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub ended: u64,
    /// Destinations (`relay://…`) the owner disallowed for this host: N6
    /// never approves them again; only the owner's allow lifts it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub denied: Vec<String>,
    /// Destinations approved for this host only because this helper's
    /// Plus fleet lists their relay (N6). Kept here, not in
    /// `approvals.json`, which older helpers take as unconditional; an
    /// older helper drops this field and with it these approvals.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fleet: Vec<String>,
    /// Whether this entry was made by a helper that records the owner's
    /// denials. An entry an older helper made may have lost one, so N6
    /// approves nothing for it without the owner.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub denials_kept: bool,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

impl PeerRelay {
    /// The number of a new pairing made at `at` (Unix seconds): above the
    /// newest one, and no lower than `at`, so it still grows after the
    /// entry was dropped and made again.
    pub fn next_pairing(&self, at: u64) -> u64 {
        self.pairing.saturating_add(1).max(at)
    }

    /// Whether the stored tag belongs to a pairing newer than the stored
    /// pair secret, so it is still the way back through a relay.
    pub fn tag_is_current(&self) -> bool {
        self.join_tag.is_some()
            && (self.pair_secret.is_none() || self.tag_pairing > self.keys_pairing)
    }
}

#[derive(Default, Serialize, Deserialize)]
pub struct PeersFile {
    pub version: u32,
    #[serde(default)]
    pub peers: Vec<PeerRelay>,
}

/// A save that failed. `in_place`: the replacement was made, so readers
/// see the new content already; only making it durable failed.
#[derive(Debug)]
pub struct SaveFailed {
    pub error: String,
    pub in_place: bool,
}

/// Debug builds: while `relay-peers.json.save-fails` in the state folder
/// reads `in-place`, a checked save of the relay peers renames the new
/// file in and then fails as a failed directory sync would.
const PEERS_SAVE_FAIL_HOOK: &str = "relay-peers.json.save-fails";

/// The three files of one state folder.
#[derive(Clone, Debug)]
pub struct Files {
    dir: PathBuf,
    /// Each read and each write runs alone: on Windows a file opened while
    /// it is being replaced reads as access denied.
    one: std::sync::Arc<std::sync::Mutex<()>>,
}

impl Files {
    pub fn in_dir(dir: &Path) -> Self {
        Self {
            dir: dir.to_path_buf(),
            one: Default::default(),
        }
    }

    fn read<T: DeserializeOwned + Default>(&self, name: &str) -> Result<T, String> {
        let _one = self.one.lock().unwrap_or_else(|e| e.into_inner());
        let path = self.dir.join(name);
        match fs::read(&path) {
            Ok(bytes) => {
                serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", path.display()))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(T::default()),
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }

    fn write<T: Serialize>(&self, name: &str, value: &T) -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(value).map_err(|e| e.to_string())?;
        let _one = self.one.lock().unwrap_or_else(|e| e.into_inner());
        write_atomic(&self.dir.join(name), &bytes).map_err(|e| e.to_string())
    }

    /// Whether anything here was derived from the relay seed: salts in a
    /// relay, grant key, recovery or peer name keys and pair secrets that
    /// only that seed gives. Empty files hold none; a file that can't be
    /// read counts as holding some.
    pub fn derived_from_seed(&self) -> bool {
        let relays = self
            .relays()
            .map_or(true, |f| !f.relays.is_empty() || f.manifest_sequence > 0);
        let grants = self
            .grants()
            .map_or(true, |f| !f.keys.is_empty() || !f.recovery.is_empty());
        let peers = self.peers().map_or(true, |f| !f.peers.is_empty());
        relays || grants || peers
    }

    pub fn relays(&self) -> Result<RelaysFile, String> {
        self.read("relays.json")
    }

    pub fn save_relays(&self, mut file: RelaysFile) -> Result<(), String> {
        file.version = 1;
        self.write("relays.json", &file)
    }

    pub fn grants(&self) -> Result<GrantsFile, String> {
        self.read("relay-grants.json")
    }

    pub fn save_grants(&self, mut file: GrantsFile) -> Result<(), String> {
        file.version = 1;
        self.write("relay-grants.json", &file)
    }

    pub fn peers(&self) -> Result<PeersFile, String> {
        self.read("relay-peers.json")
    }

    pub fn save_peers(&self, mut file: PeersFile) -> Result<(), String> {
        file.version = 1;
        self.write("relay-peers.json", &file)
    }

    /// [`Files::save_peers`], telling a failure that left the file as it
    /// was from one after the replacement became visible.
    pub fn save_peers_checked(&self, mut file: PeersFile) -> Result<(), SaveFailed> {
        file.version = 1;
        let failed = |error: String| SaveFailed {
            error,
            in_place: false,
        };
        let bytes = serde_json::to_vec_pretty(&file).map_err(|e| failed(e.to_string()))?;
        let _one = self.one.lock().unwrap_or_else(|e| e.into_inner());
        let path = self.dir.join("relay-peers.json");
        if cfg!(debug_assertions)
            && fs::read(self.dir.join(PEERS_SAVE_FAIL_HOOK))
                .is_ok_and(|b| b.starts_with(b"in-place"))
        {
            write_atomic(&path, &bytes).map_err(|e| failed(e.to_string()))?;
            return Err(SaveFailed {
                error: "test hook: the directory sync failed".into(),
                in_place: true,
            });
        }
        write_atomic_checked(&path, &bytes).map_err(|e| SaveFailed {
            error: e.error.to_string(),
            in_place: e.in_place,
        })
    }
}

/// `N` bytes from hex, if it is that long.
pub fn fixed<const N: usize>(text: &str) -> Option<[u8; N]> {
    unhex(text).ok()?.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Empty files (a device removal writes an empty peer list) hold
    /// nothing derived from the seed; a file that can't be read might.
    #[test]
    fn only_files_with_something_in_them_are_derived_from_the_seed() {
        let dir = std::env::temp_dir().join(format!("mousse-relay-store-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let files = Files::in_dir(&dir);
        assert!(!files.derived_from_seed());
        files.save_peers(PeersFile::default()).unwrap();
        files.save_grants(GrantsFile::default()).unwrap();
        files.save_relays(RelaysFile::default()).unwrap();
        assert!(!files.derived_from_seed());
        files
            .save_relays(RelaysFile {
                manifest_sequence: 1,
                ..RelaysFile::default()
            })
            .unwrap();
        assert!(files.derived_from_seed());
        files.save_relays(RelaysFile::default()).unwrap();
        fs::write(dir.join("relay-peers.json"), b"{").unwrap();
        assert!(files.derived_from_seed());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_peer_entry_from_an_older_helper_has_no_fleet_approvals_and_unknown_denials() {
        let old: PeerRelay =
            serde_json::from_str(r#"{"identity":"04ab","salt":"00","sequence":3}"#).unwrap();
        assert!(old.fleet.is_empty());
        assert!(!old.denials_kept, "an older entry may have lost a denial");
        let new = PeerRelay {
            identity: "04ab".into(),
            fleet: vec!["relay://r.example:443".into()],
            denials_kept: true,
            ..PeerRelay::default()
        };
        let text = serde_json::to_string(&new).unwrap();
        assert_eq!(serde_json::from_str::<PeerRelay>(&text).unwrap(), new);
        // Nothing new is written for an entry without them.
        let bare = serde_json::to_string(&old).unwrap();
        assert!(!bare.contains("fleet") && !bare.contains("denials_kept"));
    }
}
