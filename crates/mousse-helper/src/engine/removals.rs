//! "Remove on all my hosts" (Phase 4, design Part D), both sides.
//!
//! **Host side.** To every caller whose grant has role `owner`, on wire
//! minor 2, the host opens `mousse-grants` once the caller has opened a
//! stream, and sends its grant list then and on every change. The list
//! follows the role on a connection that stays: it ends when the grant is
//! no owner's any more, and starts again once it is. A caller's
//! `mousse-removal` carries one signed removal; the host decides it under
//! its admission lock ([`crate::revoke::Removal::apply_signed`]) and
//! answers `{1: removal id, 2: result}`.
//!
//! **Admin side.** The admin device's hosts are the peers whose `PAIRED`
//! gave it role `owner`, or that sent it a grant list since, which a host
//! does only for an owner. It keeps each host's last grant list. When the user
//! removes device X, a removal is signed for each host whose last list named
//! a grant for X, naming that grant id, and only for hosts the user
//! confirmed. A host whose list did not name X gets nothing ("Not known on
//! <host>"); if a later list from it names X, the app is asked again. Each
//! removal is signed once and resent with the same bytes on every session
//! until the host answers, or by mail (Part D.3), until
//! `MOUSSE_NET_REMOVAL_MAX_AGE_SECS` passes.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, MutexGuard, Weak};

use mousse_net_core::grants::{GrantId, Role};
use mousse_net_core::identity::IdentityPublicKey;
use mousse_net_core::mux::PriorityClass;
use mousse_net_core::removal::{
    GrantList, Removal as RemovalRecord, RemovalAnswer, RemovalId, RemovalResult, SignedRemoval,
    GRANTS_LABEL, REMOVAL_LABEL,
};
use mousse_net_core::{ConnectionId, ErrorCode};
use mousse_net_io::peer_state::PeerStateError;
use mousse_net_io::rng::random_bytes;
use mousse_net_io::store::{hex, identity_from_hex, short_id, unhex, write_atomic};
use mousse_net_io::{Connection, MuxStream, StreamWriter};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::stream::{self, MessageReader};
use super::Engine;
use crate::applog;
use crate::limits::{helper, ms};

/// The admin side's file, in the endpoint's folder.
pub const ADMIN_FILE: &str = "removals-sent.json";

// ---------------------------------------------------------------------------
// Host side
// ---------------------------------------------------------------------------

/// Answer one `mousse-removal` stream: read the signed removal, apply it,
/// answer and finish. A malformed message resets the stream.
pub async fn serve_removal(engine: Arc<Engine>, stream: MuxStream) {
    let (reader, writer) = stream.split();
    let mut reader = MessageReader::new(reader);
    let wait = ms(helper().removal_answer_wait_ms());
    let message = match reader.next_within(wait).await {
        Ok(Some(m)) => m,
        _ => {
            writer.reset(ErrorCode::ProtocolError);
            return;
        }
    };
    let answer = match engine.apply_removal(&message) {
        Ok(answer) => answer,
        Err(why) => {
            applog::line(format!("a removal was not applied: {why}"));
            writer.reset(ErrorCode::InternalError);
            return;
        }
    };
    if stream::write(&writer, &answer.encode()).await.is_ok() {
        writer.finish();
    }
}

/// Whether the caller of `conn` gets the grant list: its grant has role
/// `owner`. Must-fail control (tests only): any granted caller does, so a
/// demoted owner keeps getting it.
fn gets_grant_list(engine: &Engine, conn: &Connection) -> bool {
    if cfg!(mousse_control = "demoted-owner-keeps-grants") {
        return engine.host.grant_of(conn.id()).is_some();
    }
    engine.is_owner_conn(conn)
}

/// The grant list sent to one caller.
pub(super) struct ListStream {
    /// Held weakly: the list never keeps the connection open.
    conn: Weak<Connection>,
    writer: StreamWriter,
    /// Not ended here yet.
    open: bool,
}

/// Send this host's grant list on `mousse-grants` to the caller of the
/// inbound connection `conn`, once `opened` says the caller has opened a
/// stream, and again on every change, for as long as the caller's grant has
/// role `owner`: a role edit that takes it away ends the stream, one that
/// gives it opens a new one. Ends with the connection (`opened` closes).
pub async fn publish_grants(
    engine: Arc<Engine>,
    conn: Arc<Connection>,
    mut opened: tokio::sync::watch::Receiver<bool>,
) {
    if opened.wait_for(|o| *o).await.is_err() {
        return;
    }
    let id = conn.id();
    let weak = Arc::downgrade(&conn);
    drop(conn);
    let over = async { while opened.changed().await.is_ok() {} };
    tokio::select! {
        () = follow_role(&engine, id, &weak) => {}
        () = over => {}
    }
    engine.lists().remove(&id);
}

/// Keep `conn`'s caller on the grant list while it is an owner.
async fn follow_role(engine: &Engine, id: ConnectionId, conn: &Weak<Connection>) {
    let mut changes = engine.host.grants_changed();
    loop {
        changes.borrow_and_update();
        let Some(live) = conn.upgrade() else { return };
        if gets_grant_list(engine, &live) {
            let Ok(stream) = live
                .open_stream(PriorityClass::Interactive, GRANTS_LABEL)
                .await
            else {
                return;
            };
            drop(live);
            if !send_lists(engine, id, conn, stream, &mut changes).await {
                return;
            }
            continue;
        }
        drop(live);
        // Must-fail control (tests only): a device made an owner gets the
        // list only on its next connection.
        if cfg!(mousse_control = "widened-owner-waits") || changes.changed().await.is_err() {
            return;
        }
    }
}

/// Send the grant list on `stream` now and on every change. `true`: a role
/// edit ended it, and another may bring it back on this connection.
async fn send_lists(
    engine: &Engine,
    id: ConnectionId,
    conn: &Weak<Connection>,
    stream: MuxStream,
    changes: &mut tokio::sync::watch::Receiver<u64>,
) -> bool {
    let (_reader, writer) = stream.split();
    let list = ListStream {
        conn: conn.clone(),
        writer: writer.clone(),
        open: true,
    };
    engine.lists().insert(id, list);
    let ended = || engine.lists().get(&id).is_none_or(|l| !l.open);
    loop {
        changes.borrow_and_update();
        // An edit after this check resets the stream before it is answered
        // ([`Engine::end_grant_lists`]), which drops a list written here.
        engine.end_grant_lists();
        if ended() {
            return true;
        }
        let list = GrantList::of(engine.host.grants().iter());
        if stream::write(&writer, &list.encode()).await.is_err() {
            return ended();
        }
        tokio::select! {
            changed = changes.changed() => if changed.is_err() { return false },
            () = writer.closing() => return false,
        }
    }
}

/// Wait until nothing queued on a list [`Engine::end_grant_lists`] ended
/// can leave any more. A connection that does not even take the frame it is
/// writing is closed: what it holds would go out later.
pub async fn lists_drained(conns: Vec<Arc<Connection>>) {
    let wait = ms(crate::limits::get().net.io().close_linger_ms());
    for conn in conns {
        if tokio::time::timeout(wait, conn.fence()).await.is_err() {
            conn.close(ErrorCode::Cancelled);
            conn.fence().await;
        }
    }
}

impl Engine {
    pub(super) fn lists(&self) -> MutexGuard<'_, HashMap<ConnectionId, ListStream>> {
        self.grant_lists.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// End the grant list of every caller that is no owner now, dropping
    /// what was queued on it: a role edit calls this before it is answered.
    /// Returns their connections, for [`lists_drained`].
    pub fn end_grant_lists(&self) -> Vec<Arc<Connection>> {
        let mut conns = Vec::new();
        for list in self.lists().values_mut() {
            let Some(conn) = list.conn.upgrade() else {
                continue;
            };
            if gets_grant_list(self, &conn) {
                continue;
            }
            if std::mem::take(&mut list.open) {
                list.writer.reset(ErrorCode::Cancelled);
            }
            conns.push(conn);
        }
        conns
    }
}

// ---------------------------------------------------------------------------
// Admin side: stored state
// ---------------------------------------------------------------------------

/// A host's last grant list, as stored.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct StoredList {
    /// `(identity hex, grant id, role, name)`.
    pub grants: Vec<(String, u64, String, String)>,
    /// When it arrived.
    pub at: u64,
}

impl StoredList {
    fn grant_for(&self, identity: &str) -> Option<u64> {
        self.grants.iter().find(|g| g.0 == identity).map(|g| g.1)
    }
}

/// One removal made on this device, for one host.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Item {
    /// Removal id (hex).
    pub id: String,
    /// The host (hex identity).
    pub host: String,
    /// The removed device (hex identity).
    pub removed: String,
    /// The removed device's name, as the user saw it.
    pub name: String,
    /// Its grant id on the host.
    pub grant: u64,
    /// The signed envelope (hex), the same bytes on every resend.
    pub envelope: String,
    /// When it was signed.
    pub issued_at: u64,
    /// `waiting`, `sent`, `quota`, `delivered`, `done` or `expired`.
    pub state: String,
    /// For `done`: `applied`, `stale` or `refused`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<String>,
    /// For mail: the Plus message id (hex).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Device X was removed while some hosts' lists did not name it.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Intent {
    /// The removed device (hex identity).
    pub removed: String,
    /// Its name.
    pub name: String,
    /// Hosts whose list did not name it when the user acted.
    pub unknown: Vec<String>,
    /// Hosts whose later list named it, with that grant id: the app asks
    /// again ("<X> is also on <host>. Remove it there?").
    #[serde(default)]
    pub asks: Vec<(String, u64)>,
    /// When the user acted.
    pub at: u64,
}

#[derive(Serialize, Deserialize, Default)]
struct Rows {
    #[serde(default)]
    lists: BTreeMap<String, StoredList>,
    #[serde(default)]
    items: Vec<Item>,
    #[serde(default)]
    intents: Vec<Intent>,
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
struct Scope {
    origin: String,
    endpoint_id: String,
}

impl Scope {
    fn new(origin: &str, endpoint: [u8; 16]) -> Self {
        Self {
            origin: origin.into(),
            endpoint_id: hex(&endpoint),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct ScopedRows {
    #[serde(flatten)]
    scope: Scope,
    #[serde(flatten)]
    rows: Rows,
}

#[derive(Serialize, Deserialize, Default)]
struct AdminFile {
    version: u32,
    // Version 1 data is local: its Plus origin and endpoint are unknown.
    #[serde(flatten)]
    local: Rows,
    #[serde(default)]
    scopes: Vec<ScopedRows>,
}

impl AdminFile {
    fn rows(&self, scope: Option<&Scope>) -> Option<&Rows> {
        match scope {
            Some(scope) => self
                .scopes
                .iter()
                .find(|s| &s.scope == scope)
                .map(|s| &s.rows),
            None => Some(&self.local),
        }
    }

    fn rows_mut(&mut self, scope: Option<Scope>) -> &mut Rows {
        let Some(scope) = scope else {
            return &mut self.local;
        };
        let index = self
            .scopes
            .iter()
            .position(|s| s.scope == scope)
            .unwrap_or_else(|| {
                self.scopes.push(ScopedRows {
                    scope,
                    rows: Rows::default(),
                });
                self.scopes.len() - 1
            });
        &mut self.scopes[index].rows
    }

    fn prune_expired(&mut self, now: u64, max_age: u64) -> (bool, Vec<Value>) {
        let mut events = Vec::new();
        let mut pruned = false;
        for rows in self.all_rows_mut() {
            let len = rows.items.len();
            rows.items.retain(|item| {
                if item.issued_at.saturating_add(max_age) >= now {
                    return true;
                }
                if open_state(&item.state) {
                    let mut event = item_json(item);
                    event["state"] = json!("expired");
                    events.push(event);
                }
                false
            });
            pruned |= len != rows.items.len();
        }
        (pruned, events)
    }

    fn all_rows_mut(&mut self) -> impl Iterator<Item = &mut Rows> {
        std::iter::once(&mut self.local).chain(self.scopes.iter_mut().map(|s| &mut s.rows))
    }
}

/// The admin side's store.
pub struct AdminStore {
    path: PathBuf,
}

impl AdminStore {
    /// `removals-sent.json` in `dir`.
    pub fn in_dir(dir: &Path) -> Self {
        Self {
            path: dir.join(ADMIN_FILE),
        }
    }

    fn load(&self) -> Result<AdminFile, String> {
        match fs::read(&self.path) {
            Ok(bytes) => {
                serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", self.path.display()))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(AdminFile::default()),
            Err(e) => Err(format!("{}: {e}", self.path.display())),
        }
    }

    fn save(&self, file: &mut AdminFile) -> Result<(), String> {
        file.version = 2;
        for rows in file.all_rows_mut() {
            rows.intents
                .retain(|i| !i.unknown.is_empty() || !i.asks.is_empty());
        }
        file.scopes.retain(|s| {
            !s.rows.lists.is_empty() || !s.rows.items.is_empty() || !s.rows.intents.is_empty()
        });
        let bytes = serde_json::to_vec(file).map_err(|e| e.to_string())?;
        write_atomic(&self.path, &bytes).map_err(|e| e.to_string())
    }

    fn unlink(&self, scope: Option<Scope>) -> Result<(), String> {
        let mut file = self.load()?;
        let local_count = file.local.items.len();
        file.local.items.retain(|item| open_state(&item.state));
        let local_changed = local_count != file.local.items.len();
        let rows = file.rows_mut(scope);
        let count = rows.items.len();
        let had_lists = !rows.lists.is_empty();
        rows.lists.clear();
        rows.items.retain(|item| open_state(&item.state));
        if local_changed || had_lists || count != rows.items.len() {
            self.save(&mut file)?;
        }
        Ok(())
    }
}

fn item_json(item: &Item) -> Value {
    let mut v = json!({
        "id": item.id,
        "host": item.host,
        "removed": item.removed,
        "name": item.name,
        "grant": item.grant,
        "state": item.state,
        "issued_at": item.issued_at,
    });
    if let Some(r) = &item.result {
        v["result"] = json!(r);
    }
    v
}

/// The states a removal can still change from.
fn open_state(state: &str) -> bool {
    matches!(state, "waiting" | "sent" | "quota" | "delivered")
}

// ---------------------------------------------------------------------------
// Admin side: operations
// ---------------------------------------------------------------------------

impl Engine {
    fn admin(&self) -> AdminStore {
        AdminStore::in_dir(&self.state_dir)
    }

    fn admin_scope(&self) -> Option<Scope> {
        let plus = self.plus()?;
        Some(Scope::new(plus.origin(), plus.endpoint_id()?))
    }

    /// Remove the signed-out binding's completed history, keeping pending deliveries.
    pub(crate) fn prune_unlinked_removals(
        &self,
        origin: &str,
        endpoint: Option<[u8; 16]>,
    ) -> Result<(), String> {
        let _admin = self.admin_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.admin()
            .unlink(endpoint.map(|endpoint| Scope::new(origin, endpoint)))
    }

    /// The hosts where this device has role `owner`: `(identity, name)`.
    pub fn owner_hosts(&self) -> Vec<(IdentityPublicKey, String)> {
        self.peers
            .listed()
            .unwrap_or_default()
            .into_iter()
            .filter(|p| p.paired && crate::app::role_is_owner(p.role_name()))
            .filter_map(|p| p.pin().ok().map(|pin| (pin, p.shown_name().to_owned())))
            .collect()
    }

    /// Whether this device keeps the grant list `host` sent: they are
    /// paired. A host sends its list only to an owner, so one that gave
    /// this device another role when they paired has made it an owner
    /// since, and is noted as that.
    fn keeps_list(&self, host: &IdentityPublicKey) -> bool {
        if self.owner_hosts().iter().any(|(h, _)| h == host) {
            return true;
        }
        // Must-fail control (tests only): the role given at the pairing
        // counts for good.
        if cfg!(mousse_control = "widened-list-dropped") {
            return false;
        }
        let noted: Result<bool, PeerStateError> = self.peers.locked(|held| {
            let host = hex(host.as_bytes());
            if !held.get(&host)?.is_some_and(|p| p.paired && p.is_listed()) {
                return Ok(false);
            }
            held.edit(&host, |record| {
                record.role = Some(Role::OWNER.into());
                Ok(())
            })?;
            Ok(true)
        });
        noted.unwrap_or_else(|e| {
            applog::line(format!("a grant list was not kept: {e}"));
            false
        })
    }

    /// A grant list from `host` arrived on `mousse-grants`
    /// ([`Engine::keeps_list`]). Asks the app again for any
    /// removal the user made while this host's list did not name the
    /// device.
    pub fn on_grant_list(self: &Arc<Self>, host: &IdentityPublicKey, list: &GrantList) {
        if !self.keeps_list(host) {
            return;
        }
        let _admin = self.admin_lock.lock().unwrap_or_else(|e| e.into_inner());
        let store = self.admin();
        let Ok(mut file) = store.load() else {
            return;
        };
        let host_hex = hex(host.as_bytes());
        let rows = file.rows_mut(self.admin_scope());
        rows.lists.insert(
            host_hex.clone(),
            StoredList {
                grants: list
                    .grants
                    .iter()
                    .map(|g| {
                        (
                            hex(g.identity.as_bytes()),
                            g.grant.0,
                            g.role.as_str().to_owned(),
                            g.name.clone(),
                        )
                    })
                    .collect(),
                at: self.clock.now().secs(),
            },
        );
        let mut asks = Vec::new();
        let mut auto = Vec::new();
        for intent in &mut rows.intents {
            if !intent.unknown.contains(&host_hex) {
                continue;
            }
            let Ok(removed) = identity_from_hex(&intent.removed) else {
                continue;
            };
            if let Some(grant) = list.grant_for(&removed) {
                if cfg!(mousse_control = "auto-send-unknown") {
                    // Must-fail control (tests only): queue the removal
                    // without asking.
                    auto.push((removed, intent.name.clone(), *host, grant));
                    continue;
                }
                // Ask only once per grant id.
                if !intent
                    .asks
                    .iter()
                    .any(|a| a.0 == host_hex && a.1 == grant.0)
                {
                    intent.asks.push((host_hex.clone(), grant.0));
                    asks.push(json!({
                        "ev": "removal.ask",
                        "identity": intent.removed,
                        "name": intent.name,
                        "host": host_hex,
                        "grant": grant.0,
                    }));
                }
            }
        }
        if store.save(&mut file).is_ok() {
            for ask in asks {
                self.event(ask);
            }
        }
        drop(_admin);
        for (removed, name, host, grant) in auto {
            let _ = self.removal_confirm(&removed, &name, &[(host, grant)]);
        }
    }

    /// `removal.plan {identity}`: for each owner host, the grant id its
    /// last list named for the device, or none ("Not known on <host>").
    pub fn removal_plan(&self, removed: &IdentityPublicKey) -> Result<Value, String> {
        let file = self.admin().load()?;
        let scope = self.admin_scope();
        let rows = file.rows(scope.as_ref());
        let removed = hex(removed.as_bytes());
        let hosts: Vec<Value> = self
            .owner_hosts()
            .into_iter()
            .filter(|(h, _)| hex(h.as_bytes()) != removed)
            .map(|(h, name)| {
                let host_hex = hex(h.as_bytes());
                let list = rows.and_then(|rows| rows.lists.get(&host_hex));
                json!({
                    "host": host_hex,
                    "name": name,
                    "grant": list.and_then(|l| l.grant_for(&removed)),
                    "list_at": list.map(|l| l.at),
                })
            })
            .collect();
        Ok(json!({ "hosts": hosts }))
    }

    /// `removal.confirm {identity, name, hosts: [{host, grant}]}`: sign one
    /// removal per confirmed host and grant id, and remember the owner
    /// hosts that did not know the device so a later list asks again.
    pub fn removal_confirm(
        self: &Arc<Self>,
        removed: &IdentityPublicKey,
        name: &str,
        confirmed: &[(IdentityPublicKey, GrantId)],
    ) -> Result<Value, String> {
        let now = self.clock.now();
        let mut made = Vec::new();
        let reply = {
            let _admin = self.admin_lock.lock().unwrap_or_else(|e| e.into_inner());
            let store = self.admin();
            let mut file = store.load()?;
            let rows = file.rows_mut(self.admin_scope());
            let owner_hosts = self.owner_hosts();
            let removed_hex = hex(removed.as_bytes());
            for (host, grant) in confirmed {
                if !owner_hosts.iter().any(|(h, _)| h == host) {
                    return Err(format!(
                        "{} did not make this device an owner",
                        short_id(host)
                    ));
                }
                let host_hex = hex(host.as_bytes());
                // One open removal per host and grant: a repeat confirm is
                // the same removal.
                if let Some(existing) = rows.items.iter().find(|i| {
                    i.host == host_hex
                        && i.removed == removed_hex
                        && i.grant == grant.0
                        && i.state != "expired"
                }) {
                    made.push(existing.clone());
                    continue;
                }
                let record = RemovalRecord {
                    signer: self.signer.public_key(),
                    recipient: *host,
                    removed: *removed,
                    grant: *grant,
                    id: RemovalId(random_bytes::<16>()),
                    issued_at: now,
                };
                let signed =
                    SignedRemoval::sign(record, &*self.signer).map_err(|e| e.to_string())?;
                let item = Item {
                    id: hex(&signed.removal().id.0),
                    host: host_hex,
                    removed: removed_hex.clone(),
                    name: name.to_owned(),
                    grant: grant.0,
                    envelope: hex(&signed.encode()),
                    issued_at: now.secs(),
                    state: "waiting".into(),
                    result: None,
                    message: None,
                };
                rows.items.push(item.clone());
                made.push(item);
            }
            // Owner hosts not confirmed whose last list did not name the
            // device: a later list that names it asks again.
            let unknown: Vec<String> = owner_hosts
                .iter()
                .map(|(h, _)| hex(h.as_bytes()))
                .filter(|h| *h != removed_hex)
                .filter(|h| !confirmed.iter().any(|(c, _)| hex(c.as_bytes()) == *h))
                .filter(|h| {
                    rows.lists
                        .get(h)
                        .and_then(|l| l.grant_for(&removed_hex))
                        .is_none()
                })
                .collect();
            if !unknown.is_empty() {
                rows.intents.retain(|i| i.removed != removed_hex);
                rows.intents.push(Intent {
                    removed: removed_hex.clone(),
                    name: name.to_owned(),
                    unknown: unknown.clone(),
                    asks: Vec::new(),
                    at: now.secs(),
                });
            }
            store.save(&mut file)?;
            json!({
                "removals": made.iter().map(item_json).collect::<Vec<_>>(),
                "unknown": unknown,
            })
        };
        for item in &made {
            self.wake_delivery(item);
        }
        Ok(reply)
    }

    /// `removal.ask.answer {identity, host, grant, yes}`: the user's answer
    /// to "<X> is also on <host>. Remove it there?".
    pub fn removal_ask_answer(
        self: &Arc<Self>,
        removed: &IdentityPublicKey,
        host: &IdentityPublicKey,
        grant: GrantId,
        yes: bool,
    ) -> Result<Value, String> {
        let removed_hex = hex(removed.as_bytes());
        let host_hex = hex(host.as_bytes());
        let name = {
            let _admin = self.admin_lock.lock().unwrap_or_else(|e| e.into_inner());
            let store = self.admin();
            let mut file = store.load()?;
            let rows = file.rows_mut(self.admin_scope());
            let Some(intent) = rows.intents.iter_mut().find(|i| i.removed == removed_hex) else {
                return Err("nothing was asked for that device".into());
            };
            if !intent
                .asks
                .iter()
                .any(|a| a.0 == host_hex && a.1 == grant.0)
            {
                return Err("that host and grant were not asked about".into());
            }
            intent.asks.retain(|a| a.0 != host_hex);
            intent.unknown.retain(|h| *h != host_hex);
            let name = intent.name.clone();
            store.save(&mut file)?;
            name
        };
        if !yes {
            return Ok(json!({ "removals": [] }));
        }
        self.removal_confirm(removed, &name, &[(*host, grant)])
    }

    /// `removal.list`: every removal and open question.
    pub fn removal_list(&self) -> Result<Value, String> {
        self.expire_old();
        let file = self.admin().load()?;
        let scope = self.admin_scope();
        let empty = Rows::default();
        let rows = file.rows(scope.as_ref()).unwrap_or(&empty);
        let asks: Vec<Value> = rows
            .intents
            .iter()
            .flat_map(|i| {
                i.asks.iter().map(move |(host, grant)| {
                    json!({"identity": i.removed, "name": i.name, "host": host, "grant": grant})
                })
            })
            .collect();
        Ok(json!({
            "removals": rows.items.iter().map(item_json).collect::<Vec<_>>(),
            "asks": asks,
        }))
    }

    /// Items past `MOUSSE_NET_REMOVAL_MAX_AGE_SECS` are dropped: "Couldn't
    /// remove from <host>; remove it there".
    fn expire_old(&self) {
        let now = self.clock.now().secs();
        let max_age = helper().removal_max_age_secs();
        let _admin = self.admin_lock.lock().unwrap_or_else(|e| e.into_inner());
        let store = self.admin();
        let Ok(mut file) = store.load() else {
            return;
        };
        let (pruned, events) = file.prune_expired(now, max_age);
        if pruned && store.save(&mut file).is_ok() {
            for mut e in events {
                e["ev"] = json!("removal.state");
                self.event(e);
            }
        }
    }

    /// Update one item and tell the app.
    pub(super) fn set_item_state(
        &self,
        id: &str,
        state: &str,
        result: Option<RemovalResult>,
        message: Option<String>,
    ) {
        let _admin = self.admin_lock.lock().unwrap_or_else(|e| e.into_inner());
        let store = self.admin();
        let Ok(mut file) = store.load() else {
            return;
        };
        let Some(item) = file
            .all_rows_mut()
            .flat_map(|rows| &mut rows.items)
            .find(|i| i.id == id)
        else {
            return;
        };
        if !open_state(&item.state) {
            return;
        }
        item.state = state.into();
        item.result = result.map(|r| r.name().into());
        if message.is_some() {
            item.message = message;
        }
        let mut event = item_json(item);
        if store.save(&mut file).is_ok() {
            event["ev"] = json!("removal.state");
            self.event(event);
        }
    }

    /// Open removals for mail in the current Plus binding.
    pub(super) fn all_open_items(&self) -> Vec<Item> {
        self.expire_old();
        let scope = self.admin_scope();
        self.admin()
            .load()
            .ok()
            .map(|mut file| std::mem::take(&mut file.rows_mut(scope).items))
            .unwrap_or_default()
            .into_iter()
            .filter(|i| open_state(&i.state))
            .collect()
    }

    /// After the mailbox and directory are in line with the grants: the
    /// cleanup of every applied removal whose grant is gone is done.
    pub(super) fn cleanup_after_sync(&self) {
        let Ok(entries) = self.removal.removals().load() else {
            return;
        };
        let grants = self.host.grants();
        for e in entries.iter().filter(|e| e.cleanup) {
            if e.grant.is_some_and(|g| grants.iter().all(|x| x.id.0 != g)) {
                let _ = self.removal.cleanup_done(&e.id);
            }
        }
    }

    /// Open removals for `host`, oldest first.
    pub(super) fn open_items(&self, host: &IdentityPublicKey) -> Vec<Item> {
        let host_hex = hex(host.as_bytes());
        self.expire_old();
        let mut items: Vec<_> = self
            .admin()
            .load()
            .map(|mut file| {
                file.all_rows_mut()
                    .flat_map(|rows| std::mem::take(&mut rows.items))
                    .filter(|i| i.host == host_hex && open_state(&i.state))
                    .collect()
            })
            .unwrap_or_default();
        items.sort_by_key(|i| i.issued_at);
        items
    }

    fn wake_delivery(self: &Arc<Self>, item: &Item) {
        let Ok(host) = identity_from_hex(&item.host) else {
            return;
        };
        for conn in self.outbound_conns(&host) {
            tokio::spawn(deliver(self.clone(), conn));
        }
        self.mail_kick();
    }
}

/// A grant list arrived on the outbound connection `conn`'s `mousse-grants`
/// stream: keep each one.
pub async fn receive_grants(engine: Arc<Engine>, conn: Arc<Connection>, stream: MuxStream) {
    let host = *conn.peer();
    let (reader, writer) = stream.split();
    let mut reader = MessageReader::new(reader);
    loop {
        match reader.next().await {
            Ok(Some(message)) => match GrantList::decode(&message) {
                Ok(list) => engine.on_grant_list(&host, &list),
                Err(_) => {
                    writer.reset(ErrorCode::ProtocolError);
                    return;
                }
            },
            Ok(None) | Err(_) => return,
        }
    }
}

/// Send every open removal for the host of the outbound connection `conn`
/// on `mousse-removal`, one stream each, and record each answer. One
/// delivery runs per host at a time.
pub async fn deliver(engine: Arc<Engine>, conn: Arc<Connection>) {
    let host = *conn.peer();
    let Some(_turn) = engine.delivery_turn(host) else {
        return;
    };
    engine.expire_old();
    let wait = ms(helper().removal_answer_wait_ms());
    for item in engine.open_items(&host) {
        let Ok(envelope) = unhex(&item.envelope) else {
            continue;
        };
        let Ok(stream) = conn
            .open_stream(PriorityClass::Interactive, REMOVAL_LABEL)
            .await
        else {
            return;
        };
        let (reader, writer) = stream.split();
        if stream::write(&writer, &envelope).await.is_err() {
            return;
        }
        writer.finish();
        let mut reader = MessageReader::new(reader);
        let answer = match reader.next_within(wait).await {
            Ok(Some(bytes)) => RemovalAnswer::decode(&bytes).ok(),
            _ => None,
        };
        match answer {
            Some(a) if hex(&a.id.0) == item.id => {
                applog::line(format!(
                    "removal on {}: {}",
                    short_id(&host),
                    a.result.name()
                ));
                engine.set_item_state(&item.id, "done", Some(a.result), None);
            }
            // No answer, or not for this removal: it stays open and is sent
            // again on the next session.
            _ => return,
        }
    }
}

impl Engine {
    /// Decide a signed removal that arrived on a session or by mail, and
    /// the answer to send.
    pub fn apply_removal(&self, envelope: &[u8]) -> Result<RemovalAnswer, ApplyError> {
        let signed =
            SignedRemoval::decode(envelope).map_err(|e| ApplyError::NotARemoval(e.to_string()))?;
        let result = self
            .removal
            .apply_signed(
                &signed,
                self.clock.now().secs(),
                helper().removal_max_age_secs(),
                crate::limits::get().net.core().clock_skew_secs(),
            )
            .map_err(ApplyError::NotNow)?;
        applog::line(format!(
            "removal of {} by {}: {}",
            short_id(&signed.removal().removed),
            short_id(&signed.removal().signer),
            result.name()
        ));
        Ok(RemovalAnswer {
            id: signed.removal().id,
            result,
        })
    }
}

/// Why a removal was not decided.
#[derive(Debug)]
pub enum ApplyError {
    /// Not a signed removal at all: nothing to keep it for.
    NotARemoval(String),
    /// A removal the host could not decide now (networking paused, the
    /// journal not written, not serving): it stays to be tried again, and
    /// a mailed one is not acknowledged.
    NotNow(String),
}

impl std::fmt::Display for ApplyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ApplyError::NotARemoval(e) => write!(f, "not a removal: {e}"),
            ApplyError::NotNow(e) => write!(f, "not decided now: {e}"),
        }
    }
}

#[cfg(test)]
mod admin_tests {
    use super::*;

    fn item(id: &str, state: &str, issued_at: u64) -> Item {
        Item {
            id: id.into(),
            state: state.into(),
            issued_at,
            host: String::new(),
            removed: String::new(),
            name: String::new(),
            grant: 1,
            envelope: String::new(),
            result: None,
            message: None,
        }
    }

    #[test]
    fn unlink_prunes_only_completed_work_and_scopes_history_by_origin_and_endpoint() {
        let dir =
            std::env::temp_dir().join(format!("mousse-removals-{}", hex(&random_bytes::<16>())));
        fs::create_dir_all(&dir).unwrap();
        let store = AdminStore::in_dir(&dir);
        let a = || Scope::new("https://a.example", [1; 16]);
        let b = || Scope::new("https://a.example", [2; 16]);
        let c = || Scope::new("https://b.example", [1; 16]);
        fs::write(
            &store.path,
            serde_json::to_vec(&json!({
                "version": 1, "items": [item("legacy", "sent", 20), item("legacy-done", "done", 20)]
            }))
            .unwrap(),
        )
        .unwrap();
        let mut file = store.load().unwrap();
        file.rows_mut(Some(a())).items =
            vec![item("done", "done", 10), item("owed", "delivered", 20)];
        file.rows_mut(Some(b()))
            .items
            .push(item("other-endpoint", "waiting", 20));
        file.rows_mut(Some(c()))
            .items
            .push(item("other-origin", "done", 10));
        store.save(&mut file).unwrap();

        store.unlink(Some(a())).unwrap();
        let mut file = store.load().unwrap();
        assert_eq!(file.rows(Some(&a())).unwrap().items[0].id, "owed");
        assert_eq!(file.rows(Some(&b())).unwrap().items[0].id, "other-endpoint");
        assert_eq!(file.rows(Some(&c())).unwrap().items[0].id, "other-origin");
        assert_eq!(
            file.local
                .items
                .iter()
                .map(|i| i.id.as_str())
                .collect::<Vec<_>>(),
            ["legacy"]
        );

        let (pruned, events) = file.prune_expired(35, 20);
        assert!(pruned);
        assert!(events.is_empty());
        assert!(file.rows(Some(&c())).unwrap().items.is_empty());
        assert_eq!(file.rows(Some(&a())).unwrap().items.len(), 1);
        assert_eq!(file.rows(Some(&b())).unwrap().items.len(), 1);
        let (_, events) = file.prune_expired(41, 20);
        assert_eq!(events.len(), 3);
        assert!(events.iter().all(|e| e["state"] == "expired"));
        fs::remove_dir_all(dir).unwrap();
    }
}
