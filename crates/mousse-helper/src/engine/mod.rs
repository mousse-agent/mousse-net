//! Engine-owned work: streams whose labels start `mousse-` (handled here,
//! never passed to the app), "remove on all my hosts" (Phase 4 Part D),
//! and the Plus client.
//!
//! Engine streams are opened only when the connection's agreed wire minor
//! allows them; anything else with a `mousse-` label is refused.

pub mod mailbox;
pub mod removals;
pub mod stream;

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock, Weak};

use mousse_net_core::grants::Role;
use mousse_net_core::identity::IdentityPublicKey;
use mousse_net_core::removal::{GRANTS_LABEL, REMOVAL_LABEL};
use mousse_net_core::{ConnectionId, ErrorCode};
use mousse_net_io::{Clock, Connection, Host, MuxStream, SharedSigner};
use serde_json::Value;
use tokio::sync::{mpsc, watch, Notify};

use crate::peers::Peers;
use crate::plus::{list_share, Plus};
use crate::revoke::Removal;

/// The prefix of engine-owned stream labels.
pub const ENGINE_PREFIX: &str = "mousse-";

/// One endpoint's engine-owned work.
pub struct Engine {
    pub host: Host,
    pub removal: Arc<Removal>,
    pub signer: SharedSigner,
    pub clock: Arc<dyn Clock>,
    /// The endpoint's folder (peers, flow records, the admin store).
    pub state_dir: PathBuf,
    /// The record of every device, and what follows them.
    pub peers: Peers,
    events: mpsc::UnboundedSender<Value>,
    /// Serializes changes to the admin store.
    admin_lock: Mutex<()>,
    /// Hosts a removal delivery runs for now.
    delivering: Mutex<HashSet<IdentityPublicKey>>,
    /// Outbound connections, held weakly: the engine never keeps a
    /// connection open that the app let go of.
    outbound: Mutex<Vec<Weak<Connection>>>,
    /// The grant list each caller of this host gets.
    grant_lists: Mutex<HashMap<ConnectionId, removals::ListStream>>,
    /// Wakes the mailbox task early (a new removal to deposit).
    mail_wake: Notify,
    /// The Plus client, when `MOUSSE_NET_PLUS_URL` is set.
    plus: OnceLock<Arc<Plus>>,
    /// Set once the Plus client's background work started.
    plus_started: OnceLock<()>,
    /// Pair secrets and the manifest, from the relay client.
    pairs: OnceLock<Arc<dyn mailbox::PairSource>>,
    /// Account trust, when Plus is set up (unless `MOUSSE_NET_ACCOUNT_ACCESS=0`).
    account: OnceLock<Arc<crate::plus::account::Account>>,
}

/// Ends a host's delivery turn when dropped.
pub struct DeliveryTurn<'a> {
    engine: &'a Engine,
    host: IdentityPublicKey,
}

impl Drop for DeliveryTurn<'_> {
    fn drop(&mut self) {
        self.engine
            .delivering
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.host);
    }
}

impl Engine {
    /// The engine of one endpoint. Events for the app (`removal.*`,
    /// `plus.*`) go to the returned receiver.
    pub fn new(
        host: Host,
        removal: Arc<Removal>,
        signer: SharedSigner,
        clock: Arc<dyn Clock>,
        state_dir: PathBuf,
    ) -> (Arc<Self>, mpsc::UnboundedReceiver<Value>) {
        let (events, rx) = mpsc::unbounded_channel();
        let engine = Arc::new(Self {
            peers: Peers::new(host.clone(), state_dir.clone()),
            host,
            removal,
            signer,
            clock,
            state_dir,
            events,
            admin_lock: Mutex::new(()),
            delivering: Mutex::new(HashSet::new()),
            outbound: Mutex::new(Vec::new()),
            grant_lists: Mutex::new(HashMap::new()),
            mail_wake: Notify::new(),
            plus: OnceLock::new(),
            plus_started: OnceLock::new(),
            pairs: OnceLock::new(),
            account: OnceLock::new(),
        });
        (engine, rx)
    }

    /// A sender for app events (the Plus client's).
    pub fn events(&self) -> mpsc::UnboundedSender<Value> {
        self.events.clone()
    }

    /// Where pair secrets and the manifest come from (the relay client).
    /// Set before [`Engine::set_plus`]; without it there are none yet.
    pub fn set_pairs(&self, pairs: Arc<dyn mailbox::PairSource>) {
        let _ = self.pairs.set(pairs);
    }

    /// Attach the Plus client without starting it, so `plus.*` requests
    /// see it from the app channel's first message on. Call
    /// [`Engine::start_plus`] once the pair source is set.
    pub fn attach_plus(&self, plus: Arc<Plus>) {
        self.host.set_signed_out(plus.endpoint_id().is_none());
        let _ = self.plus.set(plus);
    }

    /// Attach the Plus client and start its background work: the link and
    /// account refresh, and the mailbox.
    #[cfg(test)]
    pub fn set_plus(self: &Arc<Self>, plus: Arc<Plus>) {
        self.attach_plus(plus);
        self.start_plus();
    }

    /// Turn account trust on (docs/account-trust-design.md): its task
    /// starts with the Plus client's background work.
    pub fn attach_account(&self, account: Arc<crate::plus::account::Account>) {
        let _ = self.account.set(account);
    }

    /// Account trust, if it is on.
    pub fn account(&self) -> Option<&Arc<crate::plus::account::Account>> {
        self.account.get()
    }

    /// Start the attached Plus client's background work, once.
    pub fn start_plus(self: &Arc<Self>) {
        let Some(plus) = self.plus.get().cloned() else {
            return;
        };
        if self.plus_started.set(()).is_ok() {
            plus.start();
            let pairs = self
                .pairs
                .get_or_init(|| Arc::new(mailbox::NoPairs))
                .clone();
            tokio::spawn(mailbox::run(self.clone(), plus.clone(), pairs));
            tokio::spawn(crate::plus::keep_profile(plus.clone()));
            if let Some(account) = self.account.get() {
                tokio::spawn(crate::plus::account::run(
                    self.clone(),
                    plus,
                    account.clone(),
                ));
            }
            // A grant removed anywhere (the app, a session, mail, a replay)
            // takes its slot and deposit token away now, not at the next
            // poll.
            let mut removed = self.removal.removed();
            let engine = Arc::downgrade(self);
            tokio::spawn(async move {
                while removed.changed().await.is_ok() {
                    match engine.upgrade() {
                        Some(engine) => engine.mail_kick(),
                        None => return,
                    }
                }
            });
        }
    }

    /// This host's current signed manifest envelope, from the relay
    /// client, if it has one.
    pub fn manifest(&self) -> Option<Vec<u8>> {
        self.pairs.get().and_then(|p| p.manifest())
    }

    /// The Plus client, if Plus is set up.
    pub fn plus(&self) -> Option<&Arc<Plus>> {
        self.plus.get()
    }

    /// Whether this computer is known to be on no account.
    pub fn signed_out(&self) -> bool {
        // Must-fail control (tests only): the account's other computers do
        // not hear of a sign-out from this one.
        self.plus().is_some_and(|p| p.endpoint_id().is_none())
            && !cfg!(mousse_control = "sign-out-not-told")
    }

    /// Send an event to the app.
    pub fn event(&self, value: Value) {
        let _ = self.events.send(value);
    }

    /// Whether the inbound connection `conn` is live under an owner grant.
    pub fn is_owner_conn(&self, conn: &Connection) -> bool {
        self.host
            .grant_of(conn.id())
            .is_some_and(|g| g.role.as_str() == Role::OWNER)
    }

    /// Take the delivery turn for `host`, if no delivery runs for it.
    pub fn delivery_turn(&self, host: IdentityPublicKey) -> Option<DeliveryTurn<'_>> {
        let mut busy = self.delivering.lock().unwrap_or_else(|e| e.into_inner());
        if !busy.insert(host) {
            return None;
        }
        Some(DeliveryTurn { engine: self, host })
    }

    /// Live outbound connections to `host`.
    pub fn outbound_conns(&self, host: &IdentityPublicKey) -> Vec<Arc<Connection>> {
        let mut list = self.outbound.lock().unwrap_or_else(|e| e.into_inner());
        list.retain(|w| w.upgrade().is_some_and(|c| c.status().is_live()));
        list.iter()
            .filter_map(Weak::upgrade)
            .filter(|c| c.peer() == host)
            .collect()
    }

    /// Wake the mailbox task.
    pub fn mail_kick(&self) {
        self.mail_wake.notify_one();
    }

    /// Wait for [`Engine::mail_kick`].
    pub async fn mail_woken(&self) {
        self.mail_wake.notified().await;
    }

    /// An inbound connection is live. `opened` turns true once the caller
    /// has opened a stream (a host opens none before that).
    pub fn on_inbound(self: &Arc<Self>, conn: Arc<Connection>, opened: watch::Receiver<bool>) {
        tokio::spawn(removals::publish_grants(
            self.clone(),
            conn.clone(),
            opened.clone(),
        ));
        tokio::spawn(list_share::share(self.clone(), conn, Some(opened)));
    }

    /// An outbound connection is live: deliver what waits for its host.
    pub fn on_outbound(self: &Arc<Self>, conn: Arc<Connection>) {
        {
            let mut list = self.outbound.lock().unwrap_or_else(|e| e.into_inner());
            list.retain(|w| w.strong_count() > 0);
            list.push(Arc::downgrade(&conn));
        }
        tokio::spawn(removals::deliver(self.clone(), conn.clone()));
        tokio::spawn(list_share::share(self.clone(), conn, None));
    }

    /// A stream with a `mousse-` label. Handled here or refused.
    pub fn on_stream(self: &Arc<Self>, conn: Arc<Connection>, inbound: bool, stream: MuxStream) {
        let label = stream.label().to_owned();
        if inbound && label == REMOVAL_LABEL {
            tokio::spawn(removals::serve_removal(self.clone(), stream));
        } else if !inbound && label == GRANTS_LABEL {
            tokio::spawn(removals::receive_grants(self.clone(), conn, stream));
        } else if label == list_share::LIST_LABEL {
            tokio::spawn(list_share::serve(self.clone(), conn, stream));
        } else {
            stream.writer.reset(ErrorCode::RefusedStream);
        }
    }
}
