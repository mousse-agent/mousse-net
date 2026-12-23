//! The host side: accepts connections, runs step 2 and pairing, and owns the
//! grant table.
//!
//! All host state (grants, pairing, every connection's gate) sits behind one
//! lock, so a pairing or grant change and the gates it affects move together.
//! Removing a grant closes every connection bound to it with
//! `GRANT_REVOKED` before the call returns: their gates refuse further
//! traffic at once and their drivers are told to send `GOAWAY`.
//!
//! The grant table is saved after every change. A change whose save fails
//! still takes effect in memory (access ends at once) but the call reports
//! the failure, and the host retries the save every second until it works.
//! Enrollment is the exception: a new grant is saved before the
//! connection is promoted or `PAIRED` is sent, and if that save fails the
//! grant is dropped and the pairing fails with `INTERNAL_ERROR`, so a
//! device is never told it is paired under a grant a restart would lose.
//! A save that failed after its rename (the folder sync) may have left the
//! new grant on disk, where a restart would load it: the host writes the
//! table without it again at once, and until such a save works it serves no
//! grant at all (every connection closes with `INTERNAL_ERROR`).
//!
//! Pre-auth admission (Phase 1b §6.2): a listener takes a place in its
//! kind's pool at accept ([`Host::admit`]) and hands it to
//! [`Host::accept_admitted`]; the host holds it until the connection is
//! live or closed, through join-only until the invitation ends. A granted
//! device's re-pair proof on a live connection takes a new place. The
//! admission fence ([`Host::set_fence`]) is checked under the lock at gate
//! registration, at enrollment and at a re-pair; setting it closes every
//! connection that is not live.
//!
//! A pairing message and the owner's approval act only if the connection's
//! gate still admits them under the same lock as the pairing step, so a
//! removal or denial that closed the connection in between wins. Deadlines
//! are checked before the traffic they bound: a join proof that arrives
//! after the join-proof wait is refused even before the ticker runs.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};

use mousse_net_core::account::{Me, VerifiedList};
use mousse_net_core::authz::{Arrival, ConnectionGate, GateState, Traffic, Verdict};
use mousse_net_core::control::{AuthorizedState, ControlMessage};
use mousse_net_core::grants::{
    validate_name, Denial, Grant, GrantError, GrantEvent, GrantId, GrantSource, GrantTable,
    NewGrant, OwnerRef, PendingAccount, Role,
};
use mousse_net_core::identity::IdentityPublicKey;
use mousse_net_core::mux::MuxRole;
use mousse_net_core::pairing::{
    ApprovalEnd, BindingTranscript, CodeExchangeFactory, CpaceExchangeFactory, CreatedInvitation,
    DirectApproval, DirectCode, DirectHostAction, DirectHostPairing, DirectInvitationParams,
    DirectInvitationStatus, DirectRecords, DirectRequestId, ExchangeRole, HostAction, HostPairing,
    InvitationId, InvitationKind, InvitationParams, InvitationStatus, PairingCode,
    SessionExporters, SID_LEN,
};
use mousse_net_core::removal::{self, Decision, Journaled, RemovalId, SignedRemoval};
use mousse_net_core::route_select::{Way, WaySet};
use mousse_net_core::{ConnectionId, ErrorCode, Millis, UnixTime};
use rand_core::CryptoRng;
use tokio::sync::{broadcast, mpsc, oneshot, watch};

use crate::admission::StreamAdmission;
use crate::certs::CertManager;
use crate::clock::Clock;
use crate::conn::{
    self, CloseReason, Cmd, CmdSender, ConnStatus, Connection, Outbox, Role as ConnRole,
};
use crate::endpoint::Endpoint;
use crate::error::NetError;
use crate::limits::{ms, Limits};
use crate::peer_state::{EndName, GrantSeen, Sources};
use crate::pipe::Pipe;
use crate::preauth::{ListenerKind, PreAuth, PreAuthFull, PreAuthSlot, PreAuthStats, SourceKey};
use crate::rng::os_rng;
use crate::store::{hex, EnrollmentSaveError, GrantStore, PendingEnrollment};
use crate::tls::{self, TlsPolicy};
use crate::SharedSigner;

/// Host settings.
#[derive(Clone, Debug)]
pub struct HostConfig {
    /// The name sent to paired devices in `PAIRED` (1 to 64 bytes).
    pub name: String,
    /// Where `grants.json` lives. `None` keeps grants in memory only.
    pub state_dir: Option<PathBuf>,
    /// The local owner or profile that authorizes grants made here.
    pub owner: OwnerRef,
    /// Limits ([`Limits::DEFAULT`] unless the app overrides some).
    /// A [`Limits`] is always within the allowed ranges.
    pub limits: Limits,
    /// Clock.
    pub clock: Arc<dyn Clock>,
    /// The identity tickets and pairing name, when it differs from the
    /// identity TLS presents. Only the `allow-break-env` control build (tests
    /// only) may set it; [`Host::new`] refuses it otherwise.
    pub ticket_identity: Option<IdentityPublicKey>,
    /// The endpoint's stream places, when a caller of the same endpoint
    /// shares them. `None` gives the host its own, from `limits`.
    pub streams: Option<Arc<StreamAdmission>>,
}

impl HostConfig {
    /// Settings for `endpoint`: its own grant table and its profile as the
    /// authorizing owner.
    pub fn for_endpoint(
        endpoint: &Endpoint,
        name: String,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, NetError> {
        Ok(Self {
            name,
            state_dir: Some(endpoint.grants_dir()),
            owner: endpoint.owner()?,
            limits: Limits::DEFAULT,
            clock,
            ticket_identity: None,
            streams: None,
        })
    }
}

/// An in-person join waiting for the owner's answer to "Is the device next
/// to you?".
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovalRequest {
    /// The invitation.
    pub invitation: InvitationId,
    /// The joining connection.
    pub conn: ConnectionId,
    /// The joining device.
    pub joiner: IdentityPublicKey,
    /// The name the device gave.
    pub name: String,
}

/// What [`Host::apply_removal`] did.
#[derive(Debug)]
pub struct AppliedRemoval {
    /// The decision, journaled when it had to be.
    pub decision: Decision,
    /// For an applied removal: whether the grant table was saved.
    pub saved: Result<(), NetError>,
}

/// Something the host application should know about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostEvent {
    /// Ask the owner, then call [`Host::approve`] or [`Host::decline`].
    ApprovalRequested(ApprovalRequest),
    /// Send link: show this code to the owner, replacing any code shown
    /// before for the invitation. Each attempt uses a fresh code.
    ShowCode {
        /// The invitation.
        invitation: InvitationId,
        /// The code.
        code: PairingCode,
        /// Code attempts the invitation has left, this one's included.
        attempts_left: u8,
    },
    /// A device was paired.
    Enrolled {
        /// The invitation it used.
        invitation: InvitationId,
        /// Its new grant.
        grant: GrantId,
        /// The device.
        identity: IdentityPublicKey,
        /// The new grant's role.
        role: Role,
    },
    /// A grant's role was changed in place and saved ([`Host::set_role`]),
    /// or a role edit whose save had an unknown outcome was settled: the
    /// grant is served again, with this role and revision.
    RoleChanged {
        /// The grant.
        grant: GrantId,
        /// Its role now.
        role: Role,
        /// Its revision now.
        revision: u64,
    },
    /// An invitation ended without pairing.
    InvitationEnded {
        /// The invitation.
        invitation: InvitationId,
        /// Why.
        reason: ErrorCode,
    },
    /// Grant channels were closed (removed, expired or denied grant, or a
    /// role edit).
    ChannelsClosed {
        /// The grant.
        grant: GrantId,
        /// How many connections closed.
        connections: usize,
    },
    /// Saving the grant table failed. The change is live in memory.
    StoreFailed(String),
    /// Pair with IP (wire.md 10.9).
    Direct(DirectEvent),
    /// A device was refused, and heard it ([`Role::on_gone`]): nothing it
    /// brought lets it in (`NOT_AUTHORIZED`), or nothing links it to this
    /// computer any more (`NOT_PAIRED`, `SIGNED_OUT`).
    Refused {
        /// The device.
        identity: IdentityPublicKey,
        /// What it was told.
        code: ErrorCode,
        /// The end that says ([`DeviceLinks::ended`]): the one there was
        /// when the refusal was decided.
        end: Option<EndName>,
    },
    /// A device came in on a way its grant does not allow and was refused
    /// with `ROUTE_NOT_ALLOWED`.
    RouteRefused {
        /// The device.
        identity: IdentityPublicKey,
        /// The way it came in on.
        way: Way,
        /// Its grant.
        grant: GrantId,
    },
}

/// What a Pair with IP invitation tells the host application.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DirectEvent {
    /// An attempt was debited: the code stays the same, with this many
    /// attempts left.
    Code {
        /// The invitation.
        invitation: InvitationId,
        /// Attempts left.
        attempts_left: u8,
    },
    /// Show, or update in place, the approval prompt of one request: one
    /// per (invitation, identity that passed the code). Sent again with the
    /// same request whenever its presence (connected or away) or its
    /// decision (pending or allowed) changes. Answer with
    /// [`Host::allow_direct`] or [`Host::decline_direct`].
    Approval(DirectApproval),
    /// Take the request's prompt away.
    ApprovalEnded {
        /// The request.
        request: DirectRequestId,
        /// Why.
        reason: ApprovalEnd,
    },
    /// A device was enrolled and told it is paired. Its grant is
    /// provisional until the first stream of a connection bound to it
    /// commits it ([`DirectEvent::Committed`]), and a cancel from the
    /// device may still remove it before that
    /// ([`DirectEvent::EnrollmentUndone`]).
    Enrolled {
        /// The invitation it used.
        invitation: InvitationId,
        /// Its provisional grant.
        grant: GrantId,
        /// The device.
        identity: IdentityPublicKey,
        /// The grant's role.
        role: Role,
    },
    /// A provisional grant committed: it is the device's grant now, saved,
    /// and the device's older grant, if any, is gone.
    Committed {
        /// The grant.
        grant: GrantId,
        /// The device.
        identity: IdentityPublicKey,
    },
    /// A provisional grant was removed before it committed: the device
    /// cancelled across the Allow, the commit failed, it expired, the
    /// device was denied, or a newer Pair with IP enrollment replaced it.
    /// The device's older grant, if any, stays.
    EnrollmentUndone {
        /// The invitation that made it.
        invitation: InvitationId,
        /// The removed grant.
        grant: GrantId,
        /// The device.
        identity: IdentityPublicKey,
    },
    /// The invitation ended without enrollment.
    Ended {
        /// The invitation.
        invitation: InvitationId,
        /// Why: `CANCELLED`, `PAIRING_DECLINED`, `ATTEMPTS_EXHAUSTED`, or
        /// `INVITATION_INVALID` (expired, or an allowed device never came
        /// back), or `INTERNAL_ERROR` when an enrollment could not be saved.
        reason: ErrorCode,
    },
}

/// The state a Pair with IP step may change, taken before it
/// ([`Inner::checkpoint`]).
struct Checkpoint {
    grants: GrantTable,
    records: DirectRecords,
}

/// A new Pair with IP invitation ([`Host::invite_direct`]), ready to show.
#[derive(Clone, Debug)]
pub struct DirectInvite {
    /// The invitation id `I`.
    pub invitation: InvitationId,
    /// The code to show (zeroized on drop, never logged).
    pub code: DirectCode,
    /// The address to show with it, as given.
    pub address: SocketAddr,
    /// When it stops taking new attempts.
    pub expires_at: UnixTime,
    /// Code attempts it allows.
    pub attempts_left: u8,
}

/// One code-exchange factory shared by the ticket pairing and Pair with IP.
/// Both run under the host's lock, so the mutex is never contended; it only
/// keeps the factory's bounds as they were (`Send`, not `Sync`).
pub(crate) struct FactoryRef<F>(Arc<Mutex<F>>);

impl<F: CodeExchangeFactory> CodeExchangeFactory for FactoryRef<F> {
    type Exchange = F::Exchange;

    fn start<R: CryptoRng + ?Sized>(
        &self,
        role: ExchangeRole,
        password: &[u8],
        binding: &BindingTranscript,
        sid: &[u8; SID_LEN],
        rng: &mut R,
    ) -> Self::Exchange {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .start(role, password, binding, sid, rng)
    }
}

/// Why [`Host::admit`] gave no place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The admission fence is set.
    Fenced,
    /// The pool or the source's share is full.
    Full(PreAuthFull),
}

/// Why [`Host::set_role`] changed nothing, or did not settle.
#[derive(Debug)]
pub enum RoleEditError {
    /// No live grant has that id.
    NoGrant,
    /// The grant's revision is not the one the edit was made against.
    RevisionConflict,
    /// The edit cannot be made (a denied identity, or a revision that
    /// cannot grow).
    Refused(String),
    /// The host serves no grant until a save works.
    NotServing,
    /// Networking is paused: a removal failed to save.
    Paused,
    /// The save failed with the table as it was, on disk and in memory:
    /// nothing changed.
    NotSaved(NetError),
    /// The save failed after the new table may have reached the disk: the
    /// edit is in memory, and the grant is served under neither role until
    /// the stored table is read back or saved again
    /// ([`HostEvent::RoleChanged`] says when).
    Unsettled(NetError),
}

/// A role edit made by [`Host::edit_role`]. If its save may not have
/// landed, the connections it closed may still send what was queued before.
#[must_use = "finish() waits for the connections it closed and tells the host's listeners"]
pub struct RoleEditing {
    #[allow(clippy::type_complexity)]
    result: Result<(Grant, bool, Option<HostEvent>), RoleEditError>,
    fences: Vec<oneshot::Receiver<()>>,
    events: mpsc::UnboundedSender<HostEvent>,
}

impl RoleEditing {
    /// The grant as it is now and whether it changed, or the error, as
    /// [`RoleEditing::finish`] will return it.
    pub fn outcome(&self) -> Result<(&Grant, bool), &RoleEditError> {
        match &self.result {
            Ok((grant, changed, _)) => Ok((grant, *changed)),
            Err(e) => Err(e),
        }
    }

    /// Wait until every connection the edit closed has dropped its queue
    /// and finished the frame it was writing, then send
    /// [`HostEvent::RoleChanged`] and return the result.
    pub async fn finish(self) -> Result<(Grant, bool), RoleEditError> {
        for fence in self.fences {
            let _ = fence.await;
        }
        let (current, changed, event) = self.result?;
        if let Some(event) = event {
            let _ = self.events.send(event);
        }
        Ok((current, changed))
    }
}

impl std::fmt::Display for RoleEditError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoGrant => f.write_str("no such grant"),
            Self::RevisionConflict => f.write_str("the grant changed since that revision"),
            Self::Refused(why) => f.write_str(why),
            Self::NotServing => f.write_str("grants are not served until a save works"),
            Self::Paused => f.write_str("networking is paused"),
            Self::NotSaved(e) => write!(f, "the change was not saved: {e}"),
            Self::Unsettled(e) => write!(f, "the change may not have been saved: {e}"),
        }
    }
}

/// Why [`Host::add_grant_connected`] did not answer with a saved grant.
#[derive(Debug)]
pub enum ConnectedGrantError {
    /// Networking is paused: a removal failed to save.
    Paused,
    /// The connection is closing, or (inbound) no grant of this computer
    /// serves it any more.
    Closing,
    /// The grant table refused the grant (the identity is denied).
    Refused(String),
    /// The grant is in effect but the table could not be saved; the host
    /// keeps retrying, and the call may be repeated.
    NotSaved(NetError),
}

impl std::fmt::Display for ConnectedGrantError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Paused => f.write_str("networking is paused"),
            Self::Closing => f.write_str("the connection is closing"),
            Self::Refused(why) => f.write_str(why),
            Self::NotSaved(e) => write!(f, "the grant is in effect but saving it failed ({e})"),
        }
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Fenced => f.write_str("networking is paused"),
            Self::Full(full) => full.fmt(f),
        }
    }
}

struct Inner<F: CodeExchangeFactory> {
    grants: GrantTable,
    pairing: HostPairing<FactoryRef<F>>,
    /// Pair with IP. A connection that sent `JOIN_DIRECT` belongs to it for
    /// the rest of its pairing (`direct_conns`); every other one to
    /// `pairing`.
    direct: DirectHostPairing<FactoryRef<F>>,
    direct_conns: HashSet<ConnectionId>,
    /// Connections held after a `JOIN_DIRECT` that found nothing, until
    /// this monotonic time; then they close with `INVITATION_INVALID`.
    holds: HashMap<ConnectionId, Millis>,
    /// Connections closed with a refusal of the device, until they are gone
    /// ([`HostEvent::Refused`]).
    refused: HashMap<ConnectionId, (ErrorCode, Option<EndName>)>,
    /// The end each connection is refused for, should it be
    /// ([`Inner::unlinked_on`]).
    ends: HashMap<ConnectionId, EndName>,
    /// Provisional grants whose removal by their device's cancel could not
    /// be stored: put back, and committing nothing until a cancel removes
    /// them for good.
    cancel_pending: HashSet<GrantId>,
    /// The pre-auth places of those misses, each kept until its hold ends
    /// even when its connection is gone sooner: a miss costs its source a
    /// place for the whole hold, however the peer leaves.
    held_places: Vec<(Millis, PreAuthSlot)>,
    /// Connections a listener accepted with a pre-auth place, and the
    /// source address that place counted against (TCP). Only those of the
    /// TCP listener answer Pair with IP.
    listened: HashMap<ConnectionId, Option<SourceKey>>,
    gates: HashMap<ConnectionId, ConnectionGate>,
    conns: HashMap<ConnectionId, CmdSender>,
    store: Option<GrantStore>,
    /// The last save failed; the ticker retries it.
    unsaved: bool,
    /// When the account grants end on the monotonic clock
    /// (docs/account-trust-design.md §5.3): checked at the gate and by the
    /// ticker, so a wall clock set back cannot keep them.
    account_deadline: Option<Millis>,
    /// What links devices to this computer, as its device records say
    /// ([`Host::set_links`]).
    links: Option<Links>,
    /// The devices this computer is pairing with now, as the joiner, and
    /// how many times over ([`Host::pairing_with`]).
    pairing_with: HashMap<IdentityPublicKey, usize>,
    /// The device list the account grants were last installed from: its
    /// order and members digest (§16: an approval applies only while the
    /// list it was checked against is still the one in force). Cleared
    /// with the account grants, and as soon as another list is on its way.
    account_list: Option<(mousse_net_core::account::Order, [u8; 32])>,
    /// An enrollment is in force but its save could not be made durable
    /// (see [`EnrollmentSaveError::Unsettled`]). No grant is served until a
    /// save works.
    reconcile: bool,
    /// The admission fence ([`Host::set_fence`]): nothing new is admitted,
    /// enrolled or re-paired until it is cleared.
    paused: bool,
    /// Grants whose role edit was saved with an unknown outcome: neither
    /// role is served (no connection is live under them) until the stored
    /// table is read back or saved again.
    suspended: HashSet<GrantId>,
    /// Pre-auth places held by connections that are not live yet.
    slots: HashMap<ConnectionId, PreAuthSlot>,
    /// The listener kind of every registered connection.
    kinds: HashMap<ConnectionId, ListenerKind>,
    events: mpsc::UnboundedSender<HostEvent>,
    /// Bumped on every change to the grant table ([`Host::grants_changed`]).
    grants_gen: watch::Sender<u64>,
    /// A device waiting for Allow dialed again ([`Host::account_asked_again`]).
    account_asks: broadcast::Sender<PendingAccount>,
    /// Run under this lock whenever the grant table changes (Phase 7: the
    /// puncher disarms attempts whose grant is gone or no longer owner).
    grant_hook: Option<GrantHook>,
    clock: Arc<dyn Clock>,
}

struct Shared<F: CodeExchangeFactory> {
    inner: Mutex<Inner<F>>,
    certs: CertManager,
    clock: Arc<dyn Clock>,
    policy: TlsPolicy,
    limits: Limits,
    owner: OwnerRef,
    next_conn: AtomicU64,
    /// The account binding's epoch: raised, under `inner`'s lock, whenever
    /// the binding ends (the Plus link changes). Account grants install only
    /// under the epoch they were checked for.
    account_epoch: AtomicU64,
    streams: Arc<StreamAdmission>,
    preauth: Arc<PreAuth>,
    /// Tests stop the ticker to show what holds without it.
    #[cfg(test)]
    ticker_paused: std::sync::atomic::AtomicBool,
    /// Tests run this after a pairing message passed the gate and before
    /// it is handled; it stays until it returns true. Debug builds only
    /// ([`Host::set_after_pairing_check`]).
    #[cfg(any(test, debug_assertions))]
    after_pairing_check: Mutex<Option<PairingHook>>,
    /// The same, after a peer's `GOAWAY` passed the gate
    /// ([`Host::set_after_goaway_check`]).
    #[cfg(any(test, debug_assertions))]
    after_goaway_check: Mutex<Option<PairingHook>>,
}

#[cfg(any(test, debug_assertions))]
type PairingHook = Box<dyn FnMut() -> bool + Send>;
/// Run under the host lock on every grant-table change.
pub type GrantHook = Arc<dyn Fn(&GrantTable) + Send + Sync>;

/// Run the hook in `slot`, if any; it stays until it returns true.
#[cfg(any(test, debug_assertions))]
fn run_hook(slot: &Mutex<Option<PairingHook>>) {
    let hook = slot.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some(mut hook) = hook {
        if !hook() {
            *slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(hook);
        }
    }
}

/// The refusal [`Host::remove_grant_of`] gives for an account grant.
pub const MANAGED_BY_ACCOUNT: &str = "managed_by_account";

/// Why [`Host::allow_account`] did not allow a phone.
#[derive(Debug)]
pub enum AllowError {
    /// The card was for an earlier membership of that phone.
    Stale,
    /// It is not waiting here (allowed already, gone, denied).
    NotWaiting(String),
    /// Allowed, in memory only: the choice was not saved.
    NotSaved(NetError),
}

impl std::fmt::Display for AllowError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Stale => f.write_str("that card is for an earlier sign-in of the phone"),
            Self::NotWaiting(why) => write!(f, "the phone is not waiting here: {why}"),
            Self::NotSaved(e) => write!(f, "allowed, but the choice was not saved: {e}"),
        }
    }
}

/// What [`Host::remove_grant_of`] removed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RemovedGrant {
    /// The device it was granted to.
    pub identity: IdentityPublicKey,
    /// It was a provisional (Pair with IP) grant, not committed yet.
    pub provisional: bool,
    /// The device still holds an older committed grant, which stays.
    pub still_granted: bool,
}

/// A host. Cheap to clone; all clones share state.
pub struct Host<F: CodeExchangeFactory = CpaceExchangeFactory> {
    shared: Arc<Shared<F>>,
}

impl<F: CodeExchangeFactory> Clone for Host<F> {
    fn clone(&self) -> Self {
        Self {
            shared: self.shared.clone(),
        }
    }
}

/// Whether `grant` may have a direct QUIC path punched (§4.3): `quic`
/// among the ways its device may come in on. Checked when an offer arms
/// and again when a grant changes (which disarms).
pub fn punch_allowed(grant: &Grant) -> bool {
    // Must-fail control (tests only): the grant's ways are not looked at.
    grant.ways.contains(Way::Quic) || cfg!(mousse_control = "punch-ignores-ways")
}

/// Whether a connection of listener `kind` can come in on `way`.
fn way_fits_listener(kind: ListenerKind, way: Way) -> bool {
    match kind {
        ListenerKind::Tcp => matches!(way, Way::Lan | Way::Tailscale | Way::Public),
        ListenerKind::Ws => way == Way::Tunnel,
        ListenerKind::Pipe => way == Way::Ssh,
        ListenerKind::Quic => way == Way::Quic,
        ListenerKind::Relay => way == Way::Relay,
    }
}

fn lock<F: CodeExchangeFactory>(shared: &Shared<F>) -> MutexGuard<'_, Inner<F>> {
    shared.inner.lock().unwrap_or_else(|e| e.into_inner())
}

impl<F> Inner<F>
where
    F: CodeExchangeFactory,
{
    fn send(&self, conn: ConnectionId, cmd: Cmd) {
        if let Some(tx) = self.conns.get(&conn) {
            let _ = tx.send(cmd);
        }
    }

    fn live_authorization(&self, conn: ConnectionId) -> Option<ControlMessage> {
        let GateState::Live { grant } = self.gates.get(&conn)?.state() else {
            return None;
        };
        let grant = self
            .grants
            .get(*grant)
            .or_else(|| self.grants.provisional(*grant))?;
        Some(ControlMessage::AuthorizedRole {
            role: grant.role.clone(),
        })
    }

    fn send_control(&self, conn: ConnectionId, message: ControlMessage) {
        let message = if matches!(
            message,
            ControlMessage::Authorized {
                state: AuthorizedState::Live
            }
        ) {
            self.live_authorization(conn).unwrap_or(message)
        } else {
            message
        };
        self.send(conn, Cmd::Control(message));
    }

    /// `conn` was refused with `code`: when that is `ROUTE_NOT_ALLOWED`
    /// for a grant that does not allow its way, say so. A refusal of the
    /// device itself is said once the device heard it.
    fn note_refusal(&mut self, conn: ConnectionId, code: ErrorCode) {
        let Some(gate) = self.gates.get(&conn) else {
            return;
        };
        if refuses_device(code) {
            let end = self.ends.get(&conn).cloned();
            self.refused.insert(conn, (code, end));
            return;
        }
        if code != ErrorCode::RouteNotAllowed {
            return;
        }
        if let Some(grant) = gate.off_route() {
            let _ = self.events.send(HostEvent::RouteRefused {
                identity: *gate.peer(),
                way: gate.way(),
                grant,
            });
        }
    }

    /// The way `conn` came in on, while it is registered.
    fn way_of(&self, conn: ConnectionId) -> Option<Way> {
        self.gates.get(&conn).map(ConnectionGate::way)
    }

    /// Close `conn` with `code`. Its driver sends the `GOAWAY` when it gets
    /// to it; the streams on `conn`, whoever opened them, give their
    /// readers nothing more once this returns ([`CmdSender::send`]).
    fn close_conn(&mut self, conn: ConnectionId, code: ErrorCode) {
        if let Some(gate) = self.gates.get_mut(&conn) {
            gate.close(code);
        }
        self.send(conn, Cmd::Close(code));
    }

    /// Ask each of `conns`, closed already, to answer once nothing queued
    /// before the close can still leave ([`Cmd::Fence`]).
    fn fence_conns(&self, conns: &[ConnectionId], fences: &mut Vec<oneshot::Receiver<()>>) {
        for conn in conns {
            let (tx, rx) = oneshot::channel();
            self.send(*conn, Cmd::Fence(tx));
            fences.push(rx);
        }
    }

    /// Save the grant table. On failure the change stays in effect in
    /// memory, the host reports [`HostEvent::StoreFailed`] and retries.
    fn persist(&mut self) -> Result<(), NetError> {
        self.bump_grants();
        let Some(store) = &self.store else {
            return Ok(());
        };
        match store.save(&self.grants) {
            Ok(()) => {
                self.unsaved = false;
                self.reconcile = false;
                // The table in memory is the one on disk now.
                self.settle_roles();
                Ok(())
            }
            Err(e) => {
                self.unsaved = true;
                let _ = self.events.send(HostEvent::StoreFailed(e.to_string()));
                Err(e)
            }
        }
    }

    /// Whether grants may be served: no rolled-back enrollment is waiting
    /// to be saved away.
    fn serving(&self) -> bool {
        !self.reconcile
    }

    /// Serve the suspended grants again: the table in memory is known to
    /// be the stored one. Each gets [`HostEvent::RoleChanged`] with the
    /// role it is served under from now on.
    fn settle_roles(&mut self) {
        if self.suspended.is_empty() {
            return;
        }
        for id in std::mem::take(&mut self.suspended) {
            if let Some(g) = self.grants.get(id) {
                let _ = self.events.send(HostEvent::RoleChanged {
                    grant: id,
                    role: g.role.clone(),
                    revision: g.revision,
                });
            }
        }
        self.bump_grants();
    }

    /// For suspended grants: read the stored table back. Where it holds
    /// what is in memory, the edit is on disk (a load makes it durable
    /// first), and the grants are served again. Run by the ticker.
    fn reread_suspended(&mut self) {
        if self.suspended.is_empty() {
            return;
        }
        let Some(store) = &self.store else {
            self.settle_roles();
            return;
        };
        let Ok(stored) = store.load() else {
            return;
        };
        let same = self
            .suspended
            .iter()
            .all(|id| match (stored.get(*id), self.grants.get(*id)) {
                (Some(s), Some(m)) => s.role == m.role && s.revision == m.revision,
                (None, None) => true,
                _ => false,
            });
        if same {
            self.settle_roles();
        }
    }

    /// Whether `grant` waits for its role edit to settle.
    fn is_suspended(&self, grant: GrantId) -> bool {
        self.suspended.contains(&grant)
    }

    /// The grant `conn` is live under at `now`, if it is served
    /// ([`Host::grant_of`]).
    fn grant_of(&self, conn: ConnectionId, now: UnixTime) -> Option<&Grant> {
        let Some(GateState::Live { grant }) = self.gates.get(&conn).map(|g| g.state()) else {
            return None;
        };
        // Must-fail control (tests only): the gate alone decides.
        if cfg!(mousse_control = "grant-served-while-not-serving") {
            return (!self.is_suspended(*grant))
                .then(|| self.grants.get(*grant))
                .flatten();
        }
        self.served(*grant, now)
    }

    /// Grant `id` if it is live at `now` and served ([`Host::served_grant`]).
    fn served(&self, id: GrantId, now: UnixTime) -> Option<&Grant> {
        self.grants
            .live(id, now)
            .filter(|g| self.serving() && !self.is_suspended(g.id))
    }

    /// Whether the admission fence stops connections of `kind`.
    fn fenced(&self, kind: ListenerKind) -> bool {
        // Control (tests only): the fence covers TCP alone.
        self.paused && !(cfg!(mousse_control = "fence-tcp-only") && kind != ListenerKind::Tcp)
    }

    fn kind_of(&self, conn: ConnectionId) -> ListenerKind {
        self.kinds.get(&conn).copied().unwrap_or(ListenerKind::Tcp)
    }

    /// Whether watchers are to hear that account access ends though no grant
    /// goes: phones wait for Allow, or (`forget`) it was not known yet that
    /// the account links nobody. This computer may have stopped after the
    /// grants went and before its device records followed.
    fn account_end_is_news(&self, forget: bool) -> bool {
        (forget && self.grants.account_members().is_none())
            || self.grants.account_pending().next().is_some()
    }

    /// After account state was dropped: save if anything saved went
    /// (`had`); if none went but it is still news (`news`), nothing
    /// is saved, but watchers are told at once, so their approval cards
    /// end and their relay entries go now, not at the next periodic check.
    fn settle_account_drop(&mut self, had: bool, news: bool) -> Result<(), NetError> {
        if had {
            self.persist()
        } else {
            if news {
                self.bump_grants();
            }
            Ok(())
        }
    }

    /// Past the account list's monotonic deadline: it lets nobody new in
    /// any more. The devices it let in before stay (account trust §5.3).
    fn enforce_account_deadline(&mut self, mono: Millis) {
        if self.account_deadline.is_some_and(|d| mono >= d) {
            self.account_deadline = None;
            self.close_account_admission();
        }
    }

    fn close_account_admission(&mut self) {
        self.account_list = None;
        // Must-fail control (tests only): the end of the list's time cuts
        // off everyone it let in.
        if cfg!(mousse_control = "account-outage-cuts-off") {
            let events = self.grants.drop_account();
            self.apply_grant_events(events);
            self.bump_grants();
        } else if self.grants.close_account_admission() {
            // Nothing saved changed; the cards of waiting devices end.
            self.bump_grants();
        }
    }

    /// Remove the grants past their expiry, provisional ones too, close
    /// their connections and save.
    fn expire_grants(&mut self, now: UnixTime) {
        let count = |t: &GrantTable| (t.grants().count(), t.provisional_grants().count());
        let before = count(&self.grants);
        let actions = self.direct.expire_grants(&mut self.grants, now);
        let changed = count(&self.grants) != before;
        // Saved once, below.
        self.apply_direct(actions, false);
        if changed || self.unsaved {
            // A failure is reported as an event and retried by the ticker.
            let _ = self.persist();
        }
    }

    /// What a refused `peer` is told when its link with this computer ended:
    /// `NOT_PAIRED`, or `SIGNED_OUT` when the account linked it and this
    /// computer is on none now. `None` leaves `NOT_AUTHORIZED`: for a
    /// device never linked, while something links it, and while this computer
    /// serves nobody or read no records yet.
    ///
    /// One the account names that waits for the owner's Allow hears first
    /// that its pairing ended, and `AWAITING_APPROVAL` once it knows. A
    /// blocked one that the account names hears `KEPT_OUT`: the account
    /// goes on linking the two on its side. Any other blocked device hears
    /// of an end only while that is kept to be told: it may have ended the
    /// pairing as well, and then neither side has another way to tell the
    /// other.
    fn unlinked(&self, peer: &IdentityPublicKey) -> Option<ErrorCode> {
        // Must-fail control (tests only): a removed device is told only
        // that it is not let in, and keeps its side.
        if cfg!(mousse_control = "end-not-told") {
            return None;
        }
        // Must-fail control (tests only): a paused computer says it too.
        if !self.serving() || (self.paused && !cfg!(mousse_control = "removed-while-paused")) {
            return None;
        }
        let links = &self.links.as_ref()?.devices;
        // This computer is pairing with it: nothing of this is true for
        // long, so it calls again. Must-fail control (tests only): it is
        // told anyway.
        let say = |code| {
            let pairing = self.pairing_with.contains_key(peer);
            if pairing && !cfg!(mousse_control = "removed-while-pairing") {
                return Some(ErrorCode::InternalError);
            }
            Some(code)
        };
        let named = self.grants.account_members();
        // Must-fail control (tests only): it is only not let in, and lists
        // this computer for good.
        if self.grants.is_denied(peer)
            && named.is_some_and(|m| m.contains(peer))
            && !cfg!(mousse_control = "kept-out-not-told")
        {
            return say(ErrorCode::KeptOut);
        }
        // Must-fail controls (tests only): ends that cross with a block are
        // never settled; a device that is only blocked reads as removed.
        let tells = links.ended.contains_key(peer) && !cfg!(mousse_control = "crossed-ends-wait");
        if self.grants.is_denied(peer) && !tells && !cfg!(mousse_control = "blocked-reads-removed")
        {
            return None;
        }
        // Must-fail control (tests only): a direction turned off reads as
        // the end of the pairing.
        let linked = links.linked.contains(peer) && !cfg!(mousse_control = "one-way-off-ends-link");
        // Must-fail control (tests only): a grant the records do not name
        // yet is not looked at.
        let granted = if links.untold.contains(peer) {
            self.grants.holds_grant(peer)
        } else {
            self.grants.holds_any(peer)
        } && !cfg!(mousse_control = "removed-despite-grant");
        if linked || granted {
            return None;
        }
        // Must-fail control (tests only): see `Engine::signed_out`.
        let signed_out = self.links.as_ref().is_some_and(|l| l.signed_out)
            && !cfg!(mousse_control = "sign-out-not-told");
        // Must-fail control (tests only): with no account here, any end
        // reads as a sign-out.
        let by_account = links.account_over.contains(peer)
            || (cfg!(mousse_control = "removed-reads-signed-out")
                && links.pairing_over.contains(peer));
        // Must-fail control (tests only): a device never known here is told
        // that its pairing ended.
        let by_pairing =
            links.pairing_over.contains(peer) || cfg!(mousse_control = "unknown-reads-removed");
        let code = if signed_out && by_account {
            ErrorCode::SignedOut
        } else if by_pairing {
            ErrorCode::NotPaired
        } else {
            return None;
        };
        say(code)
    }

    /// [`Inner::unlinked`] for `peer` on `conn`, and the end that says: what
    /// the device hears is about the ends there are now, not a later one.
    fn unlinked_on(&mut self, conn: ConnectionId, peer: &IdentityPublicKey) -> Option<ErrorCode> {
        let code = self.unlinked(peer);
        let ended = self.links.as_ref().and_then(|l| l.devices.ended.get(peer));
        match ended.filter(|_| code.is_some()).cloned() {
            Some(end) => self.ends.insert(conn, end),
            None => self.ends.remove(&conn),
        };
        code
    }

    /// Whether `conn` is live under a grant that is still live at `now`.
    /// A grant found past its expiry is removed here and its connections
    /// closed with `GRANT_REVOKED`, without waiting for the ticker.
    fn live_now(&mut self, conn: ConnectionId, now: UnixTime) -> bool {
        let Some(GateState::Live { grant }) = self.gates.get(&conn).map(|g| g.state().clone())
        else {
            return false;
        };
        if self.is_suspended(grant) {
            self.close_conn(conn, ErrorCode::InternalError);
            return false;
        }
        let live = self
            .grants
            .get(grant)
            .is_some_and(|g| g.expires_at.is_none_or(|at| now < at));
        if !live {
            self.expire_grants(now);
            // Gone some other way: the connection must not stay live.
            if matches!(
                self.gates.get(&conn).map(|g| g.state()),
                Some(GateState::Live { .. })
            ) {
                self.close_conn(conn, ErrorCode::GrantRevoked);
            }
        }
        live
    }

    /// The grant table changed: tell watchers, and run the grant hook
    /// under this lock.
    fn bump_grants(&mut self) {
        self.grants_gen.send_modify(|g| *g += 1);
        if let Some(hook) = &self.grant_hook {
            hook(&self.grants);
        }
    }

    fn apply_grant_events(&mut self, events: Vec<GrantEvent>) {
        for event in events {
            let GrantEvent::CloseChannels {
                grant,
                channels,
                code,
            } = event;
            for conn in &channels {
                self.close_conn(*conn, code);
            }
            let _ = self.events.send(HostEvent::ChannelsClosed {
                grant,
                connections: channels.len(),
            });
        }
    }

    /// Save an enrollment before anything acts on it. `actions` came from a
    /// pairing call that ran on the grant table as it was in `before`. When
    /// they enroll a device, the new grant is saved first, so the gate is
    /// promoted and `PAIRED` sent only for a grant that survives a restart.
    ///
    /// If the save fails with `before` in force (on disk too), the table
    /// goes back to it and the pairing fails: the enrolling connection
    /// closes with `INTERNAL_ERROR`, no `PAIRED` is sent and the invitation
    /// ends. If it fails with the enrollment in force but not durable, the
    /// host keeps it, as a restart would: it reports the enrollment, sends
    /// no `PAIRED` (the device learns the outcome when it reconnects),
    /// closes every connection with `INTERNAL_ERROR` and serves nothing
    /// until a save works.
    fn commit_enrollment(
        &mut self,
        before: GrantTable,
        actions: Vec<HostAction>,
    ) -> Vec<HostAction> {
        let (enrolling, pending): (Vec<ConnectionId>, Vec<PendingEnrollment>) = actions
            .iter()
            .filter_map(|a| match a {
                HostAction::Enrolled {
                    invitation,
                    conn,
                    grant,
                    identity,
                    ..
                } => Some((
                    *conn,
                    PendingEnrollment {
                        grant: *grant,
                        identity: *identity,
                        invitation: *invitation,
                    },
                )),
                _ => None,
            })
            .unzip();
        if enrolling.is_empty() {
            return actions;
        }
        let Some(store) = self.store.clone() else {
            return actions;
        };
        // The grant hook runs once the tentative table is in effect: after
        // a save, or when it stays unsettled; a rollback needs none.
        let failure = match store.save_enrollment(&before, &self.grants, &pending) {
            Ok(()) => {
                self.bump_grants();
                return actions;
            }
            Err(f) => f,
        };
        let _ = self
            .events
            .send(HostEvent::StoreFailed(failure.error().to_string()));
        if let EnrollmentSaveError::Unsettled(_) = failure {
            self.bump_grants();
            self.unsaved = true;
            self.reconcile = true;
            let conns: Vec<ConnectionId> = self.conns.keys().copied().collect();
            for conn in conns {
                self.close_conn(conn, ErrorCode::InternalError);
            }
            return actions
                .into_iter()
                .filter_map(|action| match action {
                    HostAction::Enrolled {
                        invitation,
                        conn,
                        grant,
                        identity,
                        role,
                    } => {
                        let _ = self.events.send(HostEvent::Enrolled {
                            invitation,
                            grant,
                            identity,
                            role,
                        });
                        Some(HostAction::Close {
                            conn,
                            code: ErrorCode::InternalError,
                        })
                    }
                    HostAction::Send {
                        conn,
                        message: ControlMessage::Paired { .. },
                    } if enrolling.contains(&conn) => None,
                    other => Some(other),
                })
                .collect();
        }
        self.grants = before;
        actions
            .into_iter()
            .flat_map(|action| match action {
                HostAction::Enrolled {
                    invitation, conn, ..
                } => vec![
                    HostAction::Close {
                        conn,
                        code: ErrorCode::InternalError,
                    },
                    HostAction::InvitationEnded {
                        invitation,
                        reason: ErrorCode::InternalError,
                    },
                ],
                // The grant table is back as it was: nothing it reported
                // happened.
                HostAction::Grant(_) => Vec::new(),
                HostAction::Send {
                    conn,
                    message: ControlMessage::Paired { .. },
                } if enrolling.contains(&conn) => Vec::new(),
                other => vec![other],
            })
            .collect()
    }

    fn set_fence(&mut self, on: bool) {
        self.paused = on;
        if !on {
            return;
        }
        let waiting: Vec<ConnectionId> = self
            .gates
            .iter()
            .filter(|(_, gate)| match gate.state() {
                GateState::Live { .. } | GateState::Closed(_) => false,
                // Control (tests only): join-only connections stay, so
                // only the check at enrollment could stop them.
                GateState::JoinOnly { .. } => !cfg!(mousse_control = "enroll-while-paused"),
                _ => true,
            })
            .map(|(conn, _)| *conn)
            .collect();
        for conn in waiting {
            self.close_conn(conn, ErrorCode::InternalError);
        }
    }

    fn apply(&mut self, actions: Vec<HostAction>) {
        let mut queue: VecDeque<HostAction> = actions.into();
        let mut persist = false;
        while let Some(action) = queue.pop_front() {
            match action {
                HostAction::Send { conn, message } => self.send_control(conn, message),
                HostAction::Close { conn, code } => {
                    // Control (tests only): a join-only connection stays
                    // when its invitation ends.
                    let ended = matches!(
                        code,
                        ErrorCode::Cancelled
                            | ErrorCode::PairingDeclined
                            | ErrorCode::InvitationInvalid
                            | ErrorCode::AttemptsExhausted
                    );
                    let join_only = matches!(
                        self.gates.get(&conn).map(|g| g.state()),
                        Some(GateState::JoinOnly { .. })
                    );
                    if !(cfg!(mousse_control = "join-only-outlives-invitation")
                        && ended
                        && join_only)
                    {
                        self.close_conn(conn, code);
                    }
                }
                HostAction::AdmittedJoinOnly { conn, invitation } => {
                    if let Some(gate) = self.gates.get_mut(&conn) {
                        gate.admit_join_only(invitation);
                    }
                    if cfg!(mousse_control = "join-only-frees-slot") {
                        // Control (tests only): the place goes at join-only.
                        self.slots.remove(&conn);
                    }
                    self.send(conn, Cmd::Status(ConnStatus::JoinOnly));
                }
                HostAction::AskApproval {
                    invitation,
                    conn,
                    joiner,
                    name,
                } => {
                    let _ = self
                        .events
                        .send(HostEvent::ApprovalRequested(ApprovalRequest {
                            invitation,
                            conn,
                            joiner,
                            name,
                        }));
                }
                HostAction::ShowCode { invitation, code } => {
                    let attempts_left = self.pairing.attempts_left(&invitation).unwrap_or(0);
                    let _ = self.events.send(HostEvent::ShowCode {
                        invitation,
                        code,
                        attempts_left,
                    });
                }
                HostAction::Enrolled {
                    invitation,
                    conn,
                    grant,
                    identity,
                    role,
                } => {
                    // Already saved by `commit_enrollment`.
                    if let Some(gate) = self.gates.get_mut(&conn) {
                        gate.promote(grant);
                    }
                    // Live: its pre-auth place is free again.
                    self.slots.remove(&conn);
                    self.send(conn, Cmd::Status(ConnStatus::Live));
                    let _ = self.events.send(HostEvent::Enrolled {
                        invitation,
                        grant,
                        identity,
                        role,
                    });
                }
                HostAction::InvitationEnded { invitation, reason } => {
                    let _ = self
                        .events
                        .send(HostEvent::InvitationEnded { invitation, reason });
                }
                HostAction::Grant(event) => {
                    persist = true;
                    self.apply_grant_events(vec![event]);
                }
            }
        }
        if persist {
            // A failure is reported as an event and retried by the ticker.
            let _ = self.persist();
        }
    }

    fn direct_event(&self, event: DirectEvent) {
        let _ = self.events.send(HostEvent::Direct(event));
    }

    /// Carry out what Pair with IP asked for. An enrollment in `actions`
    /// must have been saved first ([`Inner::commit_direct_enrollment`]);
    /// `save`: whether a grant-table change among them is still to be
    /// saved (false when the caller saved it already, or saves it itself).
    fn apply_direct(&mut self, actions: Vec<DirectHostAction>, save: bool) {
        let mut persist = false;
        for action in actions {
            match action {
                DirectHostAction::Send { conn, message } => self.send_control(conn, message),
                DirectHostAction::Close { conn, code } => {
                    self.holds.remove(&conn);
                    self.close_conn(conn, code);
                }
                DirectHostAction::MissHold { conn, hold_ms } => {
                    if let Some(gate) = self.gates.get_mut(&conn) {
                        gate.hold();
                    }
                    // Must-fail control (tests only): the miss closes at once.
                    if cfg!(mousse_control = "direct-miss-closes-at-once") {
                        self.close_conn(conn, ErrorCode::InvitationInvalid);
                        continue;
                    }
                    // The hold owns its pre-auth place from here: it is
                    // freed when the hold ends, not when the peer leaves.
                    // The monotonic clock reads whole milliseconds: count
                    // from the next one, so the hold lasts at least
                    // `hold_ms` (a reading truncated by up to 1 ms would
                    // end it early).
                    let until = self.mono_now().plus(hold_ms.saturating_add(1));
                    if let Some(slot) = self.slots.remove(&conn) {
                        self.held_places.push((until, slot));
                    }
                    self.holds.insert(conn, until);
                }
                DirectHostAction::AdmittedJoinOnly { conn, invitation } => {
                    if let Some(gate) = self.gates.get_mut(&conn) {
                        gate.admit_join_only(invitation);
                    }
                    self.send(conn, Cmd::Status(ConnStatus::JoinOnly));
                }
                DirectHostAction::AttemptsLeft {
                    invitation,
                    attempts_left,
                } => self.direct_event(DirectEvent::Code {
                    invitation,
                    attempts_left,
                }),
                DirectHostAction::Approval(approval) => {
                    self.direct_event(DirectEvent::Approval(approval))
                }
                DirectHostAction::ApprovalEnded { request, reason } => {
                    self.direct_event(DirectEvent::ApprovalEnded { request, reason })
                }
                DirectHostAction::Enrolled {
                    invitation,
                    conn,
                    grant,
                    identity,
                    role,
                    attempt,
                } => {
                    // Already saved by `commit_direct_enrollment`.
                    if let Some(gate) = self.gates.get_mut(&conn) {
                        gate.bind_direct(grant, true, attempt);
                    }
                    // Live: its pre-auth place is free again.
                    self.slots.remove(&conn);
                    self.send(conn, Cmd::Status(ConnStatus::Live));
                    self.direct_event(DirectEvent::Enrolled {
                        invitation,
                        grant,
                        identity,
                        role,
                    });
                }
                DirectHostAction::Bound {
                    conn,
                    grant,
                    provisional,
                } => {
                    if let Some(gate) = self.gates.get_mut(&conn) {
                        gate.bind_direct(grant, provisional, None);
                    }
                    self.slots.remove(&conn);
                    self.send(conn, Cmd::Status(ConnStatus::Live));
                }
                DirectHostAction::Committed {
                    grant,
                    identity,
                    bound,
                    ..
                } => {
                    for conn in bound {
                        if let Some(gate) = self.gates.get_mut(&conn) {
                            gate.committed();
                        }
                    }
                    self.direct_event(DirectEvent::Committed { grant, identity });
                }
                DirectHostAction::EnrollmentUndone {
                    invitation,
                    grant,
                    identity,
                } => {
                    persist = true;
                    self.direct_event(DirectEvent::EnrollmentUndone {
                        invitation,
                        grant,
                        identity,
                    });
                }
                DirectHostAction::InvitationEnded { invitation, reason } => {
                    self.direct_event(DirectEvent::Ended { invitation, reason })
                }
                DirectHostAction::Grant(event) => {
                    persist = true;
                    self.apply_grant_events(vec![event]);
                }
            }
        }
        if persist && save {
            // A failure is reported as an event and retried by the ticker.
            let _ = self.persist();
        }
    }

    /// Save the grant table now, and say whether it worked. On failure
    /// [`HostEvent::StoreFailed`] goes out; `in_place` tells whether the
    /// new table may be on disk anyway.
    ///
    /// The grant hook hears of the new table only once it is in effect: on
    /// a save here, or from the caller when it keeps the table after a
    /// failure (a rollback needs none).
    fn save_strict(&mut self) -> Result<(), crate::store::WriteFailure> {
        let Some(store) = self.store.clone() else {
            self.bump_grants();
            return Ok(());
        };
        match store.save_checked(&self.grants) {
            Ok(()) => {
                self.bump_grants();
                self.unsaved = false;
                self.reconcile = false;
                self.settle_roles();
                Ok(())
            }
            Err(failure) => {
                let _ = self
                    .events
                    .send(HostEvent::StoreFailed(failure.error.to_string()));
                Err(failure)
            }
        }
    }

    /// Save, then carry out, what a Pair with IP step asked for, `before`
    /// being the grant table it ran on:
    ///
    /// - an enrollment is saved before the device hears `PAIRED`
    ///   ([`Inner::commit_direct_enrollment`]); the error says it was not
    ///   stored;
    /// - a provisional grant removed by the device's cancel is saved before
    ///   the cancel is answered with `CANCELLED`, which settles it for the
    ///   device. When the save fails, the grant table goes back to
    ///   `before` (the grant stays), and the device hears `INTERNAL_ERROR`
    ///   instead: it keeps its record, and its next cancel removes the
    ///   grant again;
    /// - anything else is saved after, as every grant change is.
    fn settle_direct(
        &mut self,
        before: Checkpoint,
        actions: Vec<DirectHostAction>,
    ) -> Result<(), NetError> {
        if actions
            .iter()
            .any(|a| matches!(a, DirectHostAction::Enrolled { .. }))
        {
            let (actions, stored) = self.commit_direct_enrollment(before, actions);
            // Saved with the enrollment, or put back with it.
            self.apply_direct(actions, false);
            return stored;
        }
        // A cancel's removal of a provisional grant (by `CODE_ABORT`,
        // `GOAWAY` or recovery) is the only other change reported as
        // `EnrollmentUndone` here: it is stored before anything about it
        // is reported or answered.
        let undone: Vec<GrantId> = actions
            .iter()
            .filter_map(|a| match a {
                DirectHostAction::EnrollmentUndone { grant, .. } => Some(*grant),
                _ => None,
            })
            .collect();
        if undone.is_empty() {
            self.apply_direct(actions, true);
            return Ok(());
        }
        match self.save_strict() {
            Ok(()) => {
                for grant in &undone {
                    self.cancel_pending.remove(grant);
                }
                self.apply_direct(actions, false);
                Ok(())
            }
            Err(failure) => {
                // The grant and the records that let its device cancel it
                // come back together. It commits nothing until a cancel
                // removes it for good, also when the write may have reached
                // the disk (the ticker then writes the table in memory
                // again, so both agree in the end).
                self.roll_back(before, failure.in_place);
                self.cancel_pending.extend(undone);
                let actions = actions
                    .into_iter()
                    .filter_map(|a| match a {
                        DirectHostAction::Grant(_) | DirectHostAction::EnrollmentUndone { .. } => {
                            None
                        }
                        DirectHostAction::Close {
                            conn,
                            code: ErrorCode::Cancelled,
                        } => Some(DirectHostAction::Close {
                            conn,
                            code: ErrorCode::InternalError,
                        }),
                        other => Some(other),
                    })
                    .collect();
                self.apply_direct(actions, false);
                Err(failure.error)
            }
        }
    }

    fn mono_now(&self) -> Millis {
        self.clock.mono()
    }

    /// What a Pair with IP step may change, taken before it runs: the
    /// grant table and the direct host's connection records, which go back
    /// together when the step cannot be stored ([`Inner::roll_back`]).
    fn checkpoint(&self) -> Checkpoint {
        Checkpoint {
            grants: self.grants.clone(),
            records: self.direct.records(),
        }
    }

    /// Put back the state of `checkpoint` after a save that failed. A
    /// change that was already waiting to be saved still waits; one whose
    /// write may have reached the disk (`in_place`) is written again.
    fn roll_back(&mut self, checkpoint: Checkpoint, in_place: bool) {
        self.grants = checkpoint.grants;
        self.direct.restore_records(checkpoint.records);
        self.unsaved |= in_place;
    }

    /// The provisional grant of `identity` a direct invitation made, if
    /// any: what a denial would remove.
    fn direct_provisional_of(
        &self,
        identity: &IdentityPublicKey,
    ) -> Option<(InvitationId, GrantId)> {
        self.grants
            .provisional_grants()
            .find(|g| g.identity == *identity && g.direct)
            .and_then(|g| g.enrolled_by.map(|i| (i, g.id)))
    }

    /// [`Inner::commit_enrollment`] for Pair with IP: an enrollment is
    /// saved, provisional grant and all, before the gate is bound or
    /// `PAIRED` sent, so a device is never told it is paired under a grant
    /// a restart would lose.
    fn commit_direct_enrollment(
        &mut self,
        before: Checkpoint,
        actions: Vec<DirectHostAction>,
    ) -> (Vec<DirectHostAction>, Result<(), NetError>) {
        let (enrolling, pending): (Vec<ConnectionId>, Vec<PendingEnrollment>) = actions
            .iter()
            .filter_map(|a| match a {
                DirectHostAction::Enrolled {
                    invitation,
                    conn,
                    grant,
                    identity,
                    ..
                } => Some((
                    *conn,
                    PendingEnrollment {
                        grant: *grant,
                        identity: *identity,
                        invitation: *invitation,
                    },
                )),
                _ => None,
            })
            .unzip();
        if enrolling.is_empty() {
            return (actions, Ok(()));
        }
        let Some(store) = self.store.clone() else {
            return (actions, Ok(()));
        };
        // The grant hook runs once the tentative table is in effect: after
        // a save, or when it stays unsettled; a rollback needs none.
        let failure = match store.save_enrollment(&before.grants, &self.grants, &pending) {
            Ok(()) => {
                self.bump_grants();
                self.unsaved = false;
                return (actions, Ok(()));
            }
            Err(f) => f,
        };
        let error = NetError::Store(failure.error().to_string());
        let _ = self
            .events
            .send(HostEvent::StoreFailed(failure.error().to_string()));
        let paired_to_enrolling = |a: &DirectHostAction| {
            matches!(
                a,
                DirectHostAction::Send {
                    conn,
                    message: ControlMessage::Paired { .. },
                } if enrolling.contains(conn)
            )
        };
        if let EnrollmentSaveError::Unsettled(_) = failure {
            self.bump_grants();
            // In force but not durable: kept as a restart would keep it;
            // the device learns the outcome by recovery.
            self.unsaved = true;
            self.reconcile = true;
            let conns: Vec<ConnectionId> = self.conns.keys().copied().collect();
            for conn in conns {
                self.close_conn(conn, ErrorCode::InternalError);
            }
            let actions = actions
                .into_iter()
                .filter(|a| !paired_to_enrolling(a))
                .flat_map(|action| match action {
                    DirectHostAction::Enrolled {
                        invitation,
                        conn,
                        grant,
                        identity,
                        role,
                        ..
                    } => {
                        self.direct_event(DirectEvent::Enrolled {
                            invitation,
                            grant,
                            identity,
                            role,
                        });
                        vec![DirectHostAction::Close {
                            conn,
                            code: ErrorCode::InternalError,
                        }]
                    }
                    other => vec![other],
                })
                .collect();
            return (actions, Err(error));
        }
        // Not stored, and not in force: the grant table goes back, and the
        // invitation ends instead of being consumed, as a restart would
        // find it. Its prompt ends as dismissed, not enrolled.
        self.roll_back(before, false);
        let ended: Vec<InvitationId> = pending.iter().map(|p| p.invitation).collect();
        for invitation in &ended {
            self.direct.enrollment_not_stored(invitation);
        }
        let actions = actions
            .into_iter()
            .filter(|a| !paired_to_enrolling(a))
            .flat_map(|action| match action {
                DirectHostAction::ApprovalEnded {
                    request,
                    reason: ApprovalEnd::Enrolled,
                } if ended.contains(&request.invitation) => {
                    vec![DirectHostAction::ApprovalEnded {
                        request,
                        reason: ApprovalEnd::Dismissed,
                    }]
                }
                DirectHostAction::Enrolled {
                    invitation, conn, ..
                } => vec![
                    DirectHostAction::Close {
                        conn,
                        code: ErrorCode::InternalError,
                    },
                    DirectHostAction::InvitationEnded {
                        invitation,
                        reason: ErrorCode::InternalError,
                    },
                ],
                // The grant table is back as it was: nothing it reported
                // happened.
                DirectHostAction::Grant(_)
                | DirectHostAction::EnrollmentUndone { .. }
                | DirectHostAction::Bound { .. } => Vec::new(),
                other => vec![other],
            })
            .collect();
        (actions, Err(error))
    }

    /// The first stream frame of `conn`, bound to the provisional `grant`,
    /// waits (wire.md 8.1): commit the grant, save the table, then let the
    /// frame be checked again. An error is the code `conn` closed with; the
    /// frame is dropped.
    fn commit_direct(
        &mut self,
        conn: ConnectionId,
        grant: GrantId,
        now: UnixTime,
    ) -> Result<(), ErrorCode> {
        // A grant whose cancel could not be stored waits for that cancel.
        if self.cancel_pending.contains(&grant) {
            self.close_conn(conn, ErrorCode::InternalError);
            return Err(ErrorCode::InternalError);
        }
        let before = self.checkpoint();
        let actions = self
            .direct
            .on_first_stream(conn, grant, &mut self.grants, now);
        let committed = actions
            .iter()
            .any(|a| matches!(a, DirectHostAction::Committed { .. }));
        // Must-fail control (tests only): the frame goes on before the
        // commit is saved.
        let save = committed && !cfg!(mousse_control = "direct-commit-unsaved");
        if save {
            match self.save_strict() {
                Ok(()) => {}
                Err(failure) if !failure.in_place => {
                    // The stored table is the one from before: so is the
                    // one in memory, with the grant provisional and its
                    // enrolled connection still able to cancel it, and
                    // nothing runs on this frame.
                    self.roll_back(before, false);
                    self.close_conn(conn, ErrorCode::InternalError);
                    return Err(ErrorCode::InternalError);
                }
                Err(_) => {
                    // Committed in memory, maybe not on disk: serve nothing
                    // until a save works, as for an unsettled enrollment.
                    self.bump_grants();
                    self.unsaved = true;
                    self.reconcile = true;
                    self.apply_direct(actions, false);
                    let conns: Vec<ConnectionId> = self.conns.keys().copied().collect();
                    for c in conns {
                        self.close_conn(c, ErrorCode::InternalError);
                    }
                    return Err(ErrorCode::InternalError);
                }
            }
        }
        // Saved above already when it committed: once is enough.
        self.apply_direct(actions, !save);
        match self.gates.get(&conn).map(|g| g.state()) {
            Some(GateState::Closed(code)) => Err(*code),
            Some(_) => Ok(()),
            None => Err(ErrorCode::InternalError),
        }
    }

    /// A `JOIN_DIRECT` passed the gate of `conn` (wire.md 10.9, "Lookup").
    #[allow(clippy::too_many_arguments)]
    fn on_join_direct(
        &mut self,
        conn: ConnectionId,
        peer: &IdentityPublicKey,
        exporters: &SessionExporters,
        message: ControlMessage,
        from_live: bool,
        preauth: &Arc<PreAuth>,
        now: UnixTime,
    ) {
        let ControlMessage::JoinDirect {
            lookup,
            name,
            recovery,
        } = message
        else {
            return;
        };
        self.direct_conns.insert(conn);
        let kind = self.kind_of(conn);
        // Kind 3 is answered only on connections the TCP listener accepted:
        // never through a WebSocket tunnel, the SSH pipe or a relay circuit.
        // Must-fail control (tests only): any transport is answered.
        let listened = self.listened.get(&conn).copied();
        let tcp_listener = kind == ListenerKind::Tcp && listened.is_some();
        if !tcp_listener && !cfg!(mousse_control = "direct-on-any-transport") {
            self.close_conn(conn, ErrorCode::InvitationInvalid);
            return;
        }
        // A paused host takes no pairing.
        if self.fenced(kind) {
            self.close_conn(conn, ErrorCode::InternalError);
            return;
        }
        if from_live {
            // A new place first, counted against the connection's source
            // like any connection waiting for authorization: a granted
            // device scanning lookups is held to the same rate. Must-fail
            // control (tests only): counted against no source.
            let source = if cfg!(mousse_control = "direct-live-place-without-source") {
                None
            } else {
                listened.flatten()
            };
            match preauth.try_take_key(kind, source) {
                Ok(slot) => {
                    self.slots.insert(conn, slot);
                }
                Err(_) => {
                    self.close_conn(conn, ErrorCode::InternalError);
                    return;
                }
            }
        }
        let before = self.checkpoint();
        let way = self.way_of(conn).unwrap_or(Way::Lan);
        let actions = self.direct.on_join_direct(
            conn,
            peer,
            &exporters.pair,
            &lookup,
            &name,
            recovery,
            way,
            &mut self.grants,
            now,
        );
        // A claim whose enrollment was not stored has been answered
        // already (`INTERNAL_ERROR`).
        let _ = self.settle_direct(before, actions);
        // A recovery that ends live (answered by its grant's receipt) no
        // longer waits for authorization: the place its lookup took is
        // free again, also when step 2 had bound it to that grant already.
        let live = matches!(
            self.gates.get(&conn).map(|g| g.state()),
            Some(GateState::Live { .. })
        );
        if live && !self.holds.contains_key(&conn) {
            self.slots.remove(&conn);
        }
    }

    /// Close the held connections whose hold is over at `mono`, and free
    /// the places of every hold that is over, its connection gone or not.
    fn end_holds(&mut self, mono: Millis) {
        self.release_held_places(mono);
        let due: Vec<ConnectionId> = self
            .holds
            .iter()
            .filter(|(_, until)| mono >= **until)
            .map(|(c, _)| *c)
            .collect();
        for conn in due {
            self.holds.remove(&conn);
            self.close_conn(conn, ErrorCode::InvitationInvalid);
        }
    }

    /// Free the places of the holds that are over at `mono`, once each.
    fn release_held_places(&mut self, mono: Millis) {
        self.held_places.retain(|(until, _)| mono < *until);
    }

    /// Tell the direct host now about its connections this host closed
    /// already (their drivers report the close later): an owner's answer
    /// in between must see the device away, not enroll it on a closed
    /// connection. A close the peer sent is reported when it arrives
    /// ([`HostRole::on_goaway`]), so these closes are this side's.
    fn sync_closed_direct(&mut self, now: UnixTime) {
        let closed: Vec<ConnectionId> = self
            .direct_conns
            .iter()
            .filter(|c| {
                self.gates
                    .get(c)
                    .is_none_or(|g| matches!(g.state(), GateState::Closed(_)))
            })
            .copied()
            .collect();
        for conn in closed {
            self.direct_conns.remove(&conn);
            let actions = self
                .direct
                .on_connection_closed(conn, None, &mut self.grants, now);
            self.apply_direct(actions, true);
        }
    }

    /// The peer's `GOAWAY` arrived on a Pair with IP connection: act on
    /// its code now, before the connection is torn down, so its cancel is
    /// ordered where it arrived.
    fn direct_goaway(&mut self, conn: ConnectionId, code: ErrorCode, now: UnixTime) {
        if !self.direct_conns.remove(&conn) {
            return;
        }
        let before = self.checkpoint();
        let actions = self
            .direct
            .on_connection_closed(conn, Some(code), &mut self.grants, now);
        let _ = self.settle_direct(before, actions);
    }
}

impl<F> Host<F>
where
    F: CodeExchangeFactory + Send + 'static,
    F::Exchange: Send,
{
    /// A host for `signer`. Loads the grant table from the state directory.
    /// Must be called inside a tokio runtime (it starts a timer task).
    pub fn new(
        signer: SharedSigner,
        config: HostConfig,
        factory: F,
    ) -> Result<(Self, mpsc::UnboundedReceiver<HostEvent>), NetError> {
        let store = config.state_dir.as_deref().map(GrantStore::in_dir);
        let grants = match &store {
            Some(store) => store.load()?,
            None => GrantTable::new(),
        };
        let identity = match config.ticket_identity {
            None => signer.public_key(),
            Some(other) if crate::CONTROL == Some("allow-break-env") => other,
            Some(_) => {
                return Err(NetError::Refused(
                    "a separate ticket identity needs the allow-break-env control build".into(),
                ))
            }
        };
        let (events, events_rx) = mpsc::unbounded_channel();
        let factory = Arc::new(Mutex::new(factory));
        let shared = Arc::new(Shared {
            inner: Mutex::new(Inner {
                grants,
                pairing: HostPairing::with_limits(
                    identity,
                    config.name.clone(),
                    FactoryRef(factory.clone()),
                    config.limits.core(),
                ),
                direct: DirectHostPairing::with_limits(
                    identity,
                    config.name.clone(),
                    FactoryRef(factory),
                    config.limits.core(),
                ),
                direct_conns: HashSet::new(),
                holds: HashMap::new(),
                refused: HashMap::new(),
                ends: HashMap::new(),
                held_places: Vec::new(),
                cancel_pending: HashSet::new(),
                listened: HashMap::new(),
                clock: config.clock.clone(),
                gates: HashMap::new(),
                conns: HashMap::new(),
                store,
                unsaved: false,
                account_deadline: None,
                links: None,
                pairing_with: HashMap::new(),
                account_list: None,
                reconcile: false,
                paused: false,
                suspended: HashSet::new(),
                slots: HashMap::new(),
                kinds: HashMap::new(),
                events,
                grants_gen: watch::channel(0).0,
                account_asks: broadcast::channel(16).0,
                grant_hook: None,
            }),
            certs: CertManager::with_limits(signer, config.clock.clone(), &config.limits),
            clock: config.clock,
            policy: TlsPolicy::from_limits(&config.limits),
            streams: config
                .streams
                .unwrap_or_else(|| StreamAdmission::new(&config.limits)),
            preauth: PreAuth::new(config.limits.io()),
            limits: config.limits,
            owner: config.owner,
            next_conn: AtomicU64::new(1),
            account_epoch: AtomicU64::new(0),
            #[cfg(test)]
            ticker_paused: std::sync::atomic::AtomicBool::new(false),
            #[cfg(any(test, debug_assertions))]
            after_pairing_check: Mutex::new(None),
            #[cfg(any(test, debug_assertions))]
            after_goaway_check: Mutex::new(None),
        });
        tokio::spawn(ticker(Arc::downgrade(&shared)));
        Ok((Self { shared }, events_rx))
    }

    /// This host's identity.
    pub fn identity(&self) -> IdentityPublicKey {
        self.shared.certs.identity()
    }

    /// A pre-auth place for a connection a listener of `kind` just
    /// accepted, before anything is read from it; `source` is the peer's
    /// address on TCP. Refused while the admission fence is set or the
    /// pool (or the source's share) is full.
    pub fn admit(
        &self,
        kind: ListenerKind,
        source: Option<IpAddr>,
    ) -> Result<PreAuthSlot, Refusal> {
        if lock(&self.shared).fenced(kind) {
            return Err(Refusal::Fenced);
        }
        self.shared
            .preauth
            .try_take(kind, source)
            .map_err(Refusal::Full)
    }

    /// Pre-auth places held and refused, per listener kind.
    pub fn preauth_stats(&self) -> PreAuthStats {
        self.shared.preauth.stats()
    }

    /// Run step 1 and step 2 on a new pipe that came in on `way` and start
    /// its driver. A peer without a grant gets a connection that waits for
    /// a join proof; one whose grant does not allow `way` is refused with
    /// `ROUTE_NOT_ALLOWED`. The connection counts as TCP and holds no
    /// pre-auth place; listeners use [`Host::accept_admitted`]. No listener
    /// accepted it, so it is not answered Pair with IP.
    pub async fn accept<P: Pipe>(&self, pipe: P, way: Way) -> Result<Connection, NetError> {
        self.register(pipe, ListenerKind::Tcp, way, None, None)
            .await
    }

    /// [`Host::accept`] for a circuit a relay spliced: it is of kind
    /// [`ListenerKind::Relay`], comes in on [`Way::Relay`] and holds no
    /// pre-auth place here (the relay admitted it). Pair with IP is never
    /// answered on it.
    pub async fn accept_relay<P: Pipe>(&self, pipe: P) -> Result<Connection, NetError> {
        self.register(pipe, ListenerKind::Relay, Way::Relay, None, None)
            .await
    }

    /// [`Host::accept`] for a connection that holds `slot`, taken by
    /// [`Host::admit`], and came in on `way`. The place is held until the
    /// connection is live or closed. The way must fit the listener: a
    /// LAN, tailnet or public address on TCP, the tunnel on the WebSocket
    /// listener, SSH on the pipe, QUIC on a QUIC place.
    pub async fn accept_admitted<P: Pipe>(
        &self,
        pipe: P,
        slot: PreAuthSlot,
        way: Way,
    ) -> Result<Connection, NetError> {
        let kind = slot.kind();
        if !way_fits_listener(kind, way) {
            return Err(NetError::Refused(format!(
                "a {} connection cannot come in on {}",
                kind.name(),
                way.name()
            )));
        }
        self.register(pipe, kind, way, Some(slot), None).await
    }

    /// [`Host::accept_admitted`] for a direct QUIC path (Phase 7): the
    /// inner peer must be `peer` and live under `grant`, checked under the
    /// lock removals take, so a grant removed during the handshake gets no
    /// path. A join-only or unpaired peer is refused (no pairing on it).
    /// Returns once the peer's `HELLO` agreed a version and that check
    /// passed; a version refusal is [`NetError::Version`]. `handshake_done`
    /// runs once the TLS handshake passed, before the wait for `HELLO`, so
    /// what only the handshake needed (the tuple's place) is free while it
    /// waits.
    #[allow(clippy::too_many_arguments)]
    pub async fn accept_quic<P: Pipe>(
        &self,
        pipe: P,
        slot: PreAuthSlot,
        peer: IdentityPublicKey,
        grant: GrantId,
        attempt_live: impl Fn() -> bool + Send + Sync + 'static,
        probe: Option<crate::conn::PathProbe>,
        handshake_done: impl FnOnce(),
    ) -> Result<Connection, NetError> {
        let kind = slot.kind();
        let expect = QuicExpect {
            peer,
            grant,
            attempt_live: Box::new(attempt_live),
        };
        let (conn, registered) = self
            .register_pending(pipe, kind, Way::Quic, Some(slot), Some(expect), probe)
            .await?;
        handshake_done();
        let wait = ms(self.shared.limits.io().handshake_timeout_ms());
        let outcome = tokio::time::timeout(wait, async {
            match registered.await {
                Ok(result) => result,
                // The connection ended before the peer's `HELLO` agreed a
                // version: refused for version, or gone.
                Err(_) => Err(conn.closed_error(conn.closed().await)),
            }
        })
        .await;
        match outcome {
            Ok(Ok(())) => Ok(conn),
            Ok(Err(e)) => Err(e),
            Err(_) => {
                conn.close(ErrorCode::ProtocolError);
                Err(NetError::Timeout("HELLO"))
            }
        }
    }

    async fn register<P: Pipe>(
        &self,
        pipe: P,
        kind: ListenerKind,
        way: Way,
        slot: Option<PreAuthSlot>,
        probe: Option<crate::conn::PathProbe>,
    ) -> Result<Connection, NetError> {
        self.register_pending(pipe, kind, way, slot, None, probe)
            .await
            .map(|(conn, _)| conn)
    }

    /// Step 1, then the connection's driver, which sends this side's
    /// `HELLO`. Nothing else happens before the peer's `HELLO` agreed a
    /// version (wire.md 2): step 2, the route check, an account approval
    /// request and the host's own registration of the connection all run
    /// then ([`HostRole::on_hello`]), so a peer this build refuses for
    /// version only ever meets the version refusal. The receiver says how
    /// that registration went.
    async fn register_pending<P: Pipe>(
        &self,
        pipe: P,
        kind: ListenerKind,
        way: Way,
        slot: Option<PreAuthSlot>,
        expect: Option<QuicExpect>,
        probe: Option<crate::conn::PathProbe>,
    ) -> Result<(Connection, oneshot::Receiver<Result<(), NetError>>), NetError> {
        let own = self.shared.certs.current()?;
        let (stream, handshake) =
            tls::accept(pipe, &own, self.shared.clock.clone(), self.shared.policy).await?;
        let conn = ConnectionId(self.shared.next_conn.fetch_add(1, Ordering::Relaxed));
        let peer = handshake.peer.identity;
        let (cmd_tx, cmd_rx) = conn::channel();
        let (registered_tx, registered) = oneshot::channel();
        let skew = self.shared.limits.core().clock_skew_secs();
        let deadline = handshake
            .local_window
            .deadline_with_skew(skew)
            .min(handshake.peer.window.deadline_with_skew(skew));
        let role = HostRole {
            shared: self.shared.clone(),
            conn,
            peer,
            exporters: handshake.exporters,
            caller_opened: false,
            pending: Some(Pending {
                kind,
                way,
                slot,
                expect,
                cmd_tx: cmd_tx.clone(),
                registered: registered_tx,
                hello_by: self
                    .shared
                    .clock
                    .mono()
                    .plus(self.shared.limits.core().join_proof_wait_ms()),
            }),
        };
        let connection = conn::spawn(
            conn::Start {
                tls: stream,
                side: MuxRole::Host,
                conn,
                peer,
                kx_group: handshake.kx_group,
                conn_id: handshake.conn_id,
                deadline,
                clock: self.shared.clock.clone(),
                limits: self.shared.limits,
                streams: self.shared.streams.clone(),
                probe,
            },
            Box::new(role),
            cmd_tx,
            cmd_rx,
        );
        Ok((connection, registered))
    }

    /// Create an invitation of `kind` with these route hints, that pairs
    /// over `way` only. In person, the owner confirms the device is next to
    /// them; a send link asks the joiner for the code the host shows
    /// ([`HostEvent::ShowCode`]). The device is granted the owner role, on
    /// `way` alone.
    pub fn invite(
        &self,
        kind: InvitationKind,
        routes: Vec<String>,
        way: Way,
    ) -> Result<CreatedInvitation, NetError> {
        self.invite_as(kind, routes, way, Role::owner())
    }

    /// [`Host::invite`], granting `role`. An in-person answer may choose
    /// another role for its device ([`Host::approve_as`]).
    pub fn invite_as(
        &self,
        kind: InvitationKind,
        routes: Vec<String>,
        way: Way,
        role: Role,
    ) -> Result<CreatedInvitation, NetError> {
        if matches!(way, Way::Quic | Way::Ssh) {
            return Err(NetError::Refused(format!(
                "an invitation cannot pair over {}",
                way.name()
            )));
        }
        let params = InvitationParams {
            kind,
            role,
            authorizing_owner: self.shared.owner,
            routes,
            way,
            grant_expires_at: None,
        };
        lock(&self.shared)
            .pairing
            .create(params, self.shared.clock.now(), &mut os_rng())
            .map_err(|e| NetError::Refused(e.to_string()))
    }

    /// A send-link invitation's code on show now and the attempts it has
    /// left; `None` once it is no longer open (or for an in-person one).
    pub fn invitation_code(&self, invitation: &InvitationId) -> Option<(PairingCode, u8)> {
        let inner = lock(&self.shared);
        let code = inner.pairing.code(invitation)?.clone();
        Some((code, inner.pairing.attempts_left(invitation)?))
    }

    /// Where an invitation stands.
    pub fn invitation_status(&self, invitation: &InvitationId) -> Option<InvitationStatus> {
        lock(&self.shared).pairing.status(invitation)
    }

    /// The owner said yes. The device gets the invitation's role.
    pub fn approve(&self, request: &ApprovalRequest) -> Result<(), NetError> {
        self.approve_as(request, None)
    }

    /// The owner said yes and chose `role` for the device (`None`: the
    /// invitation's role). The role goes to this enrollment only.
    pub fn approve_as(
        &self,
        request: &ApprovalRequest,
        role: Option<Role>,
    ) -> Result<(), NetError> {
        let mut inner = lock(&self.shared);
        let inner = &mut *inner;
        // Under the same lock as the enrollment: a removal, denial or close
        // that reached this connection first wins.
        let waiting = matches!(
            inner.gates.get(&request.conn).map(|g| g.state()),
            Some(GateState::JoinOnly { invitation }) if *invitation == request.invitation
        );
        // The fence at enrollment. Control (tests only): not checked.
        let fenced = inner.fenced(inner.kind_of(request.conn))
            && !cfg!(mousse_control = "enroll-while-paused");
        if !waiting || !inner.serving() || fenced {
            return Err(NetError::Refused(
                "the device's connection is no longer waiting for an answer".into(),
            ));
        }
        let before = inner.grants.clone();
        let actions = inner
            .pairing
            .approve_as(
                &request.invitation,
                request.conn,
                role,
                &mut inner.grants,
                self.shared.clock.now(),
            )
            .map_err(|e| NetError::Refused(e.to_string()))?;
        let actions = inner.commit_enrollment(before, actions);
        inner.apply(actions);
        Ok(())
    }

    /// Create a Pair with IP invitation (wire.md 10.9) to show with
    /// `address`, the chosen local IPv4 address and port of the TCP listener
    /// (the address is only shown: any connection of the TCP listener on
    /// `way`, LAN or tailnet, may look the invitation up). A device that
    /// passes the code is offered `role` unless the owner picks another
    /// with the answer, on `way` alone. Takes lookups for
    /// `DIRECT_INVITE_LIFETIME_SECS`; at most `DIRECT_MAX_OPEN` are open.
    pub fn invite_direct(
        &self,
        address: SocketAddr,
        way: Way,
        role: Role,
    ) -> Result<DirectInvite, NetError> {
        if !matches!(way, Way::Lan | Way::Tailscale) {
            return Err(NetError::Refused(
                "Pair with IP pairs over the LAN or the tailnet".into(),
            ));
        }
        let shown = match address {
            SocketAddr::V4(v4) => !v4.ip().is_unspecified() && v4.port() != 0,
            SocketAddr::V6(_) => false,
        };
        if !shown {
            return Err(NetError::Refused(
                "Pair with IP shows an IPv4 address with its port".into(),
            ));
        }
        let params = DirectInvitationParams {
            role,
            authorizing_owner: self.shared.owner,
            way,
            grant_expires_at: None,
        };
        let created = lock(&self.shared)
            .direct
            .create(params, self.shared.clock.now(), &mut os_rng())
            .map_err(|e| NetError::Refused(e.to_string()))?;
        Ok(DirectInvite {
            invitation: created.invitation,
            code: created.code,
            address,
            expires_at: created.expires_at,
            attempts_left: created.attempts_left,
        })
    }

    /// A Pair with IP invitation's code and the attempts it has left, while
    /// it is open.
    pub fn direct_code(&self, invitation: &InvitationId) -> Option<(DirectCode, u8)> {
        let inner = lock(&self.shared);
        let code = inner.direct.code(invitation)?.clone();
        Some((code, inner.direct.attempts_left(invitation)?))
    }

    /// Where a Pair with IP invitation stands, while the host keeps it.
    pub fn direct_status(&self, invitation: &InvitationId) -> Option<DirectInvitationStatus> {
        lock(&self.shared).direct.status(invitation)
    }

    /// The approval prompts of a Pair with IP invitation that may still be
    /// answered, as [`DirectEvent::Approval`] last showed them.
    pub fn direct_approvals(&self, invitation: &InvitationId) -> Vec<DirectApproval> {
        lock(&self.shared)
            .direct
            .approvals(invitation, self.shared.clock.now())
    }

    /// The owner cancelled a Pair with IP invitation: its connections close
    /// with `CANCELLED` and nothing is granted.
    pub fn cancel_direct(&self, invitation: &InvitationId) {
        let mut inner = lock(&self.shared);
        let actions = inner.direct.cancel(invitation);
        inner.apply_direct(actions, true);
    }

    /// The owner allowed `request`, with `role` for this enrollment only
    /// (`None`: the invitation's). A connected device is enrolled now, under
    /// a provisional grant saved before `PAIRED` goes out; one that is away
    /// is marked allowed and enrolled when it reconnects. Every other
    /// request of the invitation ends. Refused while networking is paused.
    ///
    /// A device whose connection the host closed already, and the direct
    /// host has not heard of yet, counts as away. When the enrollment cannot
    /// be saved, the error is returned: nothing is granted and the
    /// invitation ends with `INTERNAL_ERROR` (or, when the save may have
    /// reached the disk, the enrollment stands and no grant is served until
    /// a save works).
    pub fn allow_direct(
        &self,
        request: &DirectRequestId,
        role: Option<Role>,
    ) -> Result<(), NetError> {
        let mut inner = lock(&self.shared);
        let inner = &mut *inner;
        // The fence at enrollment. Control (tests only): not checked.
        let fenced =
            inner.fenced(ListenerKind::Tcp) && !cfg!(mousse_control = "enroll-while-paused");
        if !inner.serving() || fenced {
            return Err(NetError::Refused("networking is paused".into()));
        }
        let now = self.shared.clock.now();
        // Under this lock: a connection closed here before is not one the
        // device can be enrolled on.
        inner.sync_closed_direct(now);
        let before = inner.checkpoint();
        let actions = inner
            .direct
            .allow(request, role, &mut inner.grants, now)
            .map_err(|e| NetError::Refused(e.to_string()))?;
        inner.settle_direct(before, actions)
    }

    /// The owner declined `request`: its device's connection closes with
    /// `PAIRING_DECLINED`, which its recovery also gets until the request's
    /// Allow window ends, and the invitation ends.
    pub fn decline_direct(&self, request: &DirectRequestId) -> Result<(), NetError> {
        let mut inner = lock(&self.shared);
        let actions = inner
            .direct
            .decline(request, self.shared.clock.now())
            .map_err(|e| NetError::Refused(e.to_string()))?;
        inner.apply_direct(actions, true);
        Ok(())
    }

    /// The listener kind `conn` was registered with, while it is open.
    pub fn listener_kind(&self, conn: ConnectionId) -> Option<ListenerKind> {
        lock(&self.shared).kinds.get(&conn).copied()
    }

    /// Tests: run `hook` on the connection's driver after a pairing message
    /// passed the gate and before it is handled, until it returns true.
    /// Debug builds only.
    #[cfg(any(test, debug_assertions))]
    #[doc(hidden)]
    pub fn set_after_pairing_check(&self, hook: impl FnMut() -> bool + Send + 'static) {
        *self
            .shared
            .after_pairing_check
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(Box::new(hook));
    }

    /// Tests: run `hook` on the connection's driver after a peer's
    /// `GOAWAY` passed the gate and before the connection is torn down,
    /// until it returns true. Debug builds only.
    #[cfg(any(test, debug_assertions))]
    #[doc(hidden)]
    pub fn set_after_goaway_check(&self, hook: impl FnMut() -> bool + Send + 'static) {
        *self
            .shared
            .after_goaway_check
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(Box::new(hook));
    }

    /// The provisional grants: made by Pair with IP and not committed yet.
    pub fn provisional_grants(&self) -> Vec<Grant> {
        lock(&self.shared)
            .grants
            .provisional_grants()
            .cloned()
            .collect()
    }

    /// The provisional grant of `identity`: it is about to be paired. The
    /// device records do not know of it before it commits
    /// ([`Host::link_sources`]).
    pub fn provisional_link(&self, identity: &IdentityPublicKey) -> Option<GrantSeen> {
        let inner = lock(&self.shared);
        let now = self.shared.clock.now();
        inner.grants.provisional_grant(identity, now).map(seen)
    }

    /// Whether `identity` holds a grant from a pairing here, provisional or
    /// not, also when the device records do not say so yet.
    pub fn holds_pairing(&self, identity: &IdentityPublicKey) -> bool {
        let inner = lock(&self.shared);
        let now = self.shared.clock.now();
        inner.grants.provisional_grant(identity, now).is_some()
            || inner.grants.live_local(identity, now).is_some()
    }

    /// The owner said no. The invitation ends.
    pub fn decline(&self, invitation: &InvitationId) {
        let mut inner = lock(&self.shared);
        let actions = inner.pairing.decline(invitation);
        inner.apply(actions);
    }

    /// Cancel an open invitation.
    pub fn cancel(&self, invitation: &InvitationId) {
        let mut inner = lock(&self.shared);
        let actions = inner.pairing.cancel(invitation);
        inner.apply(actions);
    }

    /// This host's stream places (shared with a caller of the same
    /// endpoint when [`HostConfig::streams`] named one).
    pub fn stream_admission(&self) -> Arc<StreamAdmission> {
        self.shared.streams.clone()
    }

    /// The grant `conn` is live under, if it is live, not expired and
    /// served: the host serves grants (no enrollment waits for a save to
    /// settle) and this one is not waiting for a role edit to settle.
    pub fn grant_of(&self, conn: ConnectionId) -> Option<Grant> {
        let inner = lock(&self.shared);
        // Read under the lock: a grant that expired while this waited is
        // not live.
        let now = self.shared.clock.now();
        inner.grant_of(conn, now).cloned()
    }

    /// Grant `identity`, the authenticated peer of `conn`, access to this
    /// computer with `role` on `ways` (not empty), for
    /// `grant.add_connected`. Returns its pairing grant and whether it
    /// existed; an existing one is returned as it is, never widened or
    /// narrowed. What the Plus account gives the device does not count: it
    /// ends with the account, so the device is paired beside it.
    ///
    /// Under the host's lock: refused while networking is paused; the
    /// grant is committed under a [`crate::LivePermit`] of `conn`, so never
    /// on a connection that started to close; an inbound connection must be
    /// live under a grant this computer still serves. The table is saved before success is returned, also when
    /// the grant existed and an earlier save failed.
    pub fn add_grant_connected(
        &self,
        conn: &Connection,
        inbound: bool,
        identity: IdentityPublicKey,
        name: String,
        role: Role,
        ways: WaySet,
    ) -> Result<(Grant, bool), ConnectedGrantError> {
        let now = self.shared.clock.now();
        let mut inner = lock(&self.shared);
        // Must-fail controls (tests only): the commit ignores the pause,
        // the connection's liveness, or an earlier failed save.
        if inner.paused && !cfg!(mousse_control = "connected-grant-while-paused") {
            return Err(ConnectedGrantError::Paused);
        }
        let any_conn = cfg!(mousse_control = "grant-from-stale-connection");
        let permit = conn.live_permit();
        if permit.is_none() && !any_conn {
            return Err(ConnectedGrantError::Closing);
        }
        // Live only under a grant of this computer: none means the
        // connection is ending.
        if inbound
            && !any_conn
            && inner
                .grant_of(conn.id(), now)
                .is_none_or(|g| g.identity != identity)
        {
            return Err(ConnectedGrantError::Closing);
        }
        let existing = inner.grants.live_local(&identity, now).cloned();
        if let Some(grant) = existing {
            drop(permit);
            if inner.unsaved && !cfg!(mousse_control = "connected-grant-answers-unsaved") {
                inner.persist().map_err(ConnectedGrantError::NotSaved)?;
            }
            return Ok((grant, true));
        }
        let new = NewGrant {
            identity,
            name,
            role,
            ways,
            authorizing_owner: self.shared.owner,
            expires_at: None,
            enrolled_by: None,
        };
        let (id, events) = inner
            .grants
            .add(new, now)
            .map_err(|e| ConnectedGrantError::Refused(e.to_string()))?;
        inner.apply_grant_events(events);
        // The grant is in effect: the connection may close from here on.
        drop(permit);
        let grant = inner
            .grants
            .get(id)
            .cloned()
            .ok_or_else(|| ConnectedGrantError::Refused("the new grant is missing".into()))?;
        inner.persist().map_err(ConnectedGrantError::NotSaved)?;
        Ok((grant, false))
    }

    /// The way inbound `conn` came in on, while it is registered.
    pub fn connection_way(&self, conn: ConnectionId) -> Option<Way> {
        lock(&self.shared).way_of(conn)
    }

    /// Whether this profile denied `identity` at `opened` or later: the
    /// first contact of a Pair with IP join started then refuses such a far
    /// end before its own certificate goes out. The owner who pairs with a
    /// host denied before wants it back.
    pub fn is_denied_since(&self, identity: &IdentityPublicKey, opened: UnixTime) -> bool {
        lock(&self.shared).grants.is_denied_since(identity, opened)
    }

    /// Grant `id` if it is live and served now, whatever other grant its
    /// device holds: what a stream or key accepted under `id` is checked
    /// against later.
    pub fn served_grant(&self, id: GrantId) -> Option<Grant> {
        let inner = lock(&self.shared);
        let now = self.shared.clock.now();
        if cfg!(mousse_control = "grant-served-while-not-serving") {
            return inner.grants.live(id, now).cloned();
        }
        inner.served(id, now).cloned()
    }

    /// The live pairing grant of `identity`, if it is served
    /// ([`Host::live_grant`]). Never its account grant.
    pub fn live_local(&self, identity: &IdentityPublicKey) -> Option<Grant> {
        let inner = lock(&self.shared);
        let now = self.shared.clock.now();
        let id = inner.grants.live_local(identity, now)?.id;
        inner.served(id, now).cloned()
    }

    /// The live account grant of `identity`, if it is served, whether the
    /// device is also paired or not.
    pub fn live_account(&self, identity: &IdentityPublicKey) -> Option<Grant> {
        let inner = lock(&self.shared);
        let now = self.shared.clock.now();
        let id = inner.grants.live_account(identity, now)?.id;
        inner.served(id, now).cloned()
    }

    /// The live grant `identity` holds on this endpoint (its pairing's,
    /// else its account's), if any and if it is served: the host serves
    /// grants (no enrollment waits for a save to settle) and this one is
    /// not waiting for a role edit to settle.
    pub fn live_grant(&self, identity: &IdentityPublicKey) -> Option<Grant> {
        let now = self.shared.clock.now();
        let inner = lock(&self.shared);
        let serving = inner.serving() || cfg!(mousse_control = "grant-served-while-not-serving");
        inner
            .grants
            .live_grant(identity, now)
            .filter(|g| serving && !inner.is_suspended(g.id))
            .cloned()
    }

    /// How often `grant` was gone and came back under the same id
    /// ([`GrantTable::returns`]).
    pub fn grant_returns(&self, grant: GrantId) -> u64 {
        lock(&self.shared).grants.returns(grant)
    }

    /// Whether `grant` waits for its last role edit to settle (a save
    /// whose outcome is unknown): it exists, and is served under neither
    /// role until the stored table is read back or saved again.
    pub fn is_suspended(&self, grant: GrantId) -> bool {
        lock(&self.shared).is_suspended(grant)
    }

    /// All grants.
    pub fn grants(&self) -> Vec<Grant> {
        lock(&self.shared).grants.grants().cloned().collect()
    }

    /// Changes to the grant table: the value grows on every change (a
    /// grant added, replaced, removed, expired or denied).
    pub fn grants_changed(&self) -> watch::Receiver<u64> {
        lock(&self.shared).grants_gen.subscribe()
    }

    /// Apply a signed removal from an owner-role device (Phase 4, design
    /// D.4), under the lock connections are admitted and devices enrolled
    /// under.
    ///
    /// Runs [`removal::decide`] with `journaled` (the removal journal's
    /// entry for this id, if any). A decision that must be journaled is
    /// passed to `record`, which must make it durable before it returns;
    /// if it fails, nothing changes and the error is returned. Then, for
    /// `applied`, the grant is removed (its connections close with
    /// `GRANT_REVOKED`) and the table saved; a failed save is reported in
    /// [`AppliedRemoval::saved`], and the caller pauses networking until a
    /// save works, as for any removal (Phase 1a §5.4). While the host is
    /// paused nothing is decided.
    pub fn apply_removal(
        &self,
        signed: &SignedRemoval,
        max_age_secs: u64,
        journaled: impl FnOnce(&RemovalId) -> Option<Journaled>,
        record: impl FnOnce(&Decision) -> Result<(), String>,
    ) -> Result<AppliedRemoval, String> {
        let now = self.shared.clock.now();
        let mut inner = lock(&self.shared);
        if !inner.serving() {
            return Err("networking is paused".into());
        }
        // A signer whose grant waits for its role edit to settle holds no
        // served owner grant: refused like one without a grant, before the
        // journal is looked at.
        let signer = signed.removal().signer;
        if inner
            .grants
            .live_grants(&signer, now)
            .any(|g| inner.is_suspended(g.id))
        {
            return Ok(AppliedRemoval {
                decision: Decision::Refuse,
                saved: Ok(()),
            });
        }
        let decision = removal::decide(
            signed,
            &self.identity(),
            &inner.grants,
            journaled(&signed.removal().id),
            now,
            max_age_secs,
            self.shared.limits.core().clock_skew_secs(),
        );
        if let Decision::Journal { .. } = decision {
            record(&decision)?;
        }
        let mut saved = Ok(());
        if let Decision::Journal {
            grant: Some(grant), ..
        } = decision
        {
            let events = inner.grants.remove(grant);
            inner.apply_grant_events(events);
            saved = inner.persist();
            if saved.is_err() {
                // The caller pauses networking; the fence goes up under
                // this lock already, so no role edit commits between.
                inner.set_fence(true);
            }
        }
        Ok(AppliedRemoval { decision, saved })
    }

    /// All local denials.
    pub fn denials(&self) -> Vec<Denial> {
        lock(&self.shared).grants.denials().collect()
    }

    /// Run `hook` under the host lock on every grant-table change (a
    /// removal, a role edit, a denial), before the change is visible to
    /// anyone else. The hook must not call back into this host.
    pub fn set_grant_hook(&self, hook: GrantHook) {
        lock(&self.shared).grant_hook = Some(hook);
    }

    /// Run `f` under the host lock if `conn` is bound to `grant`, the grant
    /// is live and its ways include `quic`; `None` otherwise
    /// ([`punch_allowed`]). A removal or ways edit waits for `f`, so
    /// whatever `f` sets up is seen by the grant hook. Must-fail control
    /// (`punch-on-join-only`): any connection passes.
    pub fn with_owner_grant<R>(
        &self,
        conn: ConnectionId,
        grant: GrantId,
        f: impl FnOnce() -> R,
    ) -> Option<R> {
        let inner = lock(&self.shared);
        // The clock is read under the lock: a grant that expired while this
        // waited for it is not live.
        let now = self.shared.clock.now();
        let ok = cfg!(mousse_control = "punch-on-join-only")
            || inner
                .grant_of(conn, now)
                .is_some_and(|g| g.id == grant && punch_allowed(g));
        ok.then(f)
    }

    /// Run `f` under the host lock (the lock registration takes), so it is
    /// ordered with every registration's checks and gate insertion.
    pub fn with_lock<R>(&self, f: impl FnOnce() -> R) -> R {
        let _inner = lock(&self.shared);
        f()
    }

    /// Run `f` on the ids of every grant, under the host lock (the lock
    /// grant edits take), so nothing changes the table while it runs.
    pub fn with_grant_ids<R>(&self, f: impl FnOnce(&[GrantId]) -> R) -> R {
        let inner = lock(&self.shared);
        let ids: Vec<GrantId> = inner.grants.grants().map(|g| g.id).collect();
        f(&ids)
    }

    /// Tests: how many connections the grant table binds to `grant`, live
    /// or not. Debug builds only.
    #[cfg(any(test, debug_assertions))]
    #[doc(hidden)]
    pub fn bindings_for_tests(&self, grant: GrantId) -> usize {
        lock(&self.shared).grants.channels(grant).len()
    }

    /// How many live connections are bound to `grant`.
    pub fn connections_for(&self, grant: GrantId) -> usize {
        let inner = lock(&self.shared);
        inner
            .gates
            .values()
            .filter(|g| matches!(g.state(), GateState::Live { grant: bound } if *bound == grant))
            .count()
    }

    /// The device `identity` ended its earlier pairing itself, and the grant
    /// of that goes next: a connection it is pairing again over, waiting
    /// for the owner's answer, is about the new one and stays open. It is
    /// live under nothing until it is approved.
    pub fn keep_pairing_open(&self, identity: &IdentityPublicKey) {
        // Must-fail control (tests only): it closes with the old grant.
        if cfg!(mousse_control = "end-closes-pairing") {
            return;
        }
        let mut inner = lock(&self.shared);
        let inner = &mut *inner;
        for (conn, gate) in &inner.gates {
            let grant = inner
                .grants
                .binding(*conn)
                .and_then(|g| inner.grants.get(g));
            if matches!(gate.state(), GateState::JoinOnly { .. })
                && grant.is_some_and(|g| g.identity == *identity)
            {
                inner.grants.unbind(*conn);
            }
        }
    }

    /// Remove a grant. Its connections close at once with `GRANT_REVOKED`,
    /// before the save. `Ok(false)` if there was no such grant. An error
    /// means the removal is in effect now but was not saved: the host keeps
    /// retrying, and if it stops before a retry works the grant is back on
    /// the next start.
    pub fn remove_grant(&self, grant: GrantId) -> Result<bool, NetError> {
        match self.remove_grant_of(grant) {
            None => Ok(false),
            Some((_, saved)) => saved.map(|()| true),
        }
    }

    /// [`Host::remove_grant`], committed or provisional, found and removed
    /// under one lock (a first stream committing it meanwhile changes
    /// nothing): what was removed, and whether the removal was saved.
    /// `None`: no such grant.
    pub fn remove_grant_of(&self, grant: GrantId) -> Option<(RemovedGrant, Result<(), NetError>)> {
        let mut inner = lock(&self.shared);
        let provisional = inner.grants.is_provisional(grant);
        let identity = inner
            .grants
            .get(grant)
            .or_else(|| inner.grants.provisional(grant))
            .map(|g| g.identity)?;
        let removed = RemovedGrant {
            identity,
            provisional,
            still_granted: provisional
                && inner
                    .grants
                    .grants()
                    .any(|g| g.identity == identity && g.source == GrantSource::Local),
        };
        // An account grant is the Plus account's to change, never this
        // removal's (docs/account-trust-design.md §5.2).
        let source = inner.grants.get(grant).map(|g| g.source);
        if source.is_some_and(|s| s != GrantSource::Local) {
            return Some((removed, Err(NetError::Refused(MANAGED_BY_ACCOUNT.into()))));
        }
        if cfg!(mousse_control = "keep-removed-grant") {
            // The control build (tests only) reports success and changes
            // nothing.
            return Some((removed, Ok(())));
        }
        // A Pair with IP grant not committed yet: its enrollment goes too,
        // so no first stream commits it, and the removal is saved before
        // it is reported (`EnrollmentUndone`). An older committed grant of
        // the identity stays. Must-fail control (tests only): only
        // committed grants can be removed.
        if provisional && cfg!(mousse_control = "direct-remove-committed-only") {
            return None;
        }
        let inner = &mut *inner;
        if provisional {
            let before = inner.checkpoint();
            let actions = inner.direct.remove_provisional(grant, &mut inner.grants);
            if !actions.is_empty() {
                return Some((removed, inner.settle_direct(before, actions)));
            }
        }
        let events = inner.grants.remove(grant);
        inner.apply_grant_events(events);
        Some((removed, inner.persist()))
    }

    /// Bring the account grants in line with a verified device list
    /// (docs/account-trust-design.md §5.2): devices that left it lose their
    /// grants, and their connections close at once with `GRANT_REVOKED`.
    /// Returns the identities that gained an account grant, and whether the
    /// table was saved (account grants themselves are never written to
    /// disk).
    ///
    /// `deadline` is until when, on the monotonic clock, the list lets in a
    /// device that was not let in before: set under the same lock as the
    /// grants, so a clock set back never keeps that open. With one already
    /// passed, only devices let in before hold a grant (§5.3). Returns first
    /// whether the list was installed.
    pub fn sync_account(
        &self,
        list: &VerifiedList,
        me: &Me,
        deadline: Option<Millis>,
    ) -> (bool, Vec<IdentityPublicKey>, Result<(), NetError>) {
        self.sync_account_if(list, me, deadline, self.account_epoch(), &|| true)
    }

    /// The account binding's epoch now (see [`Host::end_account_binding`]).
    pub fn account_epoch(&self) -> u64 {
        self.shared.account_epoch.load(Ordering::SeqCst)
    }

    /// The account binding ends (the Plus link is about to change): in one
    /// step under the lock that installs account grants, the epoch is
    /// raised, so no install checked under the old one can happen after
    /// this, and every account grant (one a racing install just made
    /// included) goes, with its deadline.
    pub fn end_account_binding(&self) -> Result<(), NetError> {
        let mut inner = lock(&self.shared);
        self.shared.account_epoch.fetch_add(1, Ordering::SeqCst);
        inner.account_deadline = None;
        inner.account_list = None;
        let had = inner
            .grants
            .grants()
            .any(|g| g.source != GrantSource::Local);
        let had = had || inner.grants.account_choices().next().is_some();
        let news = inner.account_end_is_news(true);
        let events = inner.grants.forget_account();
        inner.apply_grant_events(events);
        inner.settle_account_drop(had, news)
    }

    /// The account list of binding `epoch` reached the deadline `deadline`
    /// someone observed outside the lock: checked here, under the install
    /// lock, that the binding is still `epoch`, that `deadline` is the one
    /// in force and that it has passed, and only then does it stop letting
    /// new devices in. `true` if that binding's `deadline` has
    /// ended (now, or already at the host's own gate); `false`, and nothing
    /// changed, if the binding or its deadline has moved on since.
    pub fn expire_account_if(&self, epoch: u64, deadline: Millis) -> bool {
        let mut inner = lock(&self.shared);
        if self.shared.account_epoch.load(Ordering::SeqCst) != epoch {
            return false;
        }
        match inner.account_deadline {
            Some(d) if d == deadline => {
                let mono = self.shared.clock.mono();
                if mono < d {
                    return false;
                }
                inner.enforce_account_deadline(mono);
                true
            }
            // A newer deadline in this binding (a fresh list).
            Some(_) => false,
            // Ended already, at the gate.
            None => true,
        }
    }

    /// [`Host::sync_account`] for the account binding of `epoch`, and only
    /// while `still` holds, both checked under the same lock that installs
    /// the grants: otherwise nothing is installed or changed (the binding
    /// the list was fetched under has ended or moved on).
    pub fn sync_account_if(
        &self,
        list: &VerifiedList,
        me: &Me,
        deadline: Option<Millis>,
        epoch: u64,
        still: &dyn Fn() -> bool,
    ) -> (bool, Vec<IdentityPublicKey>, Result<(), NetError>) {
        self.sync_account_for_peers(list, me, deadline, epoch, still, (false, true))
    }

    /// As sync_account_if, also linking the account's other computers when
    /// `automatic` (the local app enforces the account computer policy), and
    /// letting nobody new in unless `admit` (the list is the one this
    /// computer kept on its disk).
    pub fn sync_account_for_peers(
        &self,
        list: &VerifiedList,
        me: &Me,
        deadline: Option<Millis>,
        epoch: u64,
        still: &dyn Fn() -> bool,
        (automatic, admit): (bool, bool),
    ) -> (bool, Vec<IdentityPublicKey>, Result<(), NetError>) {
        let mut inner = lock(&self.shared);
        if self.shared.account_epoch.load(Ordering::SeqCst) != epoch || !still() {
            return (false, Vec::new(), Ok(()));
        }
        // Sampled under the lock: nothing between this reading and the
        // install can let a passed deadline through.
        let mono = self.shared.clock.mono();
        let now = self.shared.clock.now();
        let admit = admit && deadline.is_none_or(|d| mono < d);
        inner.account_deadline = deadline.filter(|_| admit);
        inner.account_list = admit.then_some((list.order, list.members_digest));
        let accounted = |t: &GrantTable| -> Vec<(IdentityPublicKey, GrantId)> {
            t.grants()
                .filter(|g| g.source != GrantSource::Local)
                .map(|g| (g.identity, g.id))
                .collect()
        };
        let before = accounted(&inner.grants);
        let choices: Vec<_> = inner.grants.account_choices().cloned().collect();
        let let_in: Vec<_> = inner.grants.account_let_in().cloned().collect();
        let events = inner
            .grants
            .sync_account_with_computers(list, me, now, automatic, admit);
        let after = accounted(&inner.grants);
        let joined = after
            .iter()
            .filter(|(id, _)| !before.iter().any(|(b, _)| b == id))
            .map(|(id, _)| *id)
            .collect();
        inner.apply_grant_events(events);
        let saved = if before != after
            || inner.grants.account_choices().ne(&choices)
            || inner.grants.account_let_in().ne(&let_in)
        {
            inner.persist()
        } else {
            Ok(())
        };
        (true, joined, saved)
    }

    /// The list in force lets nobody new in from now on: its account can
    /// not be asked any more (its key changed). Everyone it let in before
    /// stays (account trust §5.3).
    pub fn close_account_admission(&self) {
        let mut inner = lock(&self.shared);
        inner.account_deadline = None;
        inner.close_account_admission();
    }

    /// Let nobody new in on the account's list from the monotonic time
    /// `deadline` on (`None`: no such time), whatever the wall clock says:
    /// checked at the gate and by the ticker.
    pub fn set_account_deadline(&self, deadline: Option<Millis>) {
        let mut inner = lock(&self.shared);
        let mono = self.shared.clock.mono();
        inner.account_deadline = deadline;
        inner.enforce_account_deadline(mono);
    }

    /// Remove, at once and before anything is saved elsewhere, every
    /// account grant that `list` no longer backs exactly (a phone that left,
    /// or one whose statement changed), closing its connections. Adds and
    /// extends nothing: that waits for [`Host::sync_account`].
    pub fn revoke_account_missing(&self, list: &VerifiedList, me: &Me) -> Result<(), NetError> {
        let mut inner = lock(&self.shared);
        // Another list is on its way: no approval checked against the one
        // installed now applies any more.
        if inner.account_list != Some((list.order, list.members_digest)) {
            inner.account_list = None;
        }
        let backed = |g: &Grant| {
            list.members.iter().any(|m| {
                let s = m.member.statement();
                s.identity != me.identity
                    && s.identity == g.identity
                    && s.account == me.account
                    && matches!(g.source, GrantSource::Account { account, endpoint, agreement, automatic }
                        if account == s.account && endpoint == s.endpoint && agreement == s.agreement
                        && automatic.is_none_or(|local| local == me.endpoint
                            && s.kind == mousse_net_core::account::AccountKind::Computer))
            })
        };
        let gone: Vec<GrantId> = inner
            .grants
            .grants()
            .filter(|g| g.source != GrantSource::Local && !backed(g))
            .map(|g| g.id)
            .collect();
        if gone.is_empty() {
            return Ok(());
        }
        let events: Vec<GrantEvent> = gone
            .into_iter()
            .flat_map(|id| inner.grants.remove(id))
            .collect();
        inner.apply_grant_events(events);
        inner.persist()
    }

    /// The blocked devices that the account names: each is told so when it
    /// calls (`KEPT_OUT`).
    pub fn kept_out(&self) -> Vec<IdentityPublicKey> {
        let inner = lock(&self.shared);
        let named = |d: &IdentityPublicKey| {
            let members = inner.grants.account_members();
            members.is_some_and(|m| m.contains(d))
        };
        let denied = inner.grants.denials().map(|d| d.identity);
        denied.filter(named).collect()
    }

    /// Listed client apps of this computer's account waiting for the
    /// owner's Allow here (docs/account-trust-design.md §15).
    pub fn account_pending(&self) -> Vec<PendingAccount> {
        lock(&self.shared)
            .grants
            .account_pending()
            .cloned()
            .collect()
    }

    /// Devices waiting for Allow here that dialed again, each at most once
    /// every [`mousse_net_core::grants::ACCOUNT_ASK_QUIET_SECS`], with
    /// `asked_at` moved to that dial: the app re-opens the owner's card
    /// (`approval.asked_again`).
    pub fn account_asked_again(&self) -> broadcast::Receiver<PendingAccount> {
        lock(&self.shared).account_asks.subscribe()
    }

    /// The owner allows the pending account phone `identity` here with
    /// `role` (§15): the choice is saved with the grants, and the phone
    /// holds a grant at once. Refused (and nothing changed) when it is not
    /// pending or is denied; an error after the change means the choice
    /// was not saved (it holds until the helper stops).
    ///
    /// `endpoint` is the membership the card was raised for: an answer to
    /// an earlier membership's card (the phone left and joined again) is
    /// refused with [`AllowError::Stale`].
    pub fn allow_account(
        &self,
        identity: &IdentityPublicKey,
        endpoint: &mousse_net_core::account::EndpointId,
        role: Role,
    ) -> Result<(), AllowError> {
        self.allow_account_intent(identity, endpoint, role, None)
    }

    /// [`Host::allow_account`], recording in the choice, saved with the
    /// grant, the `intent` of an Allow shared with other computers (§16).
    pub fn allow_account_intent(
        &self,
        identity: &IdentityPublicKey,
        endpoint: &mousse_net_core::account::EndpointId,
        role: Role,
        intent: Option<[u8; 16]>,
    ) -> Result<(), AllowError> {
        let mut inner = lock(&self.shared);
        let now = self.shared.clock.now();
        match inner
            .grants
            .allow_account_intent(identity, endpoint, role, intent, now)
        {
            Ok(_) => {}
            Err(GrantError::RevisionConflict) => return Err(AllowError::Stale),
            Err(e) => return Err(AllowError::NotWaiting(e.to_string())),
        }
        inner.persist().map_err(AllowError::NotSaved)
    }

    /// Allow the pending account phone `identity` (membership `endpoint`)
    /// with `role` on the approval of the account's other computer `via`
    /// (§16), checked against `list` in account binding `epoch`. As
    /// [`Host::allow_account`], and refused as not waiting while
    /// `account_accept_shared` is off, once the binding moved on, once the
    /// list's monotonic deadline passed (whatever the wall clock says), or
    /// once `list` is no longer the list in force (a newer one may have
    /// dropped the approver or the phone). All of it is checked under one
    /// lock, so a block, a pairing, a choice, the setting turned off or a
    /// newer list just before always wins.
    pub fn allow_account_shared(
        &self,
        identity: &IdentityPublicKey,
        endpoint: &mousse_net_core::account::EndpointId,
        role: Role,
        via: mousse_net_core::account::EndpointId,
        list: &VerifiedList,
        epoch: u64,
    ) -> Result<(), AllowError> {
        let mut inner = lock(&self.shared);
        // Must-fail control (tests only): the setting is not checked.
        let ignored = cfg!(mousse_control = "account-shared-setting-ignored");
        if !inner.grants.account_accept_shared() && !ignored {
            return Err(AllowError::NotWaiting(
                "approvals from other computers are off here".into(),
            ));
        }
        // Must-fail control (tests only): the list the approval was
        // checked against is not compared with the one in force.
        if !cfg!(mousse_control = "account-shared-list-unchecked") {
            inner.enforce_account_deadline(self.shared.clock.mono());
            let current = self.shared.account_epoch.load(Ordering::SeqCst) == epoch
                && inner.account_list == Some((list.order, list.members_digest));
            if !current {
                return Err(AllowError::NotWaiting(
                    "the device list it was checked against is no longer in force".into(),
                ));
            }
        }
        let now = self.shared.clock.now();
        match inner
            .grants
            .allow_account_via(identity, endpoint, role, Some(via), now)
        {
            Ok(_) => {}
            Err(GrantError::RevisionConflict) => return Err(AllowError::Stale),
            Err(e) => return Err(AllowError::NotWaiting(e.to_string())),
        }
        inner.persist().map_err(AllowError::NotSaved)
    }

    /// The owner's account choice for `identity` here, if any.
    pub fn account_choice(
        &self,
        identity: &IdentityPublicKey,
    ) -> Option<mousse_net_core::grants::AccountChoice> {
        lock(&self.shared)
            .grants
            .account_choices()
            .find(|c| c.identity == *identity)
            .cloned()
    }

    /// `account_accept_shared` (§16): whether approvals from the account's
    /// other computers allow a pending phone here (on by default).
    pub fn account_accept_shared(&self) -> bool {
        lock(&self.shared).grants.account_accept_shared()
    }

    /// Set `account_accept_shared` and save it. No grant changes.
    pub fn set_account_accept_shared(&self, on: bool) -> Result<(), NetError> {
        let mut inner = lock(&self.shared);
        if inner.grants.account_accept_shared() == on {
            return Ok(());
        }
        inner.grants.set_account_accept_shared(on);
        inner.persist()
    }

    /// Account access is off on this computer: every account grant and the
    /// owner's account choices go, in one save
    /// (none when there was nothing). Turned on again, every phone asks.
    pub fn clear_account_state(&self) -> Result<(), NetError> {
        let mut inner = lock(&self.shared);
        let (had, events) = inner.grants.clear_account();
        inner.apply_grant_events(events);
        if had {
            inner.persist()
        } else {
            Ok(())
        }
    }

    /// Remove every account grant and close its connections: this device
    /// left its account, or account access is off. With `forget`, the
    /// owner's account choices go too (the binding ended: a later sign-in
    /// asks again); without, they stay (access is only paused).
    pub fn drop_account(&self, forget: bool) -> Result<(), NetError> {
        let mut inner = lock(&self.shared);
        let had = inner
            .grants
            .grants()
            .any(|g| g.source != GrantSource::Local)
            || (forget && inner.grants.account_choices().next().is_some());
        let news = inner.account_end_is_news(forget);
        inner.account_list = None;
        let events = if forget {
            inner.grants.forget_account()
        } else {
            inner.grants.drop_account()
        };
        inner.apply_grant_events(events);
        inner.settle_account_drop(had, news)
    }

    /// Tests: commit the provisional grant `grant` now, as its device's
    /// first stream would. Debug builds only.
    #[cfg(any(test, debug_assertions))]
    #[doc(hidden)]
    pub fn commit_for_tests(&self, grant: GrantId) {
        let mut inner = lock(&self.shared);
        let now = self.shared.clock.now();
        if let Ok(events) = inner.grants.commit(grant, now) {
            inner.apply_grant_events(events);
            let _ = inner.persist();
        }
    }

    /// Deny an identity host-wide: its grant goes, its connections close and
    /// it cannot be granted again until the denial is lifted. Access ends
    /// before the save; an error means the denial was not saved (see
    /// [`Host::remove_grant`]).
    pub fn deny(&self, identity: IdentityPublicKey) -> Result<(), NetError> {
        let mut inner = lock(&self.shared);
        let provisional = inner.direct_provisional_of(&identity);
        let events = inner.grants.deny(identity, self.shared.clock.now());
        inner.apply_grant_events(events);
        // A provisional grant goes with the denial; reported after its
        // connections closed.
        if let Some((invitation, grant)) = provisional {
            inner.direct_event(DirectEvent::EnrollmentUndone {
                invitation,
                grant,
                identity,
            });
        }
        inner.persist()
    }

    /// Lift a denial. Grants nothing: an account phone on the current list
    /// is pending again at once ([`GrantTable::undeny`]). An error means the change was not saved.
    pub fn undeny(&self, identity: &IdentityPublicKey) -> Result<bool, NetError> {
        let mut inner = lock(&self.shared);
        let now = self.shared.clock.now();
        let lifted = inner.grants.undeny(identity, now);
        inner.persist()?;
        Ok(lifted)
    }

    /// Grant `identity` the owner role on this endpoint, named `name`, on
    /// `ways` (not empty), as the joiner's half of pairing both ways
    /// (Phase 1a §5.1). `receipt` is the invitation of the pairing this
    /// answers, kept as the grant's enrollment receipt.
    ///
    /// Idempotent: if the identity already holds a live pairing grant, it is
    /// returned with `true` and nothing changes (its connections stay up),
    /// apart from saving a table whose last save failed. An error
    /// after the grant was added means it is in effect now but was not
    /// saved: the host keeps retrying, and the caller may repeat the call.
    pub fn add_grant(
        &self,
        identity: IdentityPublicKey,
        name: String,
        receipt: Option<InvitationId>,
        ways: WaySet,
    ) -> Result<(Grant, bool), NetError> {
        self.add_grant_as(identity, name, receipt, None, ways)
    }

    /// [`Host::add_grant`] with the role of a new grant (`None`: owner, as
    /// [`Host::add_grant`]). An account grant never satisfies a pairing: the
    /// pairing's must survive sign-out, so it is made beside it. An existing
    /// pairing grant is returned with its own role and ways.
    pub fn add_grant_as(
        &self,
        identity: IdentityPublicKey,
        name: String,
        receipt: Option<InvitationId>,
        role: Option<Role>,
        ways: WaySet,
    ) -> Result<(Grant, bool), NetError> {
        let now = self.shared.clock.now();
        let mut inner = lock(&self.shared);
        if let Some(grant) = inner.grants.live_local(&identity, now).cloned() {
            if inner.unsaved {
                inner.persist()?;
            }
            return Ok((grant, true));
        }
        let new = NewGrant {
            identity,
            name,
            role: role.unwrap_or_else(Role::owner),
            ways,
            authorizing_owner: self.shared.owner,
            expires_at: None,
            enrolled_by: receipt,
        };
        let (id, events) = inner
            .grants
            .add(new, now)
            .map_err(|e| NetError::Refused(e.to_string()))?;
        inner.apply_grant_events(events);
        let grant = inner
            .grants
            .get(id)
            .cloned()
            .ok_or_else(|| NetError::Refused("the new grant is missing".into()))?;
        inner.persist()?;
        Ok((grant, false))
    }

    /// Change the role of grant `grant` in place, if its revision is still
    /// `expected_revision`. Returns the grant as it is now and whether it
    /// changed; the same role at the current revision changes nothing.
    ///
    /// The check, the save and admission run under one lock. The edit is
    /// saved before it takes effect, and then [`HostEvent::RoleChanged`] is
    /// sent. The grant's connections stay, with every stream on them: they
    /// are live under the grant, and [`Host::grant_of`] gives its role as
    /// it is at each call. A save that failed with the old table in place
    /// changes nothing. A save whose outcome is unknown keeps the edit in
    /// memory, closes the grant's connections with `CANCELLED`
    /// ([`HostEvent::ChannelsClosed`]) and serves the grant under neither
    /// role until the stored table is read back or saved again; the caller
    /// is told [`RoleEditError::Unsettled`], never that the edit is done.
    /// A grant waiting so is saved again first on the next edit.
    ///
    /// Before it returns, every connection such an edit closed has dropped
    /// what was queued on it. While the admission fence is set (a removal
    /// failed to save) nothing is edited: [`RoleEditError::Paused`].
    pub async fn set_role(
        &self,
        grant: GrantId,
        expected_revision: u64,
        role: Role,
    ) -> Result<(Grant, bool), RoleEditError> {
        self.edit_role(grant, expected_revision, role)
            .finish()
            .await
    }

    /// [`Host::set_role`] in two steps, for a caller that has something of
    /// its own to end between them: this one commits (or not),
    /// [`RoleEditing::finish`] waits for the fences of what it closed and
    /// gives the result. [`RoleEditing::outcome`] reads it before.
    pub fn edit_role(&self, grant: GrantId, expected_revision: u64, role: Role) -> RoleEditing {
        let mut fences = Vec::new();
        let result = self.set_role_locked(grant, expected_revision, role, &mut fences);
        RoleEditing {
            result,
            fences,
            events: lock(&self.shared).events.clone(),
        }
    }

    /// [`Host::set_role`] under the lock. `fences` gets one receiver per
    /// connection closed; [`HostEvent::RoleChanged`] comes back to send
    /// once they are answered.
    #[allow(clippy::type_complexity)]
    fn set_role_locked(
        &self,
        grant: GrantId,
        expected_revision: u64,
        role: Role,
        fences: &mut Vec<oneshot::Receiver<()>>,
    ) -> Result<(Grant, bool, Option<HostEvent>), RoleEditError> {
        let now = self.shared.clock.now();
        let mut guard = lock(&self.shared);
        let inner = &mut *guard;
        if !inner.serving() {
            return Err(RoleEditError::NotServing);
        }
        // Must-fail control (tests only): an edit commits while a removal
        // that failed to save holds networking paused.
        if inner.paused && !cfg!(mousse_control = "role-edit-while-paused") {
            return Err(RoleEditError::Paused);
        }
        if inner.is_suspended(grant) {
            // Nothing is acknowledged about this grant until its last edit
            // is known to be on disk.
            inner.persist().map_err(RoleEditError::Unsettled)?;
        }
        let mut table = inner.grants.clone();
        let edit = table
            .set_role(grant, expected_revision, role, now)
            .map_err(|e| match e {
                GrantError::UnknownGrant => RoleEditError::NoGrant,
                GrantError::RevisionConflict => RoleEditError::RevisionConflict,
                other => RoleEditError::Refused(other.to_string()),
            })?;
        let current = |table: &GrantTable| table.get(grant).cloned().ok_or(RoleEditError::NoGrant);
        if !edit.changed {
            return Ok((current(&inner.grants)?, false, None));
        }
        let saved = match &inner.store {
            Some(store) => store.save_checked(&table),
            None => Ok(()),
        };
        match saved {
            Ok(()) => {
                inner.grants = table;
                inner.unsaved = false;
                // Must-fail control (tests only): the edit closes the
                // device's connections, with every call on them.
                if cfg!(mousse_control = "role-edit-cuts-calls") {
                    let events = inner.grants.cut(grant);
                    inner.apply_grant_events(events);
                }
                inner.bump_grants();
                // The whole table is on disk: earlier unsettled edits too.
                inner.settle_roles();
                let event = HostEvent::RoleChanged {
                    grant,
                    role: edit.role,
                    revision: edit.revision,
                };
                Ok((current(&inner.grants)?, true, Some(event)))
            }
            Err(failure) if !failure.in_place => {
                let _ = inner
                    .events
                    .send(HostEvent::StoreFailed(failure.error.to_string()));
                Err(RoleEditError::NotSaved(failure.error))
            }
            Err(failure) => {
                // The new table may be on disk, or not: a restart could
                // come back with either role, so neither is served.
                let _ = inner
                    .events
                    .send(HostEvent::StoreFailed(failure.error.to_string()));
                inner.grants = table;
                inner.unsaved = true;
                inner.suspended.insert(grant);
                let events = inner.grants.cut(grant);
                let closed: Vec<ConnectionId> = events
                    .iter()
                    .flat_map(|GrantEvent::CloseChannels { channels, .. }| channels.iter().copied())
                    .collect();
                inner.apply_grant_events(events);
                let bound: Vec<ConnectionId> = inner
                    .gates
                    .iter()
                    .filter(
                        |(_, g)| matches!(g.state(), GateState::Live { grant: b } if *b == grant),
                    )
                    .map(|(c, _)| *c)
                    .collect();
                for conn in &bound {
                    inner.close_conn(*conn, ErrorCode::InternalError);
                }
                inner.fence_conns(&closed, fences);
                inner.fence_conns(&bound, fences);
                inner.bump_grants();
                Err(RoleEditError::Unsettled(failure.error))
            }
        }
    }

    /// The one list of ways of the device `identity`, from its durable
    /// record: every grant it holds here, now and later, takes exactly
    /// these ([`GrantTable::set_peer_ways`]). `None`: each grant is on the
    /// ways it was made with. Only the device's connections on a way no
    /// longer listed close, with `ROUTE_NOT_ALLOWED`
    /// ([`HostEvent::ChannelsClosed`]). The caller keeps the list and gives
    /// it again after a restart, before the host serves anything.
    pub fn set_peer_ways(&self, identity: &IdentityPublicKey, ways: Option<WaySet>) {
        let mut inner = lock(&self.shared);
        if inner.grants.peer_ways(identity) == ways {
            return;
        }
        let events = inner.grants.set_peer_ways(identity, ways);
        inner.apply_grant_events(events);
        inner.bump_grants();
    }

    /// The device's one list of ways, if it has one here.
    pub fn peer_ways(&self, identity: &IdentityPublicKey) -> Option<WaySet> {
        lock(&self.shared).grants.peer_ways(identity)
    }

    /// Every device with a list of ways here.
    pub fn peers_with_ways(&self) -> Vec<IdentityPublicKey> {
        lock(&self.shared)
            .grants
            .peers_with_ways()
            .copied()
            .collect()
    }

    /// What the device records say. Until this is called every refusal is
    /// `NOT_AUTHORIZED`.
    pub fn set_links(&self, devices: DeviceLinks) {
        lock(&self.shared)
            .links
            .get_or_insert_with(Links::default)
            .devices = devices;
    }

    /// This computer began to pair with `identity` as the joiner (`on`), or
    /// that ended. Meanwhile the device is not told that an earlier pairing
    /// ended: it is refused with `INTERNAL_ERROR`, and calls again.
    pub fn pairing_with(&self, identity: &IdentityPublicKey, on: bool) {
        let mut inner = lock(&self.shared);
        let times = inner.pairing_with.entry(*identity).or_default();
        *times = if on {
            *times + 1
        } else {
            times.saturating_sub(1)
        };
        if *times == 0 {
            inner.pairing_with.remove(identity);
        }
    }

    /// Whether this computer is on no account: a device the account linked
    /// is told `SIGNED_OUT` then, and drops what the account says of this one.
    pub fn set_signed_out(&self, signed_out: bool) {
        lock(&self.shared)
            .links
            .get_or_insert_with(Links::default)
            .signed_out = signed_out;
    }

    /// What links devices to this computer besides its own pairings, read
    /// in one step: the live grants from pairings, the devices the account
    /// links now, and the blocked ones. A grant of a pairing still under
    /// way (Pair with IP) is not one yet. The device records are brought
    /// in line with it ([`crate::peer_state::PeerStateLock::settle`]).
    pub fn link_sources(&self) -> Sources {
        let inner = lock(&self.shared);
        let now = self.shared.clock.now();
        let mut out = Sources {
            account_known: inner.grants.account_members().is_some(),
            denied: inner
                .grants
                .denials()
                .map(|d| hex(d.identity.as_bytes()))
                .collect(),
            now: now.secs(),
            ..Sources::default()
        };
        for grant in inner.grants.grants().filter(|g| g.is_live(now)) {
            let identity = hex(grant.identity.as_bytes());
            match grant.source {
                GrantSource::Local => out.grants.push(seen(grant)),
                GrantSource::Account { .. } => {
                    out.account.push((identity, grant.name.clone()));
                }
            }
        }
        out
    }

    /// Save the grant table now. A failure is reported as
    /// [`HostEvent::StoreFailed`] too.
    pub fn save(&self) -> Result<(), NetError> {
        lock(&self.shared).persist()
    }

    /// The name `PAIRED` sends from now on (1 to 128 bytes).
    pub fn set_name(&self, name: &str) -> Result<(), NetError> {
        validate_name(name).map_err(|e| NetError::Refused(e.to_string()))?;
        let mut inner = lock(&self.shared);
        inner.pairing.set_host_name(name.to_owned());
        inner.direct.set_host_name(name.to_owned());
        Ok(())
    }

    /// Whether the grant table has changes that are not saved yet.
    pub fn has_unsaved_changes(&self) -> bool {
        lock(&self.shared).unsaved
    }

    /// Set or clear the admission fence. While it is set, listeners get no
    /// place ([`Host::admit`]), a connection registering after its
    /// handshake is closed, no grant is enrolled and no live connection
    /// re-pairs. Setting it closes every registered connection that is not
    /// live, join-only ones included, under the lock connections register
    /// under, so none slips between. Live connections stay.
    pub fn set_fence(&self, on: bool) {
        let mut inner = lock(&self.shared);
        inner.set_fence(on);
    }

    /// Whether the admission fence is set.
    pub fn fence_set(&self) -> bool {
        lock(&self.shared).paused
    }

    /// Whether the admission fence stops connections of `kind` now: the
    /// `ws` upgrade answers 503 when it does (Phase 1b §4.1).
    pub fn fence_covers(&self, kind: ListenerKind) -> bool {
        lock(&self.shared).fenced(kind)
    }

    /// Stop serving: set the admission fence and close every connection
    /// with `code`, under one lock.
    pub fn pause(&self, code: ErrorCode) {
        let mut inner = lock(&self.shared);
        inner.set_fence(true);
        let conns: Vec<ConnectionId> = inner.conns.keys().copied().collect();
        for conn in conns {
            inner.close_conn(conn, code);
        }
    }

    /// Serve again after [`Host::pause`]: clear the fence.
    pub fn resume(&self) {
        self.set_fence(false);
    }

    /// Close every connection with `code`.
    pub fn close_all(&self, code: ErrorCode) {
        let mut inner = lock(&self.shared);
        let conns: Vec<ConnectionId> = inner.conns.keys().copied().collect();
        for conn in conns {
            inner.close_conn(conn, code);
        }
    }
}

/// Grant expiry, invitation expiry and the join-proof wait, every
/// [`IoLimits::clock_recheck_ms`](crate::limits::IoLimits::clock_recheck_ms).
async fn ticker<F: CodeExchangeFactory>(shared: Weak<Shared<F>>) {
    let Some(recheck) = shared
        .upgrade()
        .map(|shared| ms(shared.limits.io().clock_recheck_ms()))
    else {
        return;
    };
    let mut interval = tokio::time::interval(recheck);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        interval.tick().await;
        let Some(shared) = shared.upgrade() else {
            return;
        };
        #[cfg(test)]
        if shared.ticker_paused.load(Ordering::SeqCst) {
            continue;
        }
        let now = shared.clock.now();
        let mono = shared.clock.mono();
        let mut inner = lock(&shared);
        inner.expire_grants(now);
        inner.enforce_account_deadline(mono);
        inner.reread_suspended();
        let actions = inner.pairing.tick(now);
        inner.apply(actions);
        let actions = inner.direct.tick(now);
        inner.apply_direct(actions, true);
        // The drivers end their holds on time; this is the backstop.
        inner.end_holds(mono);
        let inner = &mut *inner;
        let awaiting: Vec<(ConnectionId, IdentityPublicKey)> = inner
            .gates
            .iter()
            .filter(|(_, gate)| matches!(gate.state(), GateState::AwaitingJoinProof { .. }))
            .map(|(conn, gate)| (*conn, *gate.peer()))
            .collect();
        let unlinked: HashMap<ConnectionId, Option<ErrorCode>> = awaiting
            .into_iter()
            .map(|(conn, peer)| (conn, inner.unlinked_on(conn, &peer)))
            .collect();
        let grants = &inner.grants;
        let overdue: Vec<(ConnectionId, ErrorCode)> = inner
            .gates
            .iter_mut()
            .filter_map(|(conn, gate)| {
                gate.refresh_refusal(grants, now);
                gate.set_unlinked(unlinked.get(conn).copied().flatten());
                gate.on_timeout(mono).map(|code| (*conn, code))
            })
            .collect();
        for (conn, code) in overdue {
            inner.note_refusal(conn, code);
            inner.send(conn, Cmd::Close(code));
        }
    }
}

struct HostRole<F: CodeExchangeFactory> {
    shared: Arc<Shared<F>>,
    conn: ConnectionId,
    peer: IdentityPublicKey,
    exporters: SessionExporters,
    /// The caller has opened a stream (a stream frame passed the gate).
    /// The host opens none before that (wire.md 8, step 4).
    caller_opened: bool,
    /// Until the peer's `HELLO` agreed a version: what step 2 and the
    /// host's registration of the connection need then. `None` once
    /// registered ([`HostRole::register`]).
    pending: Option<Pending>,
}

/// A connection the host has not registered yet: it waits for the peer's
/// `HELLO` to agree a version (wire.md 2).
struct Pending {
    kind: ListenerKind,
    way: Way,
    /// The pre-auth place it holds, if a listener admitted it.
    slot: Option<PreAuthSlot>,
    /// A direct QUIC path's expected peer and grant.
    expect: Option<QuicExpect>,
    cmd_tx: CmdSender,
    /// Told how the registration went.
    registered: oneshot::Sender<Result<(), NetError>>,
    /// The peer's `HELLO` is due by then (the join-proof wait), on the
    /// monotonic clock; a connection without one closes.
    hello_by: Millis,
}

/// A pairing's grant, as the device records read it.
fn seen(grant: &Grant) -> GrantSeen {
    GrantSeen {
        identity: hex(grant.identity.as_bytes()),
        grant: grant.id.0,
        name: grant.name.clone(),
        invitation: grant.enrolled_by.map(|i| hex(&i.0)),
    }
}

/// Whether `code` refuses the device, not the way it came in on.
fn refuses_device(code: ErrorCode) -> bool {
    matches!(
        code,
        ErrorCode::NotAuthorized | ErrorCode::NotPaired | ErrorCode::SignedOut | ErrorCode::KeptOut
    )
}

/// The devices of this computer's records ([`Host::set_links`]).
#[derive(Clone, Debug, Default)]
pub struct DeviceLinks {
    /// Something links them now.
    pub linked: HashSet<IdentityPublicKey>,
    /// They were paired, and that ended.
    pub pairing_over: HashSet<IdentityPublicKey>,
    /// The account linked them, and does no longer.
    pub account_over: HashSet<IdentityPublicKey>,
    /// The ends they are still to be told of.
    pub ended: HashMap<IdentityPublicKey, EndName>,
    /// Those of `ended` whose pairing ended and that did not hear so yet.
    pub untold: HashSet<IdentityPublicKey>,
}

#[derive(Default)]
struct Links {
    devices: DeviceLinks,
    signed_out: bool,
}

/// What a direct QUIC path must be ([`Host::accept_quic`]).
struct QuicExpect {
    peer: IdentityPublicKey,
    grant: GrantId,
    /// The attempt is still armed, checked under the host's lock.
    attempt_live: Box<dyn Fn() -> bool + Send + Sync>,
}

impl<F: CodeExchangeFactory> HostRole<F> {
    /// The peer's `HELLO` agreed a version: run step 2 and register the
    /// connection (wire.md 2 and 8). Before this nothing about the peer
    /// was looked at beyond step 1. Returns the gate's state, or the code
    /// to close with when the connection is not registered.
    fn register(&mut self, pending: Pending) -> Result<GateState, ErrorCode> {
        let Pending {
            kind,
            way,
            slot,
            expect,
            cmd_tx,
            registered,
            hello_by: _,
        } = pending;
        let (conn, peer) = (self.conn, self.peer);
        let mut guard = lock(&self.shared);
        let inner = &mut *guard;
        // An account list past its monotonic deadline lets nobody new in.
        inner.enforce_account_deadline(self.shared.clock.mono());
        // A computer of the account dialing with no grant ("Your
        // devices" Connect) asks the owner, as a listed phone does; a
        // device already waiting that dials again re-opens its card
        // (rate-limited in the table). One that is still to hear that its
        // pairing ended hears that first, and asks when it calls again.
        // Must-fail control (tests only): the owner is asked about it at once.
        let now = self.shared.clock.now();
        let untold = |l: &Links| l.devices.untold.contains(&peer);
        let hears_first =
            inner.links.as_ref().is_some_and(untold) && !cfg!(mousse_control = "untold-end-asks");
        if !hears_first {
            if inner.grants.request_account(&peer, now) {
                inner.bump_grants();
            } else if let Some(p) = inner.grants.note_account_ask(&peer, now) {
                let _ = inner.account_asks.send(p);
            }
        }
        // A granted device on a way its grant does not allow may still
        // be pairing again, while an invitation of that way is open.
        let arrival = Arrival {
            way,
            pairing_open: inner.pairing.open_on(way, now) || inner.direct.open_on(way, now),
            invited: inner.pairing.any_open(now) || inner.direct.any_open(now),
        };
        let unlinked = inner.unlinked_on(conn, &peer);
        let mut gate = ConnectionGate::open_with_limits(
            conn,
            peer,
            arrival,
            &mut inner.grants,
            self.shared.clock.now(),
            self.shared.clock.mono(),
            self.shared.limits.core(),
        );
        gate.set_unlinked(unlinked);
        // A device whose link ended hears it at once: with no invitation
        // open it has no proof to bring.
        if let (Some(code), false) = (unlinked, arrival.invited) {
            gate.refuse_unlinked(code);
        }
        // The fence at gate registration: a handshake that finished
        // after the fence was set is closed here, whenever its
        // listener let it in. Control (tests only): the listener's
        // check at accept is the only one.
        let fenced = inner.fenced(kind) && !cfg!(mousse_control = "fence-at-accept-only");
        // A grant whose role edit has not settled serves under neither
        // role.
        let suspended =
            matches!(gate.state(), GateState::Live { grant } if inner.is_suspended(*grant));
        if !inner.serving() || fenced || suspended {
            gate.close(ErrorCode::InternalError);
        }
        // A direct QUIC path: the attempt's peer, live under the
        // attempt's grant, now. Must-fail control (`quic-trusts-outer`):
        // the outer handshake is taken as enough.
        // Checked here, under the lock removals and role edits take:
        // the grant still allows direct QUIC (`punch_allowed`) and the
        // attempt is still armed (not expired, won, disarmed or cancelled).
        if let Some(QuicExpect {
            peer: want,
            grant,
            attempt_live,
        }) = expect
        {
            let live = matches!(gate.state(), GateState::Live { grant: g } if *g == grant)
                && inner.grants.get(grant).is_some_and(punch_allowed)
                && attempt_live();
            if !cfg!(mousse_control = "quic-trusts-outer") && (peer != want || !live) {
                gate.close(ErrorCode::NotAuthorized);
                // The gate bound the connection to its grant when it
                // opened; nothing registers it, so nothing would unbind.
                inner.grants.unbind(conn);
                let _ = registered.send(Err(NetError::Refused(
                    "the direct path's peer has no live grant for the attempt".into(),
                )));
                return Err(ErrorCode::NotAuthorized);
            }
        }
        // A live connection's place is free at once; any other holds
        // it until it is live or closed.
        if let Some(slot) = slot {
            inner.listened.insert(conn, slot.source());
            if !matches!(gate.state(), GateState::Live { .. }) {
                inner.slots.insert(conn, slot);
            }
        }
        let state = gate.state().clone();
        inner.kinds.insert(conn, kind);
        inner.gates.insert(conn, gate);
        inner.conns.insert(conn, cmd_tx);
        if let GateState::Closed(code) = state {
            inner.note_refusal(conn, code);
        }
        let _ = registered.send(Ok(()));
        Ok(state)
    }

    fn check_locked(&mut self, traffic: Traffic, message: Option<&ControlMessage>) -> Verdict {
        let now = self.shared.clock.now();
        let mono = self.shared.clock.mono();
        let mut guard = lock(&self.shared);
        let inner = &mut *guard;
        // An account phone allowed or blocked while it waited is told so.
        let unlinked = inner.unlinked_on(self.conn, &self.peer);
        if let Some(gate) = inner.gates.get_mut(&self.conn) {
            gate.refresh_refusal(&inner.grants, now);
            gate.set_unlinked(unlinked);
        }
        // The join-proof wait first: a proof that arrives after it is
        // refused even if the ticker has not run yet.
        if let Some(code) = inner
            .gates
            .get_mut(&self.conn)
            .and_then(|g| g.on_timeout(mono))
        {
            return Verdict::Close(code);
        }
        if !inner.serving() && !matches!(traffic, Traffic::Keepalive | Traffic::GoAway) {
            return Verdict::Close(ErrorCode::InternalError);
        }
        // Held after a miss: the gate's own verdict first (only keepalive,
        // `HELLO` and `GOAWAY` pass; a stream frame is ignored, also on a
        // live or provisional connection), so nothing below closes it
        // before the hold's own close (wire.md 8.1).
        if inner.holds.contains_key(&self.conn) {
            return match inner.gates.get_mut(&self.conn) {
                Some(gate) => gate.check(traffic),
                None => Verdict::Close(ErrorCode::InternalError),
            };
        }
        // Under a provisional grant (Pair with IP) the first stream frame
        // waits: the grant commits, and is saved, before the frame goes on
        // (wire.md 8.1). A held connection's gate ignores it instead.
        if matches!(traffic, Traffic::Stream)
            && inner
                .gates
                .get(&self.conn)
                .is_some_and(|g| g.is_provisional())
        {
            let verdict = match inner.gates.get_mut(&self.conn) {
                Some(gate) => gate.check(traffic),
                None => Verdict::Close(ErrorCode::InternalError),
            };
            let Verdict::Commit(grant) = verdict else {
                return verdict;
            };
            if let Err(code) = inner.commit_direct(self.conn, grant, now) {
                return Verdict::Close(code);
            }
        }
        // Stream traffic needs the bound grant to be live now, not only when
        // the ticker last looked.
        if matches!(traffic, Traffic::Stream) && !inner.live_now(self.conn, now) {
            if let Some(GateState::Closed(code)) = inner.gates.get(&self.conn).map(|g| g.state()) {
                return Verdict::Close(*code);
            }
        }
        let Some(gate) = inner.gates.get_mut(&self.conn) else {
            return Verdict::Close(ErrorCode::InternalError);
        };
        let Some(message) = message else {
            return gate.check(traffic);
        };
        // The one `CODE_ABORT` a provisional connection lets through
        // (wire.md 8.1) is decided by the message, not its class, and acted
        // on here, under the lock that admitted it: a first stream on
        // another connection cannot commit the grant between the two.
        let cancel = gate.is_provisional() && matches!(message, ControlMessage::CodeAbort { .. });
        let verdict = gate.check_message(message);
        match (verdict, message) {
            (Verdict::Allow, ControlMessage::CodeAbort { attempt, code }) if cancel => {
                let before = inner.checkpoint();
                let actions =
                    inner
                        .direct
                        .on_code_abort(self.conn, *attempt, *code, &mut inner.grants, now);
                let _ = inner.settle_direct(before, actions);
                Verdict::Ignore
            }
            _ => verdict,
        }
    }
}

impl<F> ConnRole for HostRole<F>
where
    F: CodeExchangeFactory + Send + 'static,
    F::Exchange: Send,
{
    /// Nothing but this side's `HELLO` goes out before the peer's `HELLO`
    /// agreed a version ([`HostRole::register`]).
    fn on_start(&mut self, _out: &mut Outbox) {}

    fn on_hello(&mut self, _minor: u64, out: &mut Outbox) {
        if let Some(pending) = self.pending.take() {
            match self.register(pending) {
                Ok(GateState::Live { .. }) => out.status = Some(ConnStatus::Live),
                Ok(GateState::Closed(code)) | Err(code) => {
                    out.close = Some(code);
                    return;
                }
                Ok(_) => {}
            }
        }
        let inner = lock(&self.shared);
        if let Some(message) = inner.live_authorization(self.conn) {
            out.control.push(message);
        }
    }

    fn check(&mut self, traffic: Traffic, message: Option<&ControlMessage>) -> Verdict {
        // Before the version is agreed only `HELLO`, keepalives and
        // `GOAWAY` pass (the driver refuses the rest), and they need no
        // step 2.
        if self.pending.is_some() {
            return match traffic {
                Traffic::Hello | Traffic::Keepalive | Traffic::GoAway => Verdict::Allow,
                _ => Verdict::Close(ErrorCode::ProtocolError),
            };
        }
        let verdict = self.check_locked(traffic, message);
        if let Verdict::Close(code) = verdict {
            lock(&self.shared).note_refusal(self.conn, code);
        }
        if verdict == Verdict::Allow && matches!(traffic, Traffic::Stream) {
            self.caller_opened = true;
        }
        #[cfg(any(test, debug_assertions))]
        if verdict == Verdict::Allow {
            match traffic {
                Traffic::Pairing => run_hook(&self.shared.after_pairing_check),
                Traffic::GoAway => run_hook(&self.shared.after_goaway_check),
                _ => {}
            }
        }
        verdict
    }

    fn on_control(&mut self, message: ControlMessage, _out: &mut Outbox) {
        let shared = self.shared.clone();
        let clock = &*shared.clock;
        let mut guard = lock(&shared);
        let inner = &mut *guard;
        // The gate passed this message, but the lock was let go since: act
        // only if the gate still admits it now, under the lock the pairing
        // step runs under. A removal or denial that closed the connection
        // in between wins.
        let direct = inner.direct_conns.contains(&self.conn);
        let admitted = matches!(
            (inner.gates.get(&self.conn).map(|g| g.state()), &message),
            (
                Some(GateState::AwaitingJoinProof { .. } | GateState::Live { .. }),
                ControlMessage::JoinProof { .. } | ControlMessage::JoinDirect { .. }
            ) | (
                Some(GateState::JoinOnly { .. }),
                ControlMessage::CodeExchange { .. } | ControlMessage::CodeAbort { .. }
            )
        ) || (direct
            // A `CODE_ABORT` the gate let in while join-only, overtaken by
            // an Allow that enrolled this connection before it got here:
            // still the device's cancel, of the grant that Allow made.
            && matches!(
                (inner.gates.get(&self.conn), &message),
                (Some(gate), ControlMessage::CodeAbort { .. }) if gate.is_provisional()
            ));
        if !admitted || !inner.serving() {
            return;
        }
        let kind = inner.kind_of(self.conn);
        let from_live = matches!(
            inner.gates.get(&self.conn).map(|g| g.state()),
            Some(GateState::Live { .. })
        );
        let now = clock.now();
        // Pair with IP: the connection is the direct host's from its
        // `JOIN_DIRECT` to the end of its pairing.
        if let ControlMessage::JoinDirect { .. } = message {
            inner.on_join_direct(
                self.conn,
                &self.peer,
                &self.exporters,
                message,
                from_live,
                &self.shared.preauth,
                now,
            );
            return;
        }
        if direct {
            let before = inner.checkpoint();
            let actions =
                match message {
                    // A finished code exchange may enroll only through Allow;
                    // the fence at enrollment is checked there.
                    ControlMessage::CodeExchange { attempt, payload } => inner
                        .direct
                        .on_code_exchange(self.conn, attempt, &payload, now, &mut os_rng()),
                    ControlMessage::CodeAbort { attempt, code } => {
                        inner
                            .direct
                            .on_code_abort(self.conn, attempt, code, &mut inner.grants, now)
                    }
                    _ => Vec::new(),
                };
            let _ = inner.settle_direct(before, actions);
            return;
        }
        // A direct QUIC path carries a live session only: no ticket
        // pairing on it, not even a re-pair from live (Phase 7 §4.3).
        // Must-fail control (`quic-repair-allowed`).
        if kind == ListenerKind::Quic
            && matches!(message, ControlMessage::JoinProof { .. })
            && !cfg!(mousse_control = "quic-repair-allowed")
        {
            return;
        }
        let mut repair_slot = None;
        match &message {
            // A re-pair from live (§6.2): the fence, then a new place from
            // the kind's pool. Without either the proof opens nothing and
            // the connection stays live under its grant.
            ControlMessage::JoinProof { .. } if from_live => {
                let fenced = inner.fenced(kind) && !cfg!(mousse_control = "repair-skips-fence");
                let slot = if fenced {
                    None
                } else if cfg!(mousse_control = "repair-skips-slot") {
                    Some(None)
                } else {
                    // A relay circuit has no pool of its own: its ticket
                    // re-pair draws on the TCP pool, as it did when relay
                    // circuits counted as TCP.
                    let pool = match kind {
                        ListenerKind::Relay => ListenerKind::Tcp,
                        other => other,
                    };
                    self.shared.preauth.try_take_again(pool).ok().map(Some)
                };
                match slot {
                    Some(slot) => repair_slot = slot,
                    None => {
                        inner.send_control(
                            self.conn,
                            ControlMessage::Authorized {
                                state: AuthorizedState::Live,
                            },
                        );
                        return;
                    }
                }
            }
            // A connection still waiting for its proof was closed when the
            // fence was set; this covers one that was not.
            ControlMessage::JoinProof { .. } if inner.fenced(kind) => return,
            // A finished code exchange enrolls: the fence at enrollment.
            // Control (tests only): not checked.
            ControlMessage::CodeExchange { .. }
                if inner.fenced(kind) && !cfg!(mousse_control = "enroll-while-paused") =>
            {
                return
            }
            _ => {}
        }
        let before = inner.grants.clone();
        let actions = match message {
            ControlMessage::JoinProof {
                invitation,
                mac,
                name,
            } => {
                let way = inner.way_of(self.conn).unwrap_or(Way::Lan);
                inner.pairing.on_join_proof(
                    self.conn,
                    &self.peer,
                    &self.exporters,
                    &invitation,
                    &mac,
                    &name,
                    way,
                    &inner.grants,
                    now,
                )
            }
            ControlMessage::CodeExchange { attempt, payload } => inner.pairing.on_code_exchange(
                self.conn,
                attempt,
                &payload,
                &mut inner.grants,
                now,
                &mut os_rng(),
            ),
            ControlMessage::CodeAbort { attempt, .. } => {
                inner.pairing.on_code_abort(self.conn, attempt)
            }
            // HELLO is handled by the driver; host-only messages never pass
            // the gate.
            _ => Vec::new(),
        };
        let actions = inner.commit_enrollment(before, actions);
        if let Some(slot) = repair_slot {
            let admitted = actions.iter().any(
                |a| matches!(a, HostAction::AdmittedJoinOnly { conn, .. } if *conn == self.conn),
            );
            if admitted {
                inner.slots.insert(self.conn, slot);
            }
        }
        inner.apply(actions);
    }

    fn may_open(&self) -> bool {
        if !self.caller_opened {
            return false;
        }
        let now = self.shared.clock.now();
        let mut inner = lock(&self.shared);
        inner.serving() && inner.live_now(self.conn, now)
    }

    /// The join-proof deadline, or the end of a miss hold, so the driver
    /// acts on it before it reads on, not only when the ticker runs.
    fn wake_at(&self) -> Option<Millis> {
        if let Some(pending) = &self.pending {
            return Some(pending.hello_by);
        }
        let inner = lock(&self.shared);
        if let Some(until) = inner.holds.get(&self.conn) {
            return Some(*until);
        }
        inner.gates.get(&self.conn).and_then(|g| g.poll_timeout())
    }

    fn on_wake(&mut self, mono: Millis, out: &mut Outbox) {
        // No `HELLO` in time: nothing was decided about the peer, and its
        // pre-auth place goes with the connection.
        if let Some(pending) = &self.pending {
            if mono >= pending.hello_by {
                out.close = Some(ErrorCode::NotAuthorized);
            }
            return;
        }
        let mut inner = lock(&self.shared);
        // A miss hold closes only once it has run its full length.
        if inner
            .holds
            .get(&self.conn)
            .is_some_and(|until| mono >= *until)
        {
            inner.holds.remove(&self.conn);
            inner.release_held_places(mono);
            if let Some(gate) = inner.gates.get_mut(&self.conn) {
                gate.close(ErrorCode::InvitationInvalid);
            }
            out.close = Some(ErrorCode::InvitationInvalid);
            return;
        }
        let unlinked = inner.unlinked_on(self.conn, &self.peer);
        let code = inner.gates.get_mut(&self.conn).and_then(|g| {
            g.set_unlinked(unlinked);
            g.on_timeout(mono)
        });
        if let Some(code) = code {
            inner.note_refusal(self.conn, code);
            out.close = Some(code);
        }
    }

    /// A Pair with IP joiner's `GOAWAY` counts where it arrives: its
    /// `CANCELLED` beats a first stream on another connection that comes
    /// after it (wire.md 10.9, "Cancel crossing Allow").
    fn on_goaway(&mut self, code: ErrorCode) {
        let now = self.shared.clock.now();
        lock(&self.shared).direct_goaway(self.conn, code, now);
    }

    fn on_closed(&mut self, reason: &CloseReason) {
        let shared = self.shared.clone();
        let mut guard = lock(&shared);
        let inner = &mut *guard;
        inner.gates.remove(&self.conn);
        inner.ends.remove(&self.conn);
        inner.conns.remove(&self.conn);
        inner.slots.remove(&self.conn);
        inner.kinds.remove(&self.conn);
        inner.holds.remove(&self.conn);
        inner.listened.remove(&self.conn);
        inner.grants.unbind(self.conn);
        let actions = inner.pairing.on_connection_closed(self.conn);
        inner.apply(actions);
        if inner.direct_conns.remove(&self.conn) {
            // The joiner's own `GOAWAY` code: only `CANCELLED` from it ends
            // its request, or a provisional grant made on this connection.
            let peer_code = match reason {
                CloseReason::Peer(code) => Some(*code),
                _ => None,
            };
            let now = self.shared.clock.now();
            let actions =
                inner
                    .direct
                    .on_connection_closed(self.conn, peer_code, &mut inner.grants, now);
            inner.apply_direct(actions, true);
        }
    }

    fn on_gone(&mut self, heard: bool) {
        let mut inner = lock(&self.shared);
        let refused = inner.refused.remove(&self.conn);
        if let Some((code, end)) = refused.filter(|_| heard) {
            let identity = self.peer;
            let refused = HostEvent::Refused {
                identity,
                code,
                end,
            };
            let _ = inner.events.send(refused);
        }
    }
}

#[cfg(test)]
mod tests {
    use mousse_net_core::grants::NewGrant;
    use mousse_net_core::identity::SoftwareKey;
    use mousse_net_core::mux::PriorityClass;
    use mousse_net_core::pairing::{Arrival, CpaceExchangeFactory, Ticket};

    use super::*;
    use crate::caller::Caller;
    use crate::clock::ManualClock;

    async fn within<T>(what: &str, fut: impl std::future::Future<Output = T>) -> T {
        tokio::time::timeout(std::time::Duration::from_secs(5), fut)
            .await
            .unwrap_or_else(|_| panic!("timed out: {what}"))
    }

    /// What a refused device is told about an earlier link: only one whose
    /// pairing ended hears `NOT_PAIRED`, and never while anything links it,
    /// it is only blocked, a new pairing is under way or this computer is paused.
    #[tokio::test]
    async fn only_a_device_whose_link_ended_hears_that() {
        let (host, _events) = host_in(None);
        let id = |_| SoftwareKey::generate(&mut os_rng()).public_key();
        let [removed, left, both, unknown] = [0, 1, 2, 3].map(id);
        let told = |peer| lock(&host.shared).unlinked(peer);
        assert_eq!(told(&removed), None, "no records read yet");
        let links = DeviceLinks {
            linked: HashSet::new(),
            pairing_over: [removed, both].into(),
            account_over: [left, both].into(),
            ..DeviceLinks::default()
        };
        host.set_links(links.clone());
        assert_eq!(told(&removed), Some(ErrorCode::NotPaired));
        assert_eq!(told(&left), None, "this computer is still on the account");
        assert_eq!(told(&both), Some(ErrorCode::NotPaired));
        // Control `unknown-reads-removed`.
        assert_eq!(told(&unknown), None);
        host.set_signed_out(true);
        // Control `removed-reads-signed-out`.
        assert_eq!(told(&removed), Some(ErrorCode::NotPaired));
        assert_eq!(told(&left), Some(ErrorCode::SignedOut));
        assert_eq!(told(&both), Some(ErrorCode::SignedOut));
        assert_eq!(told(&unknown), None);

        // Control `removed-while-paused`.
        host.set_fence(true);
        assert_eq!(told(&removed), None);
        host.set_fence(false);

        // Twice over, and each has to end. Control `removed-while-pairing`.
        host.pairing_with(&removed, true);
        host.pairing_with(&removed, true);
        host.pairing_with(&removed, false);
        assert_eq!(told(&removed), Some(ErrorCode::InternalError));
        assert_eq!(told(&unknown), None);
        host.pairing_with(&removed, false);
        assert_eq!(told(&removed), Some(ErrorCode::NotPaired));

        // A grant made before the records name it. Control
        // `removed-despite-grant`.
        let all = mousse_net_core::route_select::WaySet::ALL;
        let (grant, _) = host.add_grant(removed, "again".into(), None, all).unwrap();
        assert_eq!(told(&removed), None);
        host.remove_grant(grant.id).unwrap();
        assert_eq!(told(&removed), Some(ErrorCode::NotPaired));

        // Control `blocked-reads-removed`.
        host.deny(removed).unwrap();
        assert_eq!(told(&removed), None);
        // Its end is still kept to be told. Control `crossed-ends-wait`.
        let kept = serde_json::json!({"at": 1, "can_dial": false, "ways": []});
        let kept: crate::peer_state::EndedLink = serde_json::from_value(kept).unwrap();
        host.set_links(DeviceLinks {
            ended: [(removed, kept.end())].into(),
            ..links.clone()
        });
        assert_eq!(told(&removed), Some(ErrorCode::NotPaired));
        host.set_links(links.clone());
        assert_eq!(told(&removed), None);
        host.undeny(&removed).unwrap();
        assert_eq!(told(&removed), Some(ErrorCode::NotPaired));

        host.set_links(DeviceLinks {
            linked: [removed].into(),
            ..links
        });
        // Control `one-way-off-ends-link`.
        assert_eq!(told(&removed), None);
    }

    /// When the only account state is phones waiting for Allow, ending the
    /// binding or dropping the account still tells grant watchers at once:
    /// their cards end and their relay entries go now.
    #[tokio::test]
    async fn dropping_only_waiting_phones_tells_watchers() {
        use mousse_net_core::account::{
            AccountId, AccountKind, EndpointId, ListMember, Me, MemberStatement, Order,
            SignedMember, VerifiedList,
        };
        let clock = Arc::new(ManualClock::new());
        let config = HostConfig {
            name: "desk".into(),
            state_dir: None,
            owner: OwnerRef([1; OwnerRef::LEN]),
            limits: Limits::DEFAULT,
            clock: clock.clone(),
            ticket_identity: None,
            streams: None,
        };
        let key = Arc::new(SoftwareKey::generate(&mut os_rng()));
        let (host, _events) = Host::new(key, config, CpaceExchangeFactory).unwrap();
        let member = |k: &SoftwareKey, e: u8, kind| {
            let st = MemberStatement {
                account: AccountId([5; 16]),
                endpoint: EndpointId([e; 16]),
                plus_key: k.public_key(),
                identity: k.public_key(),
                agreement: k.public_key(),
                kind,
                issued_at: clock.now(),
            };
            SignedMember::sign(st, k).unwrap()
        };
        let (me_key, phone_key) = (
            SoftwareKey::generate(&mut os_rng()),
            SoftwareKey::generate(&mut os_rng()),
        );
        let me_m = member(&me_key, 1, AccountKind::Computer);
        let s = me_m.statement();
        let me = Me {
            account: s.account,
            endpoint: s.endpoint,
            identity: s.identity,
            agreement: s.agreement,
            kind: s.kind,
        };
        let not_after = UnixTime(clock.now().0 + 3_600);
        let list = VerifiedList {
            order: Order {
                epoch: 1,
                sequence: 1,
            },
            issued_at: clock.now(),
            not_after,
            list_not_after: not_after,
            members: [me_m, member(&phone_key, 2, AccountKind::ClientApp)]
                .into_iter()
                .map(|member| ListMember {
                    member,
                    platform: "Android".into(),
                })
                .collect(),
            members_digest: [0; 32],
        };
        for forget in [true, false] {
            host.sync_account(&list, &me, None).2.unwrap();
            assert_eq!(host.account_pending().len(), 1);
            assert!(host.grants().is_empty());
            let mut changes = host.grants_changed();
            changes.borrow_and_update();
            if forget {
                host.end_account_binding().unwrap();
            } else {
                host.drop_account(false).unwrap();
            }
            assert!(host.account_pending().is_empty());
            assert!(
                changes.has_changed().unwrap(),
                "watchers not told (forget: {forget})"
            );
        }
    }

    /// A computer that stopped right after a sign-out has no account grant
    /// left when it starts again. That the account links nobody is told
    /// once all the same, so its device records follow.
    #[tokio::test]
    async fn a_sign_out_cut_short_is_told_at_the_next_start() {
        for unlinked in [true, false] {
            let config = HostConfig {
                name: "desk".into(),
                state_dir: None,
                owner: OwnerRef([1; OwnerRef::LEN]),
                limits: Limits::DEFAULT,
                clock: Arc::new(ManualClock::new()),
                ticket_identity: None,
                streams: None,
            };
            let key = Arc::new(SoftwareKey::generate(&mut os_rng()));
            let (host, _events) = Host::new(key, config, CpaceExchangeFactory).unwrap();
            let mut changes = host.grants_changed();
            let mut told = || {
                if unlinked {
                    host.end_account_binding().unwrap();
                } else {
                    host.drop_account(true).unwrap();
                }
                let told = changes.has_changed().unwrap();
                changes.borrow_and_update();
                told
            };
            assert!(told(), "not told (unlinked: {unlinked})");
            assert!(!told(), "told twice (unlinked: {unlinked})");
        }
    }

    /// Tests: the owner allowed `phone` here as `owner` (a stored choice).
    fn choose(host: &Host, phone: &mousse_net_core::account::SignedMember) {
        let s = phone.statement();
        lock(&host.shared)
            .grants
            .restore_account(vec![mousse_net_core::grants::AccountChoice {
                identity: s.identity,
                account: s.account,
                endpoint: s.endpoint,
                role: Role::owner(),
                chosen_at: host.shared.clock.now(),
                via: None,
                intent: None,
                grant: None,
            }])
            .unwrap();
    }

    #[tokio::test]
    async fn an_account_list_past_its_deadline_lets_nobody_new_in() {
        use mousse_net_core::account::{
            AccountId, AccountKind, EndpointId, ListMember, Me, MemberStatement, Order,
            SignedMember, VerifiedList,
        };
        let clock = Arc::new(ManualClock::new());
        let config = HostConfig {
            name: "desk".into(),
            state_dir: None,
            owner: OwnerRef([1; OwnerRef::LEN]),
            limits: Limits::DEFAULT,
            clock: clock.clone(),
            ticket_identity: None,
            streams: None,
        };
        let key = Arc::new(SoftwareKey::generate(&mut os_rng()));
        let (host, _events) = Host::new(key, config, CpaceExchangeFactory).unwrap();
        let member = |k: &SoftwareKey, e: u8, kind| {
            let st = MemberStatement {
                account: AccountId([5; 16]),
                endpoint: EndpointId([e; 16]),
                plus_key: k.public_key(),
                identity: k.public_key(),
                agreement: k.public_key(),
                kind,
                issued_at: clock.now(),
            };
            SignedMember::sign(st, k).unwrap()
        };
        let (me_key, phone_key) = (
            SoftwareKey::generate(&mut os_rng()),
            SoftwareKey::generate(&mut os_rng()),
        );
        let me_m = member(&me_key, 1, AccountKind::Computer);
        let s = me_m.statement();
        let me = Me {
            account: s.account,
            endpoint: s.endpoint,
            identity: s.identity,
            agreement: s.agreement,
            kind: s.kind,
        };
        let not_after = UnixTime(clock.now().0 + 3_600);
        let list = VerifiedList {
            order: Order {
                epoch: 1,
                sequence: 1,
            },
            issued_at: clock.now(),
            not_after,
            list_not_after: not_after,
            members: [me_m, member(&phone_key, 2, AccountKind::ClientApp)]
                .into_iter()
                .map(|member| ListMember {
                    member,
                    platform: "Android".into(),
                })
                .collect(),
            members_digest: [0; 32],
        };
        // A deadline already passed: nobody new gets in or is asked about,
        // not for a moment. Control `account-late-admission`.
        clock.advance_mono(10_000);
        let past = Millis(clock.mono().0 - 1);
        let (accepted, joined, _) = host.sync_account(&list, &me, Some(past));
        assert!(accepted);
        assert!(joined.is_empty());
        assert!(host.account_pending().is_empty());
        assert!(!host
            .grants()
            .iter()
            .any(|g| g.identity == phone_key.public_key()));
        // A deadline ahead, but the binding the list came under has moved
        // on (asked under the install lock): nothing is installed.
        let ahead = Millis(clock.mono().0 + 60_000);
        let epoch = host.account_epoch();
        let (accepted, joined, _) = host.sync_account_if(&list, &me, Some(ahead), epoch, &|| false);
        assert!(!accepted);
        assert!(joined.is_empty());
        assert!(!host
            .grants()
            .iter()
            .any(|g| g.identity == phone_key.public_key()));
        // Checked under an epoch the binding has since left: nothing.
        host.end_account_binding().unwrap();
        let (accepted, _, _) = host.sync_account_if(&list, &me, Some(ahead), epoch, &|| true);
        assert!(!accepted);
        assert!(!host
            .grants()
            .iter()
            .any(|g| g.identity == phone_key.public_key()));
        // The phone allowed here before: it is in, passed deadline or not.
        choose(&host, &list.members[1].member);
        let (accepted, joined, _) = host.sync_account(&list, &me, Some(past));
        assert!(accepted);
        assert_eq!(joined, vec![phone_key.public_key()]);
        assert!(host.sync_account(&list, &me, Some(ahead)).0);
        // An expiry observed for another binding, or for a deadline no
        // longer in force, or not yet passed, ends nothing.
        let now_epoch = host.account_epoch();
        assert!(!host.expire_account_if(now_epoch + 1, ahead));
        assert!(!host.expire_account_if(now_epoch, Millis(ahead.0 - 1)));
        assert!(!host.expire_account_if(now_epoch, ahead));
        assert!(host
            .grants()
            .iter()
            .any(|g| g.identity == phone_key.public_key()));
        // The binding ends: the grant goes with it, at once.
        host.end_account_binding().unwrap();
        assert!(!host
            .grants()
            .iter()
            .any(|g| g.identity == phone_key.public_key()));
    }

    /// §16: an approval applies only while the list it was checked against
    /// is the one in force, in the same binding, before the list's
    /// monotonic deadline: a newer list, a new binding or a passed
    /// deadline (the wall clock set back) refuses it, under the lock.
    #[tokio::test]
    async fn a_shared_approval_needs_the_list_it_was_checked_against() {
        use mousse_net_core::account::{
            AccountId, AccountKind, EndpointId, ListMember, Me, MemberStatement, Order,
            SignedMember, VerifiedList,
        };
        let dir = fresh_dir("shared-approval-choice");
        let clock = Arc::new(ManualClock::new());
        let config = HostConfig {
            name: "desk".into(),
            state_dir: Some(dir.clone()),
            owner: OwnerRef([1; OwnerRef::LEN]),
            limits: Limits::DEFAULT,
            clock: clock.clone(),
            ticket_identity: None,
            streams: None,
        };
        let key = Arc::new(SoftwareKey::generate(&mut os_rng()));
        let (host, _events) = Host::new(key, config, CpaceExchangeFactory).unwrap();
        let member = |k: &SoftwareKey, e: u8, kind| {
            let st = MemberStatement {
                account: AccountId([5; 16]),
                endpoint: EndpointId([e; 16]),
                plus_key: k.public_key(),
                identity: k.public_key(),
                agreement: k.public_key(),
                kind,
                issued_at: clock.now(),
            };
            SignedMember::sign(st, k).unwrap()
        };
        let keys: Vec<SoftwareKey> = (0..3)
            .map(|_| SoftwareKey::generate(&mut os_rng()))
            .collect();
        let me_m = member(&keys[0], 1, AccountKind::Computer);
        let s = me_m.statement();
        let me = Me {
            account: s.account,
            endpoint: s.endpoint,
            identity: s.identity,
            agreement: s.agreement,
            kind: s.kind,
        };
        let phone = keys[1].public_key();
        let approver = EndpointId([3; 16]);
        let list_of = |sequence, digest: u8| {
            let not_after = UnixTime(clock.now().0 + 3_600);
            VerifiedList {
                order: Order { epoch: 1, sequence },
                issued_at: clock.now(),
                not_after,
                list_not_after: not_after,
                members: [
                    me_m.clone(),
                    member(&keys[1], 2, AccountKind::ClientApp),
                    member(&keys[2], 3, AccountKind::Computer),
                ]
                .into_iter()
                .map(|member| ListMember {
                    member,
                    platform: "Android".into(),
                })
                .collect(),
                members_digest: [digest; 32],
            }
        };
        let (old, new) = (list_of(1, 1), list_of(2, 2));
        let ahead = || Some(Millis(clock.mono().0 + 60_000));
        let allow = |list: &VerifiedList, epoch| {
            host.allow_account_shared(
                &phone,
                &EndpointId([2; 16]),
                Role::owner(),
                approver,
                list,
                epoch,
            )
        };
        let granted = |host: &Host| host.grants().iter().any(|g| g.identity == phone);
        assert!(host.sync_account(&old, &me, ahead()).0);
        assert_eq!(host.account_pending().len(), 1);

        // A newer list is on its way (its revocations first), then in
        // force: the approval checked against the old one is refused.
        host.revoke_account_missing(&new, &me).unwrap();
        let epoch = host.account_epoch();
        assert!(matches!(allow(&old, epoch), Err(AllowError::NotWaiting(_))));
        assert!(host.sync_account(&new, &me, ahead()).0);
        assert!(matches!(allow(&old, epoch), Err(AllowError::NotWaiting(_))));
        assert!(!granted(&host));
        // Checked under a binding since left: refused.
        assert!(matches!(
            allow(&new, epoch + 1),
            Err(AllowError::NotWaiting(_))
        ));

        // The list's monotonic deadline passes while the wall clock is set
        // back: refused, and nothing is granted.
        let deadline = Millis(clock.mono().0 + 1_000);
        assert!(host.sync_account(&new, &me, Some(deadline)).0);
        clock.advance(-3_000);
        clock.advance_mono(1_000);
        assert!(matches!(allow(&new, epoch), Err(AllowError::NotWaiting(_))));
        assert!(!granted(&host));

        // Against the list in force: allowed.
        clock.advance(3_000);
        assert!(host.sync_account(&new, &me, ahead()).0);
        allow(&new, epoch).unwrap();
        assert!(granted(&host));
        let choice = host.account_choice(&phone).unwrap();
        assert_eq!(choice.via, Some(approver));

        // Expiry preserves the choice. The next list drops it even though
        // the phone no longer has a live grant to remove.
        host.drop_account(false).unwrap();
        let store = GrantStore::in_dir(&dir);
        assert_eq!(
            store.load().unwrap().account_choices().next(),
            Some(&choice)
        );
        let mut departed = list_of(3, 3);
        departed.members.remove(1);
        host.sync_account(&departed, &me, ahead()).2.unwrap();
        assert!(store.load().unwrap().account_choices().next().is_none());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn an_account_list_admits_until_its_monotonic_deadline_whatever_the_wall_clock() {
        use mousse_net_core::account::{
            AccountId, AccountKind, EndpointId, ListMember, Me, MemberStatement, Order,
            SignedMember, VerifiedList,
        };
        let clock = Arc::new(ManualClock::new());
        let config = HostConfig {
            name: "desk".into(),
            state_dir: None,
            owner: OwnerRef([1; OwnerRef::LEN]),
            limits: Limits::DEFAULT,
            clock: clock.clone(),
            ticket_identity: None,
            streams: None,
        };
        let key = Arc::new(SoftwareKey::generate(&mut os_rng()));
        let (host, _events) = Host::new(key, config, CpaceExchangeFactory).unwrap();
        let member = |k: &SoftwareKey, e: u8, kind| {
            let st = MemberStatement {
                account: AccountId([5; 16]),
                endpoint: EndpointId([e; 16]),
                plus_key: k.public_key(),
                identity: k.public_key(),
                agreement: k.public_key(),
                kind,
                issued_at: clock.now(),
            };
            SignedMember::sign(st, k).unwrap()
        };
        let (me_key, phone_key, new_key) = (
            SoftwareKey::generate(&mut os_rng()),
            SoftwareKey::generate(&mut os_rng()),
            SoftwareKey::generate(&mut os_rng()),
        );
        let me_m = member(&me_key, 1, AccountKind::Computer);
        let phone = member(&phone_key, 2, AccountKind::ClientApp);
        let new = member(&new_key, 3, AccountKind::ClientApp);
        let s = me_m.statement();
        let me = Me {
            account: s.account,
            endpoint: s.endpoint,
            identity: s.identity,
            agreement: s.agreement,
            kind: s.kind,
        };
        let not_after = UnixTime(clock.now().0 + 60);
        let list = VerifiedList {
            order: Order {
                epoch: 1,
                sequence: 1,
            },
            issued_at: clock.now(),
            not_after,
            list_not_after: not_after,
            members: [me_m, phone, new]
                .into_iter()
                .map(|member| ListMember {
                    member,
                    platform: "Android".into(),
                })
                .collect(),
            members_digest: [0; 32],
        };
        choose(&host, &list.members[1].member);
        host.sync_account(&list, &me, None).2.unwrap();
        let has = |h: &Host| {
            h.grants()
                .iter()
                .any(|g| g.identity == phone_key.public_key())
        };
        assert!(has(&host));
        host.set_account_deadline(Some(Millis(clock.mono().0 + 60_000)));
        assert_eq!(host.account_pending().len(), 1);
        // The wall clock goes back an hour; a minute passes: nobody waits
        // any more, a late Allow lets nobody in, and the phone allowed
        // before stays.
        clock.advance(-3_600);
        clock.advance_mono(61_000);
        let start = std::time::Instant::now();
        while !host.account_pending().is_empty() {
            assert!(
                start.elapsed() < std::time::Duration::from_secs(5),
                "the host never ended it"
            );
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert!(host
            .allow_account(&new_key.public_key(), &EndpointId([3; 16]), Role::owner())
            .is_err());
        // Control `account-outage-cuts-off` ends it.
        assert!(has(&host));
    }

    struct Live {
        host: Host,
        clock: Arc<ManualClock>,
        expires_at: UnixTime,
        hosted: Connection,
        dialled: Connection,
    }

    /// A caller with a grant that expires in a minute, connected to the
    /// host over an in-memory pipe.
    async fn live() -> Live {
        let clock = Arc::new(ManualClock::new());
        let owner = OwnerRef([1; OwnerRef::LEN]);
        let config = HostConfig {
            name: "desk".into(),
            state_dir: None,
            owner,
            limits: Limits::DEFAULT,
            clock: clock.clone(),
            ticket_identity: None,
            streams: None,
        };
        let key = Arc::new(SoftwareKey::generate(&mut os_rng()));
        let (host, _events) = Host::new(key, config, CpaceExchangeFactory).unwrap();
        let caller = Caller::new(
            Arc::new(SoftwareKey::generate(&mut os_rng())),
            Arc::new(ManualClock::new()),
            Limits::DEFAULT,
        );
        let now = clock.now();
        let expires_at = UnixTime(now.0 + 60);
        let grant = NewGrant {
            identity: caller.identity(),
            name: "laptop".into(),
            role: Role::owner(),
            ways: mousse_net_core::route_select::WaySet::ALL,
            authorizing_owner: owner,
            expires_at: Some(expires_at),
            enrolled_by: None,
        };
        lock(&host.shared).grants.add(grant, now).unwrap();
        let (a, b) = tokio::io::duplex(1 << 16);
        let (hosted, dialled) = tokio::join!(
            host.accept(a, mousse_net_core::route_select::Way::Lan),
            caller.dial(b, host.identity())
        );
        Live {
            host,
            clock,
            expires_at,
            hosted: hosted.unwrap(),
            dialled: dialled.unwrap(),
        }
    }

    impl Live {
        /// The grant's expiry second arrives while the ticker is stopped.
        fn expire_without_the_ticker(&self) {
            self.host.shared.ticker_paused.store(true, Ordering::SeqCst);
            self.clock.freeze_at(self.expires_at);
        }
    }

    /// Once the grant expired, the connection it is live under reads no
    /// grant, though nothing swept the gate yet (the ticker is stopped): a
    /// stream accepted just before the expiry is not served after it.
    #[tokio::test]
    async fn an_expired_grant_is_not_the_grant_of_its_connection() {
        let live = live().await;
        let grant = live.host.grant_of(live.hosted.id());
        assert!(grant.is_some());
        live.expire_without_the_ticker();
        assert_eq!(live.host.grant_of(live.hosted.id()), None);
        assert!(live.host.live_grant(&grant.unwrap().identity).is_none());
    }

    #[tokio::test]
    async fn a_stream_after_the_grant_expired_is_refused_without_the_ticker() {
        let live = live().await;
        let before = live
            .dialled
            .open_stream(PriorityClass::Interactive, "terminal")
            .await
            .unwrap();
        before.writer.write(b"in time").await.unwrap();
        assert!(within("the first stream", live.hosted.accept_stream())
            .await
            .is_some());

        live.expire_without_the_ticker();
        let after = live
            .dialled
            .open_stream(PriorityClass::Interactive, "terminal")
            .await
            .unwrap();
        let _ = after.writer.write(b"too late").await;
        assert!(
            within("no second stream", live.hosted.accept_stream())
                .await
                .is_none(),
            "a stream was admitted under an expired grant"
        );
        assert_eq!(
            within("closed", live.hosted.closed()).await,
            CloseReason::Local(ErrorCode::GrantRevoked)
        );
        assert_eq!(
            within("closed", live.dialled.closed()).await,
            CloseReason::Peer(ErrorCode::GrantRevoked)
        );
        assert!(live.host.grants().is_empty());
    }

    impl Live {
        /// The caller opens a stream and the host takes it.
        async fn caller_opens_one(&self) {
            let stream = self
                .dialled
                .open_stream(PriorityClass::Interactive, "terminal")
                .await
                .unwrap();
            stream.writer.write(b"first").await.unwrap();
            assert!(within("the caller's stream", self.hosted.accept_stream())
                .await
                .is_some());
        }
    }

    #[tokio::test]
    async fn the_host_opens_no_stream_before_the_caller_opened_one() {
        let live = live().await;
        assert!(live
            .hosted
            .open_stream(PriorityClass::Interactive, "terminal")
            .await
            .is_err());
        live.caller_opens_one().await;
        let stream = live
            .hosted
            .open_stream(PriorityClass::Interactive, "terminal")
            .await
            .unwrap();
        stream.writer.write(b"from the host").await.unwrap();
        assert!(within("the host's stream", live.dialled.accept_stream())
            .await
            .is_some());
    }

    #[tokio::test]
    async fn the_host_opens_no_stream_under_an_expired_grant() {
        let live = live().await;
        live.caller_opens_one().await;
        live.expire_without_the_ticker();
        assert!(live
            .hosted
            .open_stream(PriorityClass::Interactive, "terminal")
            .await
            .is_err());
        assert_eq!(
            within("closed", live.dialled.closed()).await,
            CloseReason::Peer(ErrorCode::GrantRevoked)
        );
        assert!(live.host.grants().is_empty());
    }

    /// A host whose grants live in `state_dir`, and its events.
    fn host_in(state_dir: Option<PathBuf>) -> (Host, mpsc::UnboundedReceiver<HostEvent>) {
        let config = HostConfig {
            name: "desk".into(),
            state_dir,
            owner: OwnerRef([1; OwnerRef::LEN]),
            limits: Limits::DEFAULT,
            clock: Arc::new(ManualClock::new()),
            ticket_identity: None,
            streams: None,
        };
        let key = Arc::new(SoftwareKey::generate(&mut os_rng()));
        Host::new(key, config, CpaceExchangeFactory).unwrap()
    }

    fn fresh_dir(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "mousse-host-{tag}-{}",
            crate::store::hex(&crate::rng::random_bytes::<6>())
        ))
    }

    fn new_caller() -> Caller {
        Caller::new(
            Arc::new(SoftwareKey::generate(&mut os_rng())),
            Arc::new(ManualClock::new()),
            Limits::DEFAULT,
        )
    }

    /// Grant `identity` in memory, as an earlier pairing would have.
    fn grant(host: &Host, identity: IdentityPublicKey) -> GrantId {
        let mut inner = lock(&host.shared);
        let now = host.shared.clock.now();
        let new = NewGrant {
            identity,
            name: "laptop".into(),
            role: Role::owner(),
            ways: mousse_net_core::route_select::WaySet::ALL,
            authorizing_owner: host.shared.owner,
            expires_at: None,
            enrolled_by: None,
        };
        inner.grants.add(new, now).unwrap().0
    }

    fn ticket(host: &Host, kind: InvitationKind) -> Ticket {
        let created = host
            .invite(
                kind,
                vec!["tcp://127.0.0.1:1".into()],
                mousse_net_core::route_select::Way::Lan,
            )
            .unwrap();
        Ticket::from_fragment(&created.fragment).unwrap()
    }

    fn granted(host: &Host, identity: &IdentityPublicKey) -> bool {
        host.grants().iter().any(|g| g.identity == *identity)
    }

    async fn next_request(events: &mut mpsc::UnboundedReceiver<HostEvent>) -> ApprovalRequest {
        loop {
            match within("approval request", events.recv()).await {
                Some(HostEvent::ApprovalRequested(request)) => return request,
                Some(_) => continue,
                None => panic!("host events ended"),
            }
        }
    }

    type Joined = Result<(Connection, crate::caller::JoinOutcome), NetError>;

    /// Join `host` in person over an in-memory pipe; `on_request` runs
    /// when the owner is asked. Returns how the join ended.
    async fn join_in_person(
        host: &Host,
        events: &mut mpsc::UnboundedReceiver<HostEvent>,
        caller: &Caller,
        on_request: impl FnOnce(ApprovalRequest),
    ) -> Joined {
        let ticket = ticket(host, InvitationKind::InPerson);
        let (a, b) = tokio::io::duplex(1 << 16);
        let accepting = host.clone();
        let accept = tokio::spawn(async move {
            accepting
                .accept(a, mousse_net_core::route_select::Way::Lan)
                .await
        });
        let join = caller.join(b, &ticket, Arrival::InAppScan, "laptop");
        tokio::pin!(join);
        let request = tokio::select! {
            request = next_request(events) => request,
            _ = &mut join => panic!("the join ended before the owner was asked"),
        };
        on_request(request);
        let result = within("join", join).await;
        accept.abort();
        result
    }

    fn refused_with(result: &Joined, code: ErrorCode) -> bool {
        matches!(result, Err(NetError::Closed(CloseReason::Peer(c))) if *c == code)
    }

    /// Approve an in-person join of `host` while saves fail as `table` and
    /// `pending` plan, with the host's ticker stopped so nothing retries a
    /// save. Returns how the join ended and the joining device.
    async fn enroll_failing(
        host: &Host,
        events: &mut mpsc::UnboundedReceiver<HostEvent>,
        dir: &std::path::Path,
        table: &[crate::private::faults::Fault],
        pending: &[crate::private::faults::Fault],
    ) -> (Joined, IdentityPublicKey) {
        host.shared.ticker_paused.store(true, Ordering::SeqCst);
        let caller = new_caller();
        let store = GrantStore::in_dir(dir);
        let result = join_in_person(host, events, &caller, |request| {
            crate::private::faults::plan_replaces(store.path(), table);
            crate::private::faults::plan_replaces(store.pending_path(), pending);
            host.approve(&request).unwrap();
        })
        .await;
        (result, caller.identity())
    }

    /// A device granted earlier and saved.
    fn saved_grant(host: &Host) -> IdentityPublicKey {
        let other = SoftwareKey::generate(&mut os_rng()).public_key();
        grant(host, other);
        lock(&host.shared).persist().unwrap();
        other
    }

    /// The enrollment's save fails with the table before it in force: the
    /// record not written, or landed without its sync; the table not
    /// written, or landed without its sync; the clear not written. The
    /// pairing fails, the host keeps serving the grants it had, and a
    /// restart honors none of the failed enrollment.
    #[tokio::test]
    async fn a_failed_enrollment_is_honored_neither_now_nor_after_a_restart() {
        use crate::private::faults::Fault;
        let cases: [(&[Fault], &[Fault]); 5] = [
            (&[Fault::BeforeRename], &[]),
            (&[Fault::AfterRename], &[]),
            (&[Fault::None], &[Fault::BeforeRename]),
            (&[Fault::None], &[Fault::AfterRename]),
            (&[Fault::None, Fault::BeforeRename], &[]),
        ];
        for (pending, table) in cases {
            let dir = fresh_dir("failed");
            let (host, mut events) = host_in(Some(dir.clone()));
            let other = saved_grant(&host);
            let (result, identity) = enroll_failing(&host, &mut events, &dir, table, pending).await;
            assert!(
                refused_with(&result, ErrorCode::InternalError),
                "{pending:?} {table:?}: {:?}",
                result.err()
            );
            assert!(!granted(&host, &identity));
            assert!(lock(&host.shared).serving());
            drop(host);
            let (host, _events) = host_in(Some(dir.clone()));
            assert!(!granted(&host, &identity), "{pending:?} {table:?}");
            assert!(granted(&host, &other));
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// The clear landed but its sync failed: the enrollment is in force, as
    /// it would be after a restart, so the host keeps it but sends no
    /// `PAIRED` and serves nothing until a save works. Once the ticker
    /// saved, it serves again, and a restart keeps the enrollment.
    #[tokio::test]
    async fn an_unsettled_enrollment_is_kept_and_served_once_saved() {
        use crate::private::faults::Fault;
        let dir = fresh_dir("unsettled");
        let (host, mut events) = host_in(Some(dir.clone()));
        let other = new_caller();
        grant(&host, other.identity());
        lock(&host.shared).persist().unwrap();
        let (result, identity) = enroll_failing(
            &host,
            &mut events,
            &dir,
            &[],
            &[Fault::None, Fault::AfterRename],
        )
        .await;
        assert!(
            refused_with(&result, ErrorCode::InternalError),
            "{:?}",
            result.err()
        );
        assert!(granted(&host, &identity));
        assert!(!lock(&host.shared).serving());
        // Nothing is served meanwhile: no grant reads as live, for a
        // stream on a connection of this computer's own either.
        assert!(host.live_grant(&other.identity()).is_none());
        assert!(host.live_grant(&identity).is_none());
        let (a, b) = tokio::io::duplex(1 << 16);
        let (hosted, _dialled) = tokio::join!(
            host.accept(a, mousse_net_core::route_select::Way::Lan),
            other.dial(b, host.identity())
        );
        assert_eq!(
            within("refused", hosted.unwrap().closed()).await,
            CloseReason::Local(ErrorCode::InternalError)
        );

        host.shared.ticker_paused.store(false, Ordering::SeqCst);
        within("saved", async {
            while host.has_unsaved_changes() {
                tokio::time::sleep(ms(Limits::DEFAULT.io().clock_recheck_ms())).await;
            }
        })
        .await;
        assert!(lock(&host.shared).serving());
        assert!(host.live_grant(&other.identity()).is_some());
        let (a, b) = tokio::io::duplex(1 << 16);
        let (hosted, dialled) = tokio::join!(
            host.accept(a, mousse_net_core::route_select::Way::Lan),
            other.dial(b, host.identity())
        );
        let (hosted, dialled) = (hosted.unwrap(), dialled.unwrap());
        let stream = dialled
            .open_stream(PriorityClass::Interactive, "terminal")
            .await
            .unwrap();
        stream.writer.write(b"back").await.unwrap();
        assert!(within("served again", hosted.accept_stream())
            .await
            .is_some());

        drop((hosted, dialled, stream));
        drop(host);
        let (host, _events) = host_in(Some(dir.clone()));
        assert!(granted(&host, &identity));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The clear landed unsynced and the host stopped before any save
    /// worked: the restarted host has the enrollment, as the stopped one
    /// did, and serves.
    #[tokio::test]
    async fn an_unsettled_enrollment_is_in_force_after_a_restart() {
        use crate::private::faults::Fault;
        let dir = fresh_dir("unsettled-restart");
        let (host, mut events) = host_in(Some(dir.clone()));
        let (_, identity) = enroll_failing(
            &host,
            &mut events,
            &dir,
            &[Fault::None, Fault::BeforeRename],
            &[Fault::None, Fault::AfterRename],
        )
        .await;
        assert!(granted(&host, &identity));
        // The retry fails too.
        assert!(lock(&host.shared).persist().is_err());
        drop(host);
        let (host, _events) = host_in(Some(dir.clone()));
        assert!(granted(&host, &identity));
        assert!(lock(&host.shared).serving());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// In person: the owner says yes after the device's grant was removed
    /// (which closed its connection). The approval is refused and no grant
    /// comes back.
    #[tokio::test]
    async fn an_approval_after_the_grant_was_removed_enrolls_nothing() {
        let (host, mut events) = host_in(None);
        let caller = new_caller();
        let old = grant(&host, caller.identity());
        let result = join_in_person(&host, &mut events, &caller, |request| {
            assert!(host.remove_grant(old).unwrap());
            assert!(host.approve(&request).is_err());
        })
        .await;
        assert!(result.is_err());
        assert!(!granted(&host, &caller.identity()));
    }

    /// The code the host shows, typed as soon as it is shown.
    struct ShownCode(mpsc::UnboundedReceiver<HostEvent>);

    impl crate::caller::CodeEntry for ShownCode {
        async fn code(&mut self, _retry: Option<u8>) -> Option<String> {
            loop {
                if let HostEvent::ShowCode { code, .. } = self.0.recv().await? {
                    return Some(code.as_str().to_owned());
                }
            }
        }
    }

    /// With a send link: the device's final code confirmation passes the
    /// gate, then its grant is removed before the message is handled. The
    /// removal wins: no grant is made again.
    #[tokio::test]
    async fn a_code_confirmation_racing_the_grant_removal_enrolls_nothing() {
        let (host, events) = host_in(None);
        let caller = new_caller();
        let old = grant(&host, caller.identity());
        let ticket = ticket(&host, InvitationKind::SendLink);
        // The joiner's second pairing message is its confirmation.
        let removing = host.clone();
        let mut seen = 0;
        *host.shared.after_pairing_check.lock().unwrap() = Some(Box::new(move || {
            seen += 1;
            if seen < 2 {
                return false;
            }
            assert!(removing.remove_grant(old).unwrap());
            true
        }));
        let (a, b) = tokio::io::duplex(1 << 16);
        let accepting = host.clone();
        let accept = tokio::spawn(async move {
            accepting
                .accept(a, mousse_net_core::route_select::Way::Lan)
                .await
        });
        let mut codes = ShownCode(events);
        let result = within(
            "join",
            caller.join_with_code(b, &ticket, Arrival::Link, "laptop", &mut codes),
        )
        .await;
        accept.abort();
        assert!(result.is_err());
        assert!(host.shared.after_pairing_check.lock().unwrap().is_none());
        assert!(!granted(&host, &caller.identity()));
    }

    fn role(name: &str) -> Role {
        Role::new(name).unwrap()
    }

    /// The role and revision `identity`'s grant has in `host`.
    fn role_of(host: &Host, identity: &IdentityPublicKey) -> Option<(String, u64)> {
        host.grants()
            .into_iter()
            .find(|g| g.identity == *identity)
            .map(|g| (g.role.as_str().to_owned(), g.revision))
    }

    /// A caller granted in `host` (saved) and connected live to it.
    async fn connected(host: &Host) -> (Caller, GrantId, Connection, Connection) {
        let caller = new_caller();
        let id = grant(host, caller.identity());
        lock(&host.shared).persist().unwrap();
        let (a, b) = tokio::io::duplex(1 << 16);
        let (hosted, dialled) = tokio::join!(
            host.accept(a, mousse_net_core::route_select::Way::Lan),
            caller.dial(b, host.identity())
        );
        (caller, id, hosted.unwrap(), dialled.unwrap())
    }

    /// The next event that is not about approvals, codes or closed
    /// channels.
    async fn next_role_event(events: &mut mpsc::UnboundedReceiver<HostEvent>) -> HostEvent {
        loop {
            match within("host event", events.recv()).await {
                Some(e @ (HostEvent::RoleChanged { .. } | HostEvent::Enrolled { .. })) => return e,
                Some(_) => continue,
                None => panic!("host events ended"),
            }
        }
    }

    /// In person, the owner's answer chooses the role: the grant, the
    /// `PAIRED` the device gets and the enrollment event all carry it, not
    /// the invitation's.
    #[tokio::test]
    async fn an_in_person_answer_chooses_the_role_of_its_grant() {
        let (host, mut events) = host_in(None);
        let caller = new_caller();
        let created = host
            .invite_as(
                InvitationKind::InPerson,
                vec!["tcp://127.0.0.1:1".into()],
                mousse_net_core::route_select::Way::Lan,
                role("client"),
            )
            .unwrap();
        let ticket = Ticket::from_fragment(&created.fragment).unwrap();
        let (a, b) = tokio::io::duplex(1 << 16);
        let accepting = host.clone();
        let accept = tokio::spawn(async move {
            accepting
                .accept(a, mousse_net_core::route_select::Way::Lan)
                .await
        });
        let join = caller.join(b, &ticket, Arrival::InAppScan, "laptop");
        tokio::pin!(join);
        let request = tokio::select! {
            request = next_request(&mut events) => request,
            _ = &mut join => panic!("the join ended before the owner was asked"),
        };
        host.approve_as(&request, Some(role("member"))).unwrap();
        let (_conn, outcome) = within("join", join).await.unwrap();
        accept.abort();
        match outcome {
            crate::caller::JoinOutcome::Paired(paired) => {
                assert_eq!(paired.role.as_str(), "member")
            }
            other => panic!("not paired: {other:?}"),
        }
        assert_eq!(
            role_of(&host, &caller.identity()),
            Some(("member".into(), 1))
        );
        match next_role_event(&mut events).await {
            HostEvent::Enrolled { role, .. } => assert_eq!(role.as_str(), "member"),
            other => panic!("{other:?}"),
        }
    }

    /// `grant.add` with a role makes a grant with it; an existing grant is
    /// returned with its own role, never widened.
    #[tokio::test]
    async fn adding_a_grant_takes_its_role_and_never_changes_an_existing_one() {
        let (host, _events) = host_in(None);
        let device = SoftwareKey::generate(&mut os_rng()).public_key();
        let (made, already) = host
            .add_grant_as(
                device,
                "phone".into(),
                None,
                Some(role("viewer")),
                mousse_net_core::route_select::WaySet::ALL,
            )
            .unwrap();
        assert!(!already);
        assert_eq!(made.role.as_str(), "viewer");
        let (again, already) = host
            .add_grant_as(
                device,
                "phone".into(),
                None,
                Some(Role::owner()),
                mousse_net_core::route_select::WaySet::ALL,
            )
            .unwrap();
        assert!(already);
        assert_eq!((again.id, again.role.as_str()), (made.id, "viewer"));
        let (plain, _) = host
            .add_grant(
                device,
                "phone".into(),
                None,
                mousse_net_core::route_select::WaySet::ALL,
            )
            .unwrap();
        assert_eq!(plain.role.as_str(), "viewer");
    }

    /// A role edit is saved, then takes effect in place: same grant id,
    /// revision 2, on the connection that is open, whose streams go on, and
    /// a restart keeps it. Control `role-edit-cuts-calls`.
    #[tokio::test]
    async fn a_role_edit_is_saved_and_keeps_the_grant_and_its_connection() {
        let dir = fresh_dir("role-edit");
        let (host, mut events) = host_in(Some(dir.clone()));
        let (caller, id, hosted, dialled) = connected(&host).await;
        let call = dialled
            .open_stream(PriorityClass::Interactive, "terminal")
            .await
            .unwrap();
        call.writer.write(b"before").await.unwrap();
        let mut served = within("the call", hosted.accept_stream()).await.unwrap();
        assert_eq!(served.reader.read().await.unwrap().unwrap(), b"before");
        let (now, changed) = host.set_role(id, 1, role("viewer")).await.unwrap();
        assert!(changed);
        assert_eq!((now.id, now.role.as_str(), now.revision), (id, "viewer", 2));
        assert_eq!(host.grant_of(hosted.id()).as_ref(), Some(&now));
        call.writer.write(b"after").await.unwrap();
        let after = within("after the edit", served.reader.read()).await;
        assert_eq!(after.unwrap().unwrap(), b"after");
        assert!(!hosted.is_closing() && !dialled.is_closing());
        assert_eq!(
            next_role_event(&mut events).await,
            HostEvent::RoleChanged {
                grant: id,
                role: role("viewer"),
                revision: 2
            }
        );
        drop(host);
        let (host, _events) = host_in(Some(dir.clone()));
        assert_eq!(
            role_of(&host, &caller.identity()),
            Some(("viewer".into(), 2))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A stale revision changes nothing and closes nothing; the same role
    /// at the current revision is no change.
    #[tokio::test]
    async fn a_stale_role_edit_changes_nothing() {
        let (host, _events) = host_in(None);
        let (caller, id, _hosted, dialled) = connected(&host).await;
        assert!(host.set_role(id, 1, role("viewer")).await.unwrap().1);
        assert!(matches!(
            host.set_role(id, 1, Role::owner()).await,
            Err(RoleEditError::RevisionConflict)
        ));
        assert_eq!(
            role_of(&host, &caller.identity()),
            Some(("viewer".into(), 2))
        );
        let (now, changed) = host.set_role(id, 2, role("viewer")).await.unwrap();
        assert!(!changed);
        assert_eq!(now.revision, 2);
        assert!(matches!(
            host.set_role(GrantId(999), 1, role("viewer")).await,
            Err(RoleEditError::NoGrant)
        ));
        drop(dialled);
    }

    /// The save fails with the old table in place: nothing changes, in
    /// memory, on disk or on the wire.
    #[tokio::test]
    async fn a_role_edit_whose_save_failed_changes_nothing() {
        use crate::private::faults::{plan_replaces, Fault};
        let dir = fresh_dir("role-not-saved");
        let (host, _events) = host_in(Some(dir.clone()));
        let (caller, id, hosted, dialled) = connected(&host).await;
        plan_replaces(GrantStore::in_dir(&dir).path(), &[Fault::BeforeRename]);
        assert!(matches!(
            host.set_role(id, 1, role("viewer")).await,
            Err(RoleEditError::NotSaved(_))
        ));
        assert_eq!(
            role_of(&host, &caller.identity()),
            Some(("owner".into(), 1))
        );
        let stream = dialled
            .open_stream(PriorityClass::Interactive, "terminal")
            .await
            .unwrap();
        stream.writer.write(b"still").await.unwrap();
        assert!(within("still served", hosted.accept_stream())
            .await
            .is_some());
        drop(host);
        let (host, _events) = host_in(Some(dir.clone()));
        assert_eq!(
            role_of(&host, &caller.identity()),
            Some(("owner".into(), 1))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The save's outcome is unknown (the rename landed, its sync failed):
    /// the edit is not acknowledged, the grant is served under neither role
    /// (its connection closes, a new one is refused, it has no served
    /// grant) until the stored table is read back, and then under the
    /// stored role.
    #[tokio::test]
    async fn a_role_edit_with_an_unknown_outcome_serves_neither_role_until_read_back() {
        use crate::private::faults::{plan_replaces, Fault};
        let dir = fresh_dir("role-unsettled");
        let (host, mut events) = host_in(Some(dir.clone()));
        host.shared.ticker_paused.store(true, Ordering::SeqCst);
        let (caller, id, _hosted, dialled) = connected(&host).await;
        plan_replaces(GrantStore::in_dir(&dir).path(), &[Fault::AfterRename]);
        assert!(matches!(
            host.set_role(id, 1, role("viewer")).await,
            Err(RoleEditError::Unsettled(_))
        ));
        assert!(within("closed", dialled.closed()).await != CloseReason::PipeClosed);
        assert!(host.live_grant(&caller.identity()).is_none());
        let (a, b) = tokio::io::duplex(1 << 16);
        let (hosted, _dialled) = tokio::join!(
            host.accept(a, mousse_net_core::route_select::Way::Lan),
            caller.dial(b, host.identity())
        );
        let hosted = hosted.unwrap();
        assert_eq!(host.grant_of(hosted.id()), None);
        assert_eq!(
            within("refused", hosted.closed()).await,
            CloseReason::Local(ErrorCode::InternalError)
        );

        host.shared.ticker_paused.store(false, Ordering::SeqCst);
        assert_eq!(
            next_role_event(&mut events).await,
            HostEvent::RoleChanged {
                grant: id,
                role: role("viewer"),
                revision: 2
            }
        );
        let served = host.live_grant(&caller.identity()).unwrap();
        assert_eq!((served.role.as_str(), served.revision), ("viewer", 2));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A removal signed by a device whose owner grant was narrowed is
    /// refused: a fresh one, one signed before the edit, and a resend of a
    /// journaled one, which is refused before the journal is looked at.
    #[tokio::test]
    async fn a_demoted_signer_cannot_remove() {
        use mousse_net_core::removal::{Removal, RemovalId, RemovalResult};
        let (host, _events) = host_in(None);
        let admin = SoftwareKey::generate(&mut os_rng());
        let admin_grant = grant(&host, admin.public_key());
        let target = new_caller();
        let target_grant = grant(&host, target.identity());
        let signed = |id: u8| {
            let record = Removal {
                signer: admin.public_key(),
                recipient: host.identity(),
                removed: target.identity(),
                grant: target_grant,
                id: RemovalId([id; 16]),
                issued_at: host.shared.clock.now(),
            };
            SignedRemoval::sign(record, &admin).unwrap()
        };
        let earlier = signed(1);
        let journaled = Journaled {
            record_hash: earlier.record_hash(),
            result: RemovalResult::Applied,
        };
        assert!(
            host.set_role(admin_grant, 1, role("member"))
                .await
                .unwrap()
                .1
        );
        for (removal, known) in [
            (signed(2), None),
            (earlier.clone(), None),
            (earlier, Some(journaled)),
        ] {
            let applied = host
                .apply_removal(&removal, 3600, |_| known, |_| Ok(()))
                .unwrap();
            assert_eq!(applied.decision, Decision::Refuse);
        }
        assert!(granted(&host, &target.identity()));
    }

    /// A signer promoted to owner by an edit whose save's outcome is
    /// unknown holds no served owner grant: its removal is refused although
    /// the table in memory says owner.
    #[tokio::test]
    async fn a_signer_whose_promotion_has_not_settled_cannot_remove() {
        use crate::private::faults::{plan_replaces, Fault};
        use mousse_net_core::removal::{Removal, RemovalId};
        let dir = fresh_dir("role-unsettled-signer");
        let (host, _events) = host_in(Some(dir.clone()));
        host.shared.ticker_paused.store(true, Ordering::SeqCst);
        let admin = SoftwareKey::generate(&mut os_rng());
        let (admin_grant, _) = host
            .add_grant_as(
                admin.public_key(),
                "tablet".into(),
                None,
                Some(role("member")),
                mousse_net_core::route_select::WaySet::ALL,
            )
            .unwrap();
        let target = new_caller();
        let target_grant = grant(&host, target.identity());
        lock(&host.shared).persist().unwrap();
        plan_replaces(GrantStore::in_dir(&dir).path(), &[Fault::AfterRename]);
        assert!(matches!(
            host.set_role(admin_grant.id, 1, Role::owner()).await,
            Err(RoleEditError::Unsettled(_))
        ));
        assert_eq!(
            role_of(&host, &admin.public_key()),
            Some(("owner".into(), 2))
        );
        let record = Removal {
            signer: admin.public_key(),
            recipient: host.identity(),
            removed: target.identity(),
            grant: target_grant,
            id: RemovalId([3; 16]),
            issued_at: host.shared.clock.now(),
        };
        let removal = SignedRemoval::sign(record, &admin).unwrap();
        let applied = host
            .apply_removal(&removal, 3600, |_| None, |_| Ok(()))
            .unwrap();
        assert_eq!(applied.decision, Decision::Refuse);
        assert!(granted(&host, &target.identity()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A signed removal whose save fails sets the admission fence under
    /// the lock it saved under: a role edit after it is refused as paused,
    /// before the caller pauses networking, and changes nothing.
    #[tokio::test]
    async fn a_role_edit_after_a_removal_failed_to_save_is_paused() {
        use crate::private::faults::{plan_replaces, Fault};
        use mousse_net_core::removal::{Removal, RemovalId, RemovalResult};
        let dir = fresh_dir("role-edit-paused");
        let (host, _events) = host_in(Some(dir.clone()));
        host.shared.ticker_paused.store(true, Ordering::SeqCst);
        let admin = SoftwareKey::generate(&mut os_rng());
        host.add_grant_as(
            admin.public_key(),
            "tablet".into(),
            None,
            None,
            mousse_net_core::route_select::WaySet::ALL,
        )
        .unwrap();
        let target = new_caller();
        let target_grant = grant(&host, target.identity());
        let other = new_caller();
        let other_grant = grant(&host, other.identity());
        lock(&host.shared).persist().unwrap();
        let record = Removal {
            signer: admin.public_key(),
            recipient: host.identity(),
            removed: target.identity(),
            grant: target_grant,
            id: RemovalId([4; 16]),
            issued_at: host.shared.clock.now(),
        };
        let removal = SignedRemoval::sign(record, &admin).unwrap();
        plan_replaces(GrantStore::in_dir(&dir).path(), &[Fault::BeforeRename]);
        let applied = host
            .apply_removal(&removal, 3600, |_| None, |_| Ok(()))
            .unwrap();
        assert_eq!(applied.decision.result(), RemovalResult::Applied);
        assert!(applied.saved.is_err());
        assert!(host.fence_set());
        assert!(matches!(
            host.set_role(other_grant, 1, role("viewer")).await,
            Err(RoleEditError::Paused)
        ));
        assert_eq!(role_of(&host, &other.identity()), Some(("owner".into(), 1)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A grant for a connection's peer is refused while networking is
    /// paused, checked under the lock a failed removal sets the fence
    /// under; the connection stays live and nothing is granted.
    #[tokio::test]
    async fn a_connected_grant_is_refused_while_paused() {
        let (host, _events) = host_in(None);
        let (_caller, _id, hosted, _dialled) = connected(&host).await;
        let other = new_caller();
        host.set_fence(true);
        assert!(matches!(
            host.add_grant_connected(
                &hosted,
                false,
                other.identity(),
                "x".into(),
                role("viewer"),
                mousse_net_core::route_select::WaySet::ALL
            ),
            Err(ConnectedGrantError::Paused)
        ));
        assert!(host.live_grant(&other.identity()).is_none());
    }

    /// The peer's `GOAWAY` makes its connection closing at once, before the
    /// driver is done and while the gate still reads live: no grant is
    /// committed on it, nor is the grant it is live under answered.
    #[tokio::test]
    async fn no_grant_is_made_or_answered_on_a_connection_the_peer_is_closing() {
        let (host, _events) = host_in(None);
        let (caller, _id, hosted, dialled) = connected(&host).await;
        dialled.close(ErrorCode::NoError);
        within("closing", async {
            while !hosted.is_closing() {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await;
        let other = new_caller();
        assert!(matches!(
            host.add_grant_connected(
                &hosted,
                false,
                other.identity(),
                "x".into(),
                role("viewer"),
                mousse_net_core::route_select::WaySet::ALL
            ),
            Err(ConnectedGrantError::Closing)
        ));
        assert!(host.live_grant(&other.identity()).is_none());
        assert!(matches!(
            host.add_grant_connected(
                &hosted,
                true,
                caller.identity(),
                "x".into(),
                role("viewer"),
                mousse_net_core::route_select::WaySet::ALL
            ),
            Err(ConnectedGrantError::Closing)
        ));
    }

    /// The grant an inbound connection is live under is answered only once
    /// the table is saved: after an earlier save failed, a failing save
    /// answers `NotSaved`, and the next one saves what was pending.
    #[tokio::test]
    async fn an_existing_grant_is_answered_only_once_the_table_is_saved() {
        use crate::private::faults::{plan_replaces, Fault};
        let dir = fresh_dir("connected-unsaved");
        let (host, _events) = host_in(Some(dir.clone()));
        host.shared.ticker_paused.store(true, Ordering::SeqCst);
        let (caller, id, hosted, _dialled) = connected(&host).await;
        let store = GrantStore::in_dir(&dir);
        let other = new_caller();
        plan_replaces(store.path(), &[Fault::BeforeRename]);
        assert!(host
            .add_grant_as(
                other.identity(),
                "other".into(),
                None,
                None,
                mousse_net_core::route_select::WaySet::ALL
            )
            .is_err());
        plan_replaces(store.path(), &[Fault::BeforeRename]);
        assert!(matches!(
            host.add_grant_connected(
                &hosted,
                true,
                caller.identity(),
                "x".into(),
                role("viewer"),
                mousse_net_core::route_select::WaySet::ALL
            ),
            Err(ConnectedGrantError::NotSaved(_))
        ));
        let (grant, already) = host
            .add_grant_connected(
                &hosted,
                true,
                caller.identity(),
                "x".into(),
                role("viewer"),
                mousse_net_core::route_select::WaySet::ALL,
            )
            .unwrap();
        assert_eq!((grant.id, already), (id, true));
        let stored = store.load().unwrap();
        assert!(stored
            .live_grant(&other.identity(), host.shared.clock.now())
            .is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
