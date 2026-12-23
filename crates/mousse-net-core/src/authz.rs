//! Step 2: what a connection may do, decided after TLS (step 1) on the host
//! endpoint, from that endpoint's grant table.
//!
//! A connection gets one of:
//! - **live** — the peer identity has a live grant and no local denial. The
//!   connection is bound to that grant and may open channels;
//! - **join-only** — no grant, but the peer showed a valid ticket proof.
//!   Pairing messages only, no streams, no RPC;
//! - **closed** — anything else.
//!
//! Every connection arrives on a way ([`Arrival`]): a LAN, tailnet or public
//! address, the owner's tunnel, the SSH pipe, a relay or a direct QUIC path.
//! A grant lets its device in on its own ways only
//! ([`crate::grants::Grant::ways`]). A granted peer on any other way is
//! refused with `ROUTE_NOT_ALLOWED` at once, unless an invitation of that
//! way is open: then it waits for a proof like a peer with no grant (it may
//! be pairing again on that way), and is refused with `ROUTE_NOT_ALLOWED`
//! if none comes.
//!
//! A peer with no grant has [`Limits::join_proof_wait_ms`] to send a
//! `JOIN_PROOF`.
//! Until then only `HELLO`, keepalive, `GOAWAY` and `JOIN_PROOF` are allowed.
//!
//! A granted peer may still send one `JOIN_PROOF`, before any stream: the
//! host answers it, and a valid proof for an open invitation makes the
//! connection join-only until enrollment replaces the grant.
//!
//! The caller has its own gate, [`CallerGate`]: it accepts nothing from the
//! host on streams until the host has said `AUTHORIZED {live}` (or `PAIRED`
//! has made a join-only connection live). A caller that sent a `JOIN_PROOF`
//! takes a first `AUTHORIZED {live}` as step 2's notice and waits for the
//! host's answer to the proof: the next `AUTHORIZED`, or `PAIRED` when the
//! host's grant came from that proof's invitation. On the host, `JOIN_DIRECT`
//! (Pair with IP) follows the `JOIN_PROOF` rows; on a pinned caller it counts
//! as the proof.
//!
//! An unpinned Pair with IP connection starts the caller gate in its own
//! **pairing-only** state ([`CallerGate::pairing_only`]): no stream ever,
//! and live only when the pairing layer says so after it verified the
//! host's confirmation and `PAIRED`.
//!
//! **Grants point one way.** The host's grant lets the caller use the host;
//! it says nothing about what the host may do on the caller. A live caller
//! accepts streams the host opens, but before it dispatches any privileged
//! operation on one it asks its own endpoint's grant table
//! ([`CallerGate::host_stream_authority`]). The caller opening the first
//! stream is an ordering rule only.

use crate::control::{AuthorizedState, ControlMessage};
use crate::grants::{allows, GrantId, GrantTable, Role};
use crate::identity::IdentityPublicKey;
use crate::limits::Limits;
use crate::pairing::{AttemptId, InvitationId};
use crate::route_select::Way;
use crate::time::{Millis, UnixTime};
use crate::{ConnectionId, ErrorCode};

/// How a connection arrived, as step 2 needs it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Arrival {
    /// The way it came in on.
    pub way: Way,
    /// An invitation of that way is open here, so a granted peer whose
    /// grant does not allow the way may be pairing again on it.
    pub pairing_open: bool,
    /// An invitation of any way is open here: a denied peer may be pairing
    /// again with one made since.
    pub invited: bool,
}

impl Arrival {
    /// A connection on `way`, with no invitation of that way open.
    pub fn on(way: Way) -> Self {
        Self {
            way,
            pairing_open: false,
            invited: false,
        }
    }
}

/// The step 2 decision at connection time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step2 {
    /// A live grant.
    Live {
        /// The grant.
        grant: GrantId,
        /// Its role.
        role: Role,
    },
    /// A provisional grant (Pair with IP, wire.md 10.9): bind to it and say
    /// live; the first stream frame commits it.
    Provisional {
        /// The provisional grant.
        grant: GrantId,
        /// Its role.
        role: Role,
    },
    /// No grant: wait for a join proof.
    AwaitJoinProof,
    /// A grant that does not allow the connection's way, while an
    /// invitation of that way is open: wait for a join proof, and refuse
    /// with `ROUTE_NOT_ALLOWED` if none comes.
    AwaitJoinProofOffRoute {
        /// The grant that does not allow the way.
        grant: GrantId,
    },
    /// The peer's grant does not allow the connection's way: refuse now
    /// with `ROUTE_NOT_ALLOWED`.
    RouteNotAllowed {
        /// That grant.
        grant: GrantId,
    },
    /// Refuse now.
    Close(ErrorCode),
}

/// Decide step 2 for a verified peer identity on a connection that
/// arrived as `arrival`.
pub fn decide(
    grants: &GrantTable,
    peer: &IdentityPublicKey,
    arrival: Arrival,
    now: UnixTime,
) -> Step2 {
    if grants.is_denied(peer) {
        return if arrival.invited {
            Step2::AwaitJoinProof
        } else {
            Step2::Close(ErrorCode::NotAuthorized)
        };
    }
    // The pairing's grant, else the account's: the first whose ways include
    // this one, so neither takes away a way the other gives. When none
    // does, the first is what refuses.
    let found = match grants.provisional_grant(peer, now) {
        Some(grant) => Some((grant, true)),
        None => grants
            .live_grants(peer, now)
            .find(|g| allows(g.ways, arrival.way))
            .or_else(|| grants.live_grant(peer, now))
            .map(|g| (g, false)),
    };
    match found {
        Some((grant, _)) if !allows(grant.ways, arrival.way) => {
            if arrival.pairing_open {
                Step2::AwaitJoinProofOffRoute { grant: grant.id }
            } else {
                Step2::RouteNotAllowed { grant: grant.id }
            }
        }
        Some((grant, true)) => Step2::Provisional {
            grant: grant.id,
            role: grant.role.clone(),
        },
        Some((grant, false)) => Step2::Live {
            grant: grant.id,
            role: grant.role.clone(),
        },
        // A client app on this computer's Plus account the owner has not
        // allowed here yet waits like any device with no grant: it may
        // still pair. Its refusal says why ([`ConnectionGate`]).
        None => Step2::AwaitJoinProof,
    }
}

/// The kind of inbound traffic, as the gate sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Traffic {
    /// `PING` or `PONG`.
    Keepalive,
    /// `HELLO`.
    Hello,
    /// `GOAWAY`.
    GoAway,
    /// `JOIN_PROOF` or `JOIN_DIRECT`: both follow the same rows (wire.md 8).
    JoinProof,
    /// `CODE_EXCHANGE` or `CODE_ABORT`.
    Pairing,
    /// Any stream frame: `OPEN`, `DATA`, `CREDIT`, `FIN`, `RESET`. This is
    /// where RPC and every other channel lives.
    Stream,
    /// A control message the host never accepts from a caller
    /// (`AUTHORIZED`, `PAIRED`).
    HostOnly,
}

impl Traffic {
    /// The class of a control message received by the host.
    pub fn of(message: &ControlMessage) -> Traffic {
        match message {
            ControlMessage::Hello { .. } => Traffic::Hello,
            ControlMessage::JoinProof { .. } | ControlMessage::JoinDirect { .. } => {
                Traffic::JoinProof
            }
            ControlMessage::CodeExchange { .. } | ControlMessage::CodeAbort { .. } => {
                Traffic::Pairing
            }
            ControlMessage::Authorized { .. }
            | ControlMessage::AuthorizedDirect { .. }
            | ControlMessage::AuthorizedRole { .. }
            | ControlMessage::Paired { .. } => Traffic::HostOnly,
        }
    }
}

/// What to do with inbound traffic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Process it.
    Allow,
    /// Drop it silently.
    Ignore,
    /// Close the connection with this code.
    Close(ErrorCode),
    /// The first stream frame on a connection bound to a provisional grant
    /// (wire.md 8.1): have the grant committed
    /// ([`crate::pairing::DirectHostPairing::on_first_stream`]), call
    /// [`ConnectionGate::committed`] on every connection the host lists,
    /// then check the frame again; if the commit closed the connection,
    /// drop it. Nothing on the stream runs before.
    Commit(GrantId),
}

/// A connection's step 2 state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GateState {
    /// No grant yet; a join proof is due by `deadline`.
    AwaitingJoinProof {
        /// Monotonic deadline.
        deadline: Millis,
    },
    /// Pairing only, for this invitation.
    JoinOnly {
        /// The invitation the proof was for.
        invitation: InvitationId,
    },
    /// Normal channels under this grant.
    Live {
        /// The grant this connection is bound to.
        grant: GrantId,
    },
    /// Closed with this code.
    Closed(ErrorCode),
}

/// The host-side gate for one connection.
#[derive(Clone, Debug)]
pub struct ConnectionGate {
    conn: ConnectionId,
    peer: IdentityPublicKey,
    /// The way the connection came in on.
    way: Way,
    /// The peer's grant does not allow that way: what refuses it is
    /// `ROUTE_NOT_ALLOWED`, and this is the grant.
    off_route: Option<GrantId>,
    state: GateState,
    /// A `JOIN_PROOF` was let through on this connection.
    proof_seen: bool,
    /// A stream frame was let through on this connection.
    stream_seen: bool,
    /// Live under a provisional grant that has not committed (wire.md 8.1).
    provisional: bool,
    /// On the connection a direct enrollment ran on, the attempt whose
    /// `CODE_ABORT` may still cancel the provisional grant.
    cancel_attempt: Option<AttemptId>,
    /// The host holds this connection after a lookup that found nothing
    /// (wire.md 10.9), until it closes it.
    held: bool,
    /// The peer is a client app on this computer's Plus account waiting for
    /// the owner's Allow (account trust §15): a refusal for anything but a
    /// join proof says `AWAITING_APPROVAL`.
    awaiting_approval: bool,
    /// It opened that way (only then does [`ConnectionGate::refresh_refusal`]
    /// change anything).
    opened_awaiting: bool,
    /// Allowed while this connection waited: told `CANCELLED`.
    allowed_meanwhile: bool,
    /// Nothing links the peer to this device any more: what it is told
    /// instead of `NOT_AUTHORIZED` ([`ConnectionGate::set_unlinked`]).
    unlinked: Option<ErrorCode>,
}

impl ConnectionGate {
    /// Run step 2 for a new connection whose certificate passed step 1. A
    /// live result binds the connection, with its way, to its grant in
    /// `grants`. Uses the default limits; see
    /// [`ConnectionGate::open_with_limits`].
    pub fn open(
        conn: ConnectionId,
        peer: IdentityPublicKey,
        arrival: Arrival,
        grants: &mut GrantTable,
        now: UnixTime,
        mono: Millis,
    ) -> Self {
        Self::open_with_limits(conn, peer, arrival, grants, now, mono, &Limits::DEFAULT)
    }

    /// [`ConnectionGate::open`] with other limits.
    pub fn open_with_limits(
        conn: ConnectionId,
        peer: IdentityPublicKey,
        arrival: Arrival,
        grants: &mut GrantTable,
        now: UnixTime,
        mono: Millis,
        limits: &Limits,
    ) -> Self {
        let mut provisional = false;
        let mut off_route = None;
        let way = arrival.way;
        let bound = |r: Result<(), crate::grants::GrantError>| match r {
            Ok(()) => None,
            Err(crate::grants::GrantError::RouteNotAllowed) => {
                Some(GateState::Closed(ErrorCode::RouteNotAllowed))
            }
            Err(_) => Some(GateState::Closed(ErrorCode::NotAuthorized)),
        };
        let state = match decide(grants, &peer, arrival, now) {
            Step2::Live { grant, .. } => {
                bound(grants.bind(conn, grant, way, now)).unwrap_or(GateState::Live { grant })
            }
            Step2::Provisional { grant, .. } => bound(grants.bind(conn, grant, way, now))
                .unwrap_or_else(|| {
                    provisional = true;
                    GateState::Live { grant }
                }),
            Step2::AwaitJoinProof => GateState::AwaitingJoinProof {
                deadline: mono.plus(limits.join_proof_wait_ms()),
            },
            Step2::AwaitJoinProofOffRoute { grant } => {
                off_route = Some(grant);
                GateState::AwaitingJoinProof {
                    deadline: mono.plus(limits.join_proof_wait_ms()),
                }
            }
            Step2::RouteNotAllowed { grant } => {
                off_route = Some(grant);
                GateState::Closed(ErrorCode::RouteNotAllowed)
            }
            Step2::Close(code) => GateState::Closed(code),
        };
        let awaiting_approval = matches!(state, GateState::AwaitingJoinProof { .. })
            && off_route.is_none()
            && grants.is_account_pending(&peer);
        Self {
            conn,
            peer,
            way,
            off_route,
            state,
            proof_seen: false,
            stream_seen: false,
            provisional,
            cancel_attempt: None,
            held: false,
            awaiting_approval,
            opened_awaiting: awaiting_approval,
            allowed_meanwhile: false,
            unlinked: None,
        }
    }

    /// The code that refuses a peer with no grant: `ROUTE_NOT_ALLOWED` for
    /// one whose grant does not allow this way, what is said of an earlier
    /// link ([`ConnectionGate::set_unlinked`]), `AWAITING_APPROVAL` for an
    /// account phone waiting for Allow, else `NOT_AUTHORIZED`.
    fn refusal(&self) -> ErrorCode {
        // Must-fail control (tests only): waiting for Allow hides that the
        // pairing ended.
        let first = !cfg!(mousse_control = "waiting-hides-end");
        if self.off_route.is_some() {
            ErrorCode::RouteNotAllowed
        } else if let Some(code) = self.unlinked.filter(|_| first) {
            code
        } else if self.allowed_meanwhile {
            ErrorCode::Cancelled
        } else if self.awaiting_approval {
            ErrorCode::AwaitingApproval
        } else {
            self.unlinked.unwrap_or(ErrorCode::NotAuthorized)
        }
    }

    /// What a peer whose link with this device ended is told if it is
    /// refused (`NOT_PAIRED`, `SIGNED_OUT` or `KEPT_OUT`), also when it waits
    /// for Allow; `None` leaves what it would hear otherwise. Call it when the connection registers and right
    /// before [`ConnectionGate::check`] or [`ConnectionGate::on_timeout`].
    pub fn set_unlinked(&mut self, code: Option<ErrorCode>) {
        self.unlinked = code;
    }

    /// With no invitation open, a peer whose link with this device ended has
    /// no proof to bring: it is refused with `code` when the connection
    /// registers, also when it was refused at the door (a denied one).
    pub fn refuse_unlinked(&mut self, code: ErrorCode) {
        if matches!(
            self.state,
            GateState::AwaitingJoinProof { .. } | GateState::Closed(ErrorCode::NotAuthorized)
        ) {
            self.state = GateState::Closed(code);
        }
    }

    /// For a connection that opened as an account phone waiting for Allow
    /// (account trust §15): what it is told if it is refused now, read
    /// from `grants` at that moment. Still waiting: `AWAITING_APPROVAL`;
    /// allowed meanwhile: `CANCELLED` (this connection has no grant; the
    /// next one does); blocked or gone: `NOT_AUTHORIZED`. Other connections
    /// are not touched. Call it right before [`ConnectionGate::check`] or
    /// [`ConnectionGate::on_timeout`].
    pub fn refresh_refusal(&mut self, grants: &GrantTable, now: UnixTime) {
        if self.opened_awaiting {
            self.awaiting_approval = grants.is_account_pending(&self.peer);
            self.allowed_meanwhile =
                !self.awaiting_approval && grants.live_grant(&self.peer, now).is_some();
        }
    }

    /// The connection.
    pub fn conn(&self) -> ConnectionId {
        self.conn
    }

    /// The peer identity from step 1.
    pub fn peer(&self) -> &IdentityPublicKey {
        &self.peer
    }

    /// The way the connection came in on.
    pub fn way(&self) -> Way {
        self.way
    }

    /// The peer's grant that does not allow this way, when that is why the
    /// connection is (or will be) refused.
    pub fn off_route(&self) -> Option<GrantId> {
        self.off_route
    }

    /// The current state.
    pub fn state(&self) -> &GateState {
        &self.state
    }

    /// Live under a provisional grant that has not committed yet.
    pub fn is_provisional(&self) -> bool {
        self.provisional && !self.held && matches!(self.state, GateState::Live { .. })
    }

    /// Check an inbound control message: [`ConnectionGate::check`] for its
    /// class, except the one `CODE_ABORT` a live gate lets through
    /// (wire.md 8.1): the abort of the attempt that enrolled this connection,
    /// while its provisional grant has not committed.
    pub fn check_message(&mut self, message: &ControlMessage) -> Verdict {
        if let ControlMessage::CodeAbort { attempt, .. } = message {
            if self.is_provisional() && self.cancel_attempt == Some(*attempt) {
                return Verdict::Allow;
            }
        }
        self.check(Traffic::of(message))
    }

    /// Check inbound traffic. A `Close` verdict also closes the gate.
    pub fn check(&mut self, traffic: Traffic) -> Verdict {
        use Traffic::*;
        let verdict = match (&self.state, traffic) {
            (GateState::Closed(_), _) => Verdict::Ignore,
            (_, Keepalive | Hello | GoAway) => Verdict::Allow,
            // Held after a miss: nothing else counts until the close.
            _ if self.held => Verdict::Ignore,
            (_, HostOnly) => Verdict::Close(ErrorCode::ProtocolError),
            // One proof per connection (wire.md 8): `JOIN_PROOF` and
            // `JOIN_DIRECT` share it, even before the host admits either.
            (GateState::AwaitingJoinProof { .. }, JoinProof) if !self.proof_seen => Verdict::Allow,
            (GateState::AwaitingJoinProof { .. }, JoinProof) => {
                Verdict::Close(ErrorCode::ProtocolError)
            }
            #[cfg(not(any(mousse_control = "break-authz", mousse_control = "admit-ungranted")))]
            (GateState::AwaitingJoinProof { .. }, Pairing | Stream) => {
                Verdict::Close(self.refusal())
            }
            // Must-fail controls: a connection with no grant, awaiting a
            // proof, may open streams.
            #[cfg(any(mousse_control = "break-authz", mousse_control = "admit-ungranted"))]
            (GateState::AwaitingJoinProof { .. }, Stream) => Verdict::Allow,
            #[cfg(any(mousse_control = "break-authz", mousse_control = "admit-ungranted"))]
            (GateState::AwaitingJoinProof { .. }, Pairing) => {
                Verdict::Close(ErrorCode::NotAuthorized)
            }
            (GateState::JoinOnly { .. }, Pairing) => Verdict::Allow,
            (GateState::JoinOnly { .. }, JoinProof) => Verdict::Close(ErrorCode::ProtocolError),
            #[cfg(not(mousse_control = "join-only-streams"))]
            (GateState::JoinOnly { .. }, Stream) => Verdict::Close(ErrorCode::NotAuthorized),
            // Must-fail control: a join-only connection may open streams.
            #[cfg(mousse_control = "join-only-streams")]
            (GateState::JoinOnly { .. }, Stream) => Verdict::Allow,
            // A granted device may send one proof, before any stream: the
            // host answers it, and a valid one starts a pairing that
            // replaces the grant (wire.md 8).
            (GateState::Live { .. }, JoinProof) if !self.proof_seen && !self.stream_seen => {
                Verdict::Allow
            }
            (GateState::Live { .. }, JoinProof) => Verdict::Close(ErrorCode::ProtocolError),
            // A late pairing message means nothing on a live connection.
            (GateState::Live { .. }, Pairing) => Verdict::Ignore,
            // Nothing runs under a provisional grant: the first stream frame
            // commits it first (wire.md 8.1).
            (GateState::Live { grant }, Stream) if self.provisional => Verdict::Commit(*grant),
            (GateState::Live { .. }, Stream) => Verdict::Allow,
        };
        match (verdict, traffic) {
            (Verdict::Allow, JoinProof) => self.proof_seen = true,
            (Verdict::Allow, Stream) => self.stream_seen = true,
            _ => {}
        }
        if let Verdict::Close(code) = verdict {
            self.state = GateState::Closed(code);
        }
        verdict
    }

    /// The pairing state machine admitted this connection
    /// ([`crate::pairing::HostAction::AdmittedJoinOnly`]), from awaiting a
    /// proof or from live (a granted device pairing again).
    pub fn admit_join_only(&mut self, invitation: InvitationId) {
        if matches!(
            self.state,
            GateState::AwaitingJoinProof { .. } | GateState::Live { .. }
        ) {
            self.state = GateState::JoinOnly { invitation };
        }
    }

    /// Pairing enrolled the device and bound this connection to `grant`
    /// ([`crate::pairing::HostAction::Enrolled`]).
    pub fn promote(&mut self, grant: GrantId) {
        if matches!(self.state, GateState::JoinOnly { .. }) {
            self.state = GateState::Live { grant };
            self.off_route = None;
        }
    }

    /// A direct pairing bound this connection to `grant`
    /// ([`crate::pairing::DirectHostAction::Enrolled`] or
    /// [`crate::pairing::DirectHostAction::Bound`]): it is live under it, and
    /// while `provisional` its first stream frame commits it first. On the
    /// enrolled connection `cancel_attempt` is the attempt whose
    /// `CODE_ABORT` may still cancel it.
    pub fn bind_direct(
        &mut self,
        grant: GrantId,
        provisional: bool,
        cancel_attempt: Option<AttemptId>,
    ) {
        if matches!(self.state, GateState::Closed(_)) {
            return;
        }
        self.state = GateState::Live { grant };
        self.off_route = None;
        self.provisional = provisional;
        self.cancel_attempt = cancel_attempt.filter(|_| provisional);
    }

    /// The provisional grant this connection is bound to committed, on
    /// this connection's first stream frame or another's
    /// ([`crate::pairing::DirectHostAction::Committed`] lists every bound
    /// connection): it is live as any other, and the cancel exception ends.
    pub fn committed(&mut self) {
        self.provisional = false;
        self.cancel_attempt = None;
    }

    /// The host holds this connection after a lookup that found nothing
    /// ([`crate::pairing::DirectHostAction::MissHold`]): until the I/O
    /// layer closes it, only keepalive, `HELLO` and `GOAWAY` pass; nothing
    /// else, a stream frame included, is let through or commits anything.
    /// The join-proof timer stops: the hold's own close
    /// (`INVITATION_INVALID`, after the full hold) is the only one.
    pub fn hold(&mut self) {
        self.held = true;
    }

    /// The bound grant ended ([`crate::grants::GrantEvent::CloseChannels`]),
    /// or the connection must close for another reason.
    pub fn close(&mut self, code: ErrorCode) {
        if !matches!(self.state, GateState::Closed(_)) {
            self.state = GateState::Closed(code);
        }
    }

    /// When [`ConnectionGate::on_timeout`] must next run.
    pub fn poll_timeout(&self) -> Option<Millis> {
        match self.state {
            GateState::AwaitingJoinProof { deadline } if !self.held => Some(deadline),
            _ => None,
        }
    }

    /// Close a connection whose join proof is overdue.
    pub fn on_timeout(&mut self, mono: Millis) -> Option<ErrorCode> {
        match self.state {
            GateState::AwaitingJoinProof { deadline } if mono >= deadline && !self.held => {
                let code = self.refusal();
                self.state = GateState::Closed(code);
                Some(code)
            }
            _ => None,
        }
    }
}

/// Inbound traffic on the caller, from the host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallerTraffic {
    /// `PING` or `PONG`.
    Keepalive,
    /// `HELLO`.
    Hello,
    /// `GOAWAY`.
    GoAway,
    /// `AUTHORIZED` with this state.
    Authorized(AuthorizedState),
    /// `CODE_EXCHANGE` or `CODE_ABORT`.
    Pairing,
    /// `PAIRED`.
    Paired,
    /// Any stream frame: `OPEN`, `DATA`, `CREDIT`, `FIN`, `RESET`.
    Stream,
    /// A control message the caller never accepts from a host
    /// (`JOIN_PROOF`, `JOIN_DIRECT`).
    CallerOnly,
}

impl CallerTraffic {
    /// The class of a control message received by the caller.
    pub fn of(message: &ControlMessage) -> CallerTraffic {
        match message {
            ControlMessage::Hello { .. } => CallerTraffic::Hello,
            ControlMessage::Authorized { state } => CallerTraffic::Authorized(*state),
            ControlMessage::AuthorizedRole { .. } => {
                CallerTraffic::Authorized(AuthorizedState::Live)
            }
            ControlMessage::AuthorizedDirect { .. } => {
                CallerTraffic::Authorized(AuthorizedState::JoinOnly)
            }
            ControlMessage::CodeExchange { .. } | ControlMessage::CodeAbort { .. } => {
                CallerTraffic::Pairing
            }
            ControlMessage::Paired { .. } => CallerTraffic::Paired,
            ControlMessage::JoinProof { .. } | ControlMessage::JoinDirect { .. } => {
                CallerTraffic::CallerOnly
            }
        }
    }
}

/// The caller's view of a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallerGateState {
    /// Waiting for the host's `AUTHORIZED`.
    AwaitingAuthorization,
    /// This side sent a `JOIN_PROOF` and the host said `AUTHORIZED {live}`
    /// from step 2; the host's answer to the proof is the next
    /// `AUTHORIZED` or a `PAIRED`. Nothing else but keepalive, `HELLO` and
    /// `GOAWAY` yet.
    AwaitingProofAnswer,
    /// The host said join-only: pairing messages only.
    JoinOnly,
    /// The host said live, or pairing finished: normal channels.
    Live,
    /// An unpinned Pair with IP connection (wire.md 8.2): pairing messages
    /// only, no streams, until the pairing layer has verified the host's
    /// confirmation and `PAIRED` ([`CallerGate::promote_direct`]).
    PairingOnly(PairingOnlyStep),
    /// Closed with this code.
    Closed(ErrorCode),
}

/// Where a pairing-only connection is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PairingOnlyStep {
    /// Waiting for the host's answer to `JOIN_DIRECT`.
    AwaitingAnswer,
    /// The host said `AUTHORIZED {live}` (step 2's notice for a device it
    /// already grants); its answer to `JOIN_DIRECT` is still due.
    NoticeSeen,
    /// The host said `AUTHORIZED {join_only}`: the code exchange may run.
    JoinOnly,
    /// `PAIRED` arrived; the connection waits for the pairing layer.
    Paired,
}

/// The caller-side gate for one connection. Until the host has authorized
/// the connection as live, the caller opens no streams and accepts none:
/// any stream frame from the host closes the connection.
#[derive(Clone, Debug)]
pub struct CallerGate {
    state: CallerGateState,
    /// This side sent a `JOIN_PROOF` on this connection.
    proof_sent: bool,
}

impl Default for CallerGate {
    fn default() -> Self {
        Self::new()
    }
}

impl CallerGate {
    /// A new connection, after TLS.
    pub fn new() -> Self {
        Self {
            state: CallerGateState::AwaitingAuthorization,
            proof_sent: false,
        }
    }

    /// A Pair with IP first contact: an unpinned connection (wire.md 5.4)
    /// that can do nothing but this pairing. It accepts `HELLO`,
    /// `AUTHORIZED`, `CODE_EXCHANGE`, `CODE_ABORT`, `PAIRED`, `GOAWAY` and
    /// keepalive, and refuses every stream. A second `AUTHORIZED {live}`,
    /// and a code-exchange message before `AUTHORIZED {join_only}`, close
    /// it. Only [`CallerGate::promote_direct`] makes it live.
    pub fn pairing_only() -> Self {
        Self {
            state: CallerGateState::PairingOnly(PairingOnlyStep::AwaitingAnswer),
            proof_sent: true,
        }
    }

    /// This side sent a `JOIN_PROOF`, or a `JOIN_DIRECT` on a pinned
    /// connection (recovery), which counts as the proof. Call it when the
    /// message is queued, before reading anything else from the host. A
    /// host that already grants this device says `AUTHORIZED {live}` first
    /// and then answers the proof with a second `AUTHORIZED`, so the
    /// connection is not live until that answer.
    pub fn sent_join_proof(&mut self) {
        self.proof_sent = true;
        // A `live` that was read before the proof went out is the notice.
        if self.state == CallerGateState::Live {
            self.state = CallerGateState::AwaitingProofAnswer;
        }
    }

    /// The current state.
    pub fn state(&self) -> CallerGateState {
        self.state
    }

    /// True once the caller may open streams.
    pub fn is_live(&self) -> bool {
        self.state == CallerGateState::Live
    }

    /// Check inbound traffic from the host. `AUTHORIZED` moves the gate on;
    /// a `Close` verdict also closes the gate.
    pub fn check(&mut self, traffic: CallerTraffic) -> Verdict {
        use CallerGateState as S;
        use CallerTraffic as T;
        let verdict = match (self.state, traffic) {
            (S::Closed(_), _) => Verdict::Ignore,
            (_, T::Keepalive | T::Hello | T::GoAway) => Verdict::Allow,
            (_, T::CallerOnly) => Verdict::Close(ErrorCode::ProtocolError),
            (S::PairingOnly(step), traffic) => self.check_pairing_only(step, traffic),
            (S::AwaitingAuthorization, T::Authorized(state)) => {
                self.state = match state {
                    AuthorizedState::Live if self.proof_sent => S::AwaitingProofAnswer,
                    AuthorizedState::Live => S::Live,
                    AuthorizedState::JoinOnly => S::JoinOnly,
                };
                Verdict::Allow
            }
            (S::AwaitingProofAnswer, T::Authorized(state)) => {
                self.state = match state {
                    AuthorizedState::Live => S::Live,
                    AuthorizedState::JoinOnly => S::JoinOnly,
                };
                Verdict::Allow
            }
            // The answer to a proof whose invitation made the host's grant
            // (its enrollment receipt): the connection stays live under it.
            (S::AwaitingProofAnswer, T::Paired) => {
                self.state = S::Live;
                Verdict::Allow
            }
            (_, T::Authorized(_)) => Verdict::Close(ErrorCode::ProtocolError),
            (S::JoinOnly, T::Pairing | T::Paired) => Verdict::Allow,
            // A late pairing message after enrollment means nothing.
            (S::Live, T::Pairing) => Verdict::Ignore,
            (S::Live, T::Stream) => Verdict::Allow,
            (
                S::AwaitingAuthorization | S::AwaitingProofAnswer,
                T::Pairing | T::Paired | T::Stream,
            )
            | (S::JoinOnly, T::Stream)
            | (S::Live, T::Paired) => Verdict::Close(ErrorCode::ProtocolError),
        };
        if let Verdict::Close(code) = verdict {
            self.state = S::Closed(code);
        }
        verdict
    }

    /// The rows of a pairing-only connection (wire.md 8.2), after
    /// keepalive, `HELLO`, `GOAWAY` and caller-only messages.
    fn check_pairing_only(&mut self, step: PairingOnlyStep, traffic: CallerTraffic) -> Verdict {
        use CallerTraffic as T;
        use PairingOnlyStep as P;
        let next = match (step, traffic) {
            (P::AwaitingAnswer, T::Authorized(AuthorizedState::Live)) => P::NoticeSeen,
            (P::AwaitingAnswer | P::NoticeSeen, T::Authorized(AuthorizedState::JoinOnly)) => {
                P::JoinOnly
            }
            (P::JoinOnly, T::Pairing) => P::JoinOnly,
            (P::JoinOnly, T::Paired) => P::Paired,
            // A late code-exchange message after `PAIRED` means nothing.
            (P::Paired, T::Pairing) => return Verdict::Ignore,
            _ => return Verdict::Close(ErrorCode::ProtocolError),
        };
        self.state = CallerGateState::PairingOnly(next);
        Verdict::Allow
    }

    /// The pairing layer verified the host's confirmation and accepted
    /// `PAIRED` on a pairing-only connection: it is live. Does nothing
    /// before `PAIRED` has passed this gate, or on any other connection.
    pub fn promote_direct(&mut self) {
        if self.state == CallerGateState::PairingOnly(PairingOnlyStep::Paired) {
            self.state = CallerGateState::Live;
        }
    }

    /// The joiner's pairing accepted `PAIRED`
    /// ([`crate::pairing::JoinerAction::Paired`]): the connection is live.
    pub fn promote(&mut self) {
        if self.state == CallerGateState::JoinOnly {
            self.state = CallerGateState::Live;
        }
    }

    /// The connection closed, or must close, for another reason.
    pub fn close(&mut self, code: ErrorCode) {
        if !matches!(self.state, CallerGateState::Closed(_)) {
            self.state = CallerGateState::Closed(code);
        }
    }

    /// What the host may do on a stream it opened (wire.md 8.2), decided
    /// by this caller, before it dispatches any privileged operation there.
    ///
    /// The host's `AUTHORIZED` grants this caller access to the host, never
    /// the reverse. The answer comes from `local`, this caller endpoint's
    /// own grant table: the role of its live grant for `host` (the host
    /// identity from step 1), and only while this gate is live. `None`
    /// means no privileged operation; the stream may still carry what the
    /// application allows without a grant, such as replies on a channel the
    /// caller asked for.
    pub fn host_stream_authority(
        &self,
        local: &GrantTable,
        host: &IdentityPublicKey,
        now: UnixTime,
    ) -> Option<Role> {
        if !self.is_live() {
            return None;
        }
        local.live_grant(host, now).map(|g| g.role.clone())
    }
}

#[cfg(test)]
mod tests {
    #[cfg(target_arch = "wasm32")]
    use wasm_bindgen_test::wasm_bindgen_test as test;

    use super::*;
    use crate::grants::{NewGrant, OwnerRef};
    use crate::identity::SoftwareKey;
    use crate::route_select::WaySet;
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng;

    fn id(seed: u8) -> IdentityPublicKey {
        SoftwareKey::generate(&mut ChaCha20Rng::from_seed([seed; 32])).public_key()
    }

    const NOW: UnixTime = UnixTime(1_000);

    fn table_with(seed: u8) -> GrantTable {
        let mut t = GrantTable::new();
        t.add(
            NewGrant {
                identity: id(seed),
                name: "phone".into(),
                role: Role::owner(),
                ways: WaySet::ALL,
                authorizing_owner: OwnerRef::from_bytes([0x51; 16]),
                expires_at: None,
                enrolled_by: None,
            },
            NOW,
        )
        .unwrap();
        t
    }

    /// wire.md 8.1: under a provisional grant the first stream frame asks
    /// for a commit, and only the enrolled attempt's `CODE_ABORT` passes,
    /// until the commit. Step 2 binds a new connection to the provisional
    /// grant rather than to the identity's older grant.
    #[test]
    fn a_provisional_grant_holds_the_first_stream_and_passes_only_its_abort() {
        let mut grants = table_with(1);
        let old = grants.live_grant(&id(1), NOW).unwrap().id;
        // The pairing connection: live under the old grant at step 2.
        let mut enrolled = ConnectionGate::open(
            ConnectionId(1),
            id(1),
            Arrival::on(Way::Lan),
            &mut grants,
            NOW,
            Millis(0),
        );
        let (p, _) = grants
            .add_provisional(
                NewGrant {
                    identity: id(1),
                    name: "phone".into(),
                    role: Role::owner(),
                    ways: WaySet::ALL,
                    authorizing_owner: OwnerRef::from_bytes([0x51; 16]),
                    expires_at: None,
                    enrolled_by: Some(InvitationId([3; 16])),
                },
                ConnectionId(1),
                crate::route_select::Way::Lan,
                NOW,
            )
            .unwrap();
        enrolled.bind_direct(p, true, Some(AttemptId([7; 16])));
        let abort = |attempt: u8| ControlMessage::CodeAbort {
            attempt: AttemptId([attempt; 16]),
            code: ErrorCode::Cancelled,
        };
        assert_eq!(enrolled.check_message(&abort(8)), Verdict::Ignore);
        assert_eq!(enrolled.check_message(&abort(7)), Verdict::Allow);
        assert_eq!(enrolled.check(Traffic::Stream), Verdict::Commit(p));
        enrolled.committed();
        assert_eq!(enrolled.check(Traffic::Stream), Verdict::Allow);
        assert_eq!(enrolled.check_message(&abort(7)), Verdict::Ignore);
        // Held after a miss, a gate bound to a provisional grant lets
        // nothing through and commits nothing.
        let mut held = ConnectionGate::open(
            ConnectionId(3),
            id(1),
            Arrival::on(Way::Lan),
            &mut grants,
            NOW,
            Millis(0),
        );
        held.hold();
        assert_eq!(held.check(Traffic::Stream), Verdict::Ignore);
        assert_eq!(held.check(Traffic::Keepalive), Verdict::Allow);

        let mut other = ConnectionGate::open(
            ConnectionId(2),
            id(1),
            Arrival::on(Way::Lan),
            &mut grants,
            NOW,
            Millis(0),
        );
        assert_eq!(other.state(), &GateState::Live { grant: p });
        assert_ne!(p, old);
        assert_eq!(other.check_message(&abort(7)), Verdict::Ignore);
        assert_eq!(other.check(Traffic::Stream), Verdict::Commit(p));
    }

    #[test]
    fn valid_identity_without_grant_attempting_rpc_is_closed() {
        let mut grants = table_with(1);
        let mut gate = ConnectionGate::open(
            ConnectionId(1),
            id(2),
            Arrival::on(Way::Lan),
            &mut grants,
            NOW,
            Millis(0),
        );
        assert!(matches!(gate.state(), GateState::AwaitingJoinProof { .. }));
        assert_eq!(gate.check(Traffic::Hello), Verdict::Allow);
        assert_eq!(
            gate.check(Traffic::Stream),
            Verdict::Close(ErrorCode::NotAuthorized)
        );
        assert_eq!(gate.state(), &GateState::Closed(ErrorCode::NotAuthorized));
    }

    #[test]
    fn granted_identity_is_live_and_bound() {
        let mut grants = table_with(1);
        let mut gate = ConnectionGate::open(
            ConnectionId(7),
            id(1),
            Arrival::on(Way::Lan),
            &mut grants,
            NOW,
            Millis(0),
        );
        assert!(matches!(gate.state(), GateState::Live { .. }));
        assert_eq!(gate.check(Traffic::Stream), Verdict::Allow);
        assert!(grants.binding(ConnectionId(7)).is_some());
    }

    fn table_on(seed: u8, ways: WaySet) -> GrantTable {
        let mut t = GrantTable::new();
        t.add(
            NewGrant {
                identity: id(seed),
                name: "phone".into(),
                role: Role::owner(),
                ways,
                authorizing_owner: OwnerRef::from_bytes([0x51; 16]),
                expires_at: None,
                enrolled_by: None,
            },
            NOW,
        )
        .unwrap();
        t
    }

    /// A grant lets its device in on its own ways only. On another way it
    /// is refused with `ROUTE_NOT_ALLOWED` at once and never bound; while
    /// an invitation of that way is open it may still pair, and without a
    /// proof it gets the same refusal.
    #[test]
    fn a_granted_peer_on_a_way_its_grant_does_not_allow_is_refused() {
        // Control `grant-ways-ignored` lets the LAN connection in.
        let mut grants = table_on(1, WaySet::only(Way::Tunnel));
        let gate = ConnectionGate::open(
            ConnectionId(1),
            id(1),
            Arrival::on(Way::Lan),
            &mut grants,
            NOW,
            Millis(0),
        );
        assert_eq!(gate.state(), &GateState::Closed(ErrorCode::RouteNotAllowed));
        assert!(gate.off_route().is_some());
        assert_eq!(grants.binding(ConnectionId(1)), None);

        // On its own way: live, and bound with that way.
        let gate = ConnectionGate::open(
            ConnectionId(2),
            id(1),
            Arrival::on(Way::Tunnel),
            &mut grants,
            NOW,
            Millis(0),
        );
        assert!(matches!(gate.state(), GateState::Live { .. }));
        assert_eq!(gate.way(), Way::Tunnel);
        assert_eq!(grants.binding_way(ConnectionId(2)), Some(Way::Tunnel));

        // A LAN invitation is open: the proof may come; none does.
        let mut gate = ConnectionGate::open(
            ConnectionId(3),
            id(1),
            Arrival {
                way: Way::Lan,
                pairing_open: true,
                invited: true,
            },
            &mut grants,
            NOW,
            Millis(0),
        );
        assert!(matches!(gate.state(), GateState::AwaitingJoinProof { .. }));
        assert_eq!(grants.binding(ConnectionId(3)), None);
        assert_eq!(
            gate.check(Traffic::Stream),
            Verdict::Close(ErrorCode::RouteNotAllowed)
        );
        let mut gate = ConnectionGate::open(
            ConnectionId(4),
            id(1),
            Arrival {
                way: Way::Lan,
                pairing_open: true,
                invited: true,
            },
            &mut grants,
            NOW,
            Millis(0),
        );
        assert_eq!(gate.check(Traffic::JoinProof), Verdict::Allow);
        assert_eq!(
            gate.on_timeout(Millis(Limits::DEFAULT.join_proof_wait_ms())),
            Some(ErrorCode::RouteNotAllowed)
        );
    }

    #[test]
    fn join_only_allows_pairing_but_not_streams() {
        let mut grants = GrantTable::new();
        let mut gate = ConnectionGate::open(
            ConnectionId(1),
            id(2),
            Arrival::on(Way::Lan),
            &mut grants,
            NOW,
            Millis(0),
        );
        assert_eq!(gate.check(Traffic::JoinProof), Verdict::Allow);
        gate.admit_join_only(InvitationId([0; 16]));
        assert_eq!(gate.check(Traffic::Pairing), Verdict::Allow);
        assert_eq!(
            gate.check(Traffic::Stream),
            Verdict::Close(ErrorCode::NotAuthorized)
        );
    }

    /// A device whose link with this one ended hears so instead of "not
    /// authorized". A denied one never does.
    #[test]
    fn a_device_nothing_links_hears_that() {
        let open = |grants: &mut GrantTable, arrival| {
            ConnectionGate::open(ConnectionId(1), id(1), arrival, grants, NOW, Millis(0))
        };
        let mut denied = table_with(1);
        denied.deny(id(1), NOW);
        let mut gate = open(&mut denied, Arrival::on(Way::Lan));
        gate.set_unlinked(Some(ErrorCode::NotPaired));
        assert_eq!(gate.state(), &GateState::Closed(ErrorCode::NotAuthorized));

        for (unlinked, told) in [
            (Some(ErrorCode::NotPaired), ErrorCode::NotPaired),
            (Some(ErrorCode::SignedOut), ErrorCode::SignedOut),
            (None, ErrorCode::NotAuthorized),
        ] {
            let mut gate = open(&mut GrantTable::new(), Arrival::on(Way::Lan));
            assert!(matches!(gate.state(), GateState::AwaitingJoinProof { .. }));
            gate.set_unlinked(unlinked);
            assert_eq!(gate.check(Traffic::Stream), Verdict::Close(told));
        }
    }

    #[test]
    fn denied_identity_is_closed_even_with_a_grant() {
        let mut grants = table_with(1);
        grants.deny(id(1), NOW);
        let gate = ConnectionGate::open(
            ConnectionId(1),
            id(1),
            Arrival::on(Way::Lan),
            &mut grants,
            NOW,
            Millis(0),
        );
        assert_eq!(gate.state(), &GateState::Closed(ErrorCode::NotAuthorized));
    }

    #[test]
    fn caller_refuses_host_streams_until_authorized_live() {
        let mut gate = CallerGate::new();
        assert_eq!(gate.check(CallerTraffic::Hello), Verdict::Allow);
        assert_eq!(
            gate.check(CallerTraffic::Stream),
            Verdict::Close(ErrorCode::ProtocolError)
        );
        assert_eq!(gate.check(CallerTraffic::Stream), Verdict::Ignore);

        let mut gate = CallerGate::new();
        let live = CallerTraffic::Authorized(AuthorizedState::Live);
        assert_eq!(gate.check(live), Verdict::Allow);
        assert!(gate.is_live());
        assert_eq!(gate.check(CallerTraffic::Stream), Verdict::Allow);
        assert_eq!(gate.check(live), Verdict::Close(ErrorCode::ProtocolError));
    }

    #[test]
    fn caller_join_only_allows_pairing_until_paired_is_accepted() {
        let mut gate = CallerGate::new();
        assert_eq!(
            gate.check(CallerTraffic::Authorized(AuthorizedState::JoinOnly)),
            Verdict::Allow
        );
        assert_eq!(gate.check(CallerTraffic::Pairing), Verdict::Allow);
        assert_eq!(gate.check(CallerTraffic::Paired), Verdict::Allow);
        assert!(!gate.is_live());
        gate.promote();
        assert_eq!(gate.check(CallerTraffic::Stream), Verdict::Allow);
        assert_eq!(gate.check(CallerTraffic::Pairing), Verdict::Ignore);
        assert_eq!(
            gate.check(CallerTraffic::Paired),
            Verdict::Close(ErrorCode::ProtocolError)
        );

        let mut gate = CallerGate::new();
        gate.check(CallerTraffic::Authorized(AuthorizedState::JoinOnly));
        assert_eq!(
            gate.check(CallerTraffic::Stream),
            Verdict::Close(ErrorCode::ProtocolError)
        );
    }

    #[test]
    fn a_granted_device_may_send_one_proof_before_any_stream() {
        let mut grants = table_with(1);
        let mut gate = ConnectionGate::open(
            ConnectionId(7),
            id(1),
            Arrival::on(Way::Lan),
            &mut grants,
            NOW,
            Millis(0),
        );
        assert_eq!(gate.check(Traffic::JoinProof), Verdict::Allow);
        assert_eq!(
            gate.check(Traffic::JoinProof),
            Verdict::Close(ErrorCode::ProtocolError)
        );

        let mut gate = ConnectionGate::open(
            ConnectionId(8),
            id(1),
            Arrival::on(Way::Lan),
            &mut grants,
            NOW,
            Millis(0),
        );
        assert_eq!(gate.check(Traffic::Stream), Verdict::Allow);
        assert_eq!(
            gate.check(Traffic::JoinProof),
            Verdict::Close(ErrorCode::ProtocolError)
        );

        // A valid proof for an open invitation: the live connection becomes
        // pairing only until enrollment.
        let mut gate = ConnectionGate::open(
            ConnectionId(9),
            id(1),
            Arrival::on(Way::Lan),
            &mut grants,
            NOW,
            Millis(0),
        );
        assert_eq!(gate.check(Traffic::JoinProof), Verdict::Allow);
        gate.admit_join_only(InvitationId([0; 16]));
        assert!(matches!(gate.state(), GateState::JoinOnly { .. }));
        assert_eq!(
            gate.check(Traffic::Stream),
            Verdict::Close(ErrorCode::NotAuthorized)
        );
    }

    #[test]
    fn a_caller_that_sent_a_proof_waits_for_its_answer() {
        let live = CallerTraffic::Authorized(AuthorizedState::Live);
        let join_only = CallerTraffic::Authorized(AuthorizedState::JoinOnly);
        // Step 2's live, then the answer.
        for answer in [live, join_only] {
            let mut gate = CallerGate::new();
            gate.sent_join_proof();
            assert_eq!(gate.check(live), Verdict::Allow);
            assert_eq!(gate.state(), CallerGateState::AwaitingProofAnswer);
            assert!(!gate.is_live());
            assert_eq!(gate.check(answer), Verdict::Allow);
            assert_eq!(gate.is_live(), answer == live);
        }
        // Read before the proof went out: still only the notice.
        let mut gate = CallerGate::new();
        assert_eq!(gate.check(live), Verdict::Allow);
        gate.sent_join_proof();
        assert_eq!(gate.state(), CallerGateState::AwaitingProofAnswer);
        // `PAIRED` as the answer: the proof's invitation made the grant.
        let mut gate = CallerGate::new();
        gate.sent_join_proof();
        gate.check(live);
        assert_eq!(gate.check(CallerTraffic::Paired), Verdict::Allow);
        assert!(gate.is_live());
        // The host opens nothing before the answer.
        for traffic in [CallerTraffic::Stream, CallerTraffic::Pairing] {
            let mut gate = CallerGate::new();
            gate.sent_join_proof();
            gate.check(live);
            assert_eq!(
                gate.check(traffic),
                Verdict::Close(ErrorCode::ProtocolError)
            );
        }
    }

    /// Nothing but [`CallerGate::promote_direct`] after `PAIRED` makes a
    /// pairing-only connection live: not the join-only promotion, not a
    /// proof, not `AUTHORIZED {live}`.
    #[test]
    fn only_promote_direct_after_paired_makes_a_pairing_only_connection_live() {
        let mut gate = CallerGate::pairing_only();
        gate.sent_join_proof();
        assert_eq!(
            gate.check(CallerTraffic::Authorized(AuthorizedState::Live)),
            Verdict::Allow
        );
        gate.promote();
        gate.promote_direct();
        assert!(!gate.is_live());
        gate.check(CallerTraffic::Authorized(AuthorizedState::JoinOnly));
        gate.promote();
        gate.promote_direct();
        assert!(!gate.is_live());
        assert_eq!(gate.check(CallerTraffic::Paired), Verdict::Allow);
        gate.promote();
        gate.sent_join_proof();
        assert!(!gate.is_live());
        assert_eq!(
            gate.host_stream_authority(&table_with(9), &id(9), NOW),
            None
        );
        gate.promote_direct();
        assert!(gate.is_live());
    }

    /// The host's `AUTHORIZED {live}` lets the caller use the host. It
    /// gives the host nothing on the caller: privileged work on a stream the
    /// host opened needs the caller's own grant for the host.
    #[test]
    fn a_host_stream_gets_only_what_the_caller_grants_the_host() {
        let host = id(9);
        let mut gate = CallerGate::new();
        gate.check(CallerTraffic::Authorized(AuthorizedState::Live));
        assert_eq!(gate.check(CallerTraffic::Stream), Verdict::Allow);
        // The caller has no grant for the host: nothing privileged.
        assert_eq!(gate.host_stream_authority(&table_with(1), &host, NOW), None);
        // With one, the role comes from the caller's own table.
        let mut local = table_with(9);
        assert_eq!(
            gate.host_stream_authority(&local, &host, NOW),
            Some(Role::owner())
        );
        // A local denial wins.
        local.deny(host, NOW);
        assert_eq!(gate.host_stream_authority(&local, &host, NOW), None);
        // Not live yet: nothing, whatever the table says.
        let mut gate = CallerGate::new();
        gate.sent_join_proof();
        gate.check(CallerTraffic::Authorized(AuthorizedState::Live));
        assert_eq!(gate.host_stream_authority(&table_with(9), &host, NOW), None);
    }

    #[test]
    fn join_proof_wait_times_out() {
        let mut grants = GrantTable::new();
        let mut gate = ConnectionGate::open(
            ConnectionId(1),
            id(2),
            Arrival::on(Way::Lan),
            &mut grants,
            NOW,
            Millis(100),
        );
        assert_eq!(
            gate.poll_timeout(),
            Some(Millis(100 + Limits::DEFAULT.join_proof_wait_ms()))
        );
        assert_eq!(
            gate.on_timeout(Millis(100 + Limits::DEFAULT.join_proof_wait_ms() - 1)),
            None
        );
        assert_eq!(
            gate.on_timeout(Millis(100 + Limits::DEFAULT.join_proof_wait_ms())),
            Some(ErrorCode::NotAuthorized)
        );
    }

    #[test]
    fn a_held_connection_has_no_join_proof_timer() {
        let mut grants = GrantTable::new();
        let mut gate = ConnectionGate::open(
            ConnectionId(1),
            id(2),
            Arrival::on(Way::Lan),
            &mut grants,
            NOW,
            Millis(100),
        );
        gate.hold();
        assert_eq!(gate.poll_timeout(), None);
        assert_eq!(
            gate.on_timeout(Millis(100 + Limits::DEFAULT.join_proof_wait_ms())),
            None
        );
    }

    #[test]
    fn a_tightened_join_proof_wait_is_used() {
        let limits = Limits::DEFAULT
            .with_overrides(&[("JOIN_PROOF_WAIT_MS", 2_000)])
            .unwrap();
        let mut grants = GrantTable::new();
        let mut gate = ConnectionGate::open_with_limits(
            ConnectionId(1),
            id(2),
            Arrival::on(Way::Lan),
            &mut grants,
            NOW,
            Millis(100),
            &limits,
        );
        assert_eq!(gate.poll_timeout(), Some(Millis(2_100)));
        assert_eq!(
            gate.on_timeout(Millis(2_100)),
            Some(ErrorCode::NotAuthorized)
        );
    }
}
