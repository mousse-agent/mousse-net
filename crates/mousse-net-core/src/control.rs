//! Control-stream messages (stream 0, frame type `CONTROL`).
//!
//! Each message is one canonical CBOR map. Key 0 holds the message type;
//! the other keys are per type (spec `wire.md`, "Control messages").

use std::fmt;

use crate::cbor::{self, FieldError, Fields, Value};
use crate::grants::{validate_name, Role};
use crate::pairing::{AttemptId, DirectLookup, InvitationId};
use crate::{ErrorCode, OLDEST_MINOR_VERSION, PROTOCOL_MINOR_VERSION, PROTOCOL_VERSION};

/// The minor version that added `JOIN_DIRECT` and `AUTHORIZED` keys 2 and 3
/// (Pair with IP). Below [`OLDEST_MINOR_VERSION`], so every connection has
/// them.
pub const DIRECT_MINOR_VERSION: u64 = 4;

/// The minor version that added `AUTHORIZED` key 4: the role of the live
/// grant the host bound the connection to ([`ControlMessage::AuthorizedRole`]),
/// so a caller learns what it may do here (an owner may also punch a direct
/// QUIC path) from the authenticated handshake, account callers included,
/// with no app-layer question. Below [`OLDEST_MINOR_VERSION`], so every
/// connection has it.
pub const ROLE_MINOR_VERSION: u64 = 5;

/// Largest encoded control message, in bytes.
pub const MAX_CONTROL_MESSAGE: usize = 16_384;

/// Largest code-exchange payload, in bytes.
pub const MAX_EXCHANGE_PAYLOAD: usize = 1_024;

/// What step 2 decided, as the host tells the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthorizedState {
    /// A live grant: normal channels.
    Live = 1,
    /// Join-only: pairing messages only.
    JoinOnly = 2,
}

/// The recovery part of a `JOIN_DIRECT` (keys 3 and 4): a joiner that lost
/// its connection after the code passed asks by receipt, with no code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirectRecovery {
    /// Key 3: the invitation id the host's confirmation authenticated.
    pub receipt: InvitationId,
    /// Key 4: the joiner cancels its request (or the grant it made).
    pub cancel: bool,
}

/// One control message.
#[derive(Clone, PartialEq, Eq)]
pub enum ControlMessage {
    /// Type 1, both directions, first message on every connection.
    Hello {
        /// The sender's major protocol version.
        major_version: u64,
        /// The sender's minor protocol version (the newest it speaks).
        minor_version: u64,
    },
    /// Type 2, host to caller: the step 2 result.
    Authorized {
        /// Live or join-only.
        state: AuthorizedState,
    },
    /// Type 2 with key 4 (minor [`ROLE_MINOR_VERSION`]), host to caller:
    /// `AUTHORIZED {live}` naming the role of the grant the connection is
    /// bound to.
    AuthorizedRole {
        /// Key 4: the grant's role.
        role: Role,
    },
    /// Type 3, caller to host: proof of ticket possession bound to this TLS
    /// session.
    JoinProof {
        /// The ticket's invitation id.
        invitation: InvitationId,
        /// HMAC-SHA256 tag (spec "Join proof").
        mac: [u8; 32],
        /// The joining endpoint's display name (1 to 128 bytes), for example
        /// "<computer> (<profile>)".
        name: String,
    },
    /// Type 4, both directions: one code-exchange message.
    CodeExchange {
        /// The attempt this message belongs to.
        attempt: AttemptId,
        /// Opaque exchange bytes (at most 1024).
        payload: Vec<u8>,
    },
    /// Type 5, both directions: the sender ended an attempt.
    CodeAbort {
        /// The attempt.
        attempt: AttemptId,
        /// Why.
        code: ErrorCode,
    },
    /// Type 6, host to joiner: enrollment done; the connection is now live.
    Paired {
        /// The host endpoint's display name (1 to 128 bytes).
        host_name: String,
        /// The role the new grant carries.
        role: Role,
    },
    /// Type 7, caller to host (minor 4): look up a direct invitation
    /// (Pair with IP) by the code's first 4 characters.
    JoinDirect {
        /// Key 1: the lookup `L`.
        lookup: DirectLookup,
        /// Key 2: the joining computer's name (1 to 128 bytes).
        name: String,
        /// Keys 3 and 4, only when recovering.
        recovery: Option<DirectRecovery>,
    },
    /// Type 2 with key 2 (minor 4), host to caller: `AUTHORIZED {join_only}`
    /// in answer to `JOIN_DIRECT`, naming the direct invitation.
    AuthorizedDirect {
        /// Key 2: the invitation id `I`.
        invitation: InvitationId,
        /// Key 3: the host has no request from this identity (it never
        /// received the joiner's confirmation). Only in answer to a
        /// `JOIN_DIRECT` with a receipt.
        not_received: bool,
    },
}

impl fmt::Debug for ControlMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ControlMessage::Hello {
                major_version,
                minor_version,
            } => write!(f, "Hello({major_version}.{minor_version})"),
            ControlMessage::Authorized { state } => write!(f, "Authorized({state:?})"),
            ControlMessage::AuthorizedRole { role } => write!(f, "Authorized(Live, {role:?})"),
            ControlMessage::JoinProof {
                invitation, name, ..
            } => {
                write!(f, "JoinProof({invitation:?}, {name:?})")
            }
            ControlMessage::CodeExchange { attempt, payload } => {
                write!(f, "CodeExchange({attempt:?}, {} bytes)", payload.len())
            }
            ControlMessage::CodeAbort { attempt, code } => {
                write!(f, "CodeAbort({attempt:?}, {code:?})")
            }
            ControlMessage::Paired { host_name, role } => {
                write!(f, "Paired({host_name:?}, {role:?})")
            }
            ControlMessage::JoinDirect {
                lookup,
                name,
                recovery,
            } => write!(f, "JoinDirect({lookup:?}, {name:?}, {recovery:?})"),
            ControlMessage::AuthorizedDirect {
                invitation,
                not_received,
            } => write!(
                f,
                "AuthorizedDirect({invitation:?}, not_received: {not_received})"
            ),
        }
    }
}

/// Why a control message was rejected. The receiver closes the connection
/// with `PROTOCOL_ERROR`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControlError {
    /// Larger than [`MAX_CONTROL_MESSAGE`].
    TooLarge,
    /// Not a valid record.
    Field(FieldError),
    /// Message type not defined in the negotiated version.
    UnknownType(u64),
}

impl fmt::Display for ControlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ControlError::TooLarge => f.write_str("control message too large"),
            ControlError::Field(e) => write!(f, "bad control message: {e}"),
            ControlError::UnknownType(t) => write!(f, "unknown control message type {t}"),
        }
    }
}

impl std::error::Error for ControlError {}

impl From<FieldError> for ControlError {
    fn from(e: FieldError) -> Self {
        ControlError::Field(e)
    }
}

impl ControlMessage {
    /// The type number (key 0).
    pub fn type_number(&self) -> u64 {
        match self {
            ControlMessage::Hello { .. } => 1,
            ControlMessage::Authorized { .. }
            | ControlMessage::AuthorizedDirect { .. }
            | ControlMessage::AuthorizedRole { .. } => 2,
            ControlMessage::JoinProof { .. } => 3,
            ControlMessage::CodeExchange { .. } => 4,
            ControlMessage::CodeAbort { .. } => 5,
            ControlMessage::Paired { .. } => 6,
            ControlMessage::JoinDirect { .. } => 7,
        }
    }

    /// Canonical CBOR encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut entries = vec![(0, Value::Uint(self.type_number()))];
        match self {
            ControlMessage::Hello {
                major_version,
                minor_version,
            } => {
                entries.push((1, Value::Uint(*major_version)));
                entries.push((2, Value::Uint(*minor_version)));
            }
            ControlMessage::Authorized { state } => entries.push((1, Value::Uint(*state as u64))),
            ControlMessage::AuthorizedRole { role } => {
                entries.push((1, Value::Uint(AuthorizedState::Live as u64)));
                entries.push((4, Value::Text(role.as_str().to_owned())));
            }
            ControlMessage::JoinProof {
                invitation,
                mac,
                name,
            } => {
                entries.push((1, Value::Bytes(invitation.0.to_vec())));
                entries.push((2, Value::Bytes(mac.to_vec())));
                entries.push((3, Value::Text(name.clone())));
            }
            ControlMessage::CodeExchange { attempt, payload } => {
                entries.push((1, Value::Bytes(attempt.0.to_vec())));
                entries.push((2, Value::Bytes(payload.clone())));
            }
            ControlMessage::CodeAbort { attempt, code } => {
                entries.push((1, Value::Bytes(attempt.0.to_vec())));
                entries.push((2, Value::Uint(u64::from(code.as_u16()))));
            }
            ControlMessage::Paired { host_name, role } => {
                entries.push((1, Value::Text(host_name.clone())));
                entries.push((2, Value::Text(role.as_str().to_owned())));
            }
            ControlMessage::JoinDirect {
                lookup,
                name,
                recovery,
            } => {
                entries.push((1, Value::Text(lookup.as_str().to_owned())));
                entries.push((2, Value::Text(name.clone())));
                if let Some(recovery) = recovery {
                    entries.push((3, Value::Bytes(recovery.receipt.0.to_vec())));
                    if recovery.cancel {
                        entries.push((4, Value::Uint(1)));
                    }
                }
            }
            ControlMessage::AuthorizedDirect {
                invitation,
                not_received,
            } => {
                entries.push((1, Value::Uint(AuthorizedState::JoinOnly as u64)));
                entries.push((2, Value::Bytes(invitation.0.to_vec())));
                if *not_received {
                    entries.push((3, Value::Uint(1)));
                }
            }
        }
        cbor::encode(&Value::Map(entries))
    }

    /// Decode and validate one message.
    pub fn decode(bytes: &[u8]) -> Result<Self, ControlError> {
        if bytes.len() > MAX_CONTROL_MESSAGE {
            return Err(ControlError::TooLarge);
        }
        let mut f = Fields::decode(bytes)?;
        let kind = f.uint(0)?;
        let message = match kind {
            1 => ControlMessage::Hello {
                major_version: f.uint(1)?,
                minor_version: f.uint(2)?,
            },
            2 => {
                let state = match f.uint(1)? {
                    1 => AuthorizedState::Live,
                    2 => AuthorizedState::JoinOnly,
                    _ => return Err(FieldError::Invalid(1).into()),
                };
                let invitation = optional_fixed::<16>(&mut f, 2)?;
                let not_received = optional_flag(&mut f, 3)?;
                let role = match f.optional(4) {
                    None => None,
                    Some(Value::Text(r)) => {
                        Some(Role::new(&r).map_err(|_| FieldError::Invalid(4))?)
                    }
                    Some(_) => return Err(FieldError::WrongType(4).into()),
                };
                match (invitation, state, role) {
                    (Some(_), _, Some(_)) | (None, AuthorizedState::JoinOnly, Some(_)) => {
                        return Err(FieldError::Invalid(4).into())
                    }
                    (None, AuthorizedState::Live, Some(role)) if !not_received => {
                        ControlMessage::AuthorizedRole { role }
                    }
                    (None, _, _) if not_received => return Err(FieldError::Invalid(3).into()),
                    (None, state, _) => ControlMessage::Authorized { state },
                    (Some(_), AuthorizedState::Live, _) => {
                        return Err(FieldError::Invalid(2).into())
                    }
                    (Some(id), AuthorizedState::JoinOnly, None) => {
                        ControlMessage::AuthorizedDirect {
                            invitation: InvitationId(id),
                            not_received,
                        }
                    }
                }
            }
            3 => {
                let invitation = InvitationId(f.fixed::<16>(1)?);
                let mac = f.fixed::<32>(2)?;
                let name = f.text(3)?;
                validate_name(&name).map_err(|_| FieldError::Invalid(3))?;
                ControlMessage::JoinProof {
                    invitation,
                    mac,
                    name,
                }
            }
            4 => {
                let attempt = AttemptId(f.fixed::<16>(1)?);
                let payload = f.bytes(2)?;
                if payload.is_empty() || payload.len() > MAX_EXCHANGE_PAYLOAD {
                    return Err(FieldError::Invalid(2).into());
                }
                ControlMessage::CodeExchange { attempt, payload }
            }
            5 => {
                let attempt = AttemptId(f.fixed::<16>(1)?);
                let raw = u16::try_from(f.uint(2)?).map_err(|_| FieldError::Invalid(2))?;
                // Unknown codes are read as INTERNAL_ERROR, as in RESET and GOAWAY.
                let code = ErrorCode::from_u16(raw).unwrap_or(ErrorCode::InternalError);
                ControlMessage::CodeAbort { attempt, code }
            }
            6 => {
                let host_name = f.text(1)?;
                validate_name(&host_name).map_err(|_| FieldError::Invalid(1))?;
                let role = Role::new(&f.text(2)?).map_err(|_| FieldError::Invalid(2))?;
                ControlMessage::Paired { host_name, role }
            }
            7 => {
                let lookup =
                    DirectLookup::from_canonical(&f.text(1)?).ok_or(FieldError::Invalid(1))?;
                let name = f.text(2)?;
                validate_name(&name).map_err(|_| FieldError::Invalid(2))?;
                let receipt = optional_fixed::<16>(&mut f, 3)?;
                let cancel = optional_flag(&mut f, 4)?;
                let recovery = match receipt {
                    Some(id) => Some(DirectRecovery {
                        receipt: InvitationId(id),
                        cancel,
                    }),
                    None if cancel => return Err(FieldError::Invalid(4).into()),
                    None => None,
                };
                ControlMessage::JoinDirect {
                    lookup,
                    name,
                    recovery,
                }
            }
            other => return Err(ControlError::UnknownType(other)),
        };
        f.finish()?;
        Ok(message)
    }
}

/// An optional byte string of exactly `N` bytes.
fn optional_fixed<const N: usize>(f: &mut Fields, key: u64) -> Result<Option<[u8; N]>, FieldError> {
    match f.optional(key) {
        None => Ok(None),
        Some(Value::Bytes(b)) => b.try_into().map(Some).map_err(|_| FieldError::Invalid(key)),
        Some(_) => Err(FieldError::WrongType(key)),
    }
}

/// An optional flag: absent is false, `1` is true, anything else is
/// rejected (canonical CBOR has no `true`, wire.md 3).
fn optional_flag(f: &mut Fields, key: u64) -> Result<bool, FieldError> {
    match f.optional(key) {
        None => Ok(false),
        Some(Value::Uint(1)) => Ok(true),
        Some(Value::Uint(_)) => Err(FieldError::Invalid(key)),
        Some(_) => Err(FieldError::WrongType(key)),
    }
}

impl ControlMessage {
    /// The role an `AUTHORIZED {live}` names, if it names one.
    pub fn granted_role(&self) -> Option<&Role> {
        match self {
            ControlMessage::AuthorizedRole { role } => Some(role),
            _ => None,
        }
    }

    /// The `HELLO` this build sends.
    pub fn hello() -> Self {
        ControlMessage::Hello {
            major_version: PROTOCOL_VERSION,
            minor_version: PROTOCOL_MINOR_VERSION,
        }
    }
}

/// The protocol versions one side speaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VersionSupport {
    /// The major version (exactly one per build).
    pub major: u64,
    /// The newest minor version; sent in `HELLO`.
    pub minor: u64,
    /// The oldest minor version still spoken.
    pub oldest_minor: u64,
}

impl VersionSupport {
    /// What this build speaks: this major version, from minor
    /// [`OLDEST_MINOR_VERSION`] to [`PROTOCOL_MINOR_VERSION`]. The agreed
    /// minor is the lower of the two peers' minors, and features added in
    /// minor `N` stay off below `N`. A different major version, or a peer
    /// older than the oldest minor, is refused with `UNSUPPORTED_VERSION`.
    pub const LOCAL: VersionSupport = VersionSupport {
        major: PROTOCOL_VERSION,
        minor: PROTOCOL_MINOR_VERSION,
        oldest_minor: OLDEST_MINOR_VERSION,
    };
}

/// Decide the minor version for a connection from the peer's `HELLO`.
///
/// Both sides use the lower of the two minor versions. The connection closes
/// with `UNSUPPORTED_VERSION` if the major versions differ or the lower minor
/// version is older than the oldest one `local` speaks
/// ([`OLDEST_MINOR_VERSION`] for [`VersionSupport::LOCAL`]). Each side
/// decides on its own; both reach the same minor version when both accept.
pub fn negotiate_version(
    local: VersionSupport,
    peer_major: u64,
    peer_minor: u64,
) -> Result<u64, ErrorCode> {
    if peer_major != local.major {
        return Err(ErrorCode::UnsupportedVersion);
    }
    let agreed = local.minor.min(peer_minor);
    if agreed < local.oldest_minor {
        return Err(ErrorCode::UnsupportedVersion);
    }
    Ok(agreed)
}

/// Whether a peer accepts `agreed` within the same major version.
/// Peers with the same major connect at the lower minor (wire.md 2), each
/// side refusing only a minor below its own oldest one; features added in
/// later minors are gated off below their minor.
pub fn peer_accepts(_agreed: u64, _peer_minor: u64) -> bool {
    true
}

/// The decision a connection makes on the peer's first `HELLO`:
/// [`negotiate_version`], then `UNSUPPORTED_VERSION` too when the peer
/// would refuse the result ([`peer_accepts`]). What [`HelloState`] applies.
pub fn connection_version(
    local: VersionSupport,
    peer_major: u64,
    peer_minor: u64,
) -> Result<u64, ErrorCode> {
    let agreed = negotiate_version(local, peer_major, peer_minor)?;
    if !peer_accepts(agreed, peer_minor) {
        return Err(ErrorCode::UnsupportedVersion);
    }
    Ok(agreed)
}

/// What one received `HELLO` did to a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HelloOutcome {
    /// The peer's first `HELLO`: the connection uses this minor version.
    Agreed(u64),
    /// A later `HELLO`: it has no effect, whatever it holds.
    Ignored,
    /// No common version: close the connection with this code.
    Close(ErrorCode),
}

/// The version state of one connection. Only the peer's first `HELLO`
/// counts (spec `wire.md`, "Versions"): it fixes the minor version or closes
/// the connection ([`connection_version`]). Later ones are ignored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HelloState {
    local: VersionSupport,
    decided: Option<Result<u64, ErrorCode>>,
}

impl HelloState {
    /// A connection that has not received the peer's `HELLO` yet.
    pub fn new(local: VersionSupport) -> Self {
        Self {
            local,
            decided: None,
        }
    }

    /// The agreed minor version, once the peer's first `HELLO` was accepted.
    pub fn agreed(&self) -> Option<u64> {
        self.decided.and_then(Result::ok)
    }

    /// Whether the agreed minor version is at least `min_minor`.
    pub fn supports(&self, min_minor: u64) -> bool {
        self.agreed().is_some_and(|m| m >= min_minor)
    }

    /// A `HELLO` arrived from the peer.
    pub fn on_hello(&mut self, peer_major: u64, peer_minor: u64) -> HelloOutcome {
        if self.decided.is_some() {
            return HelloOutcome::Ignored;
        }
        let result = connection_version(self.local, peer_major, peer_minor);
        self.decided = Some(result);
        match result {
            Ok(minor) => HelloOutcome::Agreed(minor),
            Err(code) => HelloOutcome::Close(code),
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(target_arch = "wasm32")]
    use wasm_bindgen_test::wasm_bindgen_test as test;

    use super::*;

    #[test]
    fn version_negotiation_takes_the_lower_minor_and_refuses_too_old() {
        let local = VersionSupport {
            major: 1,
            minor: 4,
            oldest_minor: 3,
        };
        assert_eq!(negotiate_version(local, 1, 4), Ok(4));
        assert_eq!(negotiate_version(local, 1, 9), Ok(4));
        assert_eq!(negotiate_version(local, 1, 3), Ok(3));
        assert_eq!(
            negotiate_version(local, 1, 2),
            Err(ErrorCode::UnsupportedVersion)
        );
        assert_eq!(
            negotiate_version(local, 2, 4),
            Err(ErrorCode::UnsupportedVersion)
        );
        assert_eq!(
            negotiate_version(local, 0, 4),
            Err(ErrorCode::UnsupportedVersion)
        );
    }

    #[test]
    fn a_peer_accepts_any_agreed_minor_within_the_same_major() {
        assert!(peer_accepts(3, 3));
        assert!(peer_accepts(2, 3));
        assert!(peer_accepts(1, 3));
        assert!(peer_accepts(0, 3));
        assert!(peer_accepts(0, 0));
    }

    #[test]
    fn local_accepts_minors_from_the_oldest_on_and_refuses_other_majors() {
        let local = VersionSupport::LOCAL;
        assert_eq!(local.oldest_minor, 6);
        for peer in [
            OLDEST_MINOR_VERSION,
            local.minor,
            local.minor + 1,
            local.minor + 3,
        ] {
            let expected = local.minor.min(peer);
            let mut state = HelloState::new(local);
            assert_eq!(
                state.on_hello(local.major, peer),
                HelloOutcome::Agreed(expected)
            );
            assert_eq!(state.agreed(), Some(expected));
            assert!(state.supports(expected));
            assert!(!state.supports(expected + 1));
        }
        // Minors before the oldest one carried another wire format: they
        // are refused at `HELLO` as another major version is.
        for peer in [0, 4, OLDEST_MINOR_VERSION - 1] {
            let mut state = HelloState::new(local);
            assert_eq!(
                state.on_hello(local.major, peer),
                HelloOutcome::Close(ErrorCode::UnsupportedVersion)
            );
            assert_eq!(state.agreed(), None);
            assert!(!state.supports(0));
        }
        for other_major in [0, local.major + 1] {
            let mut state = HelloState::new(local);
            assert_eq!(
                state.on_hello(other_major, local.minor),
                HelloOutcome::Close(ErrorCode::UnsupportedVersion)
            );
            assert_eq!(state.agreed(), None);
            assert!(!state.supports(0));
        }
    }

    /// Punching needs the ready step of minor 7: a build at the oldest
    /// minor connects to a newer one but neither punches there, while two
    /// builds of minor 7 or later do. The gate is that fixed minor, never
    /// the build's newest, so raising the newest does not move it.
    #[test]
    fn punching_is_gated_on_the_ready_steps_minor() {
        assert_eq!(crate::PUNCH_MIN_MINOR, 7);
        let newer = VersionSupport {
            minor: PROTOCOL_MINOR_VERSION + 1,
            ..VersionSupport::LOCAL
        };
        let mut state = HelloState::new(newer);
        assert_eq!(
            state.on_hello(newer.major, OLDEST_MINOR_VERSION),
            HelloOutcome::Agreed(OLDEST_MINOR_VERSION)
        );
        assert!(!state.supports(crate::PUNCH_MIN_MINOR));
        let mut state = HelloState::new(newer);
        assert_eq!(
            state.on_hello(newer.major, PROTOCOL_MINOR_VERSION),
            HelloOutcome::Agreed(PROTOCOL_MINOR_VERSION)
        );
        assert!(state.supports(crate::PUNCH_MIN_MINOR));
    }

    /// A later build of this major (minor 7, the same oldest minor) and a
    /// build at the oldest minor (6) agree on 6 whichever side decides; a
    /// minor-7 feature stays off there. Minors 5 and 4 stay refused.
    #[test]
    fn a_newer_minor_and_the_oldest_agree_on_the_oldest() {
        let newer = VersionSupport {
            minor: 7,
            ..VersionSupport::LOCAL
        };
        let oldest = VersionSupport {
            minor: OLDEST_MINOR_VERSION,
            ..VersionSupport::LOCAL
        };
        for (local, peer) in [(newer, oldest), (oldest, newer)] {
            let mut state = HelloState::new(local);
            assert_eq!(
                state.on_hello(peer.major, peer.minor),
                HelloOutcome::Agreed(6)
            );
            assert!(state.supports(6));
            assert!(!state.supports(7));
        }
        for old in [5, 4] {
            let mut state = HelloState::new(newer);
            assert_eq!(
                state.on_hello(newer.major, old),
                HelloOutcome::Close(ErrorCode::UnsupportedVersion)
            );
        }
    }

    #[test]
    fn only_the_first_hello_counts() {
        let mut state = HelloState::new(VersionSupport::LOCAL);
        assert_eq!(state.agreed(), None);
        assert_eq!(
            state.on_hello(PROTOCOL_VERSION, PROTOCOL_MINOR_VERSION),
            HelloOutcome::Agreed(PROTOCOL_MINOR_VERSION)
        );
        assert_eq!(
            state.on_hello(PROTOCOL_VERSION + 1, 0),
            HelloOutcome::Ignored
        );
        assert_eq!(state.agreed(), Some(PROTOCOL_MINOR_VERSION));

        let mut refused = HelloState::new(VersionSupport::LOCAL);
        assert_eq!(
            refused.on_hello(PROTOCOL_VERSION + 1, 0),
            HelloOutcome::Close(ErrorCode::UnsupportedVersion)
        );
        assert_eq!(
            refused.on_hello(PROTOCOL_VERSION, PROTOCOL_MINOR_VERSION),
            HelloOutcome::Ignored
        );
        assert_eq!(refused.agreed(), None);
    }

    fn all() -> Vec<ControlMessage> {
        vec![
            ControlMessage::hello(),
            ControlMessage::Authorized {
                state: AuthorizedState::JoinOnly,
            },
            ControlMessage::JoinProof {
                invitation: InvitationId([1; 16]),
                mac: [2; 32],
                name: "Laptop".into(),
            },
            ControlMessage::CodeExchange {
                attempt: AttemptId([3; 16]),
                payload: vec![4; 40],
            },
            ControlMessage::CodeAbort {
                attempt: AttemptId([3; 16]),
                code: ErrorCode::PairingFailed,
            },
            ControlMessage::Paired {
                host_name: "Desk".into(),
                role: Role::owner(),
            },
        ]
    }

    #[test]
    fn every_message_round_trips() {
        for m in all() {
            assert_eq!(ControlMessage::decode(&m.encode()), Ok(m));
        }
    }

    #[test]
    fn unknown_types_extra_fields_and_bad_values_are_rejected() {
        let unknown = cbor::encode(&Value::Map(vec![(0, Value::Uint(99))]));
        assert_eq!(
            ControlMessage::decode(&unknown),
            Err(ControlError::UnknownType(99))
        );
        let extra = cbor::encode(&Value::Map(vec![
            (0, Value::Uint(1)),
            (1, Value::Uint(1)),
            (2, Value::Uint(0)),
            (7, Value::Uint(0)),
        ]));
        assert_eq!(
            ControlMessage::decode(&extra),
            Err(ControlError::Field(FieldError::Unknown(7)))
        );
        let empty_payload = cbor::encode(&Value::Map(vec![
            (0, Value::Uint(4)),
            (1, Value::Bytes(vec![0; 16])),
            (2, Value::Bytes(vec![])),
        ]));
        assert_eq!(
            ControlMessage::decode(&empty_payload),
            Err(ControlError::Field(FieldError::Invalid(2)))
        );
        let short_id = cbor::encode(&Value::Map(vec![
            (0, Value::Uint(5)),
            (1, Value::Bytes(vec![0; 15])),
            (2, Value::Uint(10)),
        ]));
        assert_eq!(
            ControlMessage::decode(&short_id),
            Err(ControlError::Field(FieldError::Invalid(1)))
        );
    }

    #[test]
    fn abort_codes_unknown_are_internal_error_and_over_u16_are_rejected() {
        let abort = |code: u64| {
            cbor::encode(&Value::Map(vec![
                (0, Value::Uint(5)),
                (1, Value::Bytes(vec![0; 16])),
                (2, Value::Uint(code)),
            ]))
        };
        assert_eq!(
            ControlMessage::decode(&abort(999)),
            Ok(ControlMessage::CodeAbort {
                attempt: AttemptId([0; 16]),
                code: ErrorCode::InternalError
            })
        );
        assert_eq!(
            ControlMessage::decode(&abort(65_536)),
            Err(ControlError::Field(FieldError::Invalid(2)))
        );
    }

    #[test]
    fn authorized_names_the_granted_role() {
        let role = Role::new("work").unwrap();
        let named = ControlMessage::AuthorizedRole { role: role.clone() };
        assert_eq!(named.granted_role(), Some(&role));
        let bytes = named.encode();
        assert_eq!(ControlMessage::decode(&bytes).unwrap(), named);
        // Key 4 only with a live state and no invitation.
        let bad = |entries: Vec<(u64, Value)>| {
            ControlMessage::decode(&cbor::encode(&Value::Map(entries))).unwrap_err()
        };
        assert_eq!(
            bad(vec![
                (0, Value::Uint(2)),
                (1, Value::Uint(2)),
                (4, Value::Text("work".into()))
            ]),
            ControlError::Field(FieldError::Invalid(4))
        );
        assert_eq!(
            bad(vec![
                (0, Value::Uint(2)),
                (1, Value::Uint(1)),
                (4, Value::Uint(1))
            ]),
            ControlError::Field(FieldError::WrongType(4))
        );
    }
}
