//! Direct QUIC, the pure part (wire.md 9.5 and 14, wire minor 4): the
//! `mousse-punch` engine stream, candidate rules, punch keys and packets,
//! and the attempt state machines.
//!
//! - [`classify`]: the one address classifier, shared with `mousse-net-io`.
//! - [`filter_candidates`]: what a receiver accepts from a peer's list.
//! - [`Offer`] / [`Answer`]: the two `mousse-punch` messages.
//! - [`PunchKeys`] / [`PunchPacket`]: the 48-byte MAC'd ping and ack.
//! - [`CallerAttempt`] / [`HostPunch`]: one attempt on each side, driven by
//!   events and an injected time.

pub mod attempt;
mod candidate;
mod classify;
mod message;
mod packet;

pub use attempt::{
    ArmRequest, ArmedInfo, AttemptEnd, AttemptStatus, ByClass, CallerAttempt, HostPunch, LocalView,
    PacketOutcome, PingStats, PunchFailure, Transmit, MAX_ENDED,
};
pub use candidate::{
    check_candidate, check_target, filter_candidates, Candidate, CandidateDrop, Filtered,
    LanInterface, LanScope, BLOCKED_PORTS, MAX_CANDIDATES,
};
pub use classify::{classify, AddrClass};
pub use message::{
    Answer, AnswerStatus, AttemptSecret, Offer, OuterPin, PunchAttemptId, PunchMessageError,
    ATTEMPT_ID_LEN, ATTEMPT_SECRET_LEN, MAX_PUNCH_MESSAGE, OUTER_PIN_LEN, PUNCH_LABEL,
};
pub use packet::{
    peek_attempt, InitialProof, PacketError, PacketKind, PunchKeys, PunchPacket, PunchRole,
    CALLER_KEY_INFO, HOST_KEY_INFO, PACKET_MAC_DOMAIN, PUNCH_MAGIC, PUNCH_NONCE_LEN,
    PUNCH_PACKET_LEN, PUNCH_PACKET_VERSION,
};

pub use crate::PUNCH_MIN_MINOR;
