//! Mousse networking core: pure state machines with no I/O.
//!
//! Nothing in this crate opens sockets, reads clocks or draws randomness on
//! its own. Time is passed in as explicit values ([`UnixTime`] for wall-clock
//! checks, [`Millis`] for timers) and randomness comes from a caller-supplied
//! [`rand_core::CryptoRng`], so a seeded simulator can replay every run.
//!
//! The wire format is specified in `spec/wire.md`; the design is in
//! `docs/PLAN.md`.
//!
//! Modules, bottom-up:
//! - [`cbor`]: the small canonical CBOR subset our records use.
//! - [`identity`]: P-256 identity keys and fixed-width raw signatures.
//! - [`session_cert`]: building and verifying session certificates (step 1).
//! - [`grants`]: the host grant table and channel bindings.
//! - [`authz`]: the step 2 decision and the per-connection traffic gate.
//! - [`control`]: control-stream messages.
//! - [`pairing`]: tickets, join proofs, host and joiner pairing state machines.
//! - [`mux`]: frame codec, per-stream credit, priority scheduler, keepalive.
//! - [`session`]: certificate-driven session lifetime and path switching.
//! - [`pairmail`]: per-pairing directory and mailbox material from the pair
//!   secret, sealing, and the manifest pin check.
//! - [`removal`]: "remove on all my hosts": grant lists, signed removals
//!   and the host's checks.
//! - [`relay`]: the relay protocol and the relay's admission state machine.
//! - [`relay_hosted`]: the relay's hosted mode: admission tokens, leases,
//!   the Plus clock and reports.
//! - [`manifest`]: the host-signed list of relay routes.
//! - [`relay_endpoint`]: relay endpoints, the `relay` route hint, the
//!   `mousse-keys` records and an endpoint's relay key derivation.
//! - [`punch`]: direct QUIC candidate exchange, punch packets and attempt
//!   state machines.
//! - [`limits`]: every tunable limit, its default and allowed range.
#![forbid(unsafe_code)]

// Refuses must-fail controls that `build.rs` did not set.
include!(concat!(env!("OUT_DIR"), "/control_guard.rs"));

mod asn1;
mod base64url;

pub mod account;
pub mod authz;
pub mod cbor;
pub mod codes;
pub mod conn_id;
pub mod control;
pub mod cpace;
pub mod grants;
pub mod identity;
pub mod limits;
pub mod manifest;
pub mod mux;
pub mod pairing;
pub mod pairmail;
pub mod punch;
pub mod relay;
pub mod relay_endpoint;
pub mod relay_hosted;
pub mod removal;
pub mod route_select;
pub mod session;
pub mod session_cert;
pub mod time;

#[cfg(test)]
mod vectors;

pub use codes::ErrorCode;
pub use limits::Limits;
pub use time::{Millis, UnixTime};

/// Major protocol version. It is signed into every session certificate and
/// carried in every pairing ticket. A new major version means re-pairing.
pub const PROTOCOL_VERSION: u64 = 1;

/// Newest minor protocol version this build speaks. Peers exchange it in
/// `HELLO` and use the lower of the two (wire.md 2). Minor versions only
/// add features, each used when the agreed minor is at least the one it
/// came in. Minor 7 adds the `mousse-punch` ready step.
pub const PROTOCOL_MINOR_VERSION: u64 = 7;

/// The oldest minor version this build speaks: the oldest one whose wire
/// format the current code carries (wire.md 2). Every minor before it
/// changed the format (the `AUTHORIZED` role field in 5, the 8-byte
/// `CREDIT` in 6), so a peer that offers less is refused with
/// `UNSUPPORTED_VERSION` at its `HELLO`, as one of another major version is.
/// It never rises within a major version: a format break bumps the major.
pub const OLDEST_MINOR_VERSION: u64 = 6;

/// The oldest agreed minor on which either side punches: the one with the
/// ready step, so the host confirms before the caller sends any candidate
/// (wire.md 14.1). Below it both sides stay on their other ways, and say
/// so (`peer_minor_too_old`).
pub const PUNCH_MIN_MINOR: u64 = 7;

/// TLS ALPN protocol identifier for peer sessions. It carries the major
/// version only.
pub const ALPN: &[u8] = b"mousse/1";

/// A local handle for one TLS connection (one peer session on one path).
///
/// The I/O layer assigns these; they never go on the wire. A "channel" in the
/// grant table is a connection that step 2 authorized.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConnectionId(pub u64);
