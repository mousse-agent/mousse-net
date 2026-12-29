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
//! - [`groups_device`]: the identity-signed binding of a Groups device key
//!   to a computer of the account, for one Group.
//! - [`groups_slots`]: Groups slots, the sealed directory slots that carry
//!   Groups offers between an account's computers.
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

// Must-fail controls (spec/vectors/README.md, "Must-fail controls") plant a
// bug so the vector tests can be shown to fail. They are for debug test runs
// only and never compile into a release build: this stops builds without
// debug assertions, and the check below stops the release profile (and
// profiles that inherit it) even when debug assertions are on.
#[cfg(all(
    any(
        mousse_control = "break-session-cert",
        mousse_control = "break-authz",
        mousse_control = "break-raw-signature",
        mousse_control = "break-cpace-confirm",
        mousse_control = "break-cpace-sid",
        mousse_control = "removal-unsigned",
        mousse_control = "accept-any-signer",
        mousse_control = "ignore-owner",
        mousse_control = "ignore-grant-id",
        mousse_control = "resend-refused",
        mousse_control = "limits-raise",
        mousse_control = "no-pin-relay",
        mousse_control = "relay-skip-allow-set",
        mousse_control = "relay-refuse-early",
        mousse_control = "relay-successor-unchecked",
        mousse_control = "relay-chain-full-closes",
        mousse_control = "relay-no-preaccept-budget",
        mousse_control = "per-socket-rate",
        mousse_control = "accept-replayed-lease",
        mousse_control = "ignore-admission-expiry",
        mousse_control = "close-funded-at-expiry",
        mousse_control = "refuse-expired-reregister",
        mousse_control = "expiry-on-relay-wall-clock",
        mousse_control = "admit-ungranted",
        mousse_control = "join-only-streams",
        mousse_control = "skip-code-confirm",
        mousse_control = "host-attempts-reset-on-reconnect",
        mousse_control = "invitation-survives-exhaustion",
        mousse_control = "same-code-after-failure",
        mousse_control = "approval-uses-invitation-role",
        mousse_control = "role-edit-ignores-revision",
        mousse_control = "demoted-signer-removes",
        mousse_control = "answer-role-sticks-to-invitation",
        mousse_control = "direct-skip-allow",
        mousse_control = "direct-enroll-without-connection",
        mousse_control = "direct-allow-beats-cancel",
        mousse_control = "direct-attempt-not-debited",
        mousse_control = "direct-ledger-by-key",
        mousse_control = "observe-unknown-token",
        mousse_control = "observe-amplifies",
        mousse_control = "observe-no-rate-limit",
        mousse_control = "observe-token-outlives-circuit",
        mousse_control = "observe-token-for-join",
        mousse_control = "relay-v2-to-v1-client",
        mousse_control = "observe-skip-mac",
        mousse_control = "observe-accepts-replay",
        mousse_control = "direct-pin-before-paired",
        mousse_control = "punch-forbidden-candidates",
        mousse_control = "punch-unbounded-candidates",
        mousse_control = "punch-unbounded-packets",
        mousse_control = "punch-skip-mac",
        mousse_control = "punch-replayed-pings",
        mousse_control = "punch-grant-unlimited"
    ),
    not(debug_assertions)
))]
compile_error!("mousse_control plants a bug for tests; it is not allowed in release builds");

// The same controls in a release-profile build, even with debug assertions
// on. `build.rs` passes the profile in `MOUSSE_BUILD_PROFILE`.
#[cfg(any(
    mousse_control = "break-session-cert",
    mousse_control = "break-authz",
    mousse_control = "break-raw-signature",
    mousse_control = "break-cpace-confirm",
    mousse_control = "break-cpace-sid",
    mousse_control = "removal-unsigned",
    mousse_control = "accept-any-signer",
    mousse_control = "ignore-owner",
    mousse_control = "ignore-grant-id",
    mousse_control = "resend-refused",
    mousse_control = "limits-raise",
    mousse_control = "no-pin-relay",
    mousse_control = "relay-skip-allow-set",
    mousse_control = "relay-refuse-early",
    mousse_control = "relay-successor-unchecked",
    mousse_control = "relay-chain-full-closes",
    mousse_control = "relay-no-preaccept-budget",
    mousse_control = "per-socket-rate",
    mousse_control = "accept-replayed-lease",
    mousse_control = "ignore-admission-expiry",
    mousse_control = "close-funded-at-expiry",
    mousse_control = "refuse-expired-reregister",
    mousse_control = "expiry-on-relay-wall-clock",
    mousse_control = "admit-ungranted",
    mousse_control = "join-only-streams",
    mousse_control = "skip-code-confirm",
    mousse_control = "host-attempts-reset-on-reconnect",
    mousse_control = "invitation-survives-exhaustion",
    mousse_control = "same-code-after-failure",
    mousse_control = "approval-uses-invitation-role",
    mousse_control = "role-edit-ignores-revision",
    mousse_control = "demoted-signer-removes",
    mousse_control = "answer-role-sticks-to-invitation",
    mousse_control = "direct-skip-allow",
    mousse_control = "direct-enroll-without-connection",
    mousse_control = "direct-allow-beats-cancel",
    mousse_control = "direct-attempt-not-debited",
    mousse_control = "direct-ledger-by-key",
    mousse_control = "observe-unknown-token",
    mousse_control = "observe-amplifies",
    mousse_control = "observe-no-rate-limit",
    mousse_control = "observe-token-outlives-circuit",
    mousse_control = "observe-token-for-join",
    mousse_control = "relay-v2-to-v1-client",
    mousse_control = "observe-skip-mac",
    mousse_control = "observe-accepts-replay",
    mousse_control = "direct-pin-before-paired",
    mousse_control = "punch-forbidden-candidates",
    mousse_control = "punch-unbounded-candidates",
    mousse_control = "punch-unbounded-packets",
    mousse_control = "punch-skip-mac",
    mousse_control = "punch-replayed-pings",
    mousse_control = "punch-grant-unlimited"
))]
const _: () = {
    let profile = env!("MOUSSE_BUILD_PROFILE").as_bytes();
    let release = b"release";
    let mut same = profile.len() == release.len();
    let mut i = 0;
    while same && i < profile.len() {
        same = profile[i] == release[i];
        i += 1;
    }
    assert!(
        !same,
        "mousse_control plants a bug for tests; it is not allowed in release builds"
    );
};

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
pub mod groups_device;
pub mod groups_slots;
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
