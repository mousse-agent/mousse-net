//! tokio adapters for `mousse-net-core`: TLS sessions, pipes, the session
//! driver, keystores and discovery.
//!
//! - [`tls`]: mutual TLS 1.3 on session certificates. The verifiers call
//!   [`mousse_net_core::session_cert::verify`]; the caller pins the host on
//!   every connection.
//! - [`certs`]: issues and renews our own session certificate from an
//!   [`IdentitySigner`](mousse_net_core::identity::IdentitySigner).
//! - [`pipe`]: any reliable byte stream; TCP is the first one.
//! - [`conn`]: the session driver. It runs the mux, the control stream and
//!   the step 2 gate over one TLS connection, and hands out streams.
//! - [`host`]: the host side: accepts connections, runs step 2 and pairing,
//!   owns the grant table.
//! - [`caller`]: the caller side: dials known hosts and joins with a ticket
//!   or, with Pair with IP, an address and a code.
//! - [`direct_records`]: a Pair with IP joiner's ledger, pending records and
//!   lookup holds.
//! - [`endpoint`]: one profile's helper on a device: its state directory,
//!   locks, kept port and profile id.
//! - [`keystore`] and [`store`]: the identity key and the local state files.
//! - [`discovery`]: mDNS with a rotating random instance name.
//! - [`watch`]: interface changes and wakes, for the caller to redial.
//! - [`limits`]: every limit, its default and allowed range.
//! - [`pool`]: racing several addresses of one thing, Happy Eyeballs style,
//!   and remembering which ones work.
//! - [`relay`]: calling, joining and registering through a relay.
// Only `private` (the Windows security calls) may use unsafe code.
#![deny(unsafe_code)]

pub mod admission;
pub mod caller;
pub mod certs;
pub mod clock;
pub mod conn;
pub mod direct_records;
pub mod discovery;
pub mod endpoint;
mod error;
pub mod host;
pub mod keystore;
pub mod limits;
pub mod peer_state;
pub mod pipe;
pub mod pool;
pub mod preauth;
pub mod private;
#[cfg(feature = "quic")]
pub mod punch;
#[cfg(feature = "quic")]
pub mod quic;
pub mod relay;
pub mod rng;
pub mod routes;
pub mod store;
pub mod tls;
pub mod upgrade;
pub mod watch;

pub use admission::{HelloSeen, Room, StreamAdmission, BOT_LABELS};
#[cfg(mousse_test_hooks)]
pub use caller::DirectDialPause;
pub use caller::{
    is_lan_route, route_rank, route_way, Caller, CandidateSource, CodeEntry, DirectCancel,
    DirectCancelFailed, DirectDialFailure, DirectJoin, DirectJoinEvent, DirectJoined, DirectPins,
    DirectResumed, DirectSetup, Found, JoinOutcome, LaterCandidates, NoCode, PathEvent, Reached,
    RouteClass, RouteFailed, Search, Step1,
};
pub use clock::{Clock, ManualClock, SystemClock};
pub use conn::{
    CloseReason, ConnStatus, Connection, LivePermit, MuxStream, StreamReader, StreamWriter,
};
pub use direct_records::{
    DirectRecordStore, DirectRecords, MemoryDirectRecords, PendingSlot, PendingSlots,
};
pub use endpoint::{Endpoint, PortChoice};
pub use error::NetError;
pub use host::{
    AppliedRemoval, ApprovalRequest, ConnectedGrantError, DeviceLinks, DirectEvent, DirectInvite,
    Host, HostConfig, HostEvent, Refusal, RemovedGrant, RoleEditError, RoleEditing,
};
pub use limits::Limits;
pub use preauth::{ListenerKind, PreAuthSlot, PreAuthStats};
pub use tls::TlsPolicy;

use std::sync::Arc;

use mousse_net_core::identity::IdentitySigner;

/// Set up Android's platform certificate verifier before dialing a secure
/// WebSocket or relay. Call this from JNI at app startup with the application
/// context and package the verifier's Android library in the app.
///
/// Then call [`android_crl_hosts_blocked`]: the verifier checks the leaf
/// certificate's revocation through Android, which fetches a CA's
/// revocation list over plain HTTP, and the app's network security config
/// must allow that (README, "Android"). If it doesn't, every certificate
/// that names no OCSP responder (Let's Encrypt, Google Trust Services)
/// fails as revoked.
#[cfg(target_os = "android")]
pub fn init_android_tls(
    env: &mut jni::Env<'_>,
    context: jni::objects::JObject<'_>,
) -> Result<(), NetError> {
    rustls_platform_verifier::android::init_with_env(env, context)
        .map_err(|e| NetError::Refused(format!("init Android TLS: {e:?}")))
}

/// Revocation list hosts of CAs whose certificates name no OCSP responder,
/// so Android checks them through these lists alone: Let's Encrypt's
/// current intermediates and Google Trust Services. All are in the platform
/// verifier's own allow list.
pub const ANDROID_CRL_PROBE_HOSTS: &[&str] = &[
    "e7.c.lencr.org",
    "e8.c.lencr.org",
    "r12.c.lencr.org",
    "r13.c.lencr.org",
    "c.pki.goog",
];

/// The first Android API level that can say whether a host may be fetched
/// over plain HTTP (`NetworkSecurityPolicy.isCleartextTrafficPermitted(String)`,
/// Android 7.0); also the first at which the platform verifier checks
/// revocation at all.
pub const ANDROID_CRL_CHECK_MIN_SDK: i32 = 24;

/// The probe hosts that `permitted` (may this app fetch `http://<host>/`?)
/// refuses on Android API level `sdk`; stops at the first error. `None`,
/// with nothing asked, below [`ANDROID_CRL_CHECK_MIN_SDK`].
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
fn blocked_crl_hosts<E>(
    sdk: i32,
    mut permitted: impl FnMut(&str) -> Result<bool, E>,
) -> Result<Option<Vec<&'static str>>, E> {
    if sdk < ANDROID_CRL_CHECK_MIN_SDK {
        return Ok(None);
    }
    let mut blocked = Vec::new();
    for host in ANDROID_CRL_PROBE_HOSTS {
        if !permitted(host)? {
            blocked.push(*host);
        }
    }
    Ok(Some(blocked))
}

/// The [`ANDROID_CRL_PROBE_HOSTS`] this app's network security config
/// keeps Android from fetching over plain HTTP. Not empty means the app's
/// config replaced the platform verifier's (an app's
/// `android:networkSecurityConfig` wins over a library's) without its
/// revocation list hosts: certificates without an OCSP responder then fail
/// as revoked. Empty means only that these few samples are allowed, not
/// every revocation list host (another CA's, such as `crl3.digicert.com`,
/// may still be refused): the app should carry the verifier's whole list
/// (README, "Android"). Asks `android.security.NetworkSecurityPolicy`.
///
/// `Ok(None)`: this Android version can't tell (API level below
/// [`ANDROID_CRL_CHECK_MIN_SDK`]); there the platform verifier skips the
/// revocation check, so nothing is refused for it either. `Err` only when
/// asking Android failed.
#[cfg(target_os = "android")]
pub fn android_crl_hosts_blocked(
    env: &mut jni::Env<'_>,
) -> Result<Option<Vec<&'static str>>, NetError> {
    use jni::objects::JValue;
    use jni::{jni_sig, jni_str};
    let failed =
        |e: jni::errors::Error| NetError::Refused(format!("Android network policy: {e:?}"));
    let sdk = env
        .get_static_field(
            jni_str!("android/os/Build$VERSION"),
            jni_str!("SDK_INT"),
            jni_sig!("I"),
        )
        .and_then(|v| v.i())
        .map_err(failed)?;
    if sdk < ANDROID_CRL_CHECK_MIN_SDK {
        return Ok(None);
    }
    let policy = env
        .call_static_method(
            jni_str!("android/security/NetworkSecurityPolicy"),
            jni_str!("getInstance"),
            jni_sig!(() -> android.security.NetworkSecurityPolicy),
            &[],
        )
        .and_then(|v| v.l())
        .map_err(failed)?;
    blocked_crl_hosts(sdk, |host| {
        let host = env.new_string(host)?;
        env.call_method(
            &policy,
            jni_str!("isCleartextTrafficPermitted"),
            jni_sig!((JString) -> jboolean),
            &[JValue::from(&host)],
        )?
        .z()
    })
    .map_err(failed)
}

/// An identity signer that can be shared across tasks.
pub type SharedSigner = Arc<dyn IdentitySigner + Send + Sync>;

#[cfg(all(
    not(debug_assertions),
    any(
        mousse_control = "skip-pin-check",
        mousse_control = "keep-removed-grant",
        mousse_control = "shared-endpoint-state",
        mousse_control = "allow-break-env",
        mousse_control = "no-stream-cap",
        mousse_control = "stop-on-mismatch",
        mousse_control = "no-preauth-budget",
        mousse_control = "shared-preauth-pool",
        mousse_control = "join-only-frees-slot",
        mousse_control = "join-only-outlives-invitation",
        mousse_control = "fence-at-accept-only",
        mousse_control = "fence-tcp-only",
        mousse_control = "enroll-while-paused",
        mousse_control = "repair-skips-slot",
        mousse_control = "repair-skips-fence",
        mousse_control = "no-endpoint-lock",
        mousse_control = "no-pin-relay",
        mousse_control = "shared-caller-key",
        mousse_control = "close-all-on-removal",
        mousse_control = "no-pairing-recovery",
        mousse_control = "recovery-makes-grant",
        mousse_control = "no-repair-on-join-circuit",
        mousse_control = "no-overlap",
        mousse_control = "relay-overlap-ignored",
        mousse_control = "chain-full-ignored",
        mousse_control = "stale-manifest-dropped",
        mousse_control = "remove-keeps-sessions",
        mousse_control = "older-pairing-replays",
        mousse_control = "half-link-stays",
        mousse_control = "dial-ignores-ways",
        mousse_control = "account-names-relays",
        mousse_control = "choice-ignores-changes",
        mousse_control = "timeout-hides-mismatch",
        mousse_control = "late-refusal-sticks",
        mousse_control = "mismatch-redialled",
        mousse_control = "inbound-clears-refusal",
        mousse_control = "browse-needs-lan-on",
        mousse_control = "ways-leave-dials",
        mousse_control = "quic-accept-unpunched",
        mousse_control = "quic-skip-outer-pin",
        mousse_control = "quic-resumption-on",
        mousse_control = "quic-preauth-shared",
        mousse_control = "quic-trusts-outer",
        mousse_control = "quic-repair-allowed",
        mousse_control = "punch-on-join-only",
        mousse_control = "punch-survives-removal",
        mousse_control = "punch-no-ipv6-accept",
        mousse_control = "punch-accept-polls",
        mousse_control = "observe-over-ipv6",
        mousse_control = "resume-stops-at-first-family",
        mousse_control = "resume-no-signal",
        mousse_control = "cancelled-join-acts",
        mousse_control = "punch-switch-before-reopen",
        mousse_control = "punch-no-flap-holdoff",
        mousse_control = "punch-races-dial",
        mousse_control = "punch-ignores-kill-switch",
        mousse_control = "punch-bulk-stays-on-relay",
        mousse_control = "quic-no-dead-path",
        mousse_control = "quic-dead-path-lingers",
        mousse_control = "accept-legs-unbounded",
        mousse_control = "ws-allow-origin",
        mousse_control = "plain-ws-off-loopback",
        mousse_control = "release-test-root",
        mousse_control = "user-config-in-pipe",
        mousse_control = "no-preamble-skip",
        mousse_control = "window-per-route",
        mousse_control = "loopback-routes",
        mousse_control = "resolve-again",
        mousse_control = "unlisted-allowed",
        mousse_control = "stale-renewal-routes",
        mousse_control = "unbounded-candidates",
        mousse_control = "ssh-races-lan",
        mousse_control = "no-lan-head-start",
        mousse_control = "bind-all-lan-off",
        mousse_control = "pin-stored-memory-only",
        mousse_control = "restricted-store-readable-by-old-helper",
        mousse_control = "role-edit-cuts-calls",
        mousse_control = "role-edit-unfenced",
        mousse_control = "role-edit-while-paused",
        mousse_control = "grant-served-while-not-serving",
        mousse_control = "grant-from-stale-connection",
        mousse_control = "live-permit-ignored",
        mousse_control = "connected-grant-while-paused",
        mousse_control = "connected-grant-answers-unsaved",
        mousse_control = "direct-on-any-transport",
        mousse_control = "direct-miss-closes-at-once",
        mousse_control = "direct-live-place-without-source",
        mousse_control = "direct-commit-unsaved",
        mousse_control = "direct-cancel-dropped-on-busy-hold",
        mousse_control = "direct-cancel-unrecorded",
        mousse_control = "direct-dial-unchecked",
        mousse_control = "direct-remove-committed-only",
        mousse_control = "direct-contact-checked-once",
        mousse_control = "direct-cancel-waits-forever",
        mousse_control = "direct-name-first-only",
        mousse_control = "direct-name-kept-as-route",
        mousse_control = "direct-name-cap-counts-forbidden",
        mousse_control = "direct-name-forbidden-wins",
        mousse_control = "direct-cancel-waits-for-dial",
        mousse_control = "unpair-stops-at-checkpoint",
        mousse_control = "forget-keeps-number",
        mousse_control = "identity-any-case",
        mousse_control = "tombstones-unlimited",
        mousse_control = "unheard-refusal-counts",
        mousse_control = "late-add-lifts-block",
        mousse_control = "taken-off-untold",
        mousse_control = "forget-uncounted",
        mousse_control = "crossing-close-counts",
        mousse_control = "found-address-forgotten"
    )
))]
compile_error!("a mousse_control build has a deliberate defect and is for tests only; build it without --release");

// The same controls in a release-profile build, even with debug assertions
// on. `build.rs` passes the profile in `MOUSSE_BUILD_PROFILE`.
#[cfg(any(
    mousse_control = "skip-pin-check",
    mousse_control = "keep-removed-grant",
    mousse_control = "shared-endpoint-state",
    mousse_control = "allow-break-env",
    mousse_control = "no-stream-cap",
    mousse_control = "stop-on-mismatch",
    mousse_control = "no-preauth-budget",
    mousse_control = "shared-preauth-pool",
    mousse_control = "join-only-frees-slot",
    mousse_control = "join-only-outlives-invitation",
    mousse_control = "fence-at-accept-only",
    mousse_control = "fence-tcp-only",
    mousse_control = "enroll-while-paused",
    mousse_control = "repair-skips-slot",
    mousse_control = "repair-skips-fence",
    mousse_control = "no-endpoint-lock",
    mousse_control = "no-pin-relay",
    mousse_control = "shared-caller-key",
    mousse_control = "close-all-on-removal",
    mousse_control = "no-pairing-recovery",
    mousse_control = "recovery-makes-grant",
    mousse_control = "no-repair-on-join-circuit",
    mousse_control = "no-overlap",
    mousse_control = "relay-overlap-ignored",
    mousse_control = "chain-full-ignored",
    mousse_control = "stale-manifest-dropped",
    mousse_control = "remove-keeps-sessions",
    mousse_control = "older-pairing-replays",
    mousse_control = "half-link-stays",
    mousse_control = "dial-ignores-ways",
    mousse_control = "account-names-relays",
    mousse_control = "choice-ignores-changes",
    mousse_control = "timeout-hides-mismatch",
    mousse_control = "late-refusal-sticks",
    mousse_control = "mismatch-redialled",
    mousse_control = "inbound-clears-refusal",
    mousse_control = "browse-needs-lan-on",
    mousse_control = "ways-leave-dials",
    mousse_control = "quic-accept-unpunched",
    mousse_control = "quic-skip-outer-pin",
    mousse_control = "quic-resumption-on",
    mousse_control = "quic-preauth-shared",
    mousse_control = "accept-legs-unbounded",
    mousse_control = "ws-allow-origin",
    mousse_control = "plain-ws-off-loopback",
    mousse_control = "release-test-root",
    mousse_control = "user-config-in-pipe",
    mousse_control = "no-preamble-skip",
    mousse_control = "window-per-route",
    mousse_control = "loopback-routes",
    mousse_control = "resolve-again",
    mousse_control = "unlisted-allowed",
    mousse_control = "stale-renewal-routes",
    mousse_control = "unbounded-candidates",
    mousse_control = "ssh-races-lan",
    mousse_control = "no-lan-head-start",
    mousse_control = "bind-all-lan-off",
    mousse_control = "pin-stored-memory-only",
    mousse_control = "restricted-store-readable-by-old-helper",
    mousse_control = "role-edit-cuts-calls",
    mousse_control = "role-edit-unfenced",
    mousse_control = "role-edit-while-paused",
    mousse_control = "grant-served-while-not-serving",
    mousse_control = "grant-from-stale-connection",
    mousse_control = "live-permit-ignored",
    mousse_control = "connected-grant-while-paused",
    mousse_control = "connected-grant-answers-unsaved",
    mousse_control = "direct-on-any-transport",
    mousse_control = "direct-miss-closes-at-once",
    mousse_control = "direct-live-place-without-source",
    mousse_control = "direct-commit-unsaved",
    mousse_control = "direct-cancel-dropped-on-busy-hold",
    mousse_control = "direct-cancel-unrecorded",
    mousse_control = "direct-dial-unchecked",
    mousse_control = "direct-remove-committed-only",
    mousse_control = "direct-contact-checked-once",
    mousse_control = "direct-cancel-waits-forever",
    mousse_control = "direct-name-first-only",
    mousse_control = "direct-name-kept-as-route",
    mousse_control = "direct-name-cap-counts-forbidden",
    mousse_control = "direct-name-forbidden-wins",
    mousse_control = "direct-cancel-waits-for-dial",
    mousse_control = "unpair-stops-at-checkpoint",
    mousse_control = "forget-keeps-number",
    mousse_control = "identity-any-case",
    mousse_control = "tombstones-unlimited",
    mousse_control = "unheard-refusal-counts",
    mousse_control = "late-add-lifts-block",
    mousse_control = "taken-off-untold",
    mousse_control = "forget-uncounted",
    mousse_control = "crossing-close-counts",
    mousse_control = "found-address-forgotten"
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
    assert!(!same, "a mousse_control build has a deliberate defect and is for tests only; build it without --release");
};

/// The must-fail control compiled into this build, if any. Control builds
/// carry one deliberate defect so a test kit can check that the tests
/// catch it. Release builds never have one.
pub const CONTROL: Option<&str> = if cfg!(mousse_control = "skip-pin-check") {
    Some("skip-pin-check")
} else if cfg!(mousse_control = "keep-removed-grant") {
    Some("keep-removed-grant")
} else if cfg!(mousse_control = "shared-endpoint-state") {
    Some("shared-endpoint-state")
} else if cfg!(mousse_control = "allow-break-env") {
    Some("allow-break-env")
} else if cfg!(mousse_control = "no-stream-cap") {
    Some("no-stream-cap")
} else if cfg!(mousse_control = "no-preauth-budget") {
    Some("no-preauth-budget")
} else if cfg!(mousse_control = "shared-preauth-pool") {
    Some("shared-preauth-pool")
} else if cfg!(mousse_control = "join-only-frees-slot") {
    Some("join-only-frees-slot")
} else if cfg!(mousse_control = "join-only-outlives-invitation") {
    Some("join-only-outlives-invitation")
} else if cfg!(mousse_control = "fence-at-accept-only") {
    Some("fence-at-accept-only")
} else if cfg!(mousse_control = "fence-tcp-only") {
    Some("fence-tcp-only")
} else if cfg!(mousse_control = "no-endpoint-lock") {
    Some("no-endpoint-lock")
} else if cfg!(mousse_control = "enroll-while-paused") {
    Some("enroll-while-paused")
} else if cfg!(mousse_control = "repair-skips-slot") {
    Some("repair-skips-slot")
} else if cfg!(mousse_control = "repair-skips-fence") {
    Some("repair-skips-fence")
} else if cfg!(mousse_control = "no-pin-relay") {
    Some("no-pin-relay")
} else if cfg!(mousse_control = "shared-caller-key") {
    Some("shared-caller-key")
} else if cfg!(mousse_control = "close-all-on-removal") {
    Some("close-all-on-removal")
} else if cfg!(mousse_control = "no-pairing-recovery") {
    Some("no-pairing-recovery")
} else if cfg!(mousse_control = "recovery-makes-grant") {
    Some("recovery-makes-grant")
} else if cfg!(mousse_control = "no-repair-on-join-circuit") {
    Some("no-repair-on-join-circuit")
} else if cfg!(mousse_control = "no-overlap") {
    Some("no-overlap")
} else if cfg!(mousse_control = "relay-overlap-ignored") {
    Some("relay-overlap-ignored")
} else if cfg!(mousse_control = "chain-full-ignored") {
    Some("chain-full-ignored")
} else if cfg!(mousse_control = "stale-manifest-dropped") {
    Some("stale-manifest-dropped")
} else if cfg!(mousse_control = "remove-keeps-sessions") {
    Some("remove-keeps-sessions")
} else if cfg!(mousse_control = "older-pairing-replays") {
    Some("older-pairing-replays")
} else if cfg!(mousse_control = "half-link-stays") {
    Some("half-link-stays")
} else if cfg!(mousse_control = "dial-ignores-ways") {
    Some("dial-ignores-ways")
} else if cfg!(mousse_control = "account-names-relays") {
    Some("account-names-relays")
} else if cfg!(mousse_control = "choice-ignores-changes") {
    Some("choice-ignores-changes")
} else if cfg!(mousse_control = "timeout-hides-mismatch") {
    Some("timeout-hides-mismatch")
} else if cfg!(mousse_control = "late-refusal-sticks") {
    Some("late-refusal-sticks")
} else if cfg!(mousse_control = "mismatch-redialled") {
    Some("mismatch-redialled")
} else if cfg!(mousse_control = "inbound-clears-refusal") {
    Some("inbound-clears-refusal")
} else if cfg!(mousse_control = "browse-needs-lan-on") {
    Some("browse-needs-lan-on")
} else if cfg!(mousse_control = "ways-leave-dials") {
    Some("ways-leave-dials")
} else if cfg!(mousse_control = "accept-legs-unbounded") {
    Some("accept-legs-unbounded")
} else if cfg!(mousse_control = "ws-allow-origin") {
    Some("ws-allow-origin")
} else if cfg!(mousse_control = "plain-ws-off-loopback") {
    Some("plain-ws-off-loopback")
} else if cfg!(mousse_control = "release-test-root") {
    Some("release-test-root")
} else if cfg!(mousse_control = "user-config-in-pipe") {
    Some("user-config-in-pipe")
} else if cfg!(mousse_control = "no-preamble-skip") {
    Some("no-preamble-skip")
} else if cfg!(mousse_control = "window-per-route") {
    Some("window-per-route")
} else if cfg!(mousse_control = "loopback-routes") {
    Some("loopback-routes")
} else if cfg!(mousse_control = "resolve-again") {
    Some("resolve-again")
} else if cfg!(mousse_control = "unlisted-allowed") {
    Some("unlisted-allowed")
} else if cfg!(mousse_control = "stale-renewal-routes") {
    Some("stale-renewal-routes")
} else if cfg!(mousse_control = "unbounded-candidates") {
    Some("unbounded-candidates")
} else if cfg!(mousse_control = "ssh-races-lan") {
    Some("ssh-races-lan")
} else if cfg!(mousse_control = "no-lan-head-start") {
    Some("no-lan-head-start")
} else if cfg!(mousse_control = "bind-all-lan-off") {
    Some("bind-all-lan-off")
} else if cfg!(mousse_control = "quic-accept-unpunched") {
    Some("quic-accept-unpunched")
} else if cfg!(mousse_control = "quic-skip-outer-pin") {
    Some("quic-skip-outer-pin")
} else if cfg!(mousse_control = "quic-resumption-on") {
    Some("quic-resumption-on")
} else if cfg!(mousse_control = "quic-preauth-shared") {
    Some("quic-preauth-shared")
} else if cfg!(mousse_control = "quic-trusts-outer") {
    Some("quic-trusts-outer")
} else if cfg!(mousse_control = "quic-repair-allowed") {
    Some("quic-repair-allowed")
} else if cfg!(mousse_control = "punch-on-join-only") {
    Some("punch-on-join-only")
} else if cfg!(mousse_control = "punch-survives-removal") {
    Some("punch-survives-removal")
} else if cfg!(mousse_control = "punch-no-ipv6-accept") {
    Some("punch-no-ipv6-accept")
} else if cfg!(mousse_control = "punch-accept-polls") {
    Some("punch-accept-polls")
} else if cfg!(mousse_control = "observe-over-ipv6") {
    Some("observe-over-ipv6")
} else if cfg!(mousse_control = "resume-stops-at-first-family") {
    Some("resume-stops-at-first-family")
} else if cfg!(mousse_control = "resume-no-signal") {
    Some("resume-no-signal")
} else if cfg!(mousse_control = "cancelled-join-acts") {
    Some("cancelled-join-acts")
} else if cfg!(mousse_control = "punch-switch-before-reopen") {
    Some("punch-switch-before-reopen")
} else if cfg!(mousse_control = "punch-no-flap-holdoff") {
    Some("punch-no-flap-holdoff")
} else if cfg!(mousse_control = "punch-races-dial") {
    Some("punch-races-dial")
} else if cfg!(mousse_control = "punch-ignores-kill-switch") {
    Some("punch-ignores-kill-switch")
} else if cfg!(mousse_control = "punch-bulk-stays-on-relay") {
    Some("punch-bulk-stays-on-relay")
} else if cfg!(mousse_control = "quic-no-dead-path") {
    Some("quic-no-dead-path")
} else if cfg!(mousse_control = "quic-dead-path-lingers") {
    Some("quic-dead-path-lingers")
} else {
    None
};

#[cfg(test)]
mod android_tls_tests {
    use super::*;

    /// The probe asks about every CRL-only CA host and names the ones a
    /// network security config refuses.
    #[test]
    fn blocked_crl_hosts_are_named() {
        // The app's own config replaced the verifier's: only loopback.
        let only_loopback = blocked_crl_hosts(24, |h| Ok::<_, ()>(h == "127.0.0.1")).unwrap();
        assert_eq!(only_loopback, Some(ANDROID_CRL_PROBE_HOSTS.to_vec()));
        // The verifier's list merged in: nothing blocked.
        assert_eq!(
            blocked_crl_hosts(35, |_| Ok::<_, ()>(true)),
            Ok(Some(vec![]))
        );
        // Let's Encrypt and Google Trust Services are both probed.
        assert!(ANDROID_CRL_PROBE_HOSTS
            .iter()
            .any(|h| h.ends_with(".lencr.org")));
        assert!(ANDROID_CRL_PROBE_HOSTS.contains(&"c.pki.goog"));
        // An error stops the probe.
        let mut asked = 0;
        let r = blocked_crl_hosts(24, |_| {
            asked += 1;
            Err::<bool, _>("no policy")
        });
        assert_eq!((r, asked), (Err("no policy"), 1));
    }

    /// Below API level 24 Android can't tell: the answer is "can't check",
    /// not a refusal, and nothing is asked.
    #[test]
    fn below_api_24_the_check_says_it_cannot_tell() {
        let mut asked = 0;
        let r = blocked_crl_hosts(23, |_| {
            asked += 1;
            Err::<bool, _>("isCleartextTrafficPermitted(String) is not there")
        });
        assert_eq!((r, asked), (Ok(None), 0));
        assert_eq!(ANDROID_CRL_CHECK_MIN_SDK, 24);
    }

    /// Every probe host is in the platform verifier 0.2.0 Android
    /// component's own allow list (its `network_security_config.xml`,
    /// generated from the CCADB), so an app that merges that list passes.
    #[test]
    fn probe_hosts_are_in_the_verifier_allow_list() {
        let list = include_str!("../tests/data/rustls-platform-verifier-android-0.2.0-nsc.xml");
        for host in ANDROID_CRL_PROBE_HOSTS {
            assert!(
                list.contains(&format!(">{host}</domain>")),
                "{host} is not in the verifier's list"
            );
        }
    }
}
