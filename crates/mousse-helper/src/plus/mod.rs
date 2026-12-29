//! The helper's Plus client (Phase 4, E-L2 and E-L3): the endpoint's only
//! path to Plus. The app reaches it through the app channel (`plus.*`).

pub mod account;
pub mod groups;
pub mod groups_dir;
pub mod groups_slots;
pub mod keys;
pub mod lease;
pub mod shared_allow;
pub mod spaces;

// The client itself is shared with the phone engine (`mousse-plus-client`).
pub use mousse_plus_client::{client, proto};

pub use client::{Failure, Plus};

/// The client's limits, from the helper's `MOUSSE_NET_PLUS_*` settings.
pub fn settings() -> mousse_plus_client::Settings {
    let limits = crate::limits::helper();
    mousse_plus_client::Settings {
        timeout_ms: limits.plus_timeout_ms(),
        answer_max_bytes: limits.plus_answer_max_bytes(),
        retry_first_ms: limits.plus_retry_first_ms(),
        retry_max_ms: limits.plus_retry_max_ms(),
        return_request_max_bytes: limits.plus_return_request_max_bytes(),
        return_wait_ms: limits.plus_return_wait_ms(),
    }
}

/// Keep the Mousse ID profile fresh: read at start and every
/// `MOUSSE_NET_PLUS_PROFILE_SECS` while linked (the client reads it after a
/// link and on `plus.refresh` itself). A changed profile, a new picture URL
/// at the same revision included, raises `plus.profile` (the client's
/// [`Plus::profile`]).
pub async fn keep_profile(plus: std::sync::Arc<Plus>) {
    let every = std::time::Duration::from_secs(crate::limits::helper().plus_profile_secs());
    loop {
        let mut wait = every;
        if plus.is_linked() {
            let (next, line) = after_profile(plus.profile().await.map(|_| ()), every);
            if let Some(line) = line {
                crate::applog::line(line);
            }
            wait = next;
        }
        tokio::time::sleep(wait).await;
    }
}

/// How long a helper whose Plus has no profile for it waits before asking
/// again (a new link starts it over: the client reads the profile itself).
const NO_PROFILE_WAIT: std::time::Duration = std::time::Duration::from_secs(24 * 3600);

/// After a profile read: when to read again, and what to log. No profile
/// here (Plus answers 404, or serves no profiles) is the normal case, not an
/// error: nothing is logged, and the next look is a day later.
fn after_profile(
    read: Result<(), Failure>,
    every: std::time::Duration,
) -> (std::time::Duration, Option<String>) {
    match read {
        Ok(()) => (every, None),
        Err(e) if e.is_unsupported() => (NO_PROFILE_WAIT.max(every), None),
        Err(e) => (every, Some(format!("Plus profile: {e}"))),
    }
}

#[cfg(test)]
mod profile_wait_tests {
    use super::*;

    fn plus(status: u16, code: &str) -> Failure {
        Failure::Plus(proto::PlusError {
            status,
            code: code.into(),
            retry_after: None,
        })
    }

    #[test]
    fn no_profile_is_quiet_and_checked_rarely() {
        let every = std::time::Duration::from_secs(900);
        let (wait, line) = after_profile(Err(plus(404, "not_found")), every);
        assert_eq!(line, None);
        assert!(wait >= std::time::Duration::from_secs(24 * 3600));
        let (wait, line) = after_profile(Err(plus(500, "internal")), every);
        assert_eq!(wait, every);
        assert!(line.is_some());
    }
}

/// The client's lines go to `helper.log`.
pub fn log() -> mousse_plus_client::Log {
    std::sync::Arc::new(|line: &str| crate::applog::line(line))
}

#[cfg(test)]
#[path = "../../tests/common/plus_standin.rs"]
#[allow(dead_code)]
pub mod plus_standin;
#[cfg(test)]
pub mod tests;
