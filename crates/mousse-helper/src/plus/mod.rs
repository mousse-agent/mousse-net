//! The helper's Plus client (Phase 4, E-L2 and E-L3): the endpoint's only
//! path to Plus. The app reaches it through the app channel (`plus.*`).

pub mod account;
pub mod keys;
pub mod lease;
pub mod relay_move;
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
/// link itself). A new revision raises `plus.profile` (the client's
/// [`Plus::profile`]).
pub async fn keep_profile(plus: std::sync::Arc<Plus>) {
    let every = std::time::Duration::from_secs(crate::limits::helper().plus_profile_secs());
    loop {
        if plus.is_linked() {
            if let Err(e) = plus.profile().await {
                crate::applog::line(format!("Plus profile: {e}"));
            }
        }
        tokio::time::sleep(every).await;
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
