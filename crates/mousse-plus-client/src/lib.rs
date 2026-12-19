//! The endpoint's Plus client (docs/phase34-design.md Part A, E-L2 and
//! E-L3): linking through the browser (a return link, its handoff code
//! brought back to a loopback listener or pasted) or with a code the user
//! types there, access tokens,
//! account and usage, unlinking, relay admission tokens, lease blocks, and
//! the directory and mailbox calls. Shared by `mousse-helper` and the phone
//! engine; each gives its own settings, log and Plus key store.

pub mod account;
#[cfg(feature = "account-access")]
pub mod account_client;
pub mod client;
pub mod http;
pub mod link_return;
pub mod proto;

#[cfg(feature = "standin")]
#[path = "../../mousse-helper/tests/common/plus_standin.rs"]
#[allow(dead_code, missing_docs)]
pub mod standin;

use std::sync::Arc;
use std::time::Duration;

pub use client::{Backoff, Failure, KeyLoad, Plus, PlusKeyStore, Returned, StoredLink, PLUS_FILE};
pub use proto::PlusSigner;

/// Where the client's lines go (the helper's `helper.log`, a phone's log).
pub type Log = Arc<dyn Fn(&str) + Send + Sync>;

/// A log that drops every line.
pub fn no_log() -> Log {
    Arc::new(|_| {})
}

/// The client's limits. The helper reads them from its `MOUSSE_NET_PLUS_*`
/// settings; the defaults are the same values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    /// One request's time limit.
    pub timeout_ms: u64,
    /// The largest answer read.
    pub answer_max_bytes: u64,
    /// The first wait after a transient failure.
    pub retry_first_ms: u64,
    /// The longest wait after transient failures.
    pub retry_max_ms: u64,
    /// Link through the browser: the largest request the loopback
    /// listener reads; a larger one is closed unanswered.
    pub return_request_max_bytes: u64,
    /// Link through the browser: how long one connection to the loopback
    /// listener has to send its whole request.
    pub return_wait_ms: u64,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            timeout_ms: 10_000,
            answer_max_bytes: 4_194_304,
            retry_first_ms: 1_000,
            retry_max_ms: 300_000,
            return_request_max_bytes: 32_768,
            return_wait_ms: 5_000,
        }
    }
}

/// Milliseconds as a duration.
pub fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// Default Cloudflare Worker front for reaching Plus API when direct TCP/TLS fails.
pub const DEFAULT_PLUS_FRONT_URL: &str = "wss://mousse-relay-front.bvsrao365.workers.dev/plus";

/// A Plus front URL: `wss://host[:port]/path` (at least one path segment).
/// Debug builds also take `ws://` to a loopback host, for tests.
pub fn check_plus_front_url(text: &str) -> Result<String, String> {
    let (scheme, rest) = text
        .split_once("://")
        .ok_or_else(|| "needs wss://host/path".to_string())?;
    let (authority, path) = rest
        .split_once('/')
        .ok_or_else(|| "needs a path such as /plus".to_string())?;
    if authority.is_empty() || authority.contains(['?', '#', '@', ' ']) {
        return Err("invalid host".into());
    }
    if path.is_empty() || path.contains(['?', '#', ' ']) {
        return Err("needs a non-empty path without query or fragment".into());
    }
    // Validate IPv6 brackets and optional port upfront so startup env checks
    // reject malformed authorities immediately.
    if let Some(v6) = authority.strip_prefix('[') {
        let (h, after) = v6.split_once(']').ok_or("bad IPv6 address")?;
        if h.is_empty() {
            return Err("invalid host".into());
        }
        if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>().map_err(|_| "bad port")?;
        } else if !after.is_empty() {
            return Err("invalid host".into());
        }
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if h.is_empty() || h.contains(':') {
            return Err("invalid host".into());
        }
        p.parse::<u16>().map_err(|_| "bad port")?;
    }
    match scheme {
        "wss" => Ok(text.to_owned()),
        "ws" if cfg!(debug_assertions) && is_loopback_authority(authority) => Ok(text.to_owned()),
        "ws" => Err("must use wss (ws only on loopback, in debug builds)".into()),
        _ => Err("must use wss".into()),
    }
}

/// A Plus URL: an `https://host[:port]` origin with no path. Debug builds
/// also take `http://` to a loopback host, for the test stand-in.
pub fn check_plus_url(text: &str) -> Result<String, String> {
    let text = text.strip_suffix('/').unwrap_or(text);
    let (scheme, rest) = text
        .split_once("://")
        .ok_or_else(|| "needs https://host".to_string())?;
    if rest.is_empty() || rest.contains(['/', '?', '#', '@', ' ']) {
        return Err("must be an origin: https://host[:port], with no path".into());
    }
    match scheme {
        "https" => Ok(text.to_owned()),
        "http" if cfg!(debug_assertions) && is_loopback_authority(rest) => Ok(text.to_owned()),
        "http" => Err("must use https (http only on loopback, in debug builds)".into()),
        _ => Err("must use https".into()),
    }
}

fn is_loopback_authority(authority: &str) -> bool {
    let host = match authority.rsplit_once(':') {
        Some((h, port)) if port.bytes().all(|b| b.is_ascii_digit()) => h,
        _ => authority,
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    host == "localhost"
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}
