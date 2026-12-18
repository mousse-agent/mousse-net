//! A path's round trip, for `conn.rtt`. Which path a host is reached on
//! is [`mousse_net_core::route_select`]'s: one ranked list, by cost and
//! health, which the desktop helper and the phone both run.

use std::time::Duration;

use tokio::time::Instant;

use crate::Connection;

/// The best of three `PING` round trips on `conn`, each answered within
/// `within`, or `None` if it did not answer.
pub async fn round_trip(conn: &Connection, within: Duration) -> Option<Duration> {
    let mut best: Option<Duration> = None;
    for _ in 0..3 {
        let start = Instant::now();
        if !conn.ping(within).await {
            return None;
        }
        let took = start.elapsed();
        best = Some(best.map_or(took, |b| b.min(took)));
    }
    best
}
