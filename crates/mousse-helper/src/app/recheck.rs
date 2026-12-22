//! Measuring a device's routes again without touching the path in use.
//!
//! - **`peer.routes.refresh {identity, asked?}`** → `{routes}`: every route
//!   that may be used is reached and measured in the background, and
//!   `peer.routes.changed` tells of each result. `routes` are those being
//!   measured. The app sends it when it shows the routes; within
//!   `ROUTE_REFRESH_GAP_MS` of the last one nothing is measured again and
//!   `routes` is empty. `asked: true`: the owner pressed Refresh. It is
//!   never held back, and also tries an SSH route (each try is a login)
//!   and one where another device answered.
//! - **A way the other side turned off** (`route_not_allowed`) may be on
//!   again at any time. Such a route is measured again when the device
//!   calls in or names its relays anew, after the owner's `dial`, and every
//!   `ROUTE_RECHECK_MS` while the device is connected some other way.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mousse_net_core::identity::IdentityPublicKey;
use mousse_net_core::route_select::Way;
use mousse_net_io::peer_state::PeerStateRecord;
use mousse_net_io::NetError;
use serde_json::{json, Map, Value};
use tokio::time::Instant;

use super::path_choice::{self, Choice, Generations};
use super::{devices, error, failures, lock, paths, relay, Shared};

/// Routes measured at once, all devices together.
const SLOTS: usize = 3;

pub(super) struct State {
    /// When each device's routes were last measured, and when only those
    /// refused.
    last: Mutex<HashMap<(IdentityPublicKey, bool), Instant>>,
    slots: tokio::sync::Semaphore,
}

impl Default for State {
    fn default() -> Self {
        Self {
            last: Mutex::default(),
            slots: tokio::sync::Semaphore::new(SLOTS),
        }
    }
}

impl State {
    /// Whether it is time again, noted as done now. `asked`: it always is.
    fn take_turn(
        &self,
        pin: &IdentityPublicKey,
        refused: bool,
        asked: bool,
        gap: Duration,
    ) -> bool {
        let mut last = self.last.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let key = (*pin, refused);
        if !asked && last.get(&key).is_some_and(|at| now < *at + gap) {
            return false;
        }
        last.insert(key, now);
        true
    }
}

/// `peer.routes.refresh`.
pub(super) fn refresh(
    shared: &Arc<Shared>,
    id: &Value,
    map: &Map<String, Value>,
) -> Result<Value, Value> {
    let op = "peer.routes.refresh";
    devices::only_fields(id, op, map, &["identity", "asked"])?;
    let pin = devices::read_pin(id, op, map)?;
    let asked = devices::flag(id, op, map, "asked")?;
    let record = paths::find_peer(shared, &pin).map_err(|_| devices::no_peer(id))?;
    if shared.removal.is_paused() {
        return Err(error(id, "paused", "networking is paused"));
    }
    let gap = crate::limits::ms(shared.limits.route_refresh_gap_ms());
    if !shared.recheck.take_turn(&pin, false, asked, gap) {
        return Ok(json!({"re": id, "routes": []}));
    }
    if asked {
        shared.failures.asked(&pin);
    }
    let left_out = failures::left_out(shared, &record, &pin);
    let mut routes = usable(shared, &record, &pin);
    routes.retain(|(d, way)| !left_out.contains(d) && (asked || *way != Way::Ssh));
    let routes: Vec<String> = routes.into_iter().map(|(d, _)| d).collect();
    let reply = json!({"re": id, "routes": routes});
    measure_all(shared, pin, routes);
    Ok(reply)
}

/// Measure the routes of `pin` again that the device refused, unless that
/// was done a moment ago.
pub(super) fn refused(shared: &Arc<Shared>, pin: IdentityPublicKey) {
    if shared.removal.is_paused() {
        return;
    }
    let Ok(record) = paths::find_peer(shared, &pin) else {
        return;
    };
    let mut routes = usable(shared, &record, &pin);
    routes.retain(|(destination, _)| {
        let kept = match record.routes.get(destination) {
            Some(entry) => entry.last_error.clone(),
            None => shared.failures.named(&pin, destination).last_error,
        };
        kept.is_some_and(|e| e.code == "route_not_allowed")
    });
    if routes.is_empty() {
        return;
    }
    // The most often: what the keeper waits at least between two dials.
    let gap = crate::limits::ms(shared.limits.keep_retry_first_ms());
    if shared.recheck.take_turn(&pin, true, false, gap) {
        measure_all(shared, pin, routes.into_iter().map(|(d, _)| d).collect());
    }
}

/// Every `ROUTE_RECHECK_MS`, [`refused`] for each connected device.
pub(super) async fn run(shared: Arc<Shared>) {
    let every = crate::limits::ms(shared.limits.route_recheck_ms());
    loop {
        tokio::time::sleep(every).await;
        let mut connected: Vec<IdentityPublicKey> = lock(&shared.core)
            .conns
            .values()
            .filter(|entry| !entry.conn.is_closing())
            .map(|entry| entry.identity)
            .collect();
        connected.sort();
        connected.dedup();
        for pin in connected {
            refused(&shared, pin);
        }
    }
}

/// The routes of `record`'s device that may be used now and can be tried on
/// their own, each with its way. Direct QUIC is found through a relay.
fn usable(
    shared: &Shared,
    record: &PeerStateRecord,
    pin: &IdentityPublicKey,
) -> Vec<(String, Way)> {
    let mut out: Vec<(String, Way)> = record
        .dialable_routes()
        .into_iter()
        .filter(|(d, r)| r.way != Way::Relay && *d != paths::QUIC_ROUTE)
        .map(|(d, r)| (d.to_owned(), r.way))
        .collect();
    for relay in relay::candidates(shared, pin) {
        let shown = relay.shown_destination();
        if !out.iter().any(|(d, _)| *d == shown) {
            out.push((shown, Way::Relay));
        }
    }
    out
}

fn measure_all(shared: &Arc<Shared>, pin: IdentityPublicKey, routes: Vec<String>) {
    for destination in routes {
        let shared = shared.clone();
        tokio::spawn(async move { measure(&shared, pin, &destination).await });
    }
}

/// Measure one route and keep the result, unless something about the device
/// changed meanwhile.
async fn measure(shared: &Shared, pin: IdentityPublicKey, destination: &str) {
    let Ok(_slot) = shared.recheck.slots.acquire().await else {
        return;
    };
    let (Ok(record), Ok(choice)) = (paths::find_peer(shared, &pin), Choice::parse(destination))
    else {
        return;
    };
    let before = Generations::now(shared, &pin, &record);
    let live = lock(&shared.core)
        .conns
        .iter()
        .find(|(_, entry)| {
            entry.identity == pin
                && !entry.inbound
                && !entry.conn.is_closing()
                && choice.matches_entry(entry)
        })
        .map(|(no, entry)| (*no, entry.conn.clone()));
    let result = match &live {
        Some((_, conn)) => path_choice::round_trip(conn).await.map(path_choice::millis),
        None => {
            let probe = shared.caller.isolated();
            path_choice::measured(shared, &record, pin, &choice, Some(&probe))
                .await
                .map(|(conn, _, ms)| {
                    conn.close(mousse_net_core::ErrorCode::Cancelled);
                    ms
                })
        }
    };
    if !before.still(shared, &pin) {
        return;
    }
    if let (Some((no, _)), Ok(ms)) = (&live, &result) {
        shared.note_rtt(*no, *ms);
    }
    if let Err(NetError::NoRoutes) = result {
        return;
    }
    path_choice::note_try(shared, &pin, Some(destination), result.as_ref().copied());
}

#[cfg(test)]
mod tests {
    use super::*;
    use mousse_net_core::identity::SoftwareKey;

    /// Opening the routes again and again measures them once per gap; what
    /// the owner asks for always runs.
    #[test]
    fn a_refresh_has_a_gap_unless_the_owner_asked() {
        let state = State::default();
        let key = SoftwareKey::from_secret_bytes(&[7; 32]).unwrap();
        let pin = key.public_key();
        let gap = Duration::from_secs(60);
        assert!(state.take_turn(&pin, false, false, gap));
        assert!(!state.take_turn(&pin, false, false, gap));
        assert!(state.take_turn(&pin, true, false, gap), "a turn of its own");
        assert!(state.take_turn(&pin, false, true, gap));
        assert!(state.take_turn(&pin, false, false, Duration::ZERO));
    }
}
