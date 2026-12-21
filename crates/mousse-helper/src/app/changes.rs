//! Path renewals and network changes (Phase 1a §2, §6 and §8).
//!
//! - **Renewals.** The caller renews each outbound path before its
//!   deadline. The new path is announced as `conn.up`, then
//!   `path.reopen {identity, from, conn}`: the app reopens its channels on
//!   `conn` and sends `path.reopened {conn}`, and only then does the old
//!   path close with `PATH_REPLACED`. A renewal try that fails is
//!   `path.renew_failed {identity, why, reason}` (with `peer_minor` when
//!   the host shares no version with this computer); the caller tries again
//!   later, until the old path's deadline.
//! - **Network changes.** The watcher reports interface changes and wakes
//!   (a jump of the monotonic clock). Each connection driver rechecks its
//!   path, the browse cache is dropped, and every paired host without a path is
//!   dialled again at once, its backoff reset, and every host reached off
//!   the LAN is probed on it again soon. (`serve` also announces the mDNS
//!   record again.)
//! - **Test hooks**, debug builds only: `MOUSSE_HELPER_INTERFACES_FILE`
//!   names a file whose lines are the interface list, read at every poll;
//!   `MOUSSE_HELPER_MANUAL_CLOCK=1` runs the helper on a clock the app moves
//!   with `test.clock {advance_secs, advance_mono_ms}`.

use std::sync::Arc;

use mousse_net_io::store::{hex, short_id};
use mousse_net_io::watch::{InterfaceSource, NetChange};
use mousse_net_io::{Clock, ManualClock, SystemClock};
use serde_json::{json, Map, Value};

use super::{error, paths, Core, Shared};
use crate::applog;

/// Take the caller's renewals for as long as the channel runs.
pub async fn forward_renewals(shared: Arc<Shared>) {
    let mut events = shared.caller.start_renewal_requests();
    while let Some((pin, from)) = events.recv().await {
        let shared = shared.clone();
        tokio::spawn(async move {
            let gate = shared.keep.lock_for(pin);
            let Ok(_dial) = gate.try_lock() else { return };
            let Some(no) = paths::current_outbound(&shared, &pin) else {
                return;
            };
            if super::lock(&shared.core)
                .conns
                .get(&no)
                .is_none_or(|entry| entry.conn.id() != from)
                || shared.removal.is_paused()
            {
                return;
            }
            let gen = shared.peer_gen(&pin);
            let fence = (
                gen,
                super::RouteFence::Search(shared.caller.route_generation(&pin)),
                shared.net_gen(),
            );
            let Ok(record) = paths::find_peer(&shared, &pin) else {
                return;
            };
            let Some(_turn) = shared.caller.try_path_turn(&pin) else {
                return;
            };
            match paths::reach(&shared, &record).await {
                Ok((conn, via)) => {
                    if let Some(next) =
                        paths::publish_reached(&shared, &record, Some(no), fence, conn, via)
                    {
                        applog::line(format!("renewed path to {} (conn {next})", short_id(&pin)));
                        super::select::start(&shared, pin, next, gen);
                    }
                }
                Err(error) => {
                    applog::line(format!("renewing {} failed: {error}", short_id(&pin)));
                    let mut event = json!({
                        "ev": "path.renew_failed",
                        "identity": hex(pin.as_bytes()),
                        "why": crate::peer::reason_of(&error),
                        "reason": crate::peer::describe(&error),
                    });
                    if let mousse_net_io::NetError::Version {
                        peer_minor: Some(peer_minor),
                        ..
                    } = error
                    {
                        event["peer_minor"] = json!(peer_minor);
                    }
                    shared.event(event);
                }
            }
        });
    }
}

/// `path.reopened {conn}`: the app reopened its channels on the renewed
/// path `conn`. It becomes current; the old path closes with
/// `PATH_REPLACED`. Only an outbound handle the caller holds as the
/// candidate counts (announced by `path.reopen`, or a dial while a path was
/// up): the host numbers its connections apart from the caller, so an
/// inbound connection from the same peer can carry the renewed path's id.
pub fn reopened(shared: &Shared, core: &mut Core, id: &Value, map: &Map<String, Value>) -> Value {
    let Some(no) = map.get("conn").and_then(Value::as_u64) else {
        return error(id, "bad_request", "path.reopened needs conn");
    };
    let Some(entry) = core.conns.get_mut(&no) else {
        return error(id, "no_conn", "no such connection");
    };
    if entry.inbound || !entry.reopen || entry.conn.is_closing() {
        return error(
            id,
            "not_renewed",
            "not a renewed or newly dialled outbound path",
        );
    }
    match shared.caller.reopened(&entry.conn) {
        Ok(()) => {
            entry.reopen = false;
            shared.select.wake.notify_waiters();
            json!({"re": id})
        }
        Err(e) => error(id, "not_renewed", e.to_string()),
    }
}

/// React to an interface change or a wake.
pub async fn on_change(shared: Arc<Shared>, change: NetChange) {
    applog::line(format!("network change: {change:?}"));
    if let Some(browse) = &shared.info.browse {
        browse.forget().await;
    }
    // QUIC first (Phase 7 §5.4): its socket is rebound before the wake
    // pings, so a direct path can migrate while they wait, and a path the
    // change ends is not counted as a flap.
    shared.quic.on_change(change).await;
    // What direct tries found before this no longer holds (`direct-status`).
    // Only after the browse and the puncher are reset: a try that began
    // before (or during) the reset holds the old generation, so its miss
    // is either sent before `net.changed` (which clears it) or dropped.
    shared.network_changed();
    let conns: Vec<_> = super::lock(&shared.core)
        .conns
        .values()
        .map(|e| e.conn.clone())
        .collect();
    let within = crate::limits::ms(crate::limits::get().net.io().wake_ping_ms());
    for conn in conns {
        conn.probe_after_change(within);
    }
    // What failed on the last network says nothing about this one.
    shared.select.network_changed();
    shared.select.wake.notify_waiters();
    shared.keep.kick(paths::Kick::Reset(None));
}

#[cfg(debug_assertions)]
struct FileInterfaces(std::path::PathBuf);

#[cfg(debug_assertions)]
impl InterfaceSource for FileInterfaces {
    fn snapshot(&self) -> Vec<String> {
        std::fs::read_to_string(&self.0)
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }
}

/// Where the watcher lists interfaces: the computer's, or in debug builds
/// the file named by `MOUSSE_HELPER_INTERFACES_FILE` if set.
pub fn interface_source() -> Arc<dyn InterfaceSource> {
    #[cfg(debug_assertions)]
    if let Some(path) = std::env::var_os("MOUSSE_HELPER_INTERFACES_FILE") {
        return Arc::new(FileInterfaces(path.into()));
    }
    Arc::new(mousse_net_io::watch::SystemInterfaces)
}

/// This computer's interface addresses, loopback included: from the
/// computer, or in debug builds from the file named by
/// `MOUSSE_HELPER_INTERFACES_FILE` (the address is each line's second
/// word).
pub fn interface_ips() -> Vec<std::net::IpAddr> {
    listed_interface_ips().unwrap_or_default()
}

/// [`interface_ips`], or why the interfaces could not be listed (in debug
/// builds: the file could not be read), for answers that must tell "no
/// such address" from "unknown" (`routes.available`, `join.check`).
pub fn listed_interface_ips() -> Result<Vec<std::net::IpAddr>, String> {
    #[cfg(debug_assertions)]
    if let Some(path) = std::env::var_os("MOUSSE_HELPER_INTERFACES_FILE") {
        return Ok(std::fs::read_to_string(path)
            .map_err(|e| format!("the interfaces file: {e}"))?
            .lines()
            .filter_map(|l| l.split_whitespace().nth(1)?.parse().ok())
            .collect());
    }
    Ok(if_addrs::get_if_addrs()
        .map_err(|e| format!("listing the interfaces: {e}"))?
        .into_iter()
        .map(|i| i.ip())
        .collect())
}

/// The helper's clock, and in debug builds with
/// `MOUSSE_HELPER_MANUAL_CLOCK=1` the handle `test.clock` moves it by.
pub fn clock() -> (Arc<dyn Clock>, Option<Arc<ManualClock>>) {
    #[cfg(debug_assertions)]
    if std::env::var("MOUSSE_HELPER_MANUAL_CLOCK").as_deref() == Ok("1") {
        let manual = Arc::new(ManualClock::new());
        return (manual.clone(), Some(manual));
    }
    (Arc::new(SystemClock::new()), None)
}

/// `test.clock {advance_secs, advance_mono_ms}` (debug builds with a manual
/// clock): move the wall clock and the monotonic clock forward.
#[cfg(debug_assertions)]
pub fn test_clock(shared: &Shared, id: &Value, map: &Map<String, Value>) -> Value {
    let Some(clock) = &shared.info.manual_clock else {
        return error(id, "unknown_op", "no manual clock");
    };
    let secs = map.get("advance_secs").and_then(Value::as_i64).unwrap_or(0);
    let mono = map
        .get("advance_mono_ms")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    clock.advance(secs);
    clock.advance_mono(mono);
    json!({"re": id, "now": clock.now().secs()})
}
