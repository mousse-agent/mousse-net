//! Keeps the account Groups event stream running while linked and forwards
//! `{"ev": "plus.groups", "state": ..., "seq"?: ...}` notifications to the app.
//!
//! Unlinking or switching accounts stops the old stream first and guarantees
//! nothing from it is forwarded afterwards.

use std::sync::{Arc, Mutex};

use mousse_plus_client::events::{GroupsEvents, GroupsStreamEvent};
use serde_json::{json, Value};
use tokio::sync::mpsc;

use super::Plus;

/// Handle held by [`crate::engine::Engine`] so `plus.groups.nudge` can wake the
/// currently active stream.
#[derive(Default)]
pub struct GroupsController {
    active: Mutex<Option<(u64, Arc<GroupsEvents>)>>,
}

impl GroupsController {
    /// Wake the active stream if linked (`false` if none is running).
    pub fn nudge(&self) -> bool {
        let active = self
            .active
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|(_, h)| h.clone());
        if let Some(handle) = active {
            handle.nudge();
            true
        } else {
            false
        }
    }

    fn set(&self, gen: u64, handle: Arc<GroupsEvents>) {
        let prev = self
            .active
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .replace((gen, handle));
        if let Some((_, old)) = prev {
            old.stop();
        }
    }

    fn stop_active(&self) {
        let prev = self.active.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some((_, old)) = prev {
            old.stop();
        }
    }
}

/// Format a [`GroupsStreamEvent`] as the app-channel notification JSON.
pub fn event_json(ev: GroupsStreamEvent) -> Value {
    match ev.seq {
        Some(seq) => json!({
            "ev": "plus.groups",
            "state": ev.state.as_str(),
            "seq": seq,
        }),
        None => json!({
            "ev": "plus.groups",
            "state": ev.state.as_str(),
        }),
    }
}

/// Run the account Groups event stream whenever `plus` is linked.
pub async fn run(
    plus: Arc<Plus>,
    controller: Arc<GroupsController>,
    events: mpsc::UnboundedSender<Value>,
) {
    let mut link_rx = plus.link_watch();
    let mut current_gen: Option<u64> = None;
    let mut current_rx: Option<mpsc::UnboundedReceiver<GroupsStreamEvent>> = None;

    let sync_link =
        |controller: &Arc<GroupsController>,
         plus: &Arc<Plus>,
         current_gen: &mut Option<u64>,
         current_rx: &mut Option<mpsc::UnboundedReceiver<GroupsStreamEvent>>| {
            let next = plus.current_link().map(|l| l.gen);
            if next == *current_gen {
                return;
            }
            // End the old stream first and drop its receiver so nothing from it
            // can be sent after a link change or unlink.
            controller.stop_active();
            *current_rx = None;
            *current_gen = next;
            if let Some(gen) = next {
                if let Ok((handle, rx)) = GroupsEvents::start(plus.clone()) {
                    controller.set(gen, Arc::new(handle));
                    *current_rx = Some(rx);
                }
            }
        };

    sync_link(&controller, &plus, &mut current_gen, &mut current_rx);

    loop {
        if let Some(rx) = current_rx.as_mut() {
            tokio::select! {
                changed = link_rx.changed() => {
                    if changed.is_err() {
                        controller.stop_active();
                        return;
                    }
                    sync_link(&controller, &plus, &mut current_gen, &mut current_rx);
                }
                maybe_ev = rx.recv() => {
                    match maybe_ev {
                        Some(ev) => {
                            // Double-check the stream's link is still current before forwarding.
                            if plus.current_link().map(|l| l.gen) == current_gen {
                                let _ = events.send(event_json(ev));
                            }
                        }
                        None => {
                            // Stream ended (e.g. revoked). Drop receiver and wait for next link.
                            controller.stop_active();
                            current_rx = None;
                        }
                    }
                }
            }
        } else {
            if link_rx.changed().await.is_err() {
                controller.stop_active();
                return;
            }
            sync_link(&controller, &plus, &mut current_gen, &mut current_rx);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mousse_plus_client::events::GroupsStreamState;

    #[test]
    fn event_json_includes_state_and_optional_seq() {
        assert_eq!(
            event_json(GroupsStreamEvent {
                state: GroupsStreamState::Connected,
                seq: Some(42),
            }),
            json!({"ev": "plus.groups", "state": "connected", "seq": 42})
        );
        assert_eq!(
            event_json(GroupsStreamEvent {
                state: GroupsStreamState::Unsupported,
                seq: None,
            }),
            json!({"ev": "plus.groups", "state": "unsupported"})
        );
        assert_eq!(
            event_json(GroupsStreamEvent {
                state: GroupsStreamState::Disconnected,
                seq: None,
            }),
            json!({"ev": "plus.groups", "state": "disconnected"})
        );
    }
}
