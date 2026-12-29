//! Keeps the account Groups event stream running while linked and forwards
//! `{"ev": "plus.groups", "state": ..., "seq"?: ...}` notifications to the app.
//!
//! Unlinking or switching accounts stops the old stream first and guarantees
//! nothing from it is forwarded afterwards.

use std::sync::{Arc, Mutex};

use mousse_plus_client::events::{DirFrame, GroupsEvents, GroupsStreamEvent, GroupsStreamState};
use serde_json::{json, Value};
use tokio::sync::mpsc;

use super::Plus;

/// What the stream tells Groups slot reading (`app::groups_ops`), tagged
/// with the link generation of the stream it came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamSignal {
    /// The stream's state changed (or a `groups` frame came).
    State(GroupsStreamState),
    /// A `dir` frame: a writer's counter, or the end of the opening replay.
    Dir(DirFrame),
}

/// Handle held by [`crate::engine::Engine`] so `plus.groups.nudge` can wake the
/// currently active stream.
pub struct GroupsController {
    active: Mutex<Option<(u64, Arc<GroupsEvents>)>>,
    signals: tokio::sync::broadcast::Sender<(u64, StreamSignal)>,
}

impl Default for GroupsController {
    fn default() -> Self {
        Self {
            active: Mutex::new(None),
            signals: tokio::sync::broadcast::channel(256).0,
        }
    }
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

    /// The stream's signals from now on, each with its link generation.
    pub fn signals(&self) -> tokio::sync::broadcast::Receiver<(u64, StreamSignal)> {
        self.signals.subscribe()
    }

    fn signal(&self, gen: Option<u64>, signal: StreamSignal) {
        if let Some(gen) = gen {
            let _ = self.signals.send((gen, signal));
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
    let mut dir_rx: Option<mpsc::UnboundedReceiver<DirFrame>> = None;

    let sync_link = |controller: &Arc<GroupsController>,
                     plus: &Arc<Plus>,
                     current_gen: &mut Option<u64>,
                     current_rx: &mut Option<mpsc::UnboundedReceiver<GroupsStreamEvent>>,
                     dir_rx: &mut Option<mpsc::UnboundedReceiver<DirFrame>>| {
        let next = plus.link_generation();
        if next == *current_gen {
            return;
        }
        // End the old stream first and drop its receiver so nothing from it
        // can be sent after a link change or unlink.
        controller.stop_active();
        *current_rx = None;
        *dir_rx = None;
        *current_gen = next;
        if let Some(gen) = next {
            if let Ok((handle, rx, dirs)) = GroupsEvents::start_with_dir(plus.clone()) {
                controller.set(gen, Arc::new(handle));
                *current_rx = Some(rx);
                *dir_rx = Some(dirs);
            }
        }
    };

    sync_link(
        &controller,
        &plus,
        &mut current_gen,
        &mut current_rx,
        &mut dir_rx,
    );

    loop {
        if let Some(rx) = current_rx.as_mut() {
            tokio::select! {
                changed = link_rx.changed() => {
                    if changed.is_err() {
                        controller.stop_active();
                        return;
                    }
                    sync_link(&controller, &plus, &mut current_gen, &mut current_rx, &mut dir_rx);
                }
                maybe_ev = rx.recv() => {
                    match maybe_ev {
                        Some(ev) => {
                            // Double-check the stream's link is still current before forwarding.
                            if plus.link_generation() == current_gen {
                                controller.signal(current_gen, StreamSignal::State(ev.state));
                                let _ = events.send(event_json(ev));
                            }
                        }
                        None => {
                            // Stream ended (e.g. revoked). Drop receiver and wait for next link.
                            controller.stop_active();
                            current_rx = None;
                            dir_rx = None;
                        }
                    }
                }
                Some(change) = async {
                    match dir_rx.as_mut() {
                        Some(d) => d.recv().await,
                        None => std::future::pending().await,
                    }
                } => {
                    if plus.link_generation() == current_gen {
                        controller.signal(current_gen, StreamSignal::Dir(change));
                    }
                }
            }
        } else {
            if link_rx.changed().await.is_err() {
                controller.stop_active();
                return;
            }
            sync_link(
                &controller,
                &plus,
                &mut current_gen,
                &mut current_rx,
                &mut dir_rx,
            );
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
