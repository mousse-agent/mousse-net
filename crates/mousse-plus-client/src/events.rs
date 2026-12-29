//! Account Groups event stream client (`POST /v1/account/events`,
//! CONTRACT.md).
//!
//! Usable directly by the phone library and by `mousse-helper`. Connects over
//! the existing [`crate::http::Transport`] (TLS 1.3, address pool, bearer
//! renewal on 401), reads bounded length-prefixed canonical CBOR frames
//! (`1..=1024` bytes), ignores unknown names and extra keys, closes on 60 s of
//! silence, and backs off from 1 s doubling to 60 s with jitter.
//!
//! An older Plus (`404`) reports [`GroupsStreamState::Unsupported`] once and
//! stops asking until the link changes or [`GroupsEvents::nudge`] is called.
//! Stopping the handle or changing/unlinking the account ends the stream first
//! and guarantees no further event from the old stream is delivered.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use mousse_net_core::cbor::{self, Fields, Value};
use mousse_net_io::rng::random_bytes;
use tokio::sync::{mpsc, watch, Notify};

use crate::client::{Binding, Failure, Plus};
use crate::http::{EventStream, StreamOpen, TransportError};

/// Route path on Plus.
pub const EVENTS_PATH: &str = "/v1/account/events";
/// API minor header (`Mousse-Plus-Api: 1.2`).
pub const EVENTS_MINOR: u32 = 2;
/// Maximum encoded CBOR payload size of one frame (CONTRACT.md).
pub const FRAME_MAX: usize = 1024;
/// Default silence timeout before closing and reconnecting (CONTRACT.md).
pub const DEFAULT_SILENCE_TIMEOUT: Duration = Duration::from_secs(60);
/// Default initial reconnect delay after failure (CONTRACT.md).
pub const DEFAULT_BACKOFF_FIRST: Duration = Duration::from_secs(1);
/// Default maximum reconnect delay after failure (CONTRACT.md).
pub const DEFAULT_BACKOFF_MAX: Duration = Duration::from_secs(60);
/// How long a stream must have lasted to count as a good one.
pub const DEFAULT_STEADY_AFTER: Duration = Duration::from_secs(60);

/// One decoded frame from `/v1/account/events`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AccountEvent {
    /// `{1: "groups", 2: seq}`
    Groups { seq: u64 },
    /// `{1: "dir", 2: seq, 3: writer}` (Plus draft, mousse-plus#260): the
    /// change counter of one writer's Groups slots for this reader.
    Dir { seq: u64, writer: [u8; 16] },
    /// `{1: "dir", 2: 0}` with no writer: the end of the replay that opens
    /// each stream, sent once even when no writer frame came.
    DirEnd,
    /// `{1: "ping"}`
    Ping,
    /// `{1: "end", 2: reason}`
    End { reason: String },
    /// Any unknown event name (still counts as activity for the silence timer).
    Unknown,
}

/// Decode one canonical CBOR frame payload. Unknown event names and extra keys
/// are ignored per CONTRACT.md.
pub fn decode_frame(payload: &[u8]) -> Result<AccountEvent, String> {
    if payload.is_empty() || payload.len() > FRAME_MAX {
        return Err(format!("frame length {} out of range", payload.len()));
    }
    let mut f = Fields::decode(payload).map_err(|e| format!("bad CBOR frame: {e:?}"))?;
    let name = f
        .text(1)
        .map_err(|e| format!("missing frame name: {e:?}"))?;
    let event = match name.as_str() {
        "groups" => {
            let seq = f
                .uint(2)
                .map_err(|e| format!("missing groups seq: {e:?}"))?;
            AccountEvent::Groups { seq }
        }
        "dir" => {
            let seq = f.uint(2).map_err(|e| format!("missing dir seq: {e:?}"))?;
            match (seq, f.optional(3)) {
                (0, None) => AccountEvent::DirEnd,
                (0, Some(_)) => return Err("dir frame with a writer and seq 0".into()),
                (_, Some(Value::Bytes(w))) => AccountEvent::Dir {
                    seq,
                    writer: w
                        .try_into()
                        .map_err(|_| "dir writer is not 16 bytes".to_string())?,
                },
                (_, _) => return Err("dir frame without a 16-byte writer".into()),
            }
        }
        "ping" => AccountEvent::Ping,
        "end" => {
            let reason = f
                .text(2)
                .map_err(|e| format!("missing end reason: {e:?}"))?;
            AccountEvent::End { reason }
        }
        _ => AccountEvent::Unknown,
    };
    // Deliberately do NOT call f.finish(): extra keys are ignored.
    Ok(event)
}

/// Encode a length-prefixed canonical CBOR frame (tests and stand-ins).
pub fn encode_frame(fields: Vec<(u64, Value)>) -> Vec<u8> {
    let payload = cbor::encode(&Value::Map(fields));
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(&payload);
    out
}

/// Read one bounded length-prefixed frame from `stream`.
/// Returns `Ok(None)` on clean EOF at a frame boundary.
pub async fn read_frame(stream: &mut EventStream) -> Result<Option<AccountEvent>, String> {
    let mut len_buf = [0u8; 4];
    if !stream
        .read_exact(&mut len_buf)
        .await
        .map_err(|e| e.to_string())?
    {
        return Ok(None);
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > FRAME_MAX {
        return Err(format!("frame length {len} out of 1..={FRAME_MAX}"));
    }
    let mut payload = vec![0u8; len];
    if !stream
        .read_exact(&mut payload)
        .await
        .map_err(|e| e.to_string())?
    {
        return Err("stream ended mid-frame".into());
    }
    decode_frame(&payload).map(Some)
}

/// Connection state of the account Groups event stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupsStreamState {
    /// Not connected, waiting to retry after backoff.
    Disconnected,
    /// Dialing Plus and waiting for the first `groups` frame.
    Connecting,
    /// Stream is live (at least one `groups` frame received).
    Connected,
    /// Plus returned 404 (older Plus). Will not retry until link changes or
    /// [`GroupsEvents::nudge`] is called.
    Unsupported,
    /// Stream stopped (unlinked or [`GroupsEvents::stop`] called).
    Stopped,
}

impl GroupsStreamState {
    /// Wire name used in helper notifications (`ev: "plus.groups"`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Disconnected => "disconnected",
            Self::Connecting => "connecting",
            Self::Connected => "connected",
            Self::Unsupported => "unsupported",
            Self::Stopped => "stopped",
        }
    }
}

/// One event delivered to the app or phone library.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupsStreamEvent {
    /// Current connection state.
    pub state: GroupsStreamState,
    /// Latest account Groups sequence when reported by a `groups` frame.
    pub seq: Option<u64>,
}

/// Timing settings for [`GroupsEvents`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupsStreamConfig {
    /// Close and reconnect after this long without any valid frame.
    pub silence_timeout: Duration,
    /// First reconnect delay after a failure.
    pub backoff_first: Duration,
    /// Maximum reconnect delay after repeated failures.
    pub backoff_max: Duration,
    /// The delay starts anew only after a stream that lasted this long. One
    /// that opens and ends at once, again and again, is a failure too.
    pub steady_after: Duration,
}

impl Default for GroupsStreamConfig {
    fn default() -> Self {
        Self {
            silence_timeout: DEFAULT_SILENCE_TIMEOUT,
            backoff_first: DEFAULT_BACKOFF_FIRST,
            backoff_max: DEFAULT_BACKOFF_MAX,
            steady_after: DEFAULT_STEADY_AFTER,
        }
    }
}

/// Callback receiving stream events.
pub type EventCallback = Arc<dyn Fn(GroupsStreamEvent) + Send + Sync>;

/// One `dir` frame: a writer's Groups slot change counter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirChange {
    pub writer: [u8; 16],
    pub seq: u64,
}

/// A `dir` frame: one writer's counter, or the end of the opening replay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirFrame {
    Writer(DirChange),
    ReplayEnd,
}

/// Callback receiving `dir` frames.
pub type DirCallback = Arc<dyn Fn(DirFrame) + Send + Sync>;

struct Gate {
    active: Mutex<bool>,
    plus: Arc<Plus>,
    binding: Binding,
    callback: EventCallback,
    dir: Option<DirCallback>,
}

impl Gate {
    fn emit(&self, event: GroupsStreamEvent) -> bool {
        let active = self.active.lock().unwrap_or_else(|e| e.into_inner());
        if !*active || !self.plus.holds(self.binding) {
            return false;
        }
        (self.callback)(event);
        true
    }

    fn emit_dir(&self, change: DirFrame) -> bool {
        let active = self.active.lock().unwrap_or_else(|e| e.into_inner());
        if !*active || !self.plus.holds(self.binding) {
            return false;
        }
        if let Some(dir) = &self.dir {
            dir(change);
        }
        true
    }

    fn deactivate(&self) {
        *self.active.lock().unwrap_or_else(|e| e.into_inner()) = false;
    }

    fn is_open(&self) -> bool {
        *self.active.lock().unwrap_or_else(|e| e.into_inner()) && self.plus.holds(self.binding)
    }
}

/// Handle to a running account Groups event stream bound to one link.
/// Calling [`GroupsEvents::stop`] or dropping the handle ends the stream and
/// ensures no further event from it is emitted.
pub struct GroupsEvents {
    gate: Arc<Gate>,
    stop_tx: watch::Sender<bool>,
    nudge: Arc<Notify>,
    task: Mutex<Option<tokio::task::AbortHandle>>,
}

impl GroupsEvents {
    /// Start following `/v1/account/events` for the currently linked endpoint.
    /// Returns `Err(Failure::NotLinked)` if not linked.
    pub fn start(
        plus: Arc<Plus>,
    ) -> Result<(Self, mpsc::UnboundedReceiver<GroupsStreamEvent>), Failure> {
        Self::start_with_config(plus, GroupsStreamConfig::default())
    }

    /// Start with custom timing settings (tests).
    pub fn start_with_config(
        plus: Arc<Plus>,
        config: GroupsStreamConfig,
    ) -> Result<(Self, mpsc::UnboundedReceiver<GroupsStreamEvent>), Failure> {
        let (tx, rx) = mpsc::unbounded_channel();
        let handle = Self::start_with_callback(
            plus,
            config,
            Arc::new(move |ev| {
                let _ = tx.send(ev);
            }),
        )?;
        Ok((handle, rx))
    }

    /// [`GroupsEvents::start`], with `dir` frames on their own receiver.
    #[allow(clippy::type_complexity)]
    pub fn start_with_dir(
        plus: Arc<Plus>,
    ) -> Result<
        (
            Self,
            mpsc::UnboundedReceiver<GroupsStreamEvent>,
            mpsc::UnboundedReceiver<DirFrame>,
        ),
        Failure,
    > {
        let (tx, rx) = mpsc::unbounded_channel();
        let (dir_tx, dir_rx) = mpsc::unbounded_channel();
        let handle = Self::start_inner(
            plus,
            GroupsStreamConfig::default(),
            Arc::new(move |ev| {
                let _ = tx.send(ev);
            }),
            Some(Arc::new(move |change| {
                let _ = dir_tx.send(change);
            })),
        )?;
        Ok((handle, rx, dir_rx))
    }

    /// Start and deliver updates directly to `on_event` (phone library API).
    pub fn start_with_callback(
        plus: Arc<Plus>,
        config: GroupsStreamConfig,
        on_event: EventCallback,
    ) -> Result<Self, Failure> {
        Self::start_inner(plus, config, on_event, None)
    }

    fn start_inner(
        plus: Arc<Plus>,
        config: GroupsStreamConfig,
        on_event: EventCallback,
        dir: Option<DirCallback>,
    ) -> Result<Self, Failure> {
        let (binding, linked) = plus.linked()?;
        let gate = Arc::new(Gate {
            active: Mutex::new(true),
            plus: plus.clone(),
            binding,
            callback: on_event,
            dir,
        });
        let (stop_tx, stop_rx) = watch::channel(false);
        let nudge = Arc::new(Notify::new());
        let task = tokio::spawn(run_loop(
            plus,
            binding,
            linked,
            config,
            gate.clone(),
            stop_rx,
            nudge.clone(),
        ));
        Ok(Self {
            gate,
            stop_tx,
            nudge,
            task: Mutex::new(Some(task.abort_handle())),
        })
    }

    /// App came to the front or network returned: connect immediately if not
    /// connected (also retries once after `Unsupported`).
    pub fn nudge(&self) {
        if self.gate.is_open() {
            self.nudge.notify_one();
        }
    }

    /// Stop the stream now. No further events are emitted after this returns.
    pub fn stop(&self) {
        self.gate.deactivate();
        let _ = self.stop_tx.send(true);
        if let Some(handle) = self.task.lock().unwrap_or_else(|e| e.into_inner()).take() {
            handle.abort();
        }
    }
}

impl Drop for GroupsEvents {
    fn drop(&mut self) {
        self.stop();
    }
}

fn jittered_delay(base: Duration, max: Duration) -> Duration {
    let capped = base.min(max);
    let nanos = capped.as_nanos() as u64;
    if nanos == 0 {
        return Duration::ZERO;
    }
    let rand_bytes = random_bytes::<8>();
    let r = u64::from_le_bytes(rand_bytes);
    // Jitter uniformly in [base / 2, base].
    let half = nanos / 2;
    let span = nanos - half;
    let offset = if span == 0 { 0 } else { r % (span + 1) };
    Duration::from_nanos(half + offset)
}

fn next_backoff(current: Duration, max: Duration) -> Duration {
    current.saturating_mul(2).min(max)
}

async fn run_loop(
    plus: Arc<Plus>,
    binding: Binding,
    linked: crate::client::Linked,
    config: GroupsStreamConfig,
    gate: Arc<Gate>,
    mut stop_rx: watch::Receiver<bool>,
    nudge: Arc<Notify>,
) {
    let mut link_rx = plus.link_watch();
    let empty_body = cbor::encode(&Value::Map(Vec::new()));
    let mut backoff = config.backoff_first;
    let mut last_state: Option<GroupsStreamState> = None;
    let mut rejected_token: Option<Arc<str>> = None;
    let mut renewed_after_end = false;

    let set_state =
        |gate: &Gate, last: &mut Option<GroupsStreamState>, state: GroupsStreamState| {
            if *last != Some(state) {
                *last = Some(state);
                let _ = gate.emit(GroupsStreamEvent { state, seq: None });
            }
        };

    loop {
        if !gate.is_open() || *stop_rx.borrow() {
            gate.deactivate();
            return;
        }
        set_state(&gate, &mut last_state, GroupsStreamState::Connecting);

        let token = tokio::select! {
            _ = stop_rx.changed() => { gate.deactivate(); return; }
            _ = link_rx.changed() => {
                if !plus.holds(binding) { gate.deactivate(); return; }
                continue;
            }
            t = plus.token(binding, &linked, rejected_token.as_ref()) => t,
        };
        let token = match token {
            Ok(t) => t,
            Err(e) if e.is_signed_out() => {
                gate.deactivate();
                return;
            }
            Err(_) => {
                if !gate.is_open() {
                    return;
                }
                set_state(&gate, &mut last_state, GroupsStreamState::Disconnected);
                let wait = jittered_delay(backoff, config.backoff_max);
                backoff = next_backoff(backoff, config.backoff_max);
                tokio::select! {
                    _ = stop_rx.changed() => { gate.deactivate(); return; }
                    _ = link_rx.changed() => {
                        if !plus.holds(binding) { gate.deactivate(); return; }
                    }
                    _ = nudge.notified() => {
                        backoff = config.backoff_first;
                    }
                    _ = tokio::time::sleep(wait) => {}
                }
                continue;
            }
        };

        let auth = format!("Bearer {token}");
        let open_gate = || gate.is_open();
        let opened = tokio::select! {
            _ = stop_rx.changed() => { gate.deactivate(); return; }
            _ = link_rx.changed() => {
                if !plus.holds(binding) { gate.deactivate(); return; }
                continue;
            }
            res = plus.transport.open_stream(
                EVENTS_PATH,
                &empty_body,
                Some(&auth),
                EVENTS_MINOR,
                Some(&open_gate),
            ) => res,
        };
        if !gate.is_open() || matches!(opened, Err(TransportError::Withdrawn)) {
            gate.deactivate();
            return;
        }
        plus.note_reached(opened.is_ok());

        let mut stream = match opened {
            Ok(StreamOpen::Open(s)) => s,
            Ok(StreamOpen::Error(resp)) if resp.status == 404 => {
                // Older Plus: tell once, do not ask again until link changes or nudge.
                set_state(&gate, &mut last_state, GroupsStreamState::Unsupported);
                loop {
                    tokio::select! {
                        _ = stop_rx.changed() => { gate.deactivate(); return; }
                        _ = link_rx.changed() => {
                            if !plus.holds(binding) { gate.deactivate(); return; }
                        }
                        _ = nudge.notified() => {
                            backoff = config.backoff_first;
                            break;
                        }
                    }
                }
                continue;
            }
            Ok(StreamOpen::Error(resp)) if resp.status == 401 => {
                let err = crate::proto::PlusError::from_body(resp.status, &resp.body);
                if err.code == "unlinked" {
                    plus.revoke(binding);
                    gate.deactivate();
                    return;
                }
                if rejected_token.is_none() {
                    rejected_token = Some(token);
                    continue;
                }
                rejected_token = None;
                set_state(&gate, &mut last_state, GroupsStreamState::Disconnected);
                let wait = jittered_delay(backoff, config.backoff_max);
                backoff = next_backoff(backoff, config.backoff_max);
                tokio::select! {
                    _ = stop_rx.changed() => { gate.deactivate(); return; }
                    _ = link_rx.changed() => {
                        if !plus.holds(binding) { gate.deactivate(); return; }
                    }
                    _ = nudge.notified() => { backoff = config.backoff_first; }
                    _ = tokio::time::sleep(wait) => {}
                }
                continue;
            }
            Ok(StreamOpen::Error(resp)) => {
                // What the server asks for makes the wait longer, never shorter.
                let asked = Duration::from_secs(resp.retry_after.unwrap_or(0));
                let wait = jittered_delay(backoff, config.backoff_max).max(asked);
                backoff = next_backoff(backoff, config.backoff_max);
                set_state(&gate, &mut last_state, GroupsStreamState::Disconnected);
                tokio::select! {
                    _ = stop_rx.changed() => { gate.deactivate(); return; }
                    _ = link_rx.changed() => {
                        if !plus.holds(binding) { gate.deactivate(); return; }
                    }
                    _ = nudge.notified() => { backoff = config.backoff_first; }
                    _ = tokio::time::sleep(wait) => {}
                }
                continue;
            }
            Err(_) => {
                set_state(&gate, &mut last_state, GroupsStreamState::Disconnected);
                let wait = jittered_delay(backoff, config.backoff_max);
                backoff = next_backoff(backoff, config.backoff_max);
                tokio::select! {
                    _ = stop_rx.changed() => { gate.deactivate(); return; }
                    _ = link_rx.changed() => {
                        if !plus.holds(binding) { gate.deactivate(); return; }
                    }
                    _ = nudge.notified() => { backoff = config.backoff_first; }
                    _ = tokio::time::sleep(wait) => {}
                }
                continue;
            }
        };

        rejected_token = None;
        let opened_at = tokio::time::Instant::now();
        let mut saw_groups = false;
        let mut got_end_unauthorized = false;

        loop {
            // Pings do not make up for a first number that never comes.
            let silence = if saw_groups {
                config.silence_timeout
            } else {
                config.silence_timeout.saturating_sub(opened_at.elapsed())
            };
            let next = tokio::select! {
                _ = stop_rx.changed() => { gate.deactivate(); return; }
                _ = link_rx.changed() => {
                    if !plus.holds(binding) { gate.deactivate(); return; }
                    continue;
                }
                r = tokio::time::timeout(silence, read_frame(&mut stream)) => r,
            };
            match next {
                Ok(Ok(Some(AccountEvent::Groups { seq }))) => {
                    saw_groups = true;
                    last_state = Some(GroupsStreamState::Connected);
                    if !gate.emit(GroupsStreamEvent {
                        state: GroupsStreamState::Connected,
                        seq: Some(seq),
                    }) {
                        return;
                    }
                }
                Ok(Ok(Some(AccountEvent::Dir { seq, writer }))) => {
                    // Activity for the silence timer, like a ping.
                    if !gate.emit_dir(DirFrame::Writer(DirChange { writer, seq })) {
                        return;
                    }
                }
                Ok(Ok(Some(AccountEvent::DirEnd))) => {
                    if !gate.emit_dir(DirFrame::ReplayEnd) {
                        return;
                    }
                }
                Ok(Ok(Some(AccountEvent::Ping | AccountEvent::Unknown))) => {
                    // Resets silence timeout; emits nothing.
                }
                Ok(Ok(Some(AccountEvent::End { reason }))) => {
                    if reason == "unauthorized" {
                        got_end_unauthorized = true;
                    }
                    break;
                }
                Ok(Ok(None)) | Ok(Err(_)) | Err(_) => break,
            }
        }

        if !gate.is_open() {
            gate.deactivate();
            return;
        }
        if saw_groups && opened_at.elapsed() >= config.steady_after {
            backoff = config.backoff_first;
            renewed_after_end = false;
        }
        if got_end_unauthorized && !renewed_after_end {
            // Token may have naturally expired: renew once immediately. If the
            // device was actually unlinked or closed, token minting returns
            // `unlinked` and revokes the binding above.
            renewed_after_end = true;
            rejected_token = Some(token);
            continue;
        }
        renewed_after_end = false;
        set_state(&gate, &mut last_state, GroupsStreamState::Disconnected);
        let wait = jittered_delay(backoff, config.backoff_max);
        backoff = next_backoff(backoff, config.backoff_max);
        tokio::select! {
            _ = stop_rx.changed() => { gate.deactivate(); return; }
            _ = link_rx.changed() => {
                if !plus.holds(binding) { gate.deactivate(); return; }
            }
            _ = nudge.notified() => { backoff = config.backoff_first; }
            _ = tokio::time::sleep(wait) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_valid_frames_and_ignores_unknown_names_and_extra_keys() {
        let g = encode_frame(vec![
            (1, Value::Text("groups".into())),
            (2, Value::Uint(99)),
            (7, Value::Text("ignored".into())),
        ]);
        assert_eq!(
            decode_frame(&g[4..]).unwrap(),
            AccountEvent::Groups { seq: 99 }
        );

        let p = encode_frame(vec![(1, Value::Text("ping".into())), (3, Value::Uint(1))]);
        assert_eq!(decode_frame(&p[4..]).unwrap(), AccountEvent::Ping);

        let e = encode_frame(vec![
            (1, Value::Text("end".into())),
            (2, Value::Text("unauthorized".into())),
            (9, Value::Bytes(vec![1, 2, 3])),
        ]);
        assert_eq!(
            decode_frame(&e[4..]).unwrap(),
            AccountEvent::End {
                reason: "unauthorized".into()
            }
        );

        let u = encode_frame(vec![
            (1, Value::Text("future_event".into())),
            (2, Value::Uint(123)),
        ]);
        assert_eq!(decode_frame(&u[4..]).unwrap(), AccountEvent::Unknown);
    }

    #[test]
    fn rejects_empty_oversized_or_malformed_frames() {
        assert!(decode_frame(&[]).is_err());
        assert!(decode_frame(&vec![0xa0; FRAME_MAX + 1]).is_err());
        assert!(decode_frame(&[0xff]).is_err());
        // dir: seq and a 16-byte writer.
        let dir = encode_frame(vec![
            (1, Value::Text("dir".into())),
            (2, Value::Uint(5)),
            (3, Value::Bytes(vec![7; 16])),
        ]);
        assert_eq!(
            decode_frame(&dir[4..]).unwrap(),
            AccountEvent::Dir {
                seq: 5,
                writer: [7; 16]
            }
        );
        let short = encode_frame(vec![
            (1, Value::Text("dir".into())),
            (2, Value::Uint(5)),
            (3, Value::Bytes(vec![7; 15])),
        ]);
        assert!(decode_frame(&short[4..]).is_err());
        // The end of the replay: seq 0 and no writer.
        let end = encode_frame(vec![(1, Value::Text("dir".into())), (2, Value::Uint(0))]);
        assert_eq!(decode_frame(&end[4..]).unwrap(), AccountEvent::DirEnd);
        // Seq 0 with a writer is malformed, and so is a seq with none.
        let zero = encode_frame(vec![
            (1, Value::Text("dir".into())),
            (2, Value::Uint(0)),
            (3, Value::Bytes(vec![7; 16])),
        ]);
        assert!(decode_frame(&zero[4..]).is_err());
        let bare = encode_frame(vec![(1, Value::Text("dir".into())), (2, Value::Uint(4))]);
        assert!(decode_frame(&bare[4..]).is_err());
        // groups without seq
        let bad = encode_frame(vec![(1, Value::Text("groups".into()))]);
        assert!(decode_frame(&bad[4..]).is_err());
    }

    #[test]
    fn backoff_doubles_with_jitter_and_caps_at_max() {
        let first = Duration::from_secs(1);
        let max = Duration::from_secs(60);
        let mut cur = first;
        let expected = [1, 2, 4, 8, 16, 32, 60, 60];
        for exp in expected {
            assert_eq!(cur, Duration::from_secs(exp));
            for _ in 0..10 {
                let d = jittered_delay(cur, max);
                assert!(d >= cur / 2 && d <= cur, "got {d:?} for {cur:?}");
            }
            cur = next_backoff(cur, max);
        }
    }
}
