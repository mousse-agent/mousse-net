//! The stream multiplexer: frames over one TLS byte stream, with per-stream
//! credit, strict priority (control > interactive > bulk) and keepalive.
//!
//! [`Mux`] is a pure state machine. The I/O layer:
//! - feeds received bytes to [`Mux::receive`] and handles the events;
//! - writes whatever [`Mux::poll_transmit`] returns, one frame at a time;
//! - calls [`Mux::on_timeout`] at [`Mux::poll_timeout`].

mod frame;
mod liveness;
#[cfg(test)]
mod liveness_tests;

use std::collections::{BTreeMap, VecDeque};
use std::fmt;

pub use frame::{
    decode as decode_frame, frame_type, Frame, FrameError, PriorityClass, StreamId, HEADER_LEN,
    MAX_CONTROL_PAYLOAD, MAX_LABEL_LEN, MAX_OPEN_PAYLOAD, MAX_PAYLOAD,
};
pub use liveness::{LivenessFailure, Probe};

use frame::encode_data;
use liveness::{Action, Liveness, Queued, Step, Waits};

use crate::limits::Limits;
use crate::time::Millis;
use crate::ErrorCode;

/// Each direction of each stream starts with this much credit (256 KiB).
/// Both sides assume it, so it is a protocol constant, not a limit.
pub const INITIAL_CREDIT: u32 = 262_144;

/// The maximum granted window per stream direction (1 MiB).
pub const MAX_CREDIT: u64 = 1 << 20;

// An application that only reads one batch ahead keeps its original window.
const GROW_AFTER_BYTES: u64 = INITIAL_CREDIT as u64 / 2;
// Increase the window in proportion to the credit the app returns.
const GROWTH_PER_RETURN: u64 = 4;
const GROWTH_IDLE_MS: u64 = 1_000;

/// Engine-owned labels (wire.md 9.5).
pub const ENGINE_LABEL_PREFIX: &str = "mousse-";
/// Bot labels with a receive budget of their own.
pub const BOT_LABELS: [&str; 3] = ["mousse.botsub", "mousse.botrpc", "mousse.botview"];
/// App control labels with a receive budget of their own.
pub const CONTROL_LABELS: [&str; 1] = ["mousse.hello"];

/// Which independent receive budget a stream uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Room {
    /// Ordinary app streams.
    App,
    /// Bot streams.
    Bot,
    /// App control streams.
    Control,
    /// Engine streams.
    Engine,
}

impl Room {
    /// The room of the given stream label.
    pub fn of(label: &str) -> Self {
        if label.starts_with(ENGINE_LABEL_PREFIX) {
            Self::Engine
        } else if BOT_LABELS.contains(&label) {
            Self::Bot
        } else if CONTROL_LABELS.contains(&label) {
            Self::Control
        } else {
            Self::App
        }
    }
}

/// Why an incoming open could not be reserved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenRefusal {
    /// The room's receive budget has no room for an initial window.
    ReceiveBudget,
    /// This connection has reached its peer stream count limit.
    PeerLimit,
}

// Make the first complete DATA frame fit the initial congestion window
// even after TLS and transport overhead. Full chunks resume immediately.
const FIRST_DATA_BYTES: usize = 4 * 1024;
const DATA_IDLE_MS: u64 = 200;

/// Which end of the connection this is. Decides stream id parity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MuxRole {
    /// The TLS client (the caller): opens odd stream ids, from 1.
    Caller,
    /// The TLS server (the host): opens even stream ids, from 2.
    Host,
}

/// Something that happened on the connection.
#[derive(Clone, PartialEq, Eq)]
pub enum MuxEvent {
    /// The peer opened a stream.
    StreamOpened {
        /// Stream.
        stream: StreamId,
        /// Its class.
        class: PriorityClass,
        /// Its label.
        label: String,
    },
    /// The mux refused the peer's open and queued a reset.
    StreamRefused {
        /// Requested priority class.
        class: PriorityClass,
        /// Room of the requested label.
        room: Room,
        /// Which mux limit refused it.
        reason: OpenRefusal,
    },
    /// Stream bytes arrived. Call [`Mux::release`] once they are consumed.
    Data {
        /// Stream.
        stream: StreamId,
        /// Bytes.
        bytes: Vec<u8>,
    },
    /// The peer finished sending on a stream.
    Finished {
        /// Stream.
        stream: StreamId,
    },
    /// The peer aborted a stream.
    Reset {
        /// Stream.
        stream: StreamId,
        /// Why.
        code: ErrorCode,
    },
    /// A control message arrived (decode with
    /// [`crate::control::ControlMessage::decode`]).
    Control(Vec<u8>),
    /// A keepalive round trip completed.
    Pong {
        /// Round-trip time in milliseconds.
        rtt_ms: u64,
    },
    /// The peer closed the connection.
    GoAway {
        /// Why.
        code: ErrorCode,
    },
}

impl fmt::Debug for MuxEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MuxEvent::StreamOpened {
                stream,
                class,
                label,
            } => {
                write!(f, "StreamOpened({}, {class:?}, {label:?})", stream.0)
            }
            MuxEvent::Data { stream, bytes } => {
                write!(f, "Data({}, {} bytes)", stream.0, bytes.len())
            }
            MuxEvent::StreamRefused {
                class,
                room,
                reason,
            } => {
                write!(f, "StreamRefused({class:?}, {room:?}, {reason:?})")
            }
            MuxEvent::Finished { stream } => write!(f, "Finished({})", stream.0),
            MuxEvent::Reset { stream, code } => write!(f, "Reset({}, {code:?})", stream.0),
            MuxEvent::Control(bytes) => write!(f, "Control({} bytes)", bytes.len()),
            MuxEvent::Pong { rtt_ms } => write!(f, "Pong({rtt_ms} ms)"),
            MuxEvent::GoAway { code } => write!(f, "GoAway({code:?})"),
        }
    }
}

/// A connection-level failure. The mux has queued `GOAWAY(code)` and is
/// closing; flush [`Mux::poll_transmit`] and close the pipe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MuxError {
    /// The code sent in `GOAWAY`.
    pub code: ErrorCode,
    /// Set when the cause was a peer that stopped answering (the code is
    /// then `IDLE_TIMEOUT`, the nearest wire code).
    pub liveness: Option<LivenessFailure>,
}

impl MuxError {
    /// A failure with `code` and no other cause.
    pub const fn code(code: ErrorCode) -> Self {
        Self {
            code,
            liveness: None,
        }
    }
}

impl fmt::Display for MuxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.liveness {
            Some(l) => write!(
                f,
                "mux connection error: the peer did not answer ({:?} probe, {} ms)",
                l.probe, l.waited_ms
            ),
            None => write!(f, "mux connection error: {}", self.code.name()),
        }
    }
}

impl std::error::Error for MuxError {}

/// Why a local stream operation was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamError {
    /// No such open stream.
    UnknownStream,
    /// This side already finished or reset the stream.
    Finished,
    /// The connection is closing.
    Closing,
    /// The label is empty or longer than 64 bytes.
    BadLabel,
    /// Stream ids are used up; open a new connection.
    IdsExhausted,
    /// No receive budget for the initial credit.
    StreamLimit,
    /// A control message is larger than the limit.
    TooLarge,
}

impl fmt::Display for StreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            StreamError::UnknownStream => "no such stream",
            StreamError::Finished => "stream already finished",
            StreamError::Closing => "connection is closing",
            StreamError::BadLabel => "bad stream label",
            StreamError::IdsExhausted => "stream ids exhausted",
            StreamError::StreamLimit => "stream limit reached",
            StreamError::TooLarge => "message too large",
        })
    }
}

impl std::error::Error for StreamError {}

struct Stream {
    class: PriorityClass,
    budget: usize,
    /// Bytes we may still send.
    send_credit: u64,
    /// Queued outgoing bytes.
    out: VecDeque<u8>,
    /// Bytes still to send from a chunk split for the first flight.
    chunk_remaining: usize,
    fin_queued: bool,
    fin_sent: bool,
    /// Bytes the peer may still send before we grant more.
    recv_window: u64,
    /// Bytes delivered to the app and not yet released.
    recv_unreleased: u64,
    /// Released bytes not yet returned as credit.
    recv_to_credit: u64,
    recv_consumed: u64,
    last_recv_data: Option<Millis>,
    /// The receive window reserved from the connection budget.
    recv_reserved: u64,
    peer_fin: bool,
    peer_initiated: bool,
    /// Bytes sent the peer has not yet returned as credit.
    unreturned: u64,
    /// When this side first sent on the stream (its `OPEN`, data or `FIN`)
    /// after it last received anything for it: a call waiting for the peer.
    awaiting_since: Option<Millis>,
}

impl Stream {
    fn new(class: PriorityClass, peer_initiated: bool, budget: usize) -> Self {
        Self {
            class,
            budget,
            send_credit: u64::from(INITIAL_CREDIT),
            out: VecDeque::new(),
            chunk_remaining: 0,
            fin_queued: false,
            fin_sent: false,
            recv_window: u64::from(INITIAL_CREDIT),
            recv_unreleased: 0,
            recv_to_credit: 0,
            recv_consumed: 0,
            last_recv_data: None,
            recv_reserved: u64::from(INITIAL_CREDIT),
            peer_fin: false,
            peer_initiated,
            unreturned: 0,
            awaiting_since: None,
        }
    }

    fn ready(&self) -> bool {
        (!self.out.is_empty() && self.send_credit > 0)
            || (self.out.is_empty() && self.fin_queued && !self.fin_sent)
    }

    fn done(&self) -> bool {
        self.fin_sent && self.peer_fin && self.out.is_empty()
    }
}

/// The ids of the streams for which [`Stream::ready`] holds, by class, in
/// order. Whatever changes a stream's queue, credit or `FIN` calls
/// [`ReadyStreams::update`]. Debug builds compare it with the streams each
/// time a frame is chosen.
#[derive(Default)]
struct ReadyStreams([Vec<u32>; 2]);

impl ReadyStreams {
    fn update(&mut self, id: u32, stream: &Stream) {
        let ids = &mut self.0[stream.class as usize];
        match (ids.binary_search(&id), stream.ready()) {
            (Err(at), true) => ids.insert(at, id),
            (Ok(at), false) => {
                ids.remove(at);
            }
            _ => {}
        }
    }

    fn remove(&mut self, id: u32, stream: &Stream) {
        let ids = &mut self.0[stream.class as usize];
        if let Ok(at) = ids.binary_search(&id) {
            ids.remove(at);
        }
    }

    fn clear(&mut self) {
        self.0.iter_mut().for_each(Vec::clear);
    }

    fn is_empty(&self) -> bool {
        self.0.iter().all(Vec::is_empty)
    }

    /// The first ready stream after `after`, going round to the lowest id.
    fn next(&self, class: PriorityClass, after: u32) -> Option<u32> {
        let ids = &self.0[class as usize];
        let at = ids.partition_point(|&id| id <= after);
        ids.get(at).or(ids.first()).copied()
    }

    fn matches(&self, streams: &BTreeMap<u32, Stream>) -> bool {
        [PriorityClass::Interactive, PriorityClass::Bulk]
            .iter()
            .all(|&class| {
                streams
                    .iter()
                    .filter(|(_, s)| s.class == class && s.ready())
                    .map(|(id, _)| id)
                    .eq(&self.0[class as usize])
            })
    }
}

/// One connection's multiplexer.
pub struct Mux {
    role: MuxRole,
    next_local_id: u32,
    highest_peer_id: u32,
    streams: BTreeMap<u32, Stream>,
    /// Streams with a frame to send, so that quiet ones cost nothing.
    ready: ReadyStreams,
    control: VecDeque<Frame>,
    rx: Vec<u8>,
    last_sent: Millis,
    last_data_sent: Option<Millis>,
    last_received: Millis,
    ping_counter: u64,
    pending_ping: Option<[u8; 8]>,
    outstanding_ping: Option<([u8; 8], Millis)>,
    last_pong: Option<[u8; 8]>,
    wake_probe_ms: Option<u64>,
    wake_probe_sent: bool,
    cursor: [u32; 2],
    closing: Option<ErrorCode>,
    goaway_sent: bool,
    keepalive_ms: u64,
    idle_timeout_ms: u64,
    liveness: Liveness,
    waits: Waits,
    max_peer_streams: usize,
    send_chunk: usize,
    credit_return: u64,
    receive_budget: [u64; 4],
    receive_reserved: [u64; 4],
    partitioned: bool,
    /// Unread data can outlive the mux stream on its application reader.
    retired_unread: BTreeMap<u32, (usize, u64)>,
    /// The transport checks the path itself ([`Mux::set_transport_watched`]).
    transport_watched: bool,
}

impl Mux {
    /// Give the peer `ms` (instead of `LIVENESS_PONG_WAIT_MS`) to answer a
    /// liveness probe. For a transport with its own dead-path check (direct
    /// QUIC), so that check decides transport cuts and this one is left to
    /// catch a peer whose mux stopped answering.
    pub fn set_pong_wait_ms(&mut self, ms: u64) {
        self.waits.pong_wait_ms = ms;
    }

    /// The transport has its own dead-path check (direct QUIC): a frame from
    /// the peer answers a waiting call as it always did. There, a call that
    /// goes unacknowledged trips the transport's check by itself, and a probe
    /// sent only because a frame came just after the call would be traffic
    /// that check could take for progress on a path cut one way.
    pub fn set_transport_watched(&mut self) {
        self.transport_watched = true;
    }

    /// A new mux; `now` starts both timers. Uses the default limits; see
    /// [`Mux::with_limits`].
    pub fn new(role: MuxRole, now: Millis) -> Self {
        Self::with_limits(role, now, &Limits::DEFAULT)
    }

    /// [`Mux::new`] with other limits (keepalive, idle timeout, liveness
    /// waits, peer streams, send chunk and credit return).
    pub fn with_limits(role: MuxRole, now: Millis, limits: &Limits) -> Self {
        Self::with_receive_budget(
            role,
            now,
            limits,
            limits
                .max_peer_streams()
                .saturating_mul(u64::from(INITIAL_CREDIT)),
        )
    }

    /// Set the receive payload budget across both locally and remotely opened streams.
    pub fn with_receive_budget(
        role: MuxRole,
        now: Millis,
        limits: &Limits,
        receive_budget: u64,
    ) -> Self {
        Self {
            role,
            next_local_id: match role {
                MuxRole::Caller => 1,
                MuxRole::Host => 2,
            },
            highest_peer_id: 0,
            streams: BTreeMap::new(),
            ready: ReadyStreams::default(),
            control: VecDeque::new(),
            rx: Vec::new(),
            last_sent: now,
            last_data_sent: None,
            last_received: now,
            ping_counter: 0,
            pending_ping: None,
            outstanding_ping: None,
            last_pong: None,
            wake_probe_ms: None,
            wake_probe_sent: false,
            cursor: [0, 0],
            closing: None,
            goaway_sent: false,
            keepalive_ms: limits.keepalive_ms(),
            idle_timeout_ms: limits.idle_timeout_ms(),
            liveness: Liveness::Heard,
            waits: Waits::from_limits(limits),
            max_peer_streams: usize::try_from(limits.max_peer_streams()).unwrap_or(usize::MAX),
            send_chunk: usize::try_from(limits.send_chunk_bytes()).unwrap_or(usize::MAX),
            credit_return: limits.credit_return_bytes(),
            receive_budget: [receive_budget, 0, 0, 0],
            receive_reserved: [0; 4],
            partitioned: false,
            retired_unread: BTreeMap::new(),
            transport_watched: false,
        }
    }

    /// Give App, Bot, Control and Engine separate payload budgets, in that order.
    pub fn with_room_receive_budgets(
        role: MuxRole,
        now: Millis,
        limits: &Limits,
        budgets: [u64; 4],
    ) -> Self {
        let mut mux = Self::with_receive_budget(role, now, limits, 0);
        mux.receive_budget = budgets;
        mux.partitioned = true;
        mux
    }

    fn budget_index(&self, room: Room) -> usize {
        if self.partitioned {
            room as usize
        } else {
            0
        }
    }

    /// Bytes reserved and the cap for this room (or for the shared budget).
    pub fn receive_occupancy(&self, room: Room) -> (u64, u64) {
        let index = self.budget_index(room);
        (self.receive_reserved[index], self.receive_budget[index])
    }

    fn is_peer_id(&self, id: u32) -> bool {
        let odd = id % 2 == 1;
        match self.role {
            MuxRole::Caller => !odd,
            MuxRole::Host => odd,
        }
    }

    /// Whether the connection is closing (a `GOAWAY` was queued or received).
    pub fn is_closing(&self) -> bool {
        self.closing.is_some()
    }

    /// Whether the closing `GOAWAY` has been handed to the pipe (or the peer
    /// closed). The I/O layer can drop the connection.
    pub fn is_closed(&self) -> bool {
        self.closing.is_some() && (self.goaway_sent || self.control.is_empty())
    }

    /// Open a stream. The `OPEN` frame is queued ahead of its data.
    pub fn open_stream(
        &mut self,
        class: PriorityClass,
        label: &str,
    ) -> Result<StreamId, StreamError> {
        if self.closing.is_some() {
            return Err(StreamError::Closing);
        }
        if label.is_empty() || label.len() > MAX_LABEL_LEN {
            return Err(StreamError::BadLabel);
        }
        let budget = self.budget_index(Room::of(label));
        if self.free_receive_budget(budget) < u64::from(INITIAL_CREDIT) {
            return Err(StreamError::StreamLimit);
        }
        let id = self.next_local_id;
        self.next_local_id = id.checked_add(2).ok_or(StreamError::IdsExhausted)?;
        self.insert_stream(id, class, false, budget);
        self.control.push_back(Frame::Open {
            stream: StreamId(id),
            class,
            label: label.to_owned(),
        });
        Ok(StreamId(id))
    }

    /// Queue bytes on a stream. They go out as credit allows.
    pub fn send(&mut self, stream: StreamId, bytes: &[u8]) -> Result<(), StreamError> {
        if self.closing.is_some() {
            return Err(StreamError::Closing);
        }
        let s = self
            .streams
            .get_mut(&stream.0)
            .ok_or(StreamError::UnknownStream)?;
        if s.fin_queued {
            return Err(StreamError::Finished);
        }
        s.out.extend(bytes);
        self.ready.update(stream.0, s);
        Ok(())
    }

    /// Finish sending on a stream (`FIN` after all queued bytes).
    pub fn finish(&mut self, stream: StreamId) -> Result<(), StreamError> {
        let s = self
            .streams
            .get_mut(&stream.0)
            .ok_or(StreamError::UnknownStream)?;
        if s.fin_queued {
            return Err(StreamError::Finished);
        }
        s.fin_queued = true;
        self.ready.update(stream.0, s);
        Ok(())
    }

    /// Abort a stream in both directions. Queued bytes are dropped.
    pub fn reset(&mut self, stream: StreamId, code: ErrorCode) -> Result<(), StreamError> {
        if !self.retire(stream) {
            return Err(StreamError::UnknownStream);
        }
        self.control.push_back(Frame::Reset { stream, code });
        Ok(())
    }

    /// The app consumed `n` received bytes on `stream`; return them to the
    /// peer as credit. Credit is batched: a `CREDIT` frame goes out once
    /// [`Limits::credit_return_bytes`] are released.
    pub fn release(&mut self, stream: StreamId, n: u64) {
        self.release_at(stream, n, self.last_received);
    }

    /// Return consumed credit at the current time so stale reads cannot grow a window.
    pub fn release_at(&mut self, stream: StreamId, n: u64, now: Millis) {
        let Some(s) = self.streams.get_mut(&stream.0) else {
            self.release_retired(stream, n);
            return;
        };
        let n = n.min(s.recv_unreleased);
        s.recv_unreleased -= n;
        if s.peer_fin {
            s.recv_reserved -= n;
            self.receive_reserved[s.budget] -= n;
            return;
        }
        s.recv_consumed = s.recv_consumed.saturating_add(n);
        s.recv_to_credit += n;
        if s.recv_to_credit >= self.credit_return {
            let returned = s.recv_to_credit;
            let active = s
                .last_recv_data
                .is_some_and(|at| now.since(at) < GROWTH_IDLE_MS);
            // A room's budget is one initial window per place, so a window
            // that grows takes places from streams not open yet. Bot, Control
            // and Engine streams must not lose theirs to it: only App's grow.
            let may_grow = !self.partitioned || s.budget == Room::App as usize;
            let granted = if may_grow && active && s.recv_consumed >= GROW_AFTER_BYTES {
                let free = self.receive_budget[s.budget] - self.receive_reserved[s.budget];
                (MAX_CREDIT - s.recv_reserved)
                    .min(free)
                    .min(returned * GROWTH_PER_RETURN)
            } else {
                0
            };
            s.recv_to_credit = 0;
            s.recv_window += returned + granted;
            s.recv_reserved += granted;
            self.receive_reserved[s.budget] += granted;
            self.control.push_back(Frame::Credit {
                stream,
                returned: returned as u32,
                granted: granted as u32,
            });
        }
    }

    /// Drop received bytes without granting the sender more credit.
    pub fn discard(&mut self, stream: StreamId, n: u64) {
        if let Some(s) = self.streams.get_mut(&stream.0) {
            let n = n.min(s.recv_unreleased);
            s.recv_unreleased -= n;
            if s.peer_fin {
                s.recv_reserved -= n;
                self.receive_reserved[s.budget] -= n;
            }
        } else {
            self.release_retired(stream, n);
        }
    }

    fn release_retired(&mut self, stream: StreamId, n: u64) {
        if let Some((budget, unread)) = self.retired_unread.get_mut(&stream.0) {
            let n = n.min(*unread);
            *unread -= n;
            self.receive_reserved[*budget] -= n;
            if *unread == 0 {
                self.retired_unread.remove(&stream.0);
            }
        }
    }

    fn free_receive_budget(&self, index: usize) -> u64 {
        self.receive_budget[index] - self.receive_reserved[index]
    }

    fn insert_stream(
        &mut self,
        id: u32,
        class: PriorityClass,
        peer_initiated: bool,
        budget: usize,
    ) {
        let stream = Stream::new(class, peer_initiated, budget);
        self.receive_reserved[budget] += stream.recv_reserved;
        self.streams.insert(id, stream);
    }

    fn retire(&mut self, stream: StreamId) -> bool {
        let Some(s) = self.streams.remove(&stream.0) else {
            return false;
        };
        self.ready.remove(stream.0, &s);
        self.receive_reserved[s.budget] -= s.recv_reserved - s.recv_unreleased;
        if s.recv_unreleased > 0 {
            self.retired_unread
                .insert(stream.0, (s.budget, s.recv_unreleased));
        }
        self.drop_queued_credit(stream);
        true
    }

    /// Bytes that may be sent on `stream` right now without waiting.
    pub fn send_credit(&self, stream: StreamId) -> Option<u64> {
        self.streams.get(&stream.0).map(|s| s.send_credit)
    }

    /// Whether `stream` is still open here: not reset, and not yet finished
    /// in both directions.
    pub fn has_stream(&self, stream: StreamId) -> bool {
        self.streams.contains_key(&stream.0)
    }

    /// Bytes queued and not yet sent on `stream`.
    pub fn queued(&self, stream: StreamId) -> Option<usize> {
        self.streams.get(&stream.0).map(|s| s.out.len())
    }

    /// Queue a control message (encoded [`crate::control::ControlMessage`]).
    pub fn send_control(&mut self, payload: Vec<u8>) -> Result<(), StreamError> {
        if self.closing.is_some() {
            return Err(StreamError::Closing);
        }
        if payload.is_empty() || payload.len() > MAX_CONTROL_PAYLOAD {
            return Err(StreamError::TooLarge);
        }
        self.control.push_back(Frame::Control { payload });
        Ok(())
    }

    /// Close the connection: drop queued work and send `GOAWAY(code)`.
    pub fn close(&mut self, code: ErrorCode) {
        if self.closing.is_some() {
            return;
        }
        self.closing = Some(code);
        self.streams.clear();
        self.ready.clear();
        self.control.clear();
        self.control.push_back(Frame::GoAway { code });
    }

    fn fail(&mut self, code: ErrorCode) -> MuxError {
        self.close(code);
        MuxError::code(code)
    }

    /// Run one step of the liveness check and do what it asks.
    fn liveness_step(&mut self, step: Step) -> Result<(), MuxError> {
        let (next, action) = self.liveness.step(step, self.waits);
        self.liveness = next;
        match action {
            Action::Nothing => Ok(()),
            Action::Ping => {
                self.fresh_ping();
                Ok(())
            }
            Action::Fail(failure) => {
                let code = ErrorCode::IdleTimeout;
                self.close(code);
                Err(MuxError {
                    code,
                    liveness: Some(failure),
                })
            }
        }
    }

    /// Feed bytes received from the pipe.
    pub fn receive(&mut self, bytes: &[u8], now: Millis) -> Result<Vec<MuxEvent>, MuxError> {
        if self.closing.is_some() {
            return Ok(Vec::new());
        }
        // Only the start of a frame whose end has not arrived is kept: whole
        // frames are read where they are.
        let mut held = std::mem::take(&mut self.rx);
        let input = if held.is_empty() {
            bytes
        } else {
            held.extend_from_slice(bytes);
            &held
        };
        let mut read = 0;
        let mut events = Vec::new();
        loop {
            let (frame, used) = match decode_frame(&input[read..]) {
                Ok(Some(parsed)) => parsed,
                Ok(None) => break,
                Err(e) => return Err(self.fail(e.code())),
            };
            read += used;
            if let Frame::Pong { opaque } = &frame {
                if self
                    .outstanding_ping
                    .is_none_or(|(expected, _)| expected != *opaque)
                {
                    continue;
                }
            }
            self.last_received = now;
            self.wake_probe_sent = false;
            self.handle(frame, now, &mut events)?;
            // After the frame (one on a call's own stream answers it): a call
            // sent less than a probe wait ago still has nothing back, so the
            // frame may have left the peer before that call reached it.
            // Only a waiting check asks, so only then are the streams read.
            let probe_ms = self.waits.call_probe_ms;
            let call_waiting = !self.transport_watched
                && matches!(self.liveness, Liveness::Waiting { .. })
                && self
                    .streams
                    .values()
                    .any(|s| s.awaiting_since.is_some_and(|t| now.since(t) < probe_ms));
            self.liveness_step(Step::Received { now, call_waiting })?;
            if self.closing.is_some() {
                return Ok(events);
            }
        }
        if held.is_empty() {
            self.rx.extend_from_slice(&bytes[read..]);
        } else {
            held.drain(..read);
            self.rx = held;
        }
        Ok(events)
    }

    fn handle(
        &mut self,
        frame: Frame,
        now: Millis,
        events: &mut Vec<MuxEvent>,
    ) -> Result<(), MuxError> {
        match frame {
            Frame::Open {
                stream,
                class,
                label,
            } => {
                // Peer ids are opened in order with no gaps.
                if Some(stream.0) != self.next_peer_id() {
                    return Err(self.fail(ErrorCode::ProtocolError));
                }
                self.highest_peer_id = stream.0;
                let open_by_peer = self.streams.values().filter(|s| s.peer_initiated).count();
                let room = Room::of(&label);
                let budget = self.budget_index(room);
                let refusal = if open_by_peer >= self.max_peer_streams {
                    Some(OpenRefusal::PeerLimit)
                } else if self.free_receive_budget(budget) < u64::from(INITIAL_CREDIT) {
                    Some(OpenRefusal::ReceiveBudget)
                } else {
                    None
                };
                if let Some(reason) = refusal {
                    self.control.push_back(Frame::Reset {
                        stream,
                        code: ErrorCode::RefusedStream,
                    });
                    events.push(MuxEvent::StreamRefused {
                        class,
                        room,
                        reason,
                    });
                    return Ok(());
                }
                self.insert_stream(stream.0, class, true, budget);
                events.push(MuxEvent::StreamOpened {
                    stream,
                    class,
                    label,
                });
            }
            Frame::Data { stream, payload } => {
                self.check_known(stream)?;
                let Some(s) = self.streams.get_mut(&stream.0) else {
                    return Ok(()); // closed locally; late data is dropped
                };
                if s.peer_fin {
                    return Err(self.fail(ErrorCode::StreamClosed));
                }
                s.awaiting_since = None;
                let len = payload.len() as u64;
                if len > s.recv_window {
                    return Err(self.fail(ErrorCode::FlowControl));
                }
                s.recv_window -= len;
                s.recv_unreleased += len;
                if len > 0 {
                    s.last_recv_data = Some(now);
                }
                events.push(MuxEvent::Data {
                    stream,
                    bytes: payload,
                });
            }
            Frame::Credit {
                stream,
                returned,
                granted,
            } => {
                self.check_known(stream)?;
                if let Some(s) = self.streams.get_mut(&stream.0) {
                    let returned = u64::from(returned);
                    let granted = u64::from(granted);
                    if returned > s.unreturned
                        || s.send_credit + s.unreturned + granted > MAX_CREDIT
                    {
                        return Err(self.fail(ErrorCode::FlowControl));
                    }
                    s.awaiting_since = None;
                    s.unreturned -= returned;
                    s.send_credit += returned + granted;
                    self.ready.update(stream.0, s);
                }
            }
            Frame::Fin { stream } => {
                self.check_known(stream)?;
                if let Some(s) = self.streams.get_mut(&stream.0) {
                    if s.peer_fin {
                        return Err(self.fail(ErrorCode::StreamClosed));
                    }
                    s.peer_fin = true;
                    s.awaiting_since = None;
                    self.receive_reserved[s.budget] -= s.recv_reserved - s.recv_unreleased;
                    s.recv_reserved = s.recv_unreleased;
                    events.push(MuxEvent::Finished { stream });
                    if s.done() {
                        self.retire(stream);
                    }
                    // No credit goes out after the peer's FIN, even if it
                    // was queued before the FIN arrived.
                    self.drop_queued_credit(stream);
                }
            }
            Frame::Reset { stream, code } => {
                self.check_known(stream)?;
                if self.retire(stream) {
                    events.push(MuxEvent::Reset { stream, code });
                }
            }
            Frame::Ping { opaque } => self.control.push_back(Frame::Pong { opaque }),
            Frame::Pong { opaque } => {
                if let Some((expected, sent_at)) = self.outstanding_ping {
                    if expected == opaque {
                        self.outstanding_ping = None;
                        self.last_pong = Some(opaque);
                        events.push(MuxEvent::Pong {
                            rtt_ms: now.since(sent_at),
                        });
                    }
                }
            }
            Frame::Control { payload } => events.push(MuxEvent::Control(payload)),
            Frame::GoAway { code } => {
                self.closing = Some(code);
                self.goaway_sent = true; // nothing more to send
                self.streams.clear();
                self.ready.clear();
                self.control.clear();
                events.push(MuxEvent::GoAway { code });
            }
        }
        Ok(())
    }

    fn drop_queued_credit(&mut self, stream: StreamId) {
        self.control
            .retain(|f| !matches!(f, Frame::Credit { stream: s, .. } if *s == stream));
    }

    /// The only id the peer's next `OPEN` may carry (`None` once its ids
    /// are used up).
    fn next_peer_id(&self) -> Option<u32> {
        match (self.highest_peer_id, self.role) {
            (0, MuxRole::Caller) => Some(2),
            (0, MuxRole::Host) => Some(1),
            (highest, _) => highest.checked_add(2),
        }
    }

    /// A frame for a stream that was never opened is a protocol error. A
    /// frame for a stream that existed and is gone is a harmless race.
    /// Both sides open ids in order, so every id up to the highest one
    /// opened was opened.
    fn check_known(&mut self, stream: StreamId) -> Result<(), MuxError> {
        let id = stream.0;
        let ever_opened = if self.is_peer_id(id) {
            id <= self.highest_peer_id
        } else {
            id < self.next_local_id
        };
        if ever_opened {
            Ok(())
        } else {
            Err(self.fail(ErrorCode::ProtocolError))
        }
    }

    /// The next frame to write, if any. Control frames first, then
    /// interactive streams, then bulk; round-robin within a class.
    pub fn poll_transmit(&mut self, now: Millis) -> Option<Vec<u8>> {
        self.poll_transmit_with_transport(now, false, None)
    }

    /// As [`Mux::poll_transmit`], deferring automatic challenges while the
    /// transport still has writes in flight. An explicit challenge can
    /// follow those writes into the ordered transport.
    pub fn poll_transmit_with_transport(
        &mut self,
        now: Millis,
        in_flight: bool,
        requested_ping: Option<[u8; 8]>,
    ) -> Option<Vec<u8>> {
        if self.goaway_sent {
            return None;
        }
        // Whether the frame leaves a call waiting for the peer: an `OPEN`,
        // or data or `FIN` on a stream the peer has not finished.
        let (frame, call) = match self.control.pop_front() {
            Some(frame) => {
                let open = matches!(frame, Frame::Open { .. });
                Some((Outgoing::Frame(frame), open))
            }
            None => self
                .next_stream_frame(PriorityClass::Interactive, now)
                .or_else(|| self.next_stream_frame(PriorityClass::Bulk, now))
                .or_else(|| {
                    if (in_flight && self.pending_ping != requested_ping) || self.has_outbound() {
                        return None;
                    }
                    self.pending_ping
                        .take()
                        .map(|opaque| (Outgoing::Frame(Frame::Ping { opaque }), false))
                }),
        }?;
        if call {
            if let Some(s) = frame.stream().and_then(|id| self.streams.get_mut(&id.0)) {
                s.awaiting_since.get_or_insert(now);
            }
            // A send step never fails; only a timer does.
            let _ = self.liveness_step(Step::SentCall(now));
        }
        if matches!(frame, Outgoing::Frame(Frame::GoAway { .. })) {
            self.goaway_sent = true;
        }
        if let Outgoing::Frame(Frame::Ping { opaque }) = frame {
            self.outstanding_ping = Some((opaque, now));
            if let Some(wait) = self.wake_probe_ms.take() {
                self.wake_probe_sent = true;
                self.liveness = Liveness::Probing {
                    probe: Probe::Quiet,
                    since: now,
                    deadline: now.plus(wait),
                };
            } else if let (false, Liveness::Probing { probe, since, .. }) =
                (self.wake_probe_sent, self.liveness)
            {
                self.liveness = Liveness::Probing {
                    probe,
                    since,
                    deadline: self.waits.deadline(now, self.queued_ahead()),
                };
            }
        }
        self.last_sent = now;
        Some(match frame {
            Outgoing::Frame(frame) => frame.encode(),
            Outgoing::Data { encoded, .. } => encoded,
        })
    }

    fn next_stream_frame(&mut self, class: PriorityClass, now: Millis) -> Option<(Outgoing, bool)> {
        let slot = class as usize;
        debug_assert!(self.ready.matches(&self.streams));
        let pick = self.ready.next(class, self.cursor[slot])?;
        self.cursor[slot] = pick;
        let s = self.streams.get_mut(&pick)?;
        let stream = StreamId(pick);
        let call = !s.peer_fin;
        if !s.out.is_empty() {
            let chunk_limit = if s.chunk_remaining == 0 {
                self.send_chunk
            } else {
                s.chunk_remaining
            };
            let chunk = s.out.len().min(chunk_limit).min(s.send_credit as usize);
            let n = if self
                .last_data_sent
                .is_none_or(|last| now.since(last) >= DATA_IDLE_MS)
            {
                chunk.min(FIRST_DATA_BYTES)
            } else {
                chunk
            };
            // Finish the split chunk before starting the next one so
            // a small first frame doesn't shift every credit batch.
            s.chunk_remaining = chunk - n;
            self.last_data_sent = Some(now);
            let (front, back) = s.out.as_slices();
            let in_front = n.min(front.len());
            let encoded = encode_data(stream, &[&front[..in_front], &back[..n - in_front]]);
            s.out.drain(..n);
            // A stream can stay open and quiet for days: it does not keep the
            // room its largest burst took.
            if s.out.is_empty() && s.out.capacity() > self.send_chunk {
                s.out = VecDeque::new();
            }
            s.send_credit -= n as u64;
            s.unreturned += n as u64;
            self.ready.update(pick, s);
            return Some((Outgoing::Data { stream, encoded }, call));
        }
        s.fin_sent = true;
        self.ready.update(pick, s);
        if s.done() {
            self.retire(stream);
        }
        Some((Outgoing::Frame(Frame::Fin { stream }), call))
    }

    /// Ask the peer for a fresh `PONG` once queued writes have drained.
    pub fn ping(&mut self) {
        if !self.is_closing() && self.pending_ping.is_none() {
            self.fresh_ping();
        }
    }

    /// Replace the previous challenge and return the generation to match.
    pub fn fresh_ping(&mut self) -> [u8; 8] {
        self.ping_counter += 1;
        let generation = self.ping_counter.to_be_bytes();
        self.outstanding_ping = None;
        self.pending_ping = Some(generation);
        generation
    }

    /// Generation of the last accepted `PONG`.
    pub fn last_pong(&self) -> Option<[u8; 8]> {
        self.last_pong
    }

    /// Probe after a wake using the usual liveness timer. Start its wait
    /// when the challenge goes to the writer.
    pub fn probe_after_change(&mut self, wait_ms: u64) {
        if !self.is_closing() && self.wake_probe_ms.is_none() && !self.wake_probe_sent {
            self.fresh_ping();
            self.wake_probe_ms = Some(wait_ms);
            self.liveness = Liveness::Heard;
        }
    }

    /// Whether a frame can go ahead of a probe. Stream bytes waiting for
    /// credit cannot enter the transport until the peer releases credit.
    fn has_outbound(&self) -> bool {
        !self.control.is_empty() || !self.ready.is_empty()
    }

    /// Bytes in the pipe that can delay a probe on transports without
    /// their own forward-progress check.
    fn queued_ahead(&self) -> Queued {
        Queued(self.streams.values().map(|s| s.unreturned).sum())
    }

    /// When [`Mux::on_timeout`] must next run.
    pub fn poll_timeout(&self) -> Option<Millis> {
        self.poll_timeout_with_transport(false)
    }

    /// As [`Mux::poll_timeout`], accounting for writes in flight.
    pub fn poll_timeout_with_transport(&self, in_flight: bool) -> Option<Millis> {
        if self.is_closing() {
            return None;
        }
        let idle = self.last_received.plus(self.idle_timeout_ms);
        if in_flight {
            return None;
        }
        if self.has_outbound() || self.pending_ping.is_some() {
            return Some(idle);
        }
        let keepalive = self.last_sent.plus(self.keepalive_ms);
        let wake = match self.liveness {
            Liveness::Probing { deadline, .. } => deadline,
            _ => self
                .liveness
                .wake_at(self.waits)
                .map_or(keepalive, |at| at.min(keepalive)),
        };
        Some(wake.min(idle))
    }

    /// Run timers while there is no external transport activity.
    pub fn on_timeout(&mut self, now: Millis) -> Result<(), MuxError> {
        self.on_timeout_with_transport(now, false, None)
    }

    /// Defer mux probes while outbound transport progress is being watched.
    pub fn on_timeout_with_transport(
        &mut self,
        now: Millis,
        in_flight: bool,
        requested_ping: Option<[u8; 8]>,
    ) -> Result<(), MuxError> {
        if self.is_closing() {
            return Ok(());
        }
        if in_flight {
            // A previous challenge may be stuck behind this transfer on the
            // single QUIC stream. Probe again once ACKs settle the writes.
            if let Liveness::Probing { since, .. } = self.liveness {
                self.liveness = Liveness::Waiting { since, from: now };
                if self.outstanding_ping.map(|(opaque, _)| opaque) != requested_ping {
                    self.outstanding_ping = None;
                }
            }
            self.wake_probe_sent = false;
            self.last_received = now;
            return Ok(());
        }
        if now.since(self.last_received) >= self.idle_timeout_ms {
            return Err(self.fail(ErrorCode::IdleTimeout));
        }
        if self.has_outbound() || self.pending_ping.is_some() {
            return Ok(());
        }
        self.liveness_step(Step::Timer(now, self.queued_ahead()))?;
        if now.since(self.last_sent) >= self.keepalive_ms {
            self.liveness_step(Step::Keepalive(now, self.queued_ahead()))?;
        }
        Ok(())
    }
}

/// A frame on its way to the writer.
enum Outgoing {
    Frame(Frame),
    /// A `DATA` frame, encoded straight from the stream's queue.
    Data {
        stream: StreamId,
        encoded: Vec<u8>,
    },
}

impl Outgoing {
    /// The stream an `OPEN`, data or `FIN` frame is on.
    fn stream(&self) -> Option<StreamId> {
        match self {
            Outgoing::Data { stream, .. }
            | Outgoing::Frame(Frame::Open { stream, .. } | Frame::Fin { stream }) => Some(*stream),
            Outgoing::Frame(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(target_arch = "wasm32")]
    use wasm_bindgen_test::wasm_bindgen_test as test;

    use super::*;

    const SEND_CHUNK: usize = Limits::DEFAULT.send_chunk_bytes() as usize;

    fn pump(from: &mut Mux, to: &mut Mux, now: Millis) -> Vec<MuxEvent> {
        let mut events = Vec::new();
        while let Some(bytes) = from.poll_transmit(now) {
            events.extend(to.receive(&bytes, now).unwrap());
        }
        events
    }

    fn pair() -> (Mux, Mux) {
        (
            Mux::new(MuxRole::Caller, Millis(0)),
            Mux::new(MuxRole::Host, Millis(0)),
        )
    }

    #[test]
    fn stream_ids_follow_role_parity() {
        let (mut c, mut h) = pair();
        assert_eq!(
            c.open_stream(PriorityClass::Interactive, "a").unwrap(),
            StreamId(1)
        );
        assert_eq!(
            c.open_stream(PriorityClass::Interactive, "b").unwrap(),
            StreamId(3)
        );
        assert_eq!(
            h.open_stream(PriorityClass::Interactive, "c").unwrap(),
            StreamId(2)
        );
    }

    #[test]
    fn data_flows_and_credit_limits_the_sender() {
        let (mut c, mut h) = pair();
        let s = c.open_stream(PriorityClass::Bulk, "file").unwrap();
        let big = vec![7u8; INITIAL_CREDIT as usize + 1000];
        c.send(s, &big).unwrap();
        let events = pump(&mut c, &mut h, Millis(1));
        let received: usize = events
            .iter()
            .map(|e| match e {
                MuxEvent::Data { bytes, .. } => bytes.len(),
                _ => 0,
            })
            .sum();
        assert_eq!(received, INITIAL_CREDIT as usize);
        assert_eq!(c.send_credit(s), Some(0));
        assert_eq!(c.queued(s), Some(1000));
        // Releasing returns credit and the rest flows.
        h.release(s, u64::from(INITIAL_CREDIT));
        pump(&mut h, &mut c, Millis(2));
        let events = pump(&mut c, &mut h, Millis(3));
        assert!(matches!(&events[..], [MuxEvent::Data { bytes, .. }] if bytes.len() == 1000));
    }

    #[test]
    fn draining_streams_share_the_receive_budget_before_grants_go_out() {
        let initial = u64::from(INITIAL_CREDIT);
        let batch = Limits::DEFAULT.credit_return_bytes();
        let budget = 2 * initial + (GROWTH_PER_RETURN + 1) * batch;
        let mut c = Mux::new(MuxRole::Caller, Millis(0));
        let mut h = Mux::with_receive_budget(MuxRole::Host, Millis(0), &Limits::DEFAULT, budget);
        let a = c.open_stream(PriorityClass::Bulk, "a").unwrap();
        let b = c.open_stream(PriorityClass::Bulk, "b").unwrap();
        for id in [a, b] {
            c.send(id, &vec![0; initial as usize]).unwrap();
        }
        pump(&mut c, &mut h, Millis(0));
        assert_eq!(h.receive_reserved[0], 2 * initial);
        h.release(a, batch - 1);
        assert!(h.poll_transmit(Millis(0)).is_none());
        h.release(a, 1);
        h.release(b, batch);
        assert_eq!(h.receive_reserved[0], 2 * initial);
        h.release(a, batch);
        h.release(b, batch);
        assert_eq!(h.receive_reserved[0], budget);
        assert_eq!(
            h.open_stream(PriorityClass::Interactive, "c"),
            Err(StreamError::StreamLimit)
        );

        pump(&mut h, &mut c, Millis(0));
        assert_eq!(c.send_credit(a), Some((2 + GROWTH_PER_RETURN) * batch));
        assert_eq!(c.send_credit(b), Some(3 * batch));
        for id in [a, b] {
            assert_eq!(c.streams[&id.0].unreturned, initial - 2 * batch);
        }
        let refused = c.open_stream(PriorityClass::Interactive, "c").unwrap();
        assert_eq!(
            pump(&mut c, &mut h, Millis(0)),
            [MuxEvent::StreamRefused {
                class: PriorityClass::Interactive,
                room: Room::App,
                reason: OpenRefusal::ReceiveBudget,
            }]
        );
        assert_eq!(
            pump(&mut h, &mut c, Millis(0)),
            [MuxEvent::Reset {
                stream: refused,
                code: ErrorCode::RefusedStream
            }]
        );
    }

    /// Rooms with a budget of one initial window per place: a busy bot
    /// stream never takes the places of the others, so all of them open.
    /// (One that grew to 1 MiB took three more places: 13 of 16 opened.)
    /// Only App streams grow.
    #[test]
    fn a_busy_stream_leaves_every_place_of_its_room_open_except_in_app() {
        let initial = u64::from(INITIAL_CREDIT);
        let batch = Limits::DEFAULT.credit_return_bytes();
        for (label, room, places) in [
            ("mousse.botsub", Room::Bot, 16),
            ("mousse.botview", Room::Bot, 16),
            ("mousse.hello", Room::Control, 4),
            ("mousse-grants", Room::Engine, 4),
        ] {
            let mut c = Mux::new(MuxRole::Caller, Millis(0));
            let mut h = Mux::with_room_receive_budgets(
                MuxRole::Host,
                Millis(0),
                &Limits::DEFAULT,
                [32, 16, 4, 4].map(|n| n * initial),
            );
            let busy = c.open_stream(PriorityClass::Interactive, label).unwrap();
            for turn in 0..32 {
                let now = Millis(turn);
                c.send(busy, &vec![0; batch as usize]).unwrap();
                pump(&mut c, &mut h, now);
                h.release_at(busy, batch, now);
                pump(&mut h, &mut c, now);
            }
            // Everything read came back as credit.
            assert_eq!(c.send_credit(busy), Some(initial), "{label}");
            for place in 1..places {
                c.open_stream(PriorityClass::Interactive, label).unwrap();
                assert!(
                    matches!(
                        pump(&mut c, &mut h, Millis(40))[..],
                        [MuxEvent::StreamOpened { .. }]
                    ),
                    "{label}: place {} of {places} refused",
                    place + 1
                );
            }
            assert_eq!(
                h.receive_occupancy(room),
                (places * initial, places * initial)
            );
            // The room's cap still holds.
            c.open_stream(PriorityClass::Interactive, label).unwrap();
            assert_eq!(
                pump(&mut c, &mut h, Millis(40)),
                [MuxEvent::StreamRefused {
                    class: PriorityClass::Interactive,
                    room,
                    reason: OpenRefusal::ReceiveBudget,
                }]
            );
        }
    }

    #[test]
    fn a_draining_stream_grows_its_reservation_in_steps_to_the_cap() {
        let (mut c, mut h) = pair();
        let batch = Limits::DEFAULT.credit_return_bytes();
        let initial = u64::from(INITIAL_CREDIT);
        let stream = c.open_stream(PriorityClass::Bulk, "file").unwrap();
        let data = vec![0; batch as usize];
        for returned_batches in 1..=5_u64 {
            let now = Millis(returned_batches);
            c.send(stream, &data).unwrap();
            pump(&mut c, &mut h, now);
            h.release(stream, batch);
            let granted = (returned_batches - 1) * batch * GROWTH_PER_RETURN;
            let reserved = (initial + granted).min(MAX_CREDIT);
            assert_eq!(h.receive_reserved[0], reserved);
            pump(&mut h, &mut c, now);
            assert_eq!(c.send_credit(stream), Some(reserved));
        }
    }

    #[test]
    fn discarded_bytes_do_not_qualify_a_stream_for_growth() {
        let (mut c, mut h) = pair();
        let batch = Limits::DEFAULT.credit_return_bytes();
        let stream = c.open_stream(PriorityClass::Bulk, "file").unwrap();
        c.send(stream, &vec![0; (2 * batch) as usize]).unwrap();
        pump(&mut c, &mut h, Millis(0));
        h.discard(stream, batch);
        h.release(stream, batch);
        assert_eq!(h.receive_reserved[0], u64::from(INITIAL_CREDIT));
    }

    #[test]
    fn an_idle_stream_returns_consumed_credit_and_resumes_growth_with_new_data() {
        let (mut c, mut h) = pair();
        let batch = Limits::DEFAULT.credit_return_bytes();
        let initial = u64::from(INITIAL_CREDIT);
        let stream = c.open_stream(PriorityClass::Bulk, "file").unwrap();
        let data = vec![0; batch as usize];
        for _ in 0..2 {
            c.send(stream, &data).unwrap();
        }
        pump(&mut c, &mut h, Millis(0));
        h.release_at(stream, batch, Millis(0));
        let now = Millis(GROWTH_IDLE_MS);
        h.release_at(stream, batch, now);
        pump(&mut h, &mut c, now);
        assert_eq!(c.send_credit(stream), Some(initial));
        c.send(stream, &data).unwrap();
        pump(&mut c, &mut h, now);
        h.release_at(stream, batch, now);
        pump(&mut h, &mut c, now);
        assert_eq!(
            c.send_credit(stream),
            Some(initial + GROWTH_PER_RETURN * batch)
        );
    }

    #[test]
    fn unread_bytes_keep_their_reservation_after_fin_or_reset() {
        let initial = u64::from(INITIAL_CREDIT);
        for reset in [true, false] {
            let mut c = Mux::new(MuxRole::Caller, Millis(0));
            let mut h =
                Mux::with_receive_budget(MuxRole::Host, Millis(0), &Limits::DEFAULT, initial);
            let id = c.open_stream(PriorityClass::Bulk, "file").unwrap();
            c.send(id, &[0; 1024]).unwrap();
            pump(&mut c, &mut h, Millis(0));
            if reset {
                c.reset(id, ErrorCode::Cancelled).unwrap();
                pump(&mut c, &mut h, Millis(0));
            } else {
                c.finish(id).unwrap();
                pump(&mut c, &mut h, Millis(0));
                h.finish(id).unwrap();
                pump(&mut h, &mut c, Millis(0));
            }
            assert!(!h.has_stream(id));
            assert_eq!(h.receive_reserved[0], 1024);
            assert_eq!(
                h.open_stream(PriorityClass::Bulk, "next"),
                Err(StreamError::StreamLimit)
            );
            h.release(id, 1);
            h.discard(id, 1023);
            assert_eq!(h.receive_reserved[0], 0);
            assert!(h.poll_transmit(Millis(0)).is_none());
            assert!(h.open_stream(PriorityClass::Bulk, "next").is_ok());
        }
    }

    #[test]
    fn credit_cannot_ack_unsent_data_or_grow_past_the_stream_cap() {
        let initial = u64::from(INITIAL_CREDIT);
        for (returned, granted) in [(2, 0), (1, (MAX_CREDIT - initial + 1) as u32)] {
            let (mut c, mut h) = pair();
            let stream = c.open_stream(PriorityClass::Bulk, "file").unwrap();
            c.send(stream, &[0]).unwrap();
            pump(&mut c, &mut h, Millis(0));
            let credit = Frame::Credit {
                stream,
                returned,
                granted,
            };
            assert_eq!(
                c.receive(&credit.encode(), Millis(1)).unwrap_err().code,
                ErrorCode::FlowControl
            );
        }
    }

    #[test]
    fn sending_beyond_credit_is_a_flow_control_error() {
        let (mut c, mut h) = pair();
        let s = c.open_stream(PriorityClass::Bulk, "x").unwrap();
        let open = c.poll_transmit(Millis(0)).unwrap();
        h.receive(&open, Millis(0)).unwrap();
        let chunk = Frame::Data {
            stream: s,
            payload: vec![0; MAX_PAYLOAD],
        }
        .encode();
        for _ in 0..(INITIAL_CREDIT as usize / MAX_PAYLOAD) {
            h.receive(&chunk, Millis(0)).unwrap();
        }
        assert_eq!(
            h.receive(&chunk, Millis(0)),
            Err(MuxError::code(ErrorCode::FlowControl))
        );
        assert!(h.is_closing());
        assert_eq!(
            h.poll_transmit(Millis(0)),
            Some(
                Frame::GoAway {
                    code: ErrorCode::FlowControl
                }
                .encode()
            )
        );
    }

    #[test]
    fn interactive_goes_before_bulk_and_bulk_is_chunked() {
        let (mut c, mut h) = pair();
        let bulk = c.open_stream(PriorityClass::Bulk, "file").unwrap();
        let typing = c.open_stream(PriorityClass::Interactive, "term").unwrap();
        // Deliver the two OPEN frames.
        pump(&mut c, &mut h, Millis(0));
        c.send(bulk, &vec![1u8; 3 * SEND_CHUNK]).unwrap();
        let first = c.poll_transmit(Millis(0)).unwrap();
        assert_eq!(first.len(), HEADER_LEN + FIRST_DATA_BYTES);
        c.send(typing, b"ls\n").unwrap();
        let next = c.poll_transmit(Millis(0)).unwrap();
        assert_eq!(
            decode_frame(&next).unwrap().unwrap().0,
            Frame::Data {
                stream: typing,
                payload: b"ls\n".to_vec()
            }
        );
    }

    #[test]
    fn data_starts_small_after_connect_and_idle() {
        let (mut caller, mut host) = pair();
        let stream = caller
            .open_stream(PriorityClass::Interactive, "reply")
            .unwrap();
        pump(&mut caller, &mut host, Millis(0));
        caller.send(stream, &vec![1; 5 * SEND_CHUNK]).unwrap();

        for (at, chunk) in [
            (0, FIRST_DATA_BYTES),
            (1, SEND_CHUNK - FIRST_DATA_BYTES),
            (DATA_IDLE_MS, SEND_CHUNK),
            (2 * DATA_IDLE_MS, FIRST_DATA_BYTES),
            (2 * DATA_IDLE_MS + 1, SEND_CHUNK - FIRST_DATA_BYTES),
            (2 * DATA_IDLE_MS + 2, SEND_CHUNK),
        ] {
            let frame = caller.poll_transmit(Millis(at)).unwrap();
            assert_eq!(frame.len(), HEADER_LEN + chunk);
            let events = host.receive(&frame, Millis(at)).unwrap();
            assert!(matches!(&events[..], [MuxEvent::Data { bytes, .. }] if bytes.len() == chunk));
        }
    }

    #[test]
    fn fin_follows_queued_data_and_both_fins_free_the_stream() {
        let (mut c, mut h) = pair();
        let s = c.open_stream(PriorityClass::Interactive, "rpc").unwrap();
        c.send(s, b"req").unwrap();
        c.finish(s).unwrap();
        let events = pump(&mut c, &mut h, Millis(0));
        assert_eq!(events.len(), 3);
        assert!(matches!(events[2], MuxEvent::Finished { .. }));
        h.finish(s).unwrap();
        pump(&mut h, &mut c, Millis(0));
        assert_eq!(c.queued(s), None);
        assert_eq!(h.queued(s), None);
    }

    fn open(id: u32) -> Vec<u8> {
        Frame::Open {
            stream: StreamId(id),
            class: PriorityClass::Bulk,
            label: "x".into(),
        }
        .encode()
    }

    const PROTOCOL: Result<Vec<MuxEvent>, MuxError> = Err(MuxError::code(ErrorCode::ProtocolError));

    #[test]
    fn opening_with_the_wrong_parity_or_reusing_an_id_is_rejected() {
        let (_, mut h) = pair();
        assert_eq!(h.receive(&open(2), Millis(0)), PROTOCOL);
        let (_, mut h) = pair();
        assert_eq!(h.receive(&open(1), Millis(0)).unwrap().len(), 1);
        assert_eq!(h.receive(&open(1), Millis(0)), PROTOCOL);
    }

    /// Ids are opened in order, so a skipped id can never be mistaken for
    /// one that was opened and is gone.
    #[test]
    fn opening_ids_out_of_order_is_rejected() {
        let (_, mut h) = pair();
        assert_eq!(h.receive(&open(3), Millis(0)), PROTOCOL);
        let (_, mut h) = pair();
        h.receive(&open(1), Millis(0)).unwrap();
        assert_eq!(h.receive(&open(5), Millis(0)), PROTOCOL);
        let (mut c, _) = pair();
        c.receive(&open(2), Millis(0)).unwrap();
        c.receive(&open(4), Millis(0)).unwrap();
        assert_eq!(c.receive(&open(8), Millis(0)), PROTOCOL);
    }

    #[test]
    fn data_on_a_never_opened_stream_is_rejected() {
        let (_, mut h) = pair();
        let data = Frame::Data {
            stream: StreamId(1),
            payload: vec![1],
        }
        .encode();
        assert_eq!(
            h.receive(&data, Millis(0)),
            Err(MuxError::code(ErrorCode::ProtocolError))
        );
    }

    /// Credit released before the peer's FIN arrives but not yet sent is
    /// dropped: no credit goes out after the peer's FIN.
    #[test]
    fn queued_credit_is_dropped_when_the_peer_finishes() {
        let (mut c, mut h) = pair();
        let s = c.open_stream(PriorityClass::Bulk, "file").unwrap();
        c.send(s, &[7; 70_000]).unwrap();
        pump(&mut c, &mut h, Millis(0));
        h.release(s, 70_000);
        c.finish(s).unwrap();
        let events = pump(&mut c, &mut h, Millis(0));
        assert_eq!(events, vec![MuxEvent::Finished { stream: s }]);
        while let Some(bytes) = h.poll_transmit(Millis(0)) {
            let (frame, _) = decode_frame(&bytes).unwrap().unwrap();
            assert!(!matches!(frame, Frame::Credit { .. }), "{frame:?}");
        }
    }

    #[test]
    fn tightened_keepalive_and_idle_limits_are_used() {
        let limits = Limits::DEFAULT
            .with_overrides(&[
                ("KEEPALIVE_MS", 5_000),
                ("IDLE_TIMEOUT_MS", 30_000),
                // Long enough that the idle timeout comes first.
                ("LIVENESS_PONG_WAIT_MS", 30_000),
            ])
            .unwrap();
        let mut m = Mux::with_limits(MuxRole::Caller, Millis(0), &limits);
        assert_eq!(m.poll_timeout(), Some(Millis(5_000)));
        m.on_timeout(Millis(5_000)).unwrap();
        assert!(m.poll_transmit(Millis(5_000)).is_some());
        assert_eq!(m.poll_timeout(), Some(Millis(30_000)));
        assert!(m.on_timeout(Millis(30_000)).is_err());
    }

    #[test]
    fn keepalive_after_15s_and_idle_close_after_45s() {
        let mut m = Mux::new(MuxRole::Caller, Millis(0));
        assert_eq!(
            m.poll_timeout(),
            Some(Millis(Limits::DEFAULT.keepalive_ms()))
        );
        m.on_timeout(Millis(Limits::DEFAULT.keepalive_ms() - 1))
            .unwrap();
        assert_eq!(
            m.poll_transmit(Millis(Limits::DEFAULT.keepalive_ms() - 1)),
            None
        );
        m.on_timeout(Millis(Limits::DEFAULT.keepalive_ms()))
            .unwrap();
        let ping = m
            .poll_transmit(Millis(Limits::DEFAULT.keepalive_ms()))
            .unwrap();
        assert!(matches!(
            decode_frame(&ping).unwrap().unwrap().0,
            Frame::Ping { .. }
        ));
        // The peer answers; round-trip is measured.
        let pong = Frame::Pong {
            opaque: 1u64.to_be_bytes(),
        }
        .encode();
        assert_eq!(
            m.receive(&pong, Millis(Limits::DEFAULT.keepalive_ms() + 40))
                .unwrap(),
            vec![MuxEvent::Pong { rtt_ms: 40 }]
        );
        // Nothing more from the peer: idle close 45 s after the last receive.
        let last = Limits::DEFAULT.keepalive_ms() + 40;
        assert!(m
            .on_timeout(Millis(last + Limits::DEFAULT.idle_timeout_ms() - 1))
            .is_ok());
        assert_eq!(
            m.on_timeout(Millis(last + Limits::DEFAULT.idle_timeout_ms())),
            Err(MuxError::code(ErrorCode::IdleTimeout))
        );
    }

    #[test]
    fn a_new_ping_rejects_the_previous_generation() {
        let mut m = Mux::new(MuxRole::Caller, Millis(0));
        let stale = m.fresh_ping();
        assert_eq!(
            m.poll_transmit(Millis(10)),
            Some(Frame::Ping { opaque: stale }.encode())
        );
        let current = m.fresh_ping();
        assert_ne!(current, stale);
        assert_eq!(
            m.poll_transmit(Millis(20)),
            Some(Frame::Ping { opaque: current }.encode())
        );
        assert!(m
            .receive(&Frame::Pong { opaque: stale }.encode(), Millis(25))
            .unwrap()
            .is_empty());
        assert_eq!(m.last_received, Millis(0));
        assert_eq!(
            m.receive(&Frame::Pong { opaque: current }.encode(), Millis(30))
                .unwrap(),
            vec![MuxEvent::Pong { rtt_ms: 10 }]
        );
        assert_eq!(m.last_pong(), Some(current));
    }

    #[test]
    fn ping_waits_for_the_mux_queue_and_transport_to_drain() {
        let mut m = Mux::new(MuxRole::Caller, Millis(0));
        let stream = m.open_stream(PriorityClass::Bulk, "file").unwrap();
        m.send(stream, b"bulk").unwrap();
        let opaque = m.fresh_ping();
        for expected in [
            Frame::Open {
                stream,
                class: PriorityClass::Bulk,
                label: "file".into(),
            },
            Frame::Data {
                stream,
                payload: b"bulk".to_vec(),
            },
        ] {
            assert_eq!(
                m.poll_transmit_with_transport(Millis(1), true, None),
                Some(expected.encode())
            );
        }
        assert_eq!(m.poll_transmit_with_transport(Millis(2), true, None), None);
        assert_eq!(
            m.poll_transmit_with_transport(Millis(3), false, None),
            Some(Frame::Ping { opaque }.encode())
        );
    }

    #[test]
    fn a_new_ping_cannot_extend_the_wake_deadline() {
        let mut m = Mux::new(MuxRole::Caller, Millis(0));
        m.probe_after_change(500);
        assert!(m.poll_transmit(Millis(0)).is_some());
        m.fresh_ping();
        assert!(m.poll_transmit(Millis(400)).is_some());
        assert_eq!(m.poll_timeout(), Some(Millis(500)));
    }

    #[test]
    fn ping_is_answered_with_the_same_bytes() {
        let mut m = Mux::new(MuxRole::Host, Millis(0));
        m.receive(&Frame::Ping { opaque: [9; 8] }.encode(), Millis(5))
            .unwrap();
        assert_eq!(
            m.poll_transmit(Millis(5)),
            Some(Frame::Pong { opaque: [9; 8] }.encode())
        );
    }

    #[test]
    fn bytes_split_across_reads_are_reassembled() {
        let (mut c, mut h) = pair();
        let s = c.open_stream(PriorityClass::Interactive, "t").unwrap();
        c.send(s, b"hello").unwrap();
        let mut wire = Vec::new();
        while let Some(b) = c.poll_transmit(Millis(0)) {
            wire.extend(b);
        }
        let mut events = Vec::new();
        for byte in wire {
            events.extend(h.receive(&[byte], Millis(0)).unwrap());
        }
        assert_eq!(events.len(), 2);
        assert_eq!(
            events[1],
            MuxEvent::Data {
                stream: s,
                bytes: b"hello".to_vec()
            }
        );
    }

    /// However the bytes are cut into reads, the events are those of one
    /// frame per read, and only an unfinished frame is kept.
    #[test]
    fn any_split_of_the_bytes_gives_the_same_events() {
        let (mut c, mut h) = pair();
        let a = c.open_stream(PriorityClass::Interactive, "a").unwrap();
        let b = c.open_stream(PriorityClass::Bulk, "b").unwrap();
        c.send(a, b"typed").unwrap();
        c.send(b, &[7; 40]).unwrap();
        c.finish(b).unwrap();
        c.send_control(vec![0xa0]).unwrap();
        let frames: Vec<_> = std::iter::from_fn(|| c.poll_transmit(Millis(1))).collect();
        assert_eq!(frames.len(), 6);
        let expected: Vec<_> = frames
            .iter()
            .flat_map(|f| h.receive(f, Millis(1)).unwrap())
            .collect();
        let bytes = frames.concat();
        for first in 0..=bytes.len() {
            for second in first..=bytes.len() {
                let mut h = Mux::new(MuxRole::Host, Millis(0));
                let mut events = Vec::new();
                for read in [&bytes[..first], &bytes[first..second], &bytes[second..]] {
                    events.extend(h.receive(read, Millis(1)).unwrap());
                }
                assert_eq!(events, expected, "split at {first} and {second}");
                assert!(h.rx.is_empty());
            }
        }
        let mut h = Mux::new(MuxRole::Host, Millis(0));
        h.receive(&bytes[..frames[0].len() + 3], Millis(1)).unwrap();
        assert_eq!(h.rx, frames[1][..3]);
    }

    /// A bad frame closes the connection there: frames before it in the same
    /// read were handled, those after it never are.
    #[test]
    fn a_bad_frame_stops_the_read_it_is_in() {
        let mut h = Mux::new(MuxRole::Host, Millis(0));
        let mut bytes = open(1);
        bytes.extend_from_slice(&[0, 0, 0, 1, 9, 0, 0, 0, 0]);
        bytes.extend_from_slice(&open(3));
        assert_eq!(
            h.receive(&bytes, Millis(0)),
            Err(MuxError::code(ErrorCode::ProtocolError))
        );
        assert_eq!(h.highest_peer_id, 1);
        assert_eq!(h.receive(&open(3), Millis(0)), Ok(vec![]));
        assert_eq!(h.highest_peer_id, 1);
    }

    /// The send queue is a ring: a chunk that runs over its end goes out as
    /// one frame with the bytes in order.
    #[test]
    fn a_chunk_that_wraps_in_the_queue_keeps_its_order() {
        let (mut c, _) = pair();
        let id = c.open_stream(PriorityClass::Bulk, "file").unwrap();
        c.poll_transmit(Millis(0)).unwrap();
        let (mut sent, mut received) = (Vec::new(), Vec::new());
        let mut wrapped = false;
        for round in 0..40u32 {
            let part: Vec<u8> = (0..700).map(|i| (round * 700 + i) as u8 ^ 0x5a).collect();
            c.send(id, &part).unwrap();
            sent.extend(part);
            // Send a little less than was queued, so the queue never empties.
            c.send_chunk = 690;
            let split = c.streams[&id.0].out.as_slices().0.len() < c.send_chunk;
            let bytes = c.poll_transmit(Millis(u64::from(round) + 1)).unwrap();
            let (frame, used) = decode_frame(&bytes).unwrap().unwrap();
            assert_eq!(used, bytes.len());
            assert_eq!(frame.encode(), bytes);
            let Frame::Data { stream, payload } = frame else {
                panic!("expected data")
            };
            assert_eq!(stream, id);
            wrapped |= split;
            received.extend(payload);
        }
        assert!(wrapped);
        assert_eq!(received, sent[..received.len()]);
        assert_eq!(received.len() + c.queued(id).unwrap(), sent.len());
    }

    #[test]
    fn a_quiet_stream_gives_back_the_room_of_a_burst() {
        let (mut c, mut h) = pair();
        let id = c.open_stream(PriorityClass::Bulk, "file").unwrap();
        c.send(id, &vec![7; INITIAL_CREDIT as usize]).unwrap();
        assert!(c.streams[&id.0].out.capacity() >= INITIAL_CREDIT as usize);
        pump(&mut c, &mut h, Millis(1));
        assert_eq!(c.queued(id), Some(0));
        assert_eq!(c.streams[&id.0].out.capacity(), 0);
        // Small messages keep their room, so typing does not allocate it anew.
        c.send(id, b"typed").unwrap();
        pump(&mut c, &mut h, Millis(1));
        assert!(c.streams[&id.0].out.capacity() >= 5);
    }

    /// Every step of a long random run picks the stream a look at all of
    /// them would pick: the next ready one after the last, interactive first.
    #[test]
    fn the_ready_list_picks_what_a_scan_of_the_streams_picks() {
        use rand_chacha::rand_core::{Rng, SeedableRng};
        use std::ops::Bound;

        fn scan(mux: &Mux) -> Option<u32> {
            [PriorityClass::Interactive, PriorityClass::Bulk]
                .into_iter()
                .find_map(|class| {
                    let after = mux.cursor[class as usize];
                    mux.streams
                        .range((Bound::Excluded(after), Bound::Unbounded))
                        .chain(mux.streams.range(..=after))
                        .find(|(_, s)| s.class == class && s.ready())
                        .map(|(id, _)| *id)
                })
        }

        let (mut picked, mut out_of_credit) = (0, 0);
        for seed in 0..8 {
            let mut rng = rand_chacha::ChaCha20Rng::from_seed([seed; 32]);
            let mut pick = |n: u32| rng.next_u32() % n;
            let (mut c, mut h) = pair();
            for step in 0..4_000 {
                let now = Millis(step);
                let ids: Vec<u32> = c.streams.keys().copied().collect();
                let id = match ids.len() {
                    0 => StreamId(1),
                    n => StreamId(ids[pick(n as u32) as usize]),
                };
                match pick(40) {
                    0..=3 if ids.len() < 40 => {
                        let class =
                            [PriorityClass::Interactive, PriorityClass::Bulk][pick(2) as usize];
                        let _ = c.open_stream(class, "x");
                    }
                    4..=12 => {
                        let _ = c.send(id, &vec![1; pick(120_000) as usize]);
                    }
                    13 => {
                        let _ = c.finish(id);
                    }
                    14 => {
                        let _ = c.reset(id, ErrorCode::Cancelled);
                    }
                    15 => {
                        let _ = h.reset(id, ErrorCode::Cancelled);
                    }
                    16 => {
                        let _ = h.finish(id);
                    }
                    17..=19 => h.release_at(id, 100_000, now),
                    20..=22 => {
                        pump(&mut h, &mut c, now);
                    }
                    _ => {
                        let expected = scan(&c).filter(|_| c.control.is_empty());
                        let frame = c.poll_transmit(now);
                        if let Some(expected) = expected {
                            let bytes = frame.as_ref().unwrap();
                            let (frame, _) = decode_frame(bytes).unwrap().unwrap();
                            assert_eq!(frame.stream().0, expected);
                            picked += 1;
                        }
                        if let Some(bytes) = frame {
                            h.receive(&bytes, now).unwrap();
                        }
                    }
                }
                out_of_credit += c
                    .streams
                    .values()
                    .filter(|s| !s.out.is_empty() && s.send_credit == 0)
                    .count();
                assert!(c.ready.matches(&c.streams));
                assert!(h.ready.matches(&h.streams));
            }
            c.close(ErrorCode::NoError);
            assert!(c.ready.is_empty());
        }
        assert!(
            picked > 1_000 && out_of_credit > 0,
            "{picked} {out_of_credit}"
        );
    }
}
