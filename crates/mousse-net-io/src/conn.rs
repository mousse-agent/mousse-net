//! The session driver: one task per TLS connection.
//!
//! It runs the mux, the control stream and a traffic gate over the TLS byte
//! stream, and hands streams to the application:
//!
//! - Every inbound frame is decoded once here, classified, and checked
//!   against the gate **before** the mux sees it. On the host the gate is
//!   core's [`ConnectionGate`](mousse_net_core::authz::ConnectionGate), so an
//!   ungranted peer can never open a stream.
//! - `HELLO` is the first thing each side sends and must be the first control
//!   message received; core's `HelloState` decides the minor version
//!   or closes with `UNSUPPORTED_VERSION`; a later `HELLO` is ignored.
//! - The connection closes with `CERT_EXPIRED` after the effective deadline
//!   of the two certificates. The deadline is checked before every inbound
//!   frame, every stream open or send, and every write, not only when the
//!   timer fires: after it nothing but the closing `GOAWAY` goes out, and
//!   queued stream data is dropped. A write still waiting on the pipe when
//!   the deadline passes is abandoned with the pipe, so its bytes never
//!   leave after the deadline.
//! - The deadline is also kept on the monotonic clock from the start of the
//!   connection (wire.md 6), so setting the wall clock back never extends
//!   it. Both are checked again at least once a second, so a device that
//!   slept past either closes as soon as it resumes.
//! - A step that ends the connection (for example a joiner's last failed
//!   code attempt) sends the messages it produced, then one `GOAWAY`
//!   (wire.md 10.6, rule 9).
//! - Each stream half can wait for its connection to start closing
//!   ([`StreamWriter::closing`]), so a task serving a stream ends with the
//!   connection even after the peer finished its side of the stream.
//! - A separate writer task owns the write half, so a slow peer never stops
//!   us reading. It takes one frame at a time from the mux, only when the
//!   pipe has taken the previous one, so nothing queues between the mux and
//!   TLS: a `CREDIT` due when the peer's `FIN` arrives is dropped, not sent.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use mousse_net_core::authz::{Traffic, Verdict};
use mousse_net_core::conn_id::ConnId;
use mousse_net_core::control::{
    AuthorizedState, ControlMessage, HelloOutcome, HelloState, VersionSupport,
};
use mousse_net_core::grants::Role as GrantRole;
use mousse_net_core::identity::IdentityPublicKey;
pub use mousse_net_core::mux::ENGINE_LABEL_PREFIX;
use mousse_net_core::mux::{
    decode_frame, frame_type, Frame, Mux, MuxEvent, MuxRole, OpenRefusal, PriorityClass,
    StreamError, StreamId, INITIAL_CREDIT, MAX_CONTROL_PAYLOAD,
};
use mousse_net_core::pairing::{PairedHost, PairingCode};
use mousse_net_core::{ConnectionId, ErrorCode, Millis, UnixTime};
use tokio::io::{AsyncReadExt, AsyncWriteExt, WriteHalf};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::Instant;
use tokio_rustls::TlsStream;

use crate::admission::{ConnStreams, HelloSeen, Room, StreamAdmission, StreamPermit};
use crate::clock::Clock;
use crate::error::NetError;
use crate::limits::{ms, CoreLimits, Limits};
use crate::pipe::Pipe;

static STREAM_REFUSAL_LOG: OnceLock<fn(String)> = OnceLock::new();
static STREAM_REFUSAL_LAST: Mutex<[Option<Instant>; 6]> = Mutex::new([None; 6]);

/// Install the endpoint's log sink for rate-limited stream admission refusals.
pub fn set_stream_refusal_log(sink: fn(String)) {
    let _ = STREAM_REFUSAL_LOG.set(sink);
}

/// The driver's limits, from [`Limits`], as the types it uses.
#[derive(Clone, Copy, Debug)]
pub(crate) struct DriverLimits {
    /// Queued bytes per stream above which [`StreamWriter::write`] waits.
    write_high_water: usize,
    /// How long a closing connection may take to send its last frame and
    /// shut the pipe down before it is dropped.
    close_linger: Duration,
    /// How often a write still pending checks the deadline.
    deadline_poll: Duration,
    /// The longest the driver sleeps without reading both clocks again.
    /// Timers do not run while a device sleeps, so this is what notices, on
    /// resume, a deadline that passed meanwhile.
    recheck: Duration,
    /// Bytes read from the pipe at a time.
    read_buffer: usize,
    /// Size of the buffers small received DATA frames share.
    rx_chunk: usize,
    /// How long sent data may go unacknowledged on a direct QUIC path:
    /// the floor of the RTT-scaled window.
    dead_path: Duration,
    /// The longest that window grows on a slow path.
    dead_path_max: Duration,
}

/// Counters a direct QUIC path reads from its transport (Phase 7 §5.3):
/// acknowledgements received, which count only after decryption,
/// ack-eliciting frames sent (retransmissions and probes included), and
/// the transport's round-trip estimates, which size the dead-path window.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PathStats {
    /// ACK frames received, after authentication.
    pub acks: u64,
    /// Ack-eliciting frames the transport sent (an ACK-only packet does
    /// not count: the peer never acknowledges it).
    pub sent: u64,
    /// Smoothed round-trip time (zero: no sample yet).
    pub rtt: Duration,
    /// Lowest round-trip time seen.
    pub min_rtt: Duration,
}

/// The peer's largest ACK delay quinn assumes by default (RFC 9000
/// §18.2 `max_ack_delay`), part of the probe timeout.
const MAX_ACK_DELAY: Duration = Duration::from_millis(25);
/// The timer granularity of RFC 9002 §6.1.2.
const GRANULARITY: Duration = Duration::from_millis(1);
/// Probe timeouts an unanswered send may take before the path is dead:
/// RFC 9002 §7.6 calls three PTOs without an acknowledgement persistent
/// congestion, the point where the sender treats the path as collapsed.
pub const DEAD_PATH_PTOS: u32 = 3;

impl PathStats {
    /// The probe timeout of RFC 9002 §6.2.1:
    /// `srtt + max(4 × rttvar, granularity) + max_ack_delay`. Quinn does
    /// not expose `rttvar`; it is taken as `max(srtt − min_rtt, srtt / 4)`.
    /// Queueing or radio delay lifts `srtt` above `min_rtt`, which is
    /// what `rttvar` tracks; the `srtt / 4` floor is the variance a
    /// steady path keeps. `None` before the first sample.
    pub fn pto(&self) -> Option<Duration> {
        if self.rtt.is_zero() {
            return None;
        }
        let var = self.rtt.saturating_sub(self.min_rtt).max(self.rtt / 4);
        Some(
            self.rtt
                .saturating_add(var.saturating_mul(4).max(GRANULARITY))
                .saturating_add(MAX_ACK_DELAY),
        )
    }

    /// How long a send may go unanswered on this path:
    /// `clamp(DEAD_PATH_PTOS × PTO, floor, cap)`. A fast path keeps the
    /// floor (`QUIC_DEAD_PATH_MS`); a slow one (a cellular link with deep
    /// buffers) gets up to `cap` (`QUIC_DEAD_PATH_MAX_MS`).
    pub fn dead_window(&self, floor: Duration, cap: Duration) -> Duration {
        let cap = cap.max(floor);
        self.pto().map_or(floor, |pto| {
            pto.saturating_mul(DEAD_PATH_PTOS).clamp(floor, cap)
        })
    }
}

/// What a direct QUIC path offers its connection's driver: its counters,
/// and a way to close the QUIC connection with a reason the peer sees.
#[derive(Clone)]
pub struct PathProbe {
    stats: Arc<dyn Fn() -> PathStats + Send + Sync>,
    close: Option<Arc<dyn Fn(u32, &'static str) + Send + Sync>>,
    last_rx: Option<Arc<dyn Fn() -> Option<Duration> + Send + Sync>>,
}

impl fmt::Debug for PathProbe {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PathProbe")
    }
}

impl PathProbe {
    /// A probe reading `stats`.
    pub fn new(stats: impl Fn() -> PathStats + Send + Sync + 'static) -> Self {
        Self {
            stats: Arc::new(stats),
            close: None,
            last_rx: None,
        }
    }

    /// Also closes the transport with an application code and reason.
    pub fn with_close(mut self, close: impl Fn(u32, &'static str) + Send + Sync + 'static) -> Self {
        self.close = Some(Arc::new(close));
        self
    }

    /// Also reads how long ago the path last received a datagram.
    pub fn with_last_rx(
        mut self,
        last_rx: impl Fn() -> Option<Duration> + Send + Sync + 'static,
    ) -> Self {
        self.last_rx = Some(Arc::new(last_rx));
        self
    }

    /// How long ago the path last received a datagram, if known.
    pub fn last_rx_age(&self) -> Option<Duration> {
        self.last_rx.as_ref().and_then(|f| f())
    }

    /// The counters now.
    pub fn stats(&self) -> PathStats {
        (self.stats)()
    }

    /// Close the transport, so the peer learns why.
    fn close(&self, code: u32, reason: &'static str) {
        if let Some(close) = &self.close {
            close(code, reason);
        }
    }
}

/// The QUIC application close code the dead-path watchdog sends (the
/// mux's `IDLE_TIMEOUT`), with the reason [`UNRESPONSIVE_REASON`].
pub const UNRESPONSIVE_REASON: &str = "unresponsive";

/// The probe of a quinn connection.
#[cfg(feature = "quic")]
pub fn quic_probe(conn: &quinn::Connection) -> PathProbe {
    let read = conn.clone();
    let close = conn.clone();
    PathProbe::new(move || {
        let stats = read.stats();
        PathStats {
            acks: stats.frame_rx.acks,
            sent: ack_eliciting_sent(&stats.frame_tx),
            rtt: stats.path.rtt,
            min_rtt: stats.path.min_rtt,
        }
    })
    .with_close(move |code, reason| close.close(code.into(), reason.as_bytes()))
}

/// Ack-eliciting frames quinn sent (RFC 9002 §2): every frame but ACK,
/// PADDING (not counted) and CONNECTION_CLOSE. An ACK-only packet, which
/// the peer never acknowledges, leaves it unchanged; retransmitted STREAM
/// frames and probe PINGs count.
#[cfg(feature = "quic")]
fn ack_eliciting_sent(f: &quinn::FrameStats) -> u64 {
    [
        f.ack_frequency,
        f.crypto,
        f.data_blocked,
        f.datagram,
        u64::from(f.handshake_done),
        f.immediate_ack,
        f.max_data,
        f.max_stream_data,
        f.max_streams_bidi,
        f.max_streams_uni,
        f.new_connection_id,
        f.new_token,
        f.path_challenge,
        f.path_response,
        f.ping,
        f.reset_stream,
        f.retire_connection_id,
        f.stream_data_blocked,
        f.streams_blocked_bidi,
        f.streams_blocked_uni,
        f.stop_sending,
        f.stream,
    ]
    .iter()
    .fold(0u64, |a, b| a.saturating_add(*b))
}

/// The dead-path watchdog of a direct QUIC path: armed when this side
/// sends while nothing came back, cleared by anything the peer sends, and
/// by acknowledgements that settle all it sent. Dormant (no timer) while
/// the path is idle.
#[derive(Clone, Copy, Debug)]
struct Watchdog {
    /// The counters at the last check.
    base: PathStats,
    /// When acknowledgements last moved (or it was armed).
    progress: Instant,
    /// The next check.
    check: Instant,
    /// A mux frame other than a liveness PING went to the writer.
    traffic: bool,
    /// Something was sent after the last acknowledgement.
    sent_since_ack: bool,
}

/// The variable that makes a debug build speak an older newest minor
/// version, as an older peer does (tests only; release builds ignore it).
pub const TEST_HELLO_MINOR_VAR: &str = "MOUSSE_NET_TEST_HELLO_MINOR";

/// The variable that makes a debug build send a different major version in
/// `HELLO`, to exercise `UNSUPPORTED_VERSION` refusals (tests only; release
/// builds ignore it).
pub const TEST_HELLO_MAJOR_VAR: &str = "MOUSSE_NET_TEST_HELLO_MAJOR";

/// The versions this side speaks: [`VersionSupport::LOCAL`], or in a debug
/// build with [`TEST_HELLO_MINOR_VAR`] / [`TEST_HELLO_MAJOR_VAR`] set, what
/// `test_version` makes of them.
fn local_version() -> VersionSupport {
    #[cfg(debug_assertions)]
    {
        let mut version = std::env::var(TEST_HELLO_MINOR_VAR)
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .and_then(test_version)
            .unwrap_or(VersionSupport::LOCAL);
        if let Some(major) = std::env::var(TEST_HELLO_MAJOR_VAR)
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
        {
            version.major = major;
        }
        version
    }
    #[cfg(not(debug_assertions))]
    VersionSupport::LOCAL
}

/// The versions a debug build speaks when a test asks for newest minor
/// `minor`: an older one than the build's own (never a newer one), down to
/// the build's oldest minor, or to `minor` itself when it is older still
/// (a build from before the oldest minor, which a current peer refuses).
/// `None` keeps [`VersionSupport::LOCAL`].
#[cfg(debug_assertions)]
fn test_version(minor: u64) -> Option<VersionSupport> {
    let local = VersionSupport::LOCAL;
    (minor < local.minor).then_some(VersionSupport {
        major: local.major,
        minor,
        oldest_minor: minor.min(local.oldest_minor),
    })
}

/// The newest minor version this side sends in `HELLO`: the build's own, or
/// in a debug build the one [`TEST_HELLO_MINOR_VAR`] names.
pub fn local_minor() -> u64 {
    local_version().minor
}

impl DriverLimits {
    fn new(limits: &Limits) -> Self {
        let io = limits.io();
        Self {
            write_high_water: usize::try_from(io.write_high_water_bytes()).unwrap_or(usize::MAX),
            close_linger: ms(io.close_linger_ms()),
            deadline_poll: ms(io.deadline_poll_ms()),
            recheck: ms(io.clock_recheck_ms()),
            read_buffer: usize::try_from(io.read_buffer_bytes()).unwrap_or(usize::MAX),
            rx_chunk: usize::try_from(io.rx_chunk_bytes()).unwrap_or(usize::MAX),
            dead_path: ms(io.quic_dead_path_ms()),
            dead_path_max: ms(io.quic_dead_path_max_ms()),
        }
    }
}

/// The end of a connection: the effective deadline on the wall clock, and
/// the same span on the monotonic clock from when the connection started
/// (`mono_deadline`, wire.md 6). It ends at whichever comes first.
#[derive(Clone, Copy, Debug)]
struct Deadline {
    wall: UnixTime,
    mono: Millis,
}

impl Deadline {
    fn new(wall: UnixTime, clock: &dyn Clock) -> Self {
        let left = wall
            .secs()
            .saturating_add(1)
            .saturating_sub(clock.now().secs());
        Self {
            wall,
            mono: clock.mono().plus(left.saturating_mul(1000)),
        }
    }

    /// Past the wall deadline (the connection may run through that second
    /// and no further), or at the monotonic one.
    fn passed(&self, clock: &dyn Clock) -> bool {
        clock.now() > self.wall || clock.mono() >= self.mono
    }
}

/// Why a connection ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CloseReason {
    /// We closed it with this code.
    Local(ErrorCode),
    /// The peer sent `GOAWAY` with this code.
    Peer(ErrorCode),
    /// The pipe ended without `GOAWAY`.
    PipeClosed,
    /// The pipe failed.
    Io(String),
    /// The peer stopped answering: nothing came back in time after a
    /// probe `PING` (a waiting call's, the keepalive, or the check after a
    /// wake). The `GOAWAY` sent says `IDLE_TIMEOUT`, but the idle timeout
    /// did not run out; the link is taken for dead.
    Unresponsive,
}

impl CloseReason {
    /// The wire code, if there was one.
    pub fn code(&self) -> Option<ErrorCode> {
        match self {
            CloseReason::Local(c) | CloseReason::Peer(c) => Some(*c),
            _ => None,
        }
    }
}

impl fmt::Display for CloseReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CloseReason::Local(c) => write!(f, "closed here ({})", c.name()),
            CloseReason::Peer(c) => write!(f, "closed by the peer ({})", c.name()),
            CloseReason::PipeClosed => f.write_str("the connection dropped"),
            CloseReason::Io(e) => write!(f, "the connection failed: {e}"),
            CloseReason::Unresponsive => f.write_str("the peer stopped answering"),
        }
    }
}

/// Where a connection stands, as seen from this side.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConnStatus {
    /// Step 2 has not decided yet.
    Pending,
    /// Pairing messages only.
    JoinOnly,
    /// Send link: the host admitted this device; type the code shown on the
    /// host. `retry` is set after a wrong code.
    CodeNeeded {
        /// Code attempts left in this flow.
        attempts_left: u8,
        /// The previous code was wrong.
        retry: bool,
    },
    /// Normal channels.
    Live,
    /// Pairing finished on this connection; it is now live.
    Paired(PairedHost),
    /// The host already had a live grant for this device (pairing ended
    /// with "already paired"); the connection is live.
    AlreadyPaired,
    /// Closed.
    Closed(CloseReason),
}

impl ConnStatus {
    /// Whether streams may be used.
    pub fn is_live(&self) -> bool {
        matches!(
            self,
            ConnStatus::Live | ConnStatus::Paired(_) | ConnStatus::AlreadyPaired
        )
    }
}

/// Things a role asks the driver to do.
#[derive(Default)]
pub(crate) struct Outbox {
    pub control: Vec<ControlMessage>,
    pub close: Option<ErrorCode>,
    pub status: Option<ConnStatus>,
}

/// The side-specific part of a connection: step 2 on the host, the caller's
/// view of it, pairing.
pub(crate) trait Role: Send + 'static {
    /// The driver queued `HELLO`; queue whatever comes next.
    fn on_start(&mut self, out: &mut Outbox);
    /// The peer's first `HELLO` agreed on `minor`. A role that must not
    /// send before it knows the version (a Pair with IP joiner) starts
    /// here.
    fn on_hello(&mut self, _minor: u64, _out: &mut Outbox) {}
    /// Decide what to do with inbound traffic (`message` is the decoded
    /// control message, if it is one).
    fn check(&mut self, traffic: Traffic, message: Option<&ControlMessage>) -> Verdict;
    /// A control message (other than `HELLO`) passed the gate.
    fn on_control(&mut self, message: ControlMessage, out: &mut Outbox);
    /// Whether this side may open streams now.
    fn may_open(&self) -> bool;
    /// The connection ended.
    fn on_closed(&mut self, reason: &CloseReason);
    /// The pipe is gone, last of all. `heard`: this side closed, its
    /// `GOAWAY` went out, and the peer then closed as one that read it
    /// does: cleanly, without a `GOAWAY` of its own. `false` says nothing:
    /// it may have read it or not.
    fn on_gone(&mut self, _heard: bool) {}
    /// The peer's `GOAWAY` arrived, with this code; [`Role::on_closed`]
    /// follows once the connection is torn down.
    fn on_goaway(&mut self, _code: ErrorCode) {}
    /// The owner typed a pairing code (send link, joiner only).
    fn on_code(&mut self, _code: PairingCode, out: &mut Outbox) {
        out.close = Some(ErrorCode::ProtocolError);
    }
    /// When the role next needs [`Role::on_wake`], on the monotonic clock.
    fn wake_at(&self) -> Option<Millis> {
        None
    }
    /// A timer ran (at least at [`Role::wake_at`], maybe earlier).
    fn on_wake(&mut self, _mono: Millis, _out: &mut Outbox) {}
}

pub(crate) enum Cmd {
    Open {
        class: PriorityClass,
        label: String,
        reply: oneshot::Sender<Result<MuxStream, NetError>>,
    },
    Send {
        stream: StreamId,
        bytes: Vec<u8>,
        reply: oneshot::Sender<Result<(), NetError>>,
    },
    Finish(StreamId),
    Reset(StreamId, ErrorCode),
    /// Close as [`CloseReason::Unresponsive`].
    CloseUnresponsive,
    Release(StreamId, u64),
    Discard(StreamId, u64),
    Control(ControlMessage),
    Close(ErrorCode),
    /// A role's step from outside the driver, applied as one: control
    /// messages that come with a close go out before its `GOAWAY`.
    Apply(Outbox),
    Status(ConnStatus),
    Code(PairingCode),
    /// Answered when the peer's next `PONG` arrives.
    Ping(oneshot::Sender<()>),
    ProbeAfterChange(Duration),
    /// Answered once nothing queued before this command can still leave:
    /// the connection is closing (closing drops the mux's queue) and the
    /// writer has finished the frame it held, or the driver ended. Sent
    /// after a [`Cmd::Close`].
    Fence(oneshot::Sender<()>),
}

/// How a stream's receive side ended.
enum StreamEnd {
    Fin,
    Reset(ErrorCode),
    ConnectionClosed(CloseReason),
}

/// What each receive buffer costs besides its bytes: the vector, its place
/// in the queue, and the allocator's share.
const RX_BUFFER_OVERHEAD: u64 = 64;

/// One stream's received bytes, not yet read, and how the stream ended.
/// Bytes from small DATA frames share a buffer of `RX_CHUNK_BYTES`, so a
/// peer sending many tiny frames leaves few allocations: what waits costs
/// at most its bytes twice over plus one buffer, and a buffer's overhead
/// for every `RX_CHUNK_BYTES`.
#[derive(Default)]
struct RxState {
    chunks: VecDeque<Vec<u8>>,
    end: Option<StreamEnd>,
    /// The reader is gone: nothing more is kept.
    gone: bool,
    /// This side reset the stream with this code ([`StreamWriter::reset`]).
    reset: Option<ErrorCode>,
}

struct RxQueue {
    state: std::sync::Mutex<RxState>,
    ready: tokio::sync::Notify,
    admission: Arc<StreamAdmission>,
}

impl RxQueue {
    fn lock(&self) -> std::sync::MutexGuard<'_, RxState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Keep `bytes` for the reader. False if the reader is gone.
    fn push(&self, bytes: Vec<u8>, chunk: usize) -> bool {
        let mut st = self.lock();
        if st.gone {
            return false;
        }
        let n = bytes.len();
        let admission = &self.admission;
        // Counted before the reader can take it.
        admission.add_queued(n as u64);
        match st.chunks.back_mut() {
            Some(last) if last.capacity() - last.len() >= n => last.extend_from_slice(&bytes),
            _ if n >= chunk => {
                admission.add_held(bytes.capacity() as u64 + RX_BUFFER_OVERHEAD);
                st.chunks.push_back(bytes);
            }
            _ => {
                let mut buf = Vec::with_capacity(chunk);
                buf.extend_from_slice(&bytes);
                admission.add_held(buf.capacity() as u64 + RX_BUFFER_OVERHEAD);
                st.chunks.push_back(buf);
            }
        }
        drop(st);
        self.ready.notify_one();
        true
    }

    /// The stream ended; the first end counts.
    fn end(&self, end: StreamEnd) {
        let mut st = self.lock();
        if st.end.is_none() {
            st.end = Some(end);
        }
        drop(st);
        self.ready.notify_one();
    }

    /// This side resets the stream with `code`; the first code counts.
    fn mark_reset(&self, code: ErrorCode) {
        self.lock().reset.get_or_insert(code);
    }

    /// The code this side reset the stream with, if it did.
    fn local_reset(&self) -> Option<ErrorCode> {
        self.lock().reset
    }

    /// The reader let go: drop what waits.
    fn close(&self) -> u64 {
        let mut st = self.lock();
        st.gone = true;
        let mut discarded = 0;
        for chunk in st.chunks.drain(..) {
            discarded += chunk.len() as u64;
            self.admission
                .sub_held(chunk.capacity() as u64 + RX_BUFFER_OVERHEAD);
        }
        self.admission.sub_queued(discarded);
        discarded
    }
}

/// The driver's end of one stream's receive side. A peer reset is also
/// posted on `reset`, so a reader that is holding back still learns of it
/// ([`StreamReader::reset_by_peer`]). Kept until the mux is done with the
/// stream: after the peer's FIN this side's half may still be open, and a
/// RESET may follow.
struct StreamTx {
    rx: Arc<RxQueue>,
    reset: watch::Sender<Option<ErrorCode>>,
    /// The peer finished its half.
    fin: bool,
}

impl StreamTx {
    fn end(&self, end: StreamEnd) {
        if let StreamEnd::Reset(code) = &end {
            self.reset.send_replace(Some(*code));
        }
        self.rx.end(end);
    }
}

/// The receiving half of a stream. It holds the stream's place (see
/// [`crate::admission`]) until it is dropped.
pub struct StreamReader {
    id: StreamId,
    rx: Arc<RxQueue>,
    /// With the connection's liveness: once this side closed it, nothing
    /// more is read ([`Liveness::silence`]).
    cmd: CmdSender,
    ended: Option<Result<(), NetError>>,
    closing: watch::Receiver<bool>,
    _permit: Arc<StreamPermit>,
    reset: watch::Receiver<Option<ErrorCode>>,
}

impl Drop for StreamReader {
    fn drop(&mut self) {
        // Bytes nobody will read leave the gauges.
        let discarded = self.rx.close();
        if discarded > 0 {
            let _ = self.cmd.send(Cmd::Discard(self.id, discarded));
        }
    }
}

impl StreamReader {
    /// The next bytes. `Ok(None)` after the peer finished the stream. A reset
    /// or a closed connection is an error. Reading returns credit to the
    /// peer. Once this side closed the connection, bytes that wait here are
    /// not given any more, also not to a read that was waiting already.
    pub async fn read(&mut self) -> Result<Option<Vec<u8>>, NetError> {
        if let Some(end) = &self.ended {
            return match end {
                Ok(()) => Ok(None),
                Err(e) => Err(clone_err(e)),
            };
        }
        let result = loop {
            {
                // Looked at on every wake, and held while bytes are taken:
                // a read that waited since before the close takes none.
                let silenced = self.cmd.liveness.silenced();
                if let Some(code) = *silenced {
                    break Err(NetError::Closed(CloseReason::Local(code)));
                }
                let mut st = self.rx.lock();
                if let Some(bytes) = st.chunks.pop_front() {
                    drop(st);
                    let admission = &self.rx.admission;
                    admission.sub_queued(bytes.len() as u64);
                    admission.sub_held(bytes.capacity() as u64 + RX_BUFFER_OVERHEAD);
                    let _ = self.cmd.send(Cmd::Release(self.id, bytes.len() as u64));
                    return Ok(Some(bytes));
                }
                if let Some(end) = st.end.take() {
                    break match end {
                        StreamEnd::Fin => Ok(()),
                        StreamEnd::Reset(code) => Err(NetError::StreamReset(code)),
                        StreamEnd::ConnectionClosed(reason) => Err(NetError::Closed(reason)),
                    };
                }
            }
            // One reader: a wake sent before this wait is kept for it.
            self.rx.ready.notified().await;
        };
        let out = match &result {
            Ok(()) => Ok(None),
            Err(e) => Err(clone_err(e)),
        };
        self.ended = Some(result);
        out
    }

    /// Wait until the bytes queued for [`StreamReader::read`] satisfy
    /// `complete`, without taking any off the queue: a reader can check
    /// whether it still wants them before it reads one. `complete` sees the
    /// first `max` queued bytes at most. `false` if the stream ended (or was
    /// read to its end) first.
    pub async fn wait_queued(&self, max: usize, complete: impl Fn(&[u8]) -> bool) -> bool {
        if self.ended.is_some() {
            return false;
        }
        let mut seen = Vec::new();
        loop {
            if self.cmd.liveness.silenced().is_some() {
                return false;
            }
            {
                let st = self.rx.lock();
                seen.clear();
                for chunk in &st.chunks {
                    let take = chunk.len().min(max - seen.len());
                    seen.extend_from_slice(&chunk[..take]);
                    if seen.len() == max {
                        break;
                    }
                }
                if complete(&seen) {
                    return true;
                }
                if st.end.is_some() {
                    return false;
                }
            }
            // `read` looks at the queue before it waits: a wake taken here
            // is not one it misses.
            self.rx.ready.notified().await;
        }
    }

    /// Take the first `n` queued bytes off the stream, without waiting:
    /// `None` (and nothing taken) unless that many are queued. Returns the
    /// credit for them, as [`StreamReader::read`] does.
    pub fn take_queued(&mut self, n: usize) -> Option<Vec<u8>> {
        let silenced = self.cmd.liveness.silenced();
        if self.ended.is_some() || silenced.is_some() {
            return None;
        }
        let mut st = self.rx.lock();
        if st.chunks.iter().map(Vec::len).sum::<usize>() < n {
            return None;
        }
        let admission = &self.rx.admission;
        let mut out = Vec::with_capacity(n);
        while out.len() < n {
            let want = n - out.len();
            let Some(front) = st.chunks.front_mut() else {
                break;
            };
            if front.len() <= want {
                let chunk = st.chunks.pop_front().unwrap_or_default();
                admission.sub_held(chunk.capacity() as u64 + RX_BUFFER_OVERHEAD);
                out.extend_from_slice(&chunk);
            } else {
                out.extend(front.drain(..want));
            }
        }
        drop(st);
        admission.sub_queued(out.len() as u64);
        let _ = self.cmd.send(Cmd::Release(self.id, out.len() as u64));
        Some(out)
    }

    /// Wait until the connection starts closing (see
    /// [`StreamWriter::closing`]).
    pub async fn closing(&self) {
        wait_closing(self.closing.clone()).await;
    }

    /// Wait until the peer resets the stream, and return its code. Unlike
    /// [`StreamReader::read`], this does not take bytes off the queue, so
    /// a reader that holds back (for example for want of credit further
    /// on) still learns of a reset at once. Never returns for a stream that
    /// ends any other way.
    pub async fn reset_by_peer(&self) -> ErrorCode {
        let mut rx = self.reset.clone();
        let code = match rx.wait_for(Option::is_some).await {
            Ok(code) => *code,
            Err(_) => None,
        };
        match code {
            Some(code) => code,
            None => std::future::pending().await,
        }
    }
}

async fn wait_closing(mut rx: watch::Receiver<bool>) {
    // An error means the driver is gone: closed as well.
    let _ = rx.wait_for(|closing| *closing).await;
}

fn clone_err(e: &NetError) -> NetError {
    match e {
        NetError::StreamReset(c) => NetError::StreamReset(*c),
        NetError::Closed(r) => NetError::Closed(r.clone()),
        other => NetError::Refused(other.to_string()),
    }
}

/// The sending half of a stream. Cheap to clone.
#[derive(Clone)]
pub struct StreamWriter {
    id: StreamId,
    rx: Arc<RxQueue>,
    cmd: CmdSender,
    closing: watch::Receiver<bool>,
}

impl StreamWriter {
    /// Queue bytes. Waits while more than
    /// [`IoLimits::write_high_water_bytes`](crate::limits::IoLimits::write_high_water_bytes)
    /// are queued on this stream.
    pub async fn write(&self, bytes: &[u8]) -> Result<(), NetError> {
        if bytes.is_empty() {
            return Ok(());
        }
        let (reply, rx) = oneshot::channel();
        self.cmd
            .send(Cmd::Send {
                stream: self.id,
                bytes: bytes.to_vec(),
                reply,
            })
            .map_err(|_| NetError::Closed(CloseReason::PipeClosed))?;
        rx.await
            .map_err(|_| NetError::Closed(CloseReason::PipeClosed))?
    }

    /// Finish sending (`FIN` after the queued bytes).
    pub fn finish(&self) {
        let _ = self.cmd.send(Cmd::Finish(self.id));
    }

    /// Abort the stream in both directions. The peer gets `code`, also when
    /// DATA it already sent arrives before the reset is sent and finds the
    /// reader gone.
    pub fn reset(&self, code: ErrorCode) {
        self.rx.mark_reset(code);
        let _ = self.cmd.send(Cmd::Reset(self.id, code));
    }

    /// Wait until the connection starts closing, for any reason: the grant
    /// was removed or expired, a certificate ran out, either side sent
    /// `GOAWAY`, or the pipe failed. Unlike reading, this keeps working
    /// after the peer finished its side of the stream, so a task serving
    /// the stream can stop its work (for example a running command) when
    /// access ends.
    pub async fn closing(&self) {
        wait_closing(self.closing.clone()).await;
    }
}

/// One mux stream.
pub struct MuxStream {
    /// Receiving half.
    pub reader: StreamReader,
    /// Sending half.
    pub writer: StreamWriter,
    label: String,
    class: PriorityClass,
}

impl MuxStream {
    /// The stream's label (for example `terminal`).
    pub fn label(&self) -> &str {
        &self.label
    }

    /// The stream's priority class.
    pub fn class(&self) -> PriorityClass {
        self.class
    }

    /// The stream id.
    pub fn id(&self) -> StreamId {
        self.writer.id
    }

    /// Split into halves for use from two tasks.
    pub fn split(self) -> (StreamReader, StreamWriter) {
        (self.reader, self.writer)
    }
}

/// Whether a connection has started to close, shared by its handle and its
/// driver. Marking it waits for any [`LivePermit`] to be dropped, so what
/// was done under a permit was done while the connection was live.
#[derive(Debug, Default)]
struct Liveness {
    closing: AtomicBool,
    /// This side asked to close ([`Connection::close`]): from then on the
    /// driver gives no stream another byte and sends nothing but the close.
    cut: AtomicBool,
    /// Held to mark, by a [`LivePermit`], and by the driver while it hands
    /// bytes to a stream or a frame to the writer. Holds the code of the
    /// close this side asked for.
    gate: Mutex<Option<ErrorCode>>,
    /// The code this side closes with, whichever part of it decided to
    /// ([`Liveness::silence`]). A reader holds it while it takes bytes. The
    /// last lock taken with any other, and never held while waiting.
    silenced: Mutex<Option<ErrorCode>>,
}

impl Liveness {
    /// This side closes the connection with `code`: once this returns, no
    /// stream gives its reader another byte. The first code counts. Unlike
    /// [`Liveness::mark_close`] it waits for no [`LivePermit`] and leaves
    /// what still goes out alone (a message that comes before the close).
    fn silence(&self, code: ErrorCode) {
        self.silenced().get_or_insert(code);
    }

    fn silenced(&self) -> MutexGuard<'_, Option<ErrorCode>> {
        self.silenced.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Mark closing, once every permit held now is dropped.
    fn mark(&self) {
        self.mark_with(None);
    }

    /// Mark closing because this side closes with `code`: once this
    /// returns, the driver delivers nothing more to any stream and the
    /// writer is handed only the close. What a stream holds already stops
    /// with [`Liveness::silence`].
    fn mark_close(&self, code: ErrorCode) {
        self.mark_with(Some(code));
    }

    fn mark_with(&self, code: Option<ErrorCode>) {
        if self.is_set() {
            return;
        }
        // Must-fail control (tests only): closing does not wait for the
        // permits held.
        if cfg!(mousse_control = "live-permit-ignored") {
            self.closing.store(true, Ordering::SeqCst);
            return;
        }
        let mut gate = self.gate.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(code) = code {
            *gate = Some(code);
            self.cut.store(true, Ordering::SeqCst);
        }
        self.closing.store(true, Ordering::SeqCst);
    }

    /// Whether it is marked; never waits.
    fn is_set(&self) -> bool {
        self.closing.load(Ordering::SeqCst)
    }

    /// The code of the close this side asked for, if it did; never waits
    /// unless it did.
    fn cut_code(&self) -> Option<ErrorCode> {
        if !self.cut.load(Ordering::SeqCst) {
            return None;
        }
        *self.gate.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Proof that a connection was live when the permit was taken and stays
/// live while it is held: [`Connection::close`] and the driver's shutdown
/// wait for it before the connection reads as closing. Hold one only for
/// a short in-memory step, never across an `.await` or I/O.
pub struct LivePermit<'a> {
    _gate: MutexGuard<'a, Option<ErrorCode>>,
}

#[derive(Default)]
struct PeerHandshake {
    hello: OnceLock<(u64, Instant)>,
    granted_role: Mutex<Option<GrantRole>>,
}

impl PeerHandshake {
    fn role(&self) -> MutexGuard<'_, Option<GrantRole>> {
        self.granted_role
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

/// A handle to a running connection. Dropping it closes the connection with
/// `NO_ERROR`.
pub struct Connection {
    id: ConnectionId,
    peer: IdentityPublicKey,
    kx_group: String,
    conn_id: ConnId,
    deadline: UnixTime,
    /// With the liveness that [`Connection::close`] marks at once, and the
    /// driver when the connection starts to close for any reason.
    cmd: CmdSender,
    status: watch::Receiver<ConnStatus>,
    incoming: tokio::sync::Mutex<mpsc::UnboundedReceiver<MuxStream>>,
    /// The minor version both sides agreed, once the peer's `HELLO` came.
    minor: watch::Receiver<Option<u64>>,
    /// The peer's first `HELLO` and the caller's granted role.
    peer_handshake: Arc<PeerHandshake>,
    /// A direct QUIC path's counters, read synchronously (boxed: most
    /// connections have none).
    probe: Option<Box<PathProbe>>,
}

impl fmt::Debug for Connection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Connection({}, {:?})", self.id.0, self.peer)
    }
}

impl Connection {
    /// Local connection id.
    pub fn id(&self) -> ConnectionId {
        self.id
    }

    /// The peer identity proven in step 1.
    pub fn peer(&self) -> &IdentityPublicKey {
        &self.peer
    }

    /// The negotiated key exchange group.
    pub fn kx_group(&self) -> &str {
        &self.kx_group
    }

    /// On a direct QUIC path: how long ago it last received a datagram,
    /// read now (for a close note that must not wait on the close
    /// summary). `None` on other paths or before any receive.
    pub fn last_rx_age(&self) -> Option<Duration> {
        self.probe.as_deref().and_then(PathProbe::last_rx_age)
    }

    /// On a direct QUIC path: its transport counters now.
    pub fn path_stats(&self) -> Option<PathStats> {
        self.probe.as_deref().map(PathProbe::stats)
    }

    /// The session's log id: 8 hex digits, the same at both ends, from the
    /// inner handshake ([`ConnId`]). Every line about this connection
    /// should carry it, so the two sides' logs can be matched.
    pub fn conn_id(&self) -> ConnId {
        self.conn_id
    }

    /// The last second this connection may carry traffic: the earlier
    /// effective deadline of the two certificates.
    pub fn deadline(&self) -> UnixTime {
        self.deadline
    }

    /// The minor protocol version agreed from the peer's first `HELLO`,
    /// once it has arrived. Engine streams that need a later minor are
    /// opened only when this allows them. A peer's stream frames are
    /// accepted only after its `HELLO`, so it is known on any connection
    /// the peer has opened a stream on; a host may be live before its
    /// caller's `HELLO` arrives ([`Connection::hello_minor`] waits).
    /// The session's agreed minor version (`min(local, peer)`), once the
    /// peer's first `HELLO` arrived and matched this side's major version.
    /// Gate features added in minor `N` on `minor()` being `Some(m)` with
    /// `m >= N` (or use [`Self::supports_minor`] / [`Self::minor_gate_reason`]).
    pub fn minor(&self) -> Option<u64> {
        *self.minor.borrow()
    }

    /// Whether the session's agreed minor version is at least `min_minor`.
    /// Features added in minor `min_minor` stay off when this returns `false`.
    pub fn supports_minor(&self, min_minor: u64) -> bool {
        self.minor().is_some_and(|m| m >= min_minor)
    }

    /// Structured reason when `feature` (added in `min_minor`) is turned off
    /// because this session's agreed minor is below `min_minor` or unset.
    /// Returns `None` when the feature is allowed.
    pub fn minor_gate_reason(&self, feature: &str, min_minor: u64) -> Option<String> {
        match self.minor() {
            Some(m) if m >= min_minor => None,
            Some(m) => Some(format!(
                "feature={feature} state=off reason=minor_below_required agreed_minor={m} required_minor={min_minor}"
            )),
            None => Some(format!(
                "feature={feature} state=off reason=minor_not_agreed required_minor={min_minor}"
            )),
        }
    }

    /// The role the authenticated host granted this caller, available
    /// after a successful dial at minor 5 or later. Inbound connections
    /// and older peers return `None`.
    pub fn granted_role(&self) -> Option<GrantRole> {
        self.peer_handshake.role().clone()
    }

    /// Whether the host's grant permits this caller to request Direct QUIC.
    /// `None` means the host supplied no role.
    pub fn can_punch(&self) -> Option<bool> {
        self.peer_handshake
            .role()
            .as_ref()
            .map(|role| role.as_str() == GrantRole::OWNER)
    }

    /// The newest minor version the peer's first `HELLO` named, once it
    /// arrived, also when no version was agreed. Set before the connection
    /// reads as closed, so a connection that closed with
    /// `UNSUPPORTED_VERSION` after that `HELLO` always has it.
    pub fn peer_minor(&self) -> Option<u64> {
        self.peer_handshake.hello.get().map(|(minor, _)| *minor)
    }

    /// When the peer's first `HELLO` was read: on a connection that agreed
    /// a version, when that became known.
    pub fn hello_at(&self) -> Option<Instant> {
        self.peer_handshake.hello.get().map(|(_, at)| *at)
    }

    /// The error for a connection that closed with `reason` before it
    /// reached the state its caller waited for: [`NetError::Version`] when
    /// either side closed it with `UNSUPPORTED_VERSION` after the peer's
    /// `HELLO` was read, otherwise [`NetError::Closed`].
    pub fn closed_error(&self, reason: CloseReason) -> NetError {
        match (reason.code(), self.peer_minor()) {
            (Some(ErrorCode::UnsupportedVersion), Some(peer_minor)) => NetError::Version {
                reason,
                peer_minor: Some(peer_minor),
            },
            _ => NetError::Closed(reason),
        }
    }

    /// Wait for the peer's first `HELLO` and return the agreed minor
    /// version; `None` if the connection ends first. A host can be live
    /// before its caller's `HELLO` has arrived.
    pub async fn hello_minor(&self) -> Option<u64> {
        let mut rx = self.minor.clone();
        let mut status = self.status.clone();
        loop {
            if let Some(minor) = *rx.borrow_and_update() {
                return Some(minor);
            }
            if matches!(*status.borrow_and_update(), ConnStatus::Closed(_)) {
                return None;
            }
            tokio::select! {
                changed = rx.changed() => if changed.is_err() { return *rx.borrow() },
                changed = status.changed() => if changed.is_err() { return *rx.borrow() },
            }
        }
    }

    /// The current status.
    pub fn status(&self) -> ConnStatus {
        self.status.borrow().clone()
    }

    /// Wait until the status is no longer [`ConnStatus::Pending`] (or
    /// [`ConnStatus::JoinOnly`] when `past_join_only`), and return it.
    pub async fn settled(&self, past_join_only: bool) -> ConnStatus {
        let mut rx = self.status.clone();
        loop {
            let current = rx.borrow_and_update().clone();
            match current {
                ConnStatus::Pending => {}
                ConnStatus::JoinOnly if past_join_only => {}
                other => return other,
            }
            if rx.changed().await.is_err() {
                let last = rx.borrow().clone();
                return match last {
                    ConnStatus::Closed(_) => last,
                    _ => ConnStatus::Closed(CloseReason::PipeClosed),
                };
            }
        }
    }

    /// Wait until the status differs from `from`, and return it.
    pub async fn next_status(&self, from: &ConnStatus) -> ConnStatus {
        let mut rx = self.status.clone();
        loop {
            let current = rx.borrow_and_update().clone();
            if &current != from {
                return current;
            }
            if rx.changed().await.is_err() {
                return match rx.borrow().clone() {
                    closed @ ConnStatus::Closed(_) => closed,
                    _ => ConnStatus::Closed(CloseReason::PipeClosed),
                };
            }
        }
    }

    /// Send link: hand the code the owner typed to the pairing flow.
    pub fn submit_code(&self, code: PairingCode) -> Result<(), NetError> {
        self.cmd
            .send(Cmd::Code(code))
            .map_err(|_| NetError::Closed(CloseReason::PipeClosed))
    }

    /// Wait for the connection to close.
    pub async fn closed(&self) -> CloseReason {
        let mut rx = self.status.clone();
        loop {
            if let ConnStatus::Closed(reason) = rx.borrow_and_update().clone() {
                return reason;
            }
            if rx.changed().await.is_err() {
                return match rx.borrow().clone() {
                    ConnStatus::Closed(reason) => reason,
                    _ => CloseReason::PipeClosed,
                };
            }
        }
    }

    /// Open a stream of `class` with `label`.
    pub async fn open_stream(
        &self,
        class: PriorityClass,
        label: &str,
    ) -> Result<MuxStream, NetError> {
        let (reply, rx) = oneshot::channel();
        self.cmd
            .send(Cmd::Open {
                class,
                label: label.to_owned(),
                reply,
            })
            .map_err(|_| self.gone())?;
        rx.await.map_err(|_| self.gone())?
    }

    /// The error for a request the driver can no longer take: the reason
    /// the connection closed.
    fn gone(&self) -> NetError {
        NetError::Closed(match self.status.borrow().clone() {
            ConnStatus::Closed(reason) => reason,
            _ => CloseReason::PipeClosed,
        })
    }

    /// The next stream the peer opened. `None` once the connection closed.
    pub async fn accept_stream(&self) -> Option<MuxStream> {
        self.incoming.lock().await.recv().await
    }

    /// Whether the peer answers a `PING` within `within`: false when it
    /// does not, or the connection closed first.
    pub async fn ping(&self, within: Duration) -> bool {
        let (reply, rx) = oneshot::channel();
        if self.cmd.send(Cmd::Ping(reply)).is_err() {
            return false;
        }
        matches!(tokio::time::timeout(within, rx).await, Ok(Ok(())))
    }

    /// Ask the driver to check the path after a network change.
    pub fn probe_after_change(&self, within: Duration) {
        let _ = self.cmd.send(Cmd::ProbeAfterChange(within));
    }

    /// Close with `code`. [`Connection::is_closing`] is true from now on,
    /// and no stream gives its reader another byte. Waits for a
    /// [`LivePermit`] held elsewhere to be dropped.
    pub fn close(&self, code: ErrorCode) {
        self.cmd.liveness.mark_close(code);
        let _ = self.cmd.send(Cmd::Close(code));
    }

    /// Close a connection that did not answer a [`Connection::ping`] in
    /// time: like [`Connection::close`] with `IDLE_TIMEOUT`, but it ends
    /// with [`CloseReason::Unresponsive`].
    pub fn close_unresponsive(&self) {
        self.cmd.liveness.mark();
        let _ = self.cmd.send(Cmd::CloseUnresponsive);
    }

    /// Whether the connection is closing or closed: [`Connection::close`]
    /// was called, or the driver started to shut down (the peer's
    /// `GOAWAY`, the certificate's deadline, a failed pipe, any close).
    /// Unlike [`Connection::status`], which reads
    /// [`ConnStatus::Closed`] only once the driver is done, this is true
    /// for the whole of the shutdown.
    pub fn is_closing(&self) -> bool {
        self.cmd.liveness.is_set() || matches!(*self.status.borrow(), ConnStatus::Closed(_))
    }

    /// The code this side closed the connection with, once it did, before
    /// the driver has shut it down: [`Connection::close`], or the host
    /// closing it (the grant was removed, its way taken away, a pause), or
    /// the driver's own reasons. From then on no stream gives its reader
    /// another byte. `None` when the peer closed or the pipe broke first.
    pub fn closed_here(&self) -> Option<ErrorCode> {
        *self.cmd.liveness.silenced()
    }

    /// A permit that holds off [`Connection::is_closing`] while it is
    /// held, or `None` if the connection is closing already. Work that
    /// must not land on a closing connection (a grant made for its peer)
    /// commits under it.
    pub fn live_permit(&self) -> Option<LivePermit<'_>> {
        let gate = self
            .cmd
            .liveness
            .gate
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        (!self.is_closing()).then_some(LivePermit { _gate: gate })
    }

    /// Wait until nothing dropped from this connection's queue before the
    /// call can still be sent. Call it after [`Connection::close`], which
    /// drops everything, or [`StreamWriter::reset`], which drops what was
    /// queued on that stream: it returns once the frame being written, if
    /// any, went out (or the connection ended). On a connection that stays
    /// open that takes as long as the pipe takes to accept the frame.
    pub async fn fence(&self) {
        let (tx, rx) = oneshot::channel();
        if self.cmd.send(Cmd::Fence(tx)).is_ok() {
            let _ = rx.await;
        }
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        let _ = self.cmd.send(Cmd::Close(ErrorCode::NoError));
    }
}

/// Everything needed to start a driver.
pub(crate) struct Start<P: Pipe> {
    pub tls: TlsStream<P>,
    pub side: MuxRole,
    pub conn: ConnectionId,
    pub peer: IdentityPublicKey,
    pub kx_group: String,
    /// The session's log id, the same at both ends.
    pub conn_id: ConnId,
    pub deadline: UnixTime,
    pub clock: Arc<dyn Clock>,
    pub limits: Limits,
    /// The endpoint's stream places, shared by all its connections.
    pub streams: Arc<StreamAdmission>,
    /// A direct QUIC path's transport counters, for the dead-path watchdog.
    pub probe: Option<PathProbe>,
}

/// A command sender for a driver that is about to start. The host registers
/// it before the driver runs, so pairing actions can reach the connection.
pub(crate) fn channel() -> (CmdSender, mpsc::UnboundedReceiver<Cmd>) {
    let (tx, rx) = mpsc::unbounded_channel();
    let liveness = Arc::new(Liveness::default());
    (CmdSender { tx, liveness }, rx)
}

/// Sends a driver its commands. A close takes effect on this side when it
/// is sent, not when the driver gets to it: once [`CmdSender::send`]
/// returned, no stream of the connection gives its reader another byte.
#[derive(Clone)]
pub(crate) struct CmdSender {
    tx: mpsc::UnboundedSender<Cmd>,
    liveness: Arc<Liveness>,
}

impl CmdSender {
    pub(crate) fn send(&self, cmd: Cmd) -> Result<(), ()> {
        match &cmd {
            Cmd::Close(code)
            | Cmd::Apply(Outbox {
                close: Some(code), ..
            }) => self.liveness.silence(*code),
            Cmd::CloseUnresponsive => self.liveness.silence(ErrorCode::IdleTimeout),
            _ => {}
        }
        self.tx.send(cmd).map_err(drop)
    }
}

/// The mux limits of a connection admitted by `streams`: `MAX_PEER_STREAMS`
/// raised, where it is lower, to every place `streams` gives a connection
/// (app, bot, control and engine). A caller or host may take its admission from
/// another configuration ([`Caller::use_stream_admission`],
/// [`HostConfig::streams`]); this is where the two meet. Memory stays
/// bounded: those places are, and the mux holds no stream they refuse.
///
/// [`Caller::use_stream_admission`]: crate::Caller::use_stream_admission
/// [`HostConfig::streams`]: crate::HostConfig::streams
fn mux_limits(limits: &Limits, streams: &StreamAdmission) -> CoreLimits {
    let core = *limits.core();
    let spec_max = CoreLimits::SPECS
        .iter()
        .find(|s| s.name == "MAX_PEER_STREAMS")
        .map_or(u64::MAX, |s| s.max);
    let places = u64::try_from(streams.places_per_connection())
        .unwrap_or(u64::MAX)
        .min(spec_max);
    if core.max_peer_streams() >= places {
        return core;
    }
    core.with_overrides(&[("MAX_PEER_STREAMS", places)])
        .unwrap_or(core)
}

/// How much longer than the longest dead-path window the mux waits for a
/// `PONG` on a direct QUIC path: the watchdog checks every 250 ms and its
/// window starts at the first unanswered send, never after the probe.
pub const QUIC_PONG_MARGIN_MS: u64 = 1_000;

/// The mux's `PONG` wait on a direct QUIC path:
/// `max(LIVENESS_PONG_WAIT_MS, QUIC_DEAD_PATH_MAX_MS + QUIC_PONG_MARGIN_MS)`.
/// The dead-path window never exceeds `QUIC_DEAD_PATH_MAX_MS`, so the
/// watchdog always decides a transport cut first; the mux check still
/// closes a peer whose transport acknowledges but whose mux never answers.
fn quic_pong_wait_ms(limits: &Limits) -> u64 {
    // The dead window clamps with `cap.max(floor)`, so a floor set
    // above the cap is the real bound.
    let cap = limits
        .io()
        .quic_dead_path_max_ms()
        .max(limits.io().quic_dead_path_ms());
    limits
        .core()
        .liveness_pong_wait_ms()
        .max(cap.saturating_add(QUIC_PONG_MARGIN_MS))
}

/// Start the driver task for one connection.
pub(crate) fn spawn<P: Pipe>(
    start: Start<P>,
    role: Box<dyn Role>,
    cmd_tx: CmdSender,
    cmd_rx: mpsc::UnboundedReceiver<Cmd>,
) -> Connection {
    let (status_tx, status_rx) = watch::channel(ConnStatus::Pending);
    let (closing_tx, _) = watch::channel(false);
    let (accept_tx, accept_rx) = mpsc::unbounded_channel();
    let (minor, minor_rx) = watch::channel(None);
    let peer_handshake = Arc::new(PeerHandshake::default());
    let shutting = cmd_tx.liveness.clone();
    let connection = Connection {
        id: start.conn,
        peer: start.peer,
        kx_group: start.kx_group.clone(),
        conn_id: start.conn_id,
        deadline: start.deadline,
        cmd: cmd_tx.clone(),
        status: status_rx,
        incoming: tokio::sync::Mutex::new(accept_rx),
        minor: minor_rx,
        peer_handshake: peer_handshake.clone(),
        probe: start.probe.clone().map(Box::new),
    };
    let now = start.clock.mono();
    let core_limits = mux_limits(&start.limits, &start.streams);
    let budgets = start
        .streams
        .places_per_room()
        .map(|places| places as u64 * u64::from(INITIAL_CREDIT));
    let mut mux = if cfg!(mousse_control = "no-stream-cap") {
        Mux::with_receive_budget(start.side, now, &core_limits, budgets.into_iter().sum())
    } else {
        Mux::with_room_receive_budgets(start.side, now, &core_limits, budgets)
    };
    if start.probe.is_some() {
        mux.set_pong_wait_ms(quic_pong_wait_ms(&start.limits));
        mux.set_transport_watched();
    }
    let driver = Driver {
        mux,
        limits: DriverLimits::new(&start.limits),
        admit: start.streams.connection(),
        permits: HashMap::new(),
        deadline: Deadline::new(start.deadline, &*start.clock),
        clock: start.clock,
        role,
        cmd_tx,
        status: status_tx,
        closing: closing_tx,
        shutting,
        accept: accept_tx,
        streams: HashMap::new(),
        finished: Vec::new(),
        blocked: Vec::new(),
        pings: Vec::new(),
        ping_generation: None,
        hello: HelloState::new(local_version()),
        minor,
        peer_handshake,
        own_hello_out: false,
        peer: start.peer,
        conn_id: start.conn_id,
        inbound: start.side == MuxRole::Host,
        reason: None,
        peer_closed_itself: false,
        before_close: VecDeque::new(),
        fences: Vec::new(),
        probe: start.probe,
        watchdog: None,
        writer_busy: false,
    };
    tokio::spawn(driver.run(start.tls, cmd_rx));
    connection
}

struct Driver {
    mux: Mux,
    limits: DriverLimits,
    clock: Arc<dyn Clock>,
    deadline: Deadline,
    role: Box<dyn Role>,
    cmd_tx: CmdSender,
    status: watch::Sender<ConnStatus>,
    closing: watch::Sender<bool>,
    /// The handle's view of closing ([`Connection::is_closing`]).
    shutting: Arc<Liveness>,
    accept: mpsc::UnboundedSender<MuxStream>,
    streams: HashMap<u32, StreamTx>,
    /// Streams the peer finished whose receive side waits for the mux to
    /// be done with them.
    finished: Vec<u32>,
    /// This connection's stream places.
    admit: ConnStreams,
    /// The places of the streams the mux still has. A stream's reader
    /// holds its place too, so it frees once both are done.
    permits: HashMap<u32, Arc<StreamPermit>>,
    blocked: Vec<(StreamId, oneshot::Sender<Result<(), NetError>>)>,
    /// Who waits for the next `PONG`.
    pings: Vec<oneshot::Sender<()>>,
    ping_generation: Option<[u8; 8]>,
    /// The peer's `HELLO`s so far.
    hello: HelloState,
    /// Where the agreed minor version is published for the handle.
    minor: watch::Sender<Option<u64>>,
    /// Where the peer's first `HELLO` and the granted role are published.
    peer_handshake: Arc<PeerHandshake>,
    /// This side's own `HELLO`, the mux's first frame, has gone to the
    /// writer. Closing drops what the mux still holds.
    own_hello_out: bool,
    /// The peer's identity, proven in step 1.
    peer: IdentityPublicKey,
    conn_id: ConnId,
    /// The peer dialled this endpoint.
    inbound: bool,
    reason: Option<CloseReason>,
    /// The peer sent a `GOAWAY` of its own while this side closed.
    peer_closed_itself: bool,
    /// Encoded frames a closing step produced, sent before the GOAWAY.
    before_close: VecDeque<Vec<u8>>,
    /// Who waits for [`Cmd::Fence`]. Dropped (which answers too) when the
    /// driver ends.
    fences: Vec<oneshot::Sender<()>>,
    /// The transport counters of a direct QUIC path.
    probe: Option<PathProbe>,
    /// Its dead-path watchdog, when armed.
    watchdog: Option<Watchdog>,
    /// The writer holds a frame it has not finished writing.
    writer_busy: bool,
}

fn classify(frame: &Frame) -> Result<(Traffic, Option<ControlMessage>), ErrorCode> {
    Ok(match frame {
        Frame::Ping { .. } | Frame::Pong { .. } => (Traffic::Keepalive, None),
        Frame::GoAway { .. } => (Traffic::GoAway, None),
        Frame::Control { payload } => {
            let message = ControlMessage::decode(payload).map_err(|_| ErrorCode::ProtocolError)?;
            (Traffic::of(&message), Some(message))
        }
        _ => (Traffic::Stream, None),
    })
}

impl Driver {
    async fn run<P: Pipe>(mut self, tls: TlsStream<P>, mut cmd_rx: mpsc::UnboundedReceiver<Cmd>) {
        let (mut rd, wr) = tokio::io::split(tls);
        // The writer asks for each frame when it can send it, so a frame is
        // chosen at send time: nothing waits in a queue between the mux and
        // TLS (where a credit could go stale after a FIN, or data outlive
        // the deadline).
        let (ask_tx, mut ask_rx) = mpsc::channel::<oneshot::Sender<Vec<u8>>>(1);
        let mut writer = tokio::spawn(writer_task(
            wr,
            ask_tx,
            self.clock.clone(),
            self.deadline,
            self.limits,
        ));
        let mut slot: Option<oneshot::Sender<Vec<u8>>> = None;

        let hello = ControlMessage::Hello {
            major_version: local_version().major,
            minor_version: local_version().minor,
        };
        let _ = self.mux.send_control(hello.encode());
        let mut out = Outbox::default();
        self.role.on_start(&mut out);
        self.apply(out);

        let mut buf = vec![0u8; self.limits.read_buffer];
        let mut inbuf: Vec<u8> = Vec::new();
        // Once closing, the writer has this long to take the GOAWAY.
        let mut give_up: Option<Instant> = None;
        // The pipe outlived the loop: the `GOAWAY` was handed to the writer
        // before anything ended.
        let mut open = false;
        loop {
            if self.expired() {
                self.close(ErrorCode::CertExpired);
                self.before_close.clear();
            }
            // A close this side asked for takes effect before anything
            // else is sent or delivered.
            if let Some(code) = self.shutting.cut_code() {
                self.close(code);
            }
            if self.reason.is_some() || self.mux.is_closing() {
                self.mark_closing();
            }
            if self.mux.is_closing() && give_up.is_none() {
                give_up = Some(Instant::now() + self.limits.close_linger);
            }
            // The writer asks again only after its last frame went out, and
            // what was dropped before the fence was asked for (a stream
            // reset, everything on a close) is not in the queue any more:
            // none of it can leave now.
            if slot.is_some() {
                for fence in self.fences.drain(..) {
                    let _ = fence.send(());
                }
            }
            if slot.is_some() {
                // Under the gate a close of this side is marked under: one
                // asked for before is applied first, so after it the writer
                // is handed nothing but the close.
                let liveness = self.shutting.clone();
                let gate = liveness.gate.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(code) = *gate {
                    self.close(code);
                }
                if let Some(frame) = self.next_frame() {
                    if let Some(tx) = slot.take() {
                        let challenge = frame.get(4) == Some(&frame_type::PING);
                        self.arm_watchdog(!challenge);
                        let _ = tx.send(frame);
                        self.writer_busy = true;
                    }
                }
                drop(gate);
            }
            self.release_blocked();
            self.sweep_permits();
            self.sweep_finished();
            if self.before_close.is_empty() && self.mux.is_closed() {
                open = true;
                break;
            }
            // An unresponsive path takes nothing: no GOAWAY, no linger
            // (Phase 7 §5.3). Control (tests only): it lingers as before.
            if self.reason == Some(CloseReason::Unresponsive)
                && !cfg!(mousse_control = "quic-dead-path-lingers")
            {
                break;
            }
            let wake = self.next_wake();
            tokio::select! {
                ask = ask_rx.recv(), if slot.is_none() => match ask {
                    Some(tx) => {
                        slot = Some(tx);
                        self.writer_busy = false;
                    }
                    // The writer stopped: the pipe failed, or a write was
                    // still pending at the deadline.
                    None => {
                        let reason = if self.expired() {
                            CloseReason::Local(ErrorCode::CertExpired)
                        } else {
                            CloseReason::PipeClosed
                        };
                        self.reason.get_or_insert(reason);
                        break;
                    }
                },
                cmd = cmd_rx.recv() => {
                    if let Some(cmd) = cmd {
                        self.handle_cmd(cmd);
                    }
                }
                read = rd.read(&mut buf) => {
                    match read {
                        Ok(0) => {
                            self.reason.get_or_insert(CloseReason::PipeClosed);
                            break;
                        }
                        Ok(n) => {
                            inbuf.extend_from_slice(&buf[..n]);
                            // A read can win the race with a timer that is
                            // already due: the deadlines bound what is read.
                            self.enforce_deadlines();
                            self.process_inbound(&mut inbuf);
                        }
                        Err(e) => {
                            self.reason.get_or_insert(CloseReason::Io(e.to_string()));
                            break;
                        }
                    }
                }
                _ = tokio::time::sleep_until(wake) => self.on_timer(),
                // A writer stuck on a pipe that takes nothing.
                _ = sleep_until_some(give_up) => break,
            }
        }

        self.mark_closing();
        let reason = self.reason.clone().unwrap_or(CloseReason::PipeClosed);
        for (_, tx) in self.streams.drain() {
            tx.end(StreamEnd::ConnectionClosed(reason.clone()));
        }
        for (_, reply) in self.blocked.drain(..) {
            let _ = reply.send(Err(NetError::Closed(reason.clone())));
        }
        self.role.on_closed(&reason);
        let _ = self.status.send(ConnStatus::Closed(reason));
        // The writer sends what it holds (the closing GOAWAY) and shuts the
        // pipe down when it asks for more. One that cannot finish in time is
        // stopped, so the pipe does not stay open.
        drop(slot);
        drop(ask_rx);
        if !open && self.reason != Some(CloseReason::PipeClosed) {
            // Given up on: cut off, not closed. A clean end without a
            // `GOAWAY` would say that the peer's was read (wire.md 9.4).
            // Dropping both halves closes the pipe at once (a QUIC pipe
            // that was not shut down closes without its drain).
            writer.abort();
            self.role.on_gone(false);
            return;
        }
        // Meanwhile, what the peer still sends is read and dropped until it
        // closes too, within the same linger. A socket closed with unread
        // data resets the connection, and the reset can destroy what the
        // peer has not read yet: the GOAWAY that says why.
        let within = self.limits.close_linger;
        let drain = async {
            loop {
                match rd.read(&mut buf).await {
                    Ok(0) => return true,
                    Ok(n) => {
                        inbuf.extend_from_slice(&buf[..n]);
                        self.note_own_close(&mut inbuf);
                    }
                    // Cut off, not closed.
                    Err(_) => return false,
                }
            }
        };
        let linger = async { tokio::join!(&mut writer, drain) };
        let ended = tokio::time::timeout(within, linger).await;
        if ended.is_err() {
            writer.abort();
        }
        // The peer sent no `GOAWAY` of its own: it closed because it read
        // this side's. Must-fail control (tests only): a peer that closed
        // itself counts too.
        let read = !self.peer_closed_itself || cfg!(mousse_control = "crossing-close-counts");
        let heard = open
            && read
            && matches!(self.reason, Some(CloseReason::Local(_)))
            && matches!(ended, Ok((Ok(true), true)));
        // Must-fail control (tests only): a close that was only asked for
        // counts as heard.
        self.role
            .on_gone(heard || cfg!(mousse_control = "unheard-refusal-counts"));
    }

    /// The next frame to send: the messages a closing step produced, then
    /// the mux's frames.
    fn next_frame(&mut self) -> Option<Vec<u8>> {
        if let Some(frame) = self.before_close.pop_front() {
            return Some(frame);
        }
        let frame = self.mux.poll_transmit_with_transport(
            self.clock.mono(),
            self.watchdog.is_some(),
            self.requested_ping(),
        );
        // The first `HELLO` is queued before anything else.
        self.own_hello_out |= frame.is_some();
        frame
    }

    fn requested_ping(&self) -> Option<[u8; 8]> {
        self.ping_generation
            .filter(|_| self.pings.iter().any(|reply| !reply.is_closed()))
    }

    /// Close with `UNSUPPORTED_VERSION`. The peer learns this side's newest
    /// minor from its `HELLO`; if that still waits in the mux, which
    /// closing empties, it goes out ahead of the `GOAWAY` instead.
    fn refuse_version(&mut self) -> Verdict {
        self.keep_own_hello();
        Verdict::Close(ErrorCode::UnsupportedVersion)
    }

    /// Before a close: this side's `HELLO` still waiting in the mux, which
    /// closing empties, goes out ahead of the `GOAWAY` instead, so the peer
    /// always learns this side's version first (wire.md 2).
    fn keep_own_hello(&mut self) {
        if !self.own_hello_out && !self.mux.is_closing() {
            let local = local_version();
            let hello = ControlMessage::Hello {
                major_version: local.major,
                minor_version: local.minor,
            };
            self.before_close.push_back(
                Frame::Control {
                    payload: hello.encode(),
                }
                .encode(),
            );
            self.own_hello_out = true;
        }
    }

    fn next_wake(&self) -> Instant {
        let now = Instant::now();
        let mono = self.clock.mono();
        // Never later than the recheck.
        let mut wake = now + self.limits.recheck;
        if let Some(t) = self.mux.poll_timeout_with_transport(self.transport_busy()) {
            wake = wake.min(now + Duration::from_millis(t.since(mono)));
        }
        if let Some(t) = self.role.wake_at() {
            wake = wake.min(now + Duration::from_millis(t.since(mono)));
        }
        if let Some(dog) = self.watchdog {
            wake = wake.min(dog.check);
        }
        let wall = self.clock.now();
        let until_deadline = self
            .deadline
            .wall
            .secs()
            .saturating_add(1)
            .saturating_sub(wall.secs());
        wake.min(now + Duration::from_secs(until_deadline))
            .min(now + Duration::from_millis(self.deadline.mono.since(mono)))
    }

    fn on_timer(&mut self) {
        let mono = self.clock.mono();
        // The deadline first: after a long sleep the idle timer is due too,
        // and the connection ended because its certificates did.
        if self.expired() {
            self.close(ErrorCode::CertExpired);
            return;
        }
        let transport_busy = self.transport_busy();
        self.check_watchdog();
        if self.reason == Some(CloseReason::Unresponsive) {
            return;
        }
        let timeout = if transport_busy {
            self.mux
                .on_timeout_with_transport(mono, true, self.requested_ping())
        } else {
            self.mux.on_timeout(mono)
        };
        if let Err(e) = timeout {
            self.reason.get_or_insert(match e.liveness {
                Some(_) => CloseReason::Unresponsive,
                None => CloseReason::Local(e.code),
            });
        }
        if !self.mux.is_closing() {
            let mut out = Outbox::default();
            self.role.on_wake(mono, &mut out);
            self.apply(out);
        }
    }

    /// Act on the deadlines that have passed before handling more traffic:
    /// the certificate deadline, then the role's own (a proof or answer
    /// wait), as the timer would have.
    fn enforce_deadlines(&mut self) {
        if self.expired() {
            self.close(ErrorCode::CertExpired);
            return;
        }
        let mono = self.clock.mono();
        if !self.mux.is_closing() && self.role.wake_at().is_some_and(|t| t <= mono) {
            let mut out = Outbox::default();
            self.role.on_wake(mono, &mut out);
            self.apply(out);
        }
    }

    /// Arm before handing bytes to the writer so an early ACK is counted.
    fn arm_watchdog(&mut self, traffic: bool) {
        if cfg!(mousse_control = "quic-no-dead-path") {
            return;
        }
        let Some(probe) = &self.probe else { return };
        let now = Instant::now();
        if let Some(dog) = &mut self.watchdog {
            if !dog.sent_since_ack {
                dog.progress = now;
            }
            dog.sent_since_ack = true;
            dog.traffic |= traffic;
        } else {
            self.watchdog = Some(Watchdog {
                base: probe.stats(),
                progress: now,
                check: now + self.watchdog_tick(),
                traffic,
                sent_since_ack: true,
            });
        }
    }

    fn transport_busy(&self) -> bool {
        self.watchdog.is_some_and(|dog| dog.traffic)
    }

    /// How often an armed watchdog reads the counters.
    fn watchdog_tick(&self) -> Duration {
        (self.limits.dead_path / 12).max(Duration::from_millis(25))
    }

    /// An armed watchdog's check. Acknowledgements that moved while
    /// nothing more was sent settled everything: it sleeps again.
    /// Acknowledgements that moved while more went out mark progress. No
    /// acknowledgement for the dead-path time closes the path as
    /// unresponsive, whatever else arrived on the socket (spoofed or
    /// replayed packets acknowledge nothing).
    fn check_watchdog(&mut self) {
        let Some(mut dog) = self.watchdog else { return };
        let now = Instant::now();
        if now < dog.check {
            return;
        }
        let Some(probe) = self.probe.clone() else {
            self.watchdog = None;
            return;
        };
        let stats = probe.stats();
        let window = stats.dead_window(self.limits.dead_path, self.limits.dead_path_max);
        // If sends stop and ACKs advance, the path has drained. A writer
        // still waiting on Quinn must see continuing progress even if no
        // further ACK-eliciting frames have been generated yet.
        if stats.acks > dog.base.acks {
            if stats.sent == dog.base.sent && !self.writer_busy {
                self.watchdog = None;
                return;
            }
            dog.progress = now;
            dog.sent_since_ack = false;
        } else if stats.sent > dog.base.sent {
            dog.sent_since_ack = true;
        } else if !dog.sent_since_ack
            && !self.writer_busy
            && now >= dog.progress + stats.rtt.max(self.watchdog_tick())
        {
            self.watchdog = None;
            return;
        }
        dog.base = stats;
        let dead_at = dog.progress + window;
        if now >= dead_at {
            self.watchdog = None;
            if !dog.sent_since_ack && !self.writer_busy {
                return;
            }
            self.reason.get_or_insert(CloseReason::Unresponsive);
            self.close(ErrorCode::IdleTimeout);
            // The QUIC close names why, so the peer's log does too (on a
            // path that still carries it).
            probe.close(
                u32::from(ErrorCode::IdleTimeout.as_u16()),
                UNRESPONSIVE_REASON,
            );
            return;
        }
        dog.check = (now + self.watchdog_tick()).min(dead_at);
        self.watchdog = Some(dog);
    }

    /// Past the effective deadline: the connection may run through that
    /// second and no further.
    fn expired(&self) -> bool {
        self.deadline.passed(&*self.clock)
    }

    fn mark_closing(&self) {
        match &self.reason {
            Some(CloseReason::Local(code)) => self.shutting.silence(*code),
            Some(CloseReason::Unresponsive) => self.shutting.silence(ErrorCode::IdleTimeout),
            // The peer closed or the pipe broke: what arrived before can
            // still be read.
            Some(CloseReason::Peer(_) | CloseReason::PipeClosed | CloseReason::Io(_)) | None => {}
        }
        self.shutting.mark();
        self.closing
            .send_if_modified(|closing| !std::mem::replace(closing, true));
    }

    /// At or past the deadline: close, and return the error for a refused
    /// open or send.
    fn refuse_if_expired(&mut self) -> Option<NetError> {
        if !self.expired() {
            return None;
        }
        self.close(ErrorCode::CertExpired);
        self.mark_closing();
        Some(NetError::Closed(
            self.reason
                .clone()
                .unwrap_or(CloseReason::Local(ErrorCode::CertExpired)),
        ))
    }

    fn close(&mut self, code: ErrorCode) {
        if !self.mux.is_closing() {
            self.mux.close(code);
            self.reason.get_or_insert(CloseReason::Local(code));
        }
    }

    fn encode_control(&self, message: ControlMessage) -> Vec<u8> {
        message.encode()
    }

    fn apply(&mut self, out: Outbox) {
        match out.close {
            // A step that ends the connection sends its own messages first,
            // then one GOAWAY (wire.md 10.6, rule 9). Closing the mux drops
            // what it has queued, so these wait outside it.
            Some(_) if !self.mux.is_closing() => {
                self.keep_own_hello();
                for message in out.control {
                    let payload = self.encode_control(message);
                    if !payload.is_empty() && payload.len() <= MAX_CONTROL_PAYLOAD {
                        self.before_close
                            .push_back(Frame::Control { payload }.encode());
                    }
                }
            }
            Some(_) => {}
            None => {
                for message in out.control {
                    let _ = self.mux.send_control(self.encode_control(message));
                }
            }
        }
        if let Some(status) = out.status {
            let _ = self.status.send(status);
        }
        if let Some(code) = out.close {
            self.close(code);
        }
    }

    fn handle_cmd(&mut self, cmd: Cmd) {
        match cmd {
            Cmd::Open {
                class,
                label,
                reply,
            } => {
                let room = Room::of(&label);
                let result = if let Some(e) = self.refuse_if_expired() {
                    Err(e)
                } else if self.mux.is_closing() {
                    Err(NetError::Closed(
                        self.reason.clone().unwrap_or(CloseReason::PipeClosed),
                    ))
                } else if !self.role.may_open() {
                    Err(NetError::Refused("the connection is not authorized".into()))
                } else if let Some(permit) = self.admit.try_admit_in(room) {
                    match self.mux.open_stream(class, &label) {
                        Ok(id) => Ok(self.new_stream(id, class, label, permit)),
                        Err(error) => {
                            drop(permit);
                            if error == StreamError::StreamLimit {
                                self.log_stream_refusal(room, class, "receive_budget");
                            }
                            Err(stream_err(error))
                        }
                    }
                } else {
                    self.log_stream_refusal(room, class, "places");
                    Err(NetError::StreamLimit)
                };
                let _ = reply.send(result);
            }
            Cmd::Send {
                stream,
                bytes,
                reply,
            } => {
                if let Some(e) = self.refuse_if_expired() {
                    let _ = reply.send(Err(e));
                    return;
                }
                match self.mux.send(stream, &bytes) {
                    Ok(()) => {
                        self.blocked.push((stream, reply));
                    }
                    Err(e) => {
                        let _ = reply.send(Err(stream_err(e)));
                    }
                }
            }
            Cmd::Finish(stream) => {
                let _ = self.mux.finish(stream);
            }
            Cmd::Reset(stream, code) => {
                let _ = self.mux.reset(stream, code);
                if let Some(tx) = self.streams.remove(&stream.0) {
                    // End the receive queue so a parked reader wakes instead of
                    // holding its admission permit past connection close. Do not
                    // signal `tx.reset`, which is reserved for peer resets.
                    tx.rx.end(StreamEnd::Reset(code));
                }
            }
            Cmd::Release(stream, n) => self.mux.release_at(stream, n, self.clock.mono()),
            Cmd::Discard(stream, n) => self.mux.discard(stream, n),
            Cmd::Control(message) => {
                if self.refuse_if_expired().is_none() {
                    let _ = self.mux.send_control(self.encode_control(message));
                }
            }
            Cmd::Close(code) => self.close(code),
            Cmd::CloseUnresponsive => {
                self.reason.get_or_insert(CloseReason::Unresponsive);
                self.close(ErrorCode::IdleTimeout);
            }
            Cmd::Apply(out) => {
                if self.refuse_if_expired().is_none() {
                    self.apply(out);
                }
            }
            Cmd::Status(status) => {
                let _ = self.status.send(status);
            }
            Cmd::Code(code) => {
                let mut out = Outbox::default();
                self.role.on_code(code, &mut out);
                self.apply(out);
            }
            Cmd::Ping(reply) => {
                if !self.mux.is_closing() {
                    self.pings.retain(|reply| !reply.is_closed());
                    if self.pings.is_empty() {
                        self.ping_generation = Some(self.mux.fresh_ping());
                    }
                    self.pings.push(reply);
                }
            }
            Cmd::ProbeAfterChange(within) => {
                if !self.transport_busy() {
                    // Discard any measurement from before the change.
                    self.pings.clear();
                    let within = self.probe.as_ref().map_or(within, |probe| {
                        let stats = probe.stats();
                        let window =
                            stats.dead_window(self.limits.dead_path, self.limits.dead_path_max);
                        within.max(window + Duration::from_millis(QUIC_PONG_MARGIN_MS))
                    });
                    let wait = within.as_millis().try_into().unwrap_or(u64::MAX);
                    self.mux.probe_after_change(wait);
                }
            }
            Cmd::Fence(reply) => {
                // Must-fail control (tests only): the fence is answered at
                // once, while queued data can still go out.
                if cfg!(mousse_control = "role-edit-unfenced") {
                    let _ = reply.send(());
                } else {
                    self.fences.push(reply);
                }
            }
        }
    }

    /// A place for a stream the peer opened, if the caps allow one.
    fn admit_peer_stream(&self) -> Option<Arc<StreamPermit>> {
        #[cfg(mousse_control = "no-stream-cap")]
        {
            Some(self.admit.admit_anyway())
        }
        #[cfg(not(mousse_control = "no-stream-cap"))]
        {
            self.admit.try_admit()
        }
    }

    /// Let go of the places of streams the mux is done with. Their readers
    /// may still hold them.
    fn sweep_permits(&mut self) {
        if self.permits.is_empty() {
            return;
        }
        let mux = &self.mux;
        self.permits.retain(|id, _| mux.has_stream(StreamId(*id)));
    }

    /// Let go of the receive sides of streams the peer finished, once the
    /// mux is done with them (both halves ended).
    fn sweep_finished(&mut self) {
        if self.finished.is_empty() {
            return;
        }
        let (mux, streams) = (&self.mux, &mut self.streams);
        self.finished.retain(|id| {
            if mux.has_stream(StreamId(*id)) {
                return true;
            }
            if streams.get(id).is_some_and(|tx| tx.fin) {
                streams.remove(id);
            }
            false
        });
    }

    fn release_blocked(&mut self) {
        if self.blocked.is_empty() {
            return;
        }
        let closing = self.mux.is_closing();
        let mut still = Vec::new();
        for (stream, reply) in self.blocked.drain(..) {
            if closing {
                let reason = self.reason.clone().unwrap_or(CloseReason::PipeClosed);
                let _ = reply.send(Err(NetError::Closed(reason)));
                continue;
            }
            match self.mux.queued(stream) {
                Some(queued) if queued > self.limits.write_high_water => {
                    still.push((stream, reply))
                }
                // Below the mark, or the stream already completed.
                _ => {
                    let _ = reply.send(Ok(()));
                }
            }
        }
        self.blocked = still;
    }

    fn new_stream(
        &mut self,
        id: StreamId,
        class: PriorityClass,
        label: String,
        permit: Arc<StreamPermit>,
    ) -> MuxStream {
        let rx = Arc::new(RxQueue {
            state: std::sync::Mutex::new(RxState::default()),
            ready: tokio::sync::Notify::new(),
            admission: self.admit.admission().clone(),
        });
        let (reset, reset_rx) = watch::channel(None);
        self.streams.insert(
            id.0,
            StreamTx {
                rx: rx.clone(),
                reset,
                fin: false,
            },
        );
        self.permits.insert(id.0, permit.clone());
        MuxStream {
            reader: StreamReader {
                id,
                rx: rx.clone(),
                cmd: self.cmd_tx.clone(),
                ended: None,
                closing: self.closing.subscribe(),
                _permit: permit,
                reset: reset_rx,
            },
            writer: StreamWriter {
                id,
                rx,
                cmd: self.cmd_tx.clone(),
                closing: self.closing.subscribe(),
            },
            label,
            class,
        }
    }

    fn process_inbound(&mut self, inbuf: &mut Vec<u8>) {
        loop {
            if let Some(code) = self.shutting.cut_code() {
                self.close(code);
            }
            if self.mux.is_closing() {
                self.note_own_close(inbuf);
                return;
            }
            // Nothing is accepted after the deadline, even if the timer has
            // not fired yet.
            if self.expired() {
                self.close(ErrorCode::CertExpired);
                continue;
            }
            let (frame, used) = match decode_frame(inbuf) {
                Ok(Some(parsed)) => parsed,
                Ok(None) => return,
                Err(e) => {
                    self.close(e.code());
                    continue;
                }
            };
            // A peer's GOAWAY counts where it is read: the role acts on its
            // code now, in the same step as the gate, before anything else
            // the role does can come between (a Pair with IP cancel).
            if let Frame::GoAway { code } = &frame {
                self.role.on_goaway(*code);
            }
            let verdict = match classify(&frame) {
                Err(code) => Verdict::Close(code),
                Ok((traffic, message)) => self.gate(traffic, message.as_ref()),
            };
            match verdict {
                Verdict::Allow => match self.mux.receive(&inbuf[..used], self.clock.mono()) {
                    Ok(events) => {
                        for event in events {
                            self.on_event(event);
                        }
                    }
                    Err(e) => {
                        self.reason.get_or_insert(CloseReason::Local(e.code));
                    }
                },
                Verdict::Ignore => {}
                // Only Pair with IP binds a connection to a provisional
                // grant, and io does not run it yet: nothing commits here,
                // so the frame is refused.
                Verdict::Commit(_) => self.close(ErrorCode::GrantRevoked),
                Verdict::Close(code) => self.close(code),
            }
            inbuf.drain(..used);
        }
    }

    /// While this side closes, nothing the peer sent counts any more, except
    /// that it closed itself: it may not have read this side's `GOAWAY`.
    fn note_own_close(&mut self, inbuf: &mut Vec<u8>) {
        while !self.peer_closed_itself {
            match decode_frame(inbuf) {
                Ok(Some((frame, used))) => {
                    self.peer_closed_itself = matches!(frame, Frame::GoAway { .. });
                    inbuf.drain(..used);
                }
                Ok(None) => return,
                // What it sent cannot be read, so not that either.
                Err(_) => self.peer_closed_itself = true,
            }
        }
        inbuf.clear();
    }

    /// The `HELLO` rule (core's [`HelloState`]: the peer's first `HELLO`
    /// fixes the version or closes, later ones are ignored), then the
    /// role's gate.
    fn gate(&mut self, traffic: Traffic, message: Option<&ControlMessage>) -> Verdict {
        match traffic {
            Traffic::Hello => {
                let Some(ControlMessage::Hello {
                    major_version,
                    minor_version,
                }) = message
                else {
                    return Verdict::Close(ErrorCode::ProtocolError);
                };
                // Kept before the verdict, so whoever sees the close can
                // tell how new the peer is. Only the first `HELLO` sets it.
                let at = Instant::now();
                let _ = self.peer_handshake.hello.set((*minor_version, at));
                let outcome = self.hello.on_hello(*major_version, *minor_version);
                if outcome != HelloOutcome::Ignored {
                    // Reported whatever follows: authorization, publication.
                    self.admit.admission().hello_seen(HelloSeen {
                        peer: self.peer,
                        peer_minor: *minor_version,
                        agreed: self.hello.agreed(),
                        at,
                        inbound: self.inbound,
                    });
                }
                match outcome {
                    HelloOutcome::Agreed(minor) => {
                        self.minor.send_if_modified(|m| {
                            let first = m.is_none();
                            if first {
                                *m = Some(minor);
                            }
                            first
                        });
                    }
                    HelloOutcome::Ignored => return Verdict::Ignore,
                    // No common version, or one the peer refuses (wire.md
                    // 2): refused here, before any step-2 answer counts.
                    HelloOutcome::Close(_) => return self.refuse_version(),
                }
            }
            Traffic::Keepalive | Traffic::GoAway => {}
            // Nothing but `HELLO` before a version is agreed. Every minor
            // version a connection can agree defines every message.
            _ if self.hello.agreed().is_none() => return Verdict::Close(ErrorCode::ProtocolError),
            _ => {}
        }
        self.role.check(traffic, message)
    }

    fn log_stream_refusal(&self, room: Room, class: PriorityClass, cause: &str) {
        let Some(log) = STREAM_REFUSAL_LOG.get() else {
            return;
        };
        let admission = self.admit.admission();
        let endpoint_cap = admission.endpoint_cap(room);
        let room_cap = admission.places_per_room()[room as usize];
        let (index, cap, limit, endpoint_open) = match room {
            Room::App => {
                let open = admission.open_streams();
                if let Some(limit) = endpoint_cap.filter(|limit| open >= *limit) {
                    (1, "STREAMS_PER_ENDPOINT", limit, Some(open))
                } else {
                    (0, "STREAMS_PER_CONNECTION", room_cap, Some(open))
                }
            }
            Room::Bot => {
                let open = admission.bot_streams();
                if let Some(limit) = endpoint_cap.filter(|limit| open >= *limit) {
                    (3, "BOT_STREAMS_PER_ENDPOINT", limit, Some(open))
                } else {
                    (2, "BOT_STREAMS_PER_CONNECTION", room_cap, Some(open))
                }
            }
            Room::Control => (4, "CONTROL_STREAMS_PER_CONNECTION", room_cap, None),
            Room::Engine => (5, "OWN_STREAMS_PER_CONNECTION", room_cap, None),
        };
        {
            let mut last = STREAM_REFUSAL_LAST
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let now = Instant::now();
            if last[index].is_some_and(|at| now < at + Duration::from_secs(3)) {
                return;
            }
            last[index] = Some(now);
        }
        let (reserved, budget) = self.mux.receive_occupancy(room);
        let room_open = self.admit.room_open(room);
        log(format!(
            "stream refused conn_id={} class={class:?} room={room:?} cap={cap} limit={limit} mux_streams={} endpoint_open={endpoint_open:?} cause={cause} room_open={room_open} receive_reserved={reserved} receive_budget={budget}",
            self.conn_id, self.permits.len(),
        ));
    }

    fn on_event(&mut self, event: MuxEvent) {
        match event {
            MuxEvent::StreamOpened {
                stream,
                class,
                label,
            } => {
                // Admission: a stream past either cap of its room is
                // refused before anything is queued for it (Phase 1a §2.2).
                let room = Room::of(&label);
                let permit = match room {
                    Room::App => self.admit_peer_stream(),
                    room => self.admit.try_admit_in(room),
                };
                let Some(permit) = permit else {
                    self.admit.refused();
                    self.log_stream_refusal(room, class, "places");
                    let _ = self.mux.reset(stream, ErrorCode::RefusedStream);
                    return;
                };
                let s = self.new_stream(stream, class, label, permit);
                if self.accept.send(s).is_err() {
                    self.streams.remove(&stream.0);
                    self.admit.refused();
                    self.log_stream_refusal(room, class, "receiver_closed");
                    let _ = self.mux.reset(stream, ErrorCode::RefusedStream);
                }
            }
            MuxEvent::StreamRefused {
                class,
                room,
                reason,
            } => {
                self.admit.refused();
                let cause = match reason {
                    OpenRefusal::ReceiveBudget => "receive_budget",
                    OpenRefusal::PeerLimit => "peer_limit",
                };
                self.log_stream_refusal(room, class, cause);
            }
            MuxEvent::Data { stream, bytes } => {
                let chunk = self.limits.rx_chunk;
                let n = bytes.len() as u64;
                // Under the gate a close of this side is marked under:
                // after such a close nothing more reaches a stream.
                let liveness = self.shutting.clone();
                let gate = liveness.gate.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(code) = *gate {
                    drop(gate);
                    self.mux.discard(stream, n);
                    self.close(code);
                    return;
                }
                let delivered = self
                    .streams
                    .get(&stream.0)
                    .is_some_and(|tx| tx.rx.push(bytes, chunk));
                drop(gate);
                if !delivered {
                    self.mux.discard(stream, n);
                    if let Some(tx) = self.streams.remove(&stream.0) {
                        // A reset this side asked for may still wait in the
                        // command queue: send its code, not ours.
                        let code = tx.rx.local_reset().unwrap_or(ErrorCode::Cancelled);
                        let _ = self.mux.reset(stream, code);
                    }
                }
            }
            MuxEvent::Finished { stream } => {
                // Kept: the peer may still reset the stream while this
                // side's half is open (see `sweep_finished`).
                if let Some(tx) = self.streams.get_mut(&stream.0) {
                    tx.fin = true;
                    tx.end(StreamEnd::Fin);
                    self.finished.push(stream.0);
                }
            }
            MuxEvent::Reset { stream, code } => {
                if let Some(tx) = self.streams.remove(&stream.0) {
                    tx.end(StreamEnd::Reset(code));
                }
            }
            MuxEvent::Control(bytes) => {
                let Ok(message) = ControlMessage::decode(&bytes) else {
                    self.close(ErrorCode::ProtocolError);
                    return;
                };
                if matches!(message, ControlMessage::Hello { .. }) {
                    // Only the peer's first HELLO gets here: the gate
                    // ignores a repeat.
                    if let Some(minor) = self.hello.agreed() {
                        let mut out = Outbox::default();
                        self.role.on_hello(minor, &mut out);
                        self.apply(out);
                    }
                    return;
                }
                let mut out = Outbox::default();
                // Store the grant before the caller's role can publish
                // Live. Pairing still consumes the same live notice.
                let message = match message {
                    ControlMessage::AuthorizedRole { role } => {
                        *self.peer_handshake.role() = Some(role);
                        ControlMessage::Authorized {
                            state: AuthorizedState::Live,
                        }
                    }
                    ControlMessage::Paired { ref role, .. } => {
                        *self.peer_handshake.role() = Some(role.clone());
                        message
                    }
                    ControlMessage::Authorized {
                        state: AuthorizedState::JoinOnly,
                    }
                    | ControlMessage::AuthorizedDirect { .. } => {
                        *self.peer_handshake.role() = None;
                        message
                    }
                    other => other,
                };
                self.role.on_control(message, &mut out);
                self.apply(out);
            }
            MuxEvent::Pong { .. } => {
                // The peer read the challenge, and its reply has drained
                // all earlier bytes in this direction of the QUIC stream.
                if self.watchdog.is_some_and(|dog| !dog.traffic) {
                    self.watchdog = None;
                }
                if self.ping_generation == self.mux.last_pong() {
                    self.ping_generation = None;
                    for reply in self.pings.drain(..) {
                        let _ = reply.send(());
                    }
                }
            }
            MuxEvent::GoAway { code } => {
                self.reason.get_or_insert(CloseReason::Peer(code));
            }
        }
    }
}

fn stream_err(e: StreamError) -> NetError {
    match e {
        StreamError::Closing => NetError::Closed(CloseReason::PipeClosed),
        StreamError::StreamLimit => NetError::StreamLimit,
        other => NetError::Refused(other.to_string()),
    }
}

fn is_goaway(frame: &[u8]) -> bool {
    frame.get(4) == Some(&frame_type::GOAWAY)
}

/// Sends frames one at a time. It asks the driver for the next frame only
/// once the previous one has left TLS for the pipe (written and flushed), so
/// each frame is chosen when it can go out.
///
/// The deadline bounds every write: past it only `GOAWAY` goes out, and if
/// the write or flush of any other frame is still pending when the deadline
/// passes, the writer gives up the pipe, so those bytes never leave after
/// it. After `GOAWAY`, or when the driver has nothing more, it shuts the
/// pipe down. Whether the `GOAWAY` went out.
async fn writer_task<P: Pipe>(
    mut wr: WriteHalf<TlsStream<P>>,
    ask: mpsc::Sender<oneshot::Sender<Vec<u8>>>,
    clock: Arc<dyn Clock>,
    deadline: Deadline,
    limits: DriverLimits,
) -> bool {
    let mut last = false;
    loop {
        let (tx, rx) = oneshot::channel();
        if ask.send(tx).await.is_err() {
            break;
        }
        let Ok(frame) = rx.await else {
            break;
        };
        let goaway = is_goaway(&frame);
        if !goaway && deadline.passed(&*clock) {
            continue;
        }
        let send = async {
            wr.write_all(&frame).await?;
            wr.flush().await
        };
        let sent = if goaway {
            matches!(
                tokio::time::timeout(limits.close_linger, send).await,
                Ok(Ok(()))
            )
        } else {
            // The deadline is checked first on every poll, so the pipe can
            // take more of the frame only while the deadline has not passed.
            tokio::select! {
                biased;
                () = past(&*clock, deadline, limits.deadline_poll) => return false,
                result = send => result.is_ok(),
            }
        };
        if !sent {
            return false;
        }
        if goaway {
            last = true;
            break;
        }
    }
    let _ = tokio::time::timeout(limits.close_linger, wr.shutdown()).await;
    last
}

async fn sleep_until_some(at: Option<Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

/// Ready once `clock` is past `deadline`. The clock is read on every poll
/// (also when whatever it races against wakes the task) and at least every
/// `poll`.
fn past(
    clock: &dyn Clock,
    deadline: Deadline,
    poll: Duration,
) -> impl std::future::Future<Output = ()> + '_ {
    let mut tick = tokio::time::interval(poll);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    std::future::poll_fn(move |cx| {
        if deadline.passed(clock) {
            return std::task::Poll::Ready(());
        }
        while tick.poll_tick(cx).is_ready() {}
        std::task::Poll::Pending
    })
}

#[cfg(test)]
mod tests {
    use std::pin::Pin;
    use std::sync::Mutex;
    use std::task::{Context, Poll, Waker};

    use mousse_net_core::identity::SoftwareKey;
    use mousse_net_core::pairing::AttemptId;
    use mousse_net_core::Millis;
    use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};

    use super::*;
    use crate::certs::CertManager;
    use crate::clock::ManualClock;
    use crate::rng::os_rng;
    use crate::tls::{self, TlsPolicy};

    const WAIT: Duration = Duration::from_secs(5);

    async fn within<T>(what: &str, fut: impl std::future::Future<Output = T>) -> T {
        tokio::time::timeout(WAIT, fut)
            .await
            .unwrap_or_else(|_| panic!("timed out: {what}"))
    }

    /// The test hook speaks an older minor (down to the build's oldest one,
    /// or only itself below that), and never the build's own or a newer one.
    #[cfg(debug_assertions)]
    #[test]
    fn the_test_hook_speaks_older_minors_only() {
        let local = VersionSupport::LOCAL;
        let older = test_version(local.minor - 1).expect("older minor");
        assert_eq!(
            (older.major, older.minor, older.oldest_minor),
            (
                local.major,
                local.minor - 1,
                local.oldest_minor.min(local.minor - 1)
            )
        );
        assert_eq!(test_version(local.minor), None);
        assert_eq!(test_version(local.minor + 1), None);
        assert_eq!(test_version(u64::MAX), None);
        let two_back = test_version(2).expect("older minor");
        assert_eq!((two_back.minor, two_back.oldest_minor), (2, 2));
    }

    /// A sleep moves the wall clock and the monotonic clock (which counts
    /// sleep, see `clock.rs`) together. A sleep past the cap ends the
    /// session whether the wall clock is set back before the sleep or
    /// after it.
    #[test]
    fn a_suspend_and_a_wall_clock_set_back_cannot_extend_the_cap() {
        const CAP: u64 = 3_600;
        for set_back_first in [false, true] {
            let clock = ManualClock::new();
            clock.freeze_mono();
            let deadline = Deadline::new(UnixTime(clock.now().secs() + CAP), &clock);
            assert!(!deadline.passed(&clock));
            let back = || clock.advance(-(CAP as i64) - 600);
            if set_back_first {
                back();
            }
            // Asleep past the cap.
            clock.advance(CAP as i64 + 60);
            clock.advance_mono((CAP + 60) * 1_000);
            if !set_back_first {
                back();
            }
            // The wall clock alone would not end it.
            assert!(clock.now() <= deadline.wall);
            assert!(deadline.passed(&clock), "set back first: {set_back_first}");
        }
    }

    /// Holds back everything our side writes while closed.
    #[derive(Clone, Default)]
    struct Valve(Arc<Mutex<(bool, Option<Waker>)>>);

    impl Valve {
        fn close(&self) {
            self.0.lock().unwrap().0 = true;
        }

        fn open(&self) {
            let waker = {
                let mut state = self.0.lock().unwrap();
                state.0 = false;
                state.1.take()
            };
            if let Some(waker) = waker {
                waker.wake();
            }
        }

        /// `Pending` while closed.
        fn wait(&self, cx: &Context<'_>) -> Poll<()> {
            let mut state = self.0.lock().unwrap();
            if state.0 {
                state.1 = Some(cx.waker().clone());
                Poll::Pending
            } else {
                Poll::Ready(())
            }
        }
    }

    struct HeldPipe {
        io: DuplexStream,
        valve: Valve,
    }

    impl AsyncRead for HeldPipe {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.io).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for HeldPipe {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            std::task::ready!(self.valve.wait(cx));
            Pin::new(&mut self.io).poll_write(cx, data)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            std::task::ready!(self.valve.wait(cx));
            Pin::new(&mut self.io).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.io).poll_shutdown(cx)
        }
    }

    /// Lets everything through. A `CODE_EXCHANGE` ends the flow the way a
    /// joiner's third failed attempt does: `CODE_ABORT`, then close.
    #[derive(Default)]
    struct OpenRole {
        /// Told what [`Role::on_gone`] was.
        gone: Option<oneshot::Sender<bool>>,
    }

    impl Role for OpenRole {
        fn on_start(&mut self, _out: &mut Outbox) {}

        fn check(&mut self, _traffic: Traffic, _message: Option<&ControlMessage>) -> Verdict {
            Verdict::Allow
        }

        fn on_control(&mut self, message: ControlMessage, out: &mut Outbox) {
            if let ControlMessage::CodeExchange { attempt, .. } = message {
                out.control.push(ControlMessage::CodeAbort {
                    attempt,
                    code: ErrorCode::PairingFailed,
                });
                out.close = Some(ErrorCode::AttemptsExhausted);
            }
        }

        fn may_open(&self) -> bool {
            true
        }

        fn on_closed(&mut self, _reason: &CloseReason) {}

        fn on_gone(&mut self, heard: bool) {
            if let Some(gone) = self.gone.take() {
                let _ = gone.send(heard);
            }
        }
    }

    /// The other end, writing and reading raw frames. Every frame received
    /// is kept, in order.
    struct Peer {
        tls: TlsStream<DuplexStream>,
        mux: Mux,
        inbuf: Vec<u8>,
        frames: Vec<Frame>,
    }

    impl Peer {
        async fn flush(&mut self) {
            while let Some(bytes) = self.mux.poll_transmit(Millis(0)) {
                self.tls.write_all(&bytes).await.unwrap();
            }
            self.tls.flush().await.unwrap();
        }

        /// Read until a received frame matches `until` (true) or the pipe
        /// ends (false).
        async fn read_until(&mut self, until: impl Fn(&Frame) -> bool) -> bool {
            let mut buf = [0u8; 16 * 1024];
            loop {
                while let Ok(Some((frame, used))) = decode_frame(&self.inbuf) {
                    let _ = self.mux.receive(&self.inbuf[..used], Millis(0));
                    self.inbuf.drain(..used);
                    let hit = until(&frame);
                    self.frames.push(frame);
                    if hit {
                        return true;
                    }
                }
                match self.tls.read(&mut buf).await {
                    Ok(0) | Err(_) => return false,
                    Ok(n) => self.inbuf.extend_from_slice(&buf[..n]),
                }
            }
        }
    }

    /// Our driver (caller side) and a raw peer over TLS on an in-memory
    /// pipe. Our deadline is `deadline_in` seconds from now.
    async fn connected(deadline_in: u64) -> (Connection, Peer, Valve, Arc<ManualClock>) {
        connected_with(deadline_in, StreamAdmission::new(&Limits::DEFAULT)).await
    }

    /// [`connected`], counting streams and received bytes in `streams`.
    async fn connected_with(
        deadline_in: u64,
        streams: Arc<StreamAdmission>,
    ) -> (Connection, Peer, Valve, Arc<ManualClock>) {
        connected_limits(deadline_in, Limits::DEFAULT, streams).await
    }

    /// [`connected_with`], with the connection's own `limits`.
    async fn connected_limits(
        deadline_in: u64,
        limits: Limits,
        streams: Arc<StreamAdmission>,
    ) -> (Connection, Peer, Valve, Arc<ManualClock>) {
        connected_probed(deadline_in, limits, streams, None).await
    }

    /// Both ends of one inner session get the same `conn_id`, from the
    /// handshake; another session between the same two keys gets another.
    #[tokio::test]
    async fn both_ends_derive_the_same_conn_id_and_each_session_its_own() {
        let clock = Arc::new(ManualClock::new());
        let cert = |clock: Arc<ManualClock>| {
            CertManager::new(Arc::new(SoftwareKey::generate(&mut os_rng())), clock)
                .current()
                .unwrap()
        };
        let (ours, theirs) = (cert(clock.clone()), cert(clock.clone()));
        let mut ids = Vec::new();
        for _ in 0..2 {
            let (a, b) = tokio::io::duplex(1 << 20);
            let (connected, accepted) = tokio::join!(
                tls::connect(
                    a,
                    &ours,
                    *theirs.identity(),
                    clock.clone(),
                    TlsPolicy::default()
                ),
                tls::accept(b, &theirs, clock.clone(), TlsPolicy::default()),
            );
            let (_, caller) = connected.unwrap();
            let (_, host) = accepted.unwrap();
            assert_eq!(caller.conn_id, host.conn_id);
            let shown = caller.conn_id.to_string();
            assert_eq!(shown.len(), 8);
            assert!(shown.bytes().all(|c| c.is_ascii_hexdigit()), "{shown}");
            ids.push(caller.conn_id);
        }
        assert_ne!(ids[0], ids[1]);
    }

    /// [`connected_limits`], watched by `probe` as a direct QUIC path.
    async fn connected_probed(
        deadline_in: u64,
        limits: Limits,
        streams: Arc<StreamAdmission>,
        probe: Option<PathProbe>,
    ) -> (Connection, Peer, Valve, Arc<ManualClock>) {
        connected_as(deadline_in, limits, streams, probe, OpenRole::default()).await
    }

    /// [`connected_probed`], with its role.
    async fn connected_as(
        deadline_in: u64,
        limits: Limits,
        streams: Arc<StreamAdmission>,
        probe: Option<PathProbe>,
        role: OpenRole,
    ) -> (Connection, Peer, Valve, Arc<ManualClock>) {
        let clock = Arc::new(ManualClock::new());
        let cert = |clock: Arc<ManualClock>| {
            CertManager::new(Arc::new(SoftwareKey::generate(&mut os_rng())), clock)
                .current()
                .unwrap()
        };
        let (ours, theirs) = (cert(clock.clone()), cert(clock.clone()));
        let (a, b) = tokio::io::duplex(1 << 20);
        let valve = Valve::default();
        let pipe = HeldPipe {
            io: a,
            valve: valve.clone(),
        };
        let (connected, accepted) = tokio::join!(
            tls::connect(
                pipe,
                &ours,
                *theirs.identity(),
                clock.clone(),
                TlsPolicy::default()
            ),
            tls::accept(b, &theirs, clock.clone(), TlsPolicy::default()),
        );
        let (tls, handshake) = connected.unwrap();
        let (peer_tls, _) = accepted.unwrap();
        let (cmd_tx, cmd_rx) = channel();
        let conn = spawn(
            Start {
                tls,
                side: MuxRole::Caller,
                conn: ConnectionId(1),
                peer: handshake.peer.identity,
                kx_group: handshake.kx_group,
                conn_id: handshake.conn_id,
                deadline: UnixTime(clock.now().0 + deadline_in),
                clock: clock.clone(),
                limits,
                streams,
                probe,
            },
            Box::new(role),
            cmd_tx,
            cmd_rx,
        );
        let mut peer = Peer {
            tls: peer_tls,
            mux: Mux::new(MuxRole::Host, Millis(0)),
            inbuf: Vec::new(),
            frames: Vec::new(),
        };
        let hello = ControlMessage::Hello {
            major_version: VersionSupport::LOCAL.major,
            minor_version: VersionSupport::LOCAL.minor,
        };
        peer.mux.send_control(hello.encode()).unwrap();
        peer.flush().await;
        assert!(
            within(
                "our HELLO",
                peer.read_until(|f| matches!(f, Frame::Control { .. }))
            )
            .await
        );
        (conn, peer, valve, clock)
    }

    fn data_of(frames: &[Frame]) -> Vec<&[u8]> {
        frames
            .iter()
            .filter_map(|f| match f {
                Frame::Data { payload, .. } => Some(payload.as_slice()),
                _ => None,
            })
            .collect()
    }

    /// A close counts as heard only when the `GOAWAY` went out and the peer
    /// closed after it: not when the peer is cut off first, nor when nothing
    /// could be written, nor when the peer closed for a reason of its own.
    #[tokio::test]
    async fn a_close_counts_as_heard_only_when_the_peer_closed_after_it() {
        for (peer_reads, pipe_takes, peer_closes) in [
            (true, true, false),
            (false, true, false),
            (false, false, false),
            (false, true, true),
        ] {
            let (tx, rx) = oneshot::channel();
            let role = OpenRole { gone: Some(tx) };
            let limits = Limits::DEFAULT;
            let streams = StreamAdmission::new(&limits);
            let (conn, mut peer, valve, _clock) =
                connected_as(3_600, limits, streams, None, role).await;
            if !pipe_takes {
                valve.close();
            }
            if peer_reads {
                conn.close(ErrorCode::NotPaired);
                let goaway = |f: &Frame| matches!(f, Frame::GoAway { .. });
                assert!(within("the GOAWAY", peer.read_until(goaway)).await);
                peer.tls.shutdown().await.unwrap();
            } else {
                conn.close(ErrorCode::NotPaired);
                conn.closed().await;
                if peer_closes {
                    peer.mux.close(ErrorCode::NoError);
                    peer.flush().await;
                    peer.tls.shutdown().await.unwrap();
                }
                drop(peer);
            }
            let heard = within("the end", rx).await.unwrap();
            assert_eq!(
                heard, peer_reads,
                "reads {peer_reads}, takes {pipe_takes}, closes {peer_closes}"
            );
        }
    }

    /// A driver over `tls`, and what its role is told at the end.
    fn driven<P: Pipe>(
        tls: TlsStream<P>,
        shake: tls::Handshake,
        side: MuxRole,
        clock: &Arc<ManualClock>,
    ) -> (Connection, oneshot::Receiver<bool>) {
        let (tx, rx) = oneshot::channel();
        let (cmd_tx, cmd_rx) = channel();
        let start = Start {
            tls,
            side,
            conn: ConnectionId(1),
            peer: shake.peer.identity,
            kx_group: shake.kx_group,
            conn_id: shake.conn_id,
            deadline: UnixTime(clock.now().0 + 3_600),
            clock: clock.clone(),
            limits: Limits::DEFAULT,
            streams: StreamAdmission::new(&Limits::DEFAULT),
            probe: None,
        };
        let role = Box::new(OpenRole { gone: Some(tx) });
        (spawn(start, role, cmd_tx, cmd_rx), rx)
    }

    /// One end refuses the other, which at the same moment closes because it
    /// is done: neither heard the other. When only the first closes, it was
    /// heard.
    #[tokio::test]
    async fn closes_that_cross_are_not_heard() {
        for cross in [true, false] {
            let clock = Arc::new(ManualClock::new());
            let cert = || {
                let key = Arc::new(SoftwareKey::generate(&mut os_rng()));
                CertManager::new(key, clock.clone()).current().unwrap()
            };
            let (ours, theirs) = (cert(), cert());
            let (io, other) = tokio::io::duplex(1 << 20);
            let valve = Valve::default();
            let pipe = HeldPipe {
                io,
                valve: valve.clone(),
            };
            let policy = TlsPolicy::default;
            let (connected, accepted) = tokio::join!(
                tls::connect(pipe, &ours, *theirs.identity(), clock.clone(), policy()),
                tls::accept(other, &theirs, clock.clone(), policy()),
            );
            let (tls, shake) = connected.unwrap();
            let (refuses, heard) = driven(tls, shake, MuxRole::Caller, &clock);
            let (tls, shake) = accepted.unwrap();
            let (leaves, other_heard) = driven(tls, shake, MuxRole::Host, &clock);
            assert!(refuses.hello_minor().await.is_some());
            assert!(leaves.hello_minor().await.is_some());
            if cross {
                valve.close();
            }
            refuses.close(ErrorCode::NotPaired);
            if cross {
                leaves.close(ErrorCode::NoError);
                tokio::time::sleep(Duration::from_millis(50)).await;
                valve.open();
            }
            // Control `crossing-close-counts`.
            assert_eq!(within("the end", heard).await.unwrap(), !cross);
            assert!(!within("the other end", other_heard).await.unwrap());
            let why = if cross {
                CloseReason::Local(ErrorCode::NoError)
            } else {
                CloseReason::Peer(ErrorCode::NotPaired)
            };
            assert_eq!(leaves.closed().await, why, "cross {cross}");
        }
    }

    /// A clock that jumps past either deadline while nothing is due, as
    /// after a sleep: the connection closes with `CERT_EXPIRED` at the next
    /// recheck, with no traffic and no timer set for that moment.
    #[tokio::test]
    async fn a_jump_past_either_deadline_closes_at_the_next_recheck() {
        for wall in [true, false] {
            let (conn, mut peer, _valve, clock) = connected(3_600).await;
            if wall {
                clock.advance(3_602);
            } else {
                // Setting the wall clock back does not help either.
                clock.advance(-7_200);
                clock.advance_mono(3_601_000);
            }
            assert!(
                within(
                    "GOAWAY",
                    peer.read_until(|f| matches!(f, Frame::GoAway { .. }))
                )
                .await,
                "wall: {wall}"
            );
            assert_eq!(
                within("closed", conn.closed()).await,
                CloseReason::Local(ErrorCode::CertExpired),
                "wall: {wall}"
            );
        }
    }

    #[tokio::test]
    async fn wake_uses_a_new_challenge_and_one_liveness_deadline() {
        let (conn, mut peer, _valve, clock) = connected(3_600).await;
        clock.freeze_mono();
        let ping = conn.ping(Duration::from_millis(100));
        let read = peer.read_until(|f| matches!(f, Frame::Ping { .. }));
        let (answered, sent) = within("first challenge", async { tokio::join!(ping, read) }).await;
        assert!(!answered && sent);
        let Some(Frame::Ping { opaque: stale }) = peer.frames.last().cloned() else {
            panic!("missing first challenge");
        };

        conn.probe_after_change(Duration::from_millis(500));
        conn.probe_after_change(Duration::from_millis(500));
        assert!(
            within(
                "wake challenge",
                peer.read_until(|f| matches!(f, Frame::Ping { .. }))
            )
            .await
        );
        assert!(matches!(peer.frames.last(), Some(Frame::Ping { opaque }) if *opaque != stale));

        peer.tls
            .write_all(&Frame::Pong { opaque: stale }.encode())
            .await
            .unwrap();
        peer.tls.flush().await.unwrap();
        after_mono(&clock, 501).await;
        assert_eq!(
            within("wake close", conn.closed()).await,
            CloseReason::Unresponsive
        );
    }

    #[tokio::test]
    async fn a_ping_is_true_only_when_the_peer_answers_in_time() {
        let (conn, mut peer, _valve, _clock) = connected(3_600).await;
        let asked = conn.ping(Duration::from_secs(5));
        let answer = async {
            assert!(peer.read_until(|f| matches!(f, Frame::Ping { .. })).await);
            // Reading the PING queued the PONG.
            peer.flush().await;
        };
        let (answered, ()) = within("the ping", async { tokio::join!(asked, answer) }).await;
        assert!(answered);

        // The peer reads the next PING and never answers.
        let asked = conn.ping(Duration::from_millis(200));
        let ignore = async {
            assert!(peer.read_until(|f| matches!(f, Frame::Ping { .. })).await);
        };
        let (answered, ()) = within("the ping", async { tokio::join!(asked, ignore) }).await;
        assert!(!answered);

        conn.close(ErrorCode::NoError);
        assert!(
            !within(
                "a ping on a closed connection",
                conn.ping(Duration::from_secs(5))
            )
            .await
        );
    }

    #[tokio::test]
    async fn a_later_hello_is_ignored_whatever_it_holds() {
        let (conn, mut peer, _valve, _clock) = connected(3_600).await;
        // The peer's first HELLO was accepted; these must change nothing,
        // not even one naming another major version.
        for (major_version, minor_version) in [
            (VersionSupport::LOCAL.major, VersionSupport::LOCAL.minor),
            (VersionSupport::LOCAL.major + 1, 0),
        ] {
            let hello = ControlMessage::Hello {
                major_version,
                minor_version,
            };
            peer.mux.send_control(hello.encode()).unwrap();
        }
        peer.flush().await;
        // The connection still carries streams afterwards.
        let stream = within(
            "open",
            conn.open_stream(PriorityClass::Interactive, "terminal"),
        )
        .await
        .unwrap();
        stream.writer.write(b"after").await.unwrap();
        assert!(within("data", peer.read_until(|f| matches!(f, Frame::Data { .. }))).await);
        assert!(
            !peer
                .frames
                .iter()
                .any(|f| matches!(f, Frame::GoAway { .. })),
            "{:?}",
            peer.frames
        );
        assert!(!matches!(conn.status(), ConnStatus::Closed(_)));
    }

    #[tokio::test]
    async fn a_closing_step_sends_its_message_then_one_goaway() {
        let (conn, mut peer, _valve, _clock) = connected(3_600).await;
        let attempt = AttemptId([7; 16]);
        let exchange = ControlMessage::CodeExchange {
            attempt,
            payload: vec![1; 32],
        };
        peer.mux.send_control(exchange.encode()).unwrap();
        peer.flush().await;
        let from = peer.frames.len();
        assert!(
            within(
                "GOAWAY",
                peer.read_until(|f| matches!(f, Frame::GoAway { .. }))
            )
            .await
        );
        let abort = ControlMessage::CodeAbort {
            attempt,
            code: ErrorCode::PairingFailed,
        };
        assert_eq!(
            peer.frames[from..],
            [
                Frame::Control {
                    payload: abort.encode()
                },
                Frame::GoAway {
                    code: ErrorCode::AttemptsExhausted
                },
            ]
        );
        assert!(!within("the end", peer.read_until(|_| true)).await);
        assert_eq!(
            within("closed", conn.closed()).await,
            CloseReason::Local(ErrorCode::AttemptsExhausted)
        );
    }

    #[tokio::test]
    async fn a_write_still_waiting_on_the_pipe_at_the_deadline_never_sends_its_data() {
        let (conn, mut peer, valve, clock) = connected(60).await;
        let stream = conn
            .open_stream(PriorityClass::Interactive, "terminal")
            .await
            .unwrap();
        stream.writer.write(b"early").await.unwrap();
        assert!(
            within(
                "early data",
                peer.read_until(|f| matches!(f, Frame::Data { .. }))
            )
            .await
        );

        // In the deadline second the app writes, but the pipe takes nothing:
        // the write waits.
        clock.freeze_at(conn.deadline());
        valve.close();
        stream.writer.write(b"late").await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!matches!(conn.status(), ConnStatus::Closed(_)));

        // The deadline passes while it waits; then the pipe would take it.
        clock.freeze_at(UnixTime(conn.deadline().0 + 1));
        assert_eq!(
            within("closed", conn.closed()).await,
            CloseReason::Local(ErrorCode::CertExpired)
        );
        valve.open();
        let from = peer.frames.len();
        assert!(!within("the end", peer.read_until(|_| false)).await);
        assert!(
            data_of(&peer.frames[from..]).is_empty(),
            "data went out after the deadline: {:?}",
            &peer.frames[from..]
        );
    }

    #[tokio::test]
    async fn credit_due_while_the_pipe_is_full_is_not_sent_after_the_peers_fin() {
        let (conn, mut peer, valve, _clock) = connected(3_600).await;
        let mut stream = conn
            .open_stream(PriorityClass::Interactive, "terminal")
            .await
            .unwrap();
        let id = stream.id();
        stream.writer.write(b"open").await.unwrap();
        assert!(
            within(
                "the open",
                peer.read_until(|f| matches!(f, Frame::Data { .. }))
            )
            .await
        );

        // Our writer waits on the pipe with a frame of its own.
        valve.close();
        stream.writer.write(b"held").await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        // The app reads more than a credit batch, so a CREDIT is due...
        let sent = vec![0u8; 70_000];
        peer.mux.send(id, &sent).unwrap();
        peer.flush().await;
        let mut read = 0;
        while read < sent.len() {
            read += within("the peer's data", stream.reader.read())
                .await
                .unwrap()
                .unwrap()
                .len();
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        // ...and the peer finishes the stream before it could go out.
        peer.mux.finish(id).unwrap();
        peer.flush().await;
        assert_eq!(within("the FIN", stream.reader.read()).await.unwrap(), None);

        valve.open();
        stream.writer.finish();
        let from = peer.frames.len();
        assert!(
            within(
                "our FIN",
                peer.read_until(|f| matches!(f, Frame::Fin { .. }))
            )
            .await
        );
        let after = &peer.frames[from..];
        assert_eq!(data_of(after), [b"held".as_slice()]);
        assert!(
            !after
                .iter()
                .any(|f| matches!(f, Frame::Credit { stream, .. } if *stream == id)),
            "credit after the FIN: {after:?}"
        );
    }

    /// A fence asked for after a close is answered only once nothing
    /// queued before the close can leave: while the writer holds a frame
    /// on a full pipe it waits, and after it only that frame goes out;
    /// what was still queued behind it never does. The handle reads closing
    /// from the moment the close is asked for.
    #[tokio::test]
    async fn a_fence_after_a_close_waits_for_the_frame_in_flight_and_nothing_queued_leaves() {
        let (conn, mut peer, valve, _clock) = connected(3_600).await;
        let stream = conn
            .open_stream(PriorityClass::Interactive, "terminal")
            .await
            .unwrap();
        stream.writer.write(b"open").await.unwrap();
        assert!(
            within(
                "the open",
                peer.read_until(|f| matches!(f, Frame::Data { .. }))
            )
            .await
        );
        assert!(!conn.is_closing());

        // The writer waits on the pipe with "held"; "queued" waits in the
        // mux behind it.
        valve.close();
        stream.writer.write(b"held").await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        stream.writer.write(b"queued").await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        conn.close(ErrorCode::Cancelled);
        assert!(conn.is_closing());
        let fence = conn.fence();
        tokio::pin!(fence);
        assert!(
            tokio::time::timeout(Duration::from_millis(200), &mut fence)
                .await
                .is_err(),
            "the fence was answered while a frame was still held"
        );
        valve.open();
        within("the fence", fence).await;

        let from = peer.frames.len();
        assert!(
            within(
                "the GOAWAY",
                peer.read_until(|f| matches!(f, Frame::GoAway { .. }))
            )
            .await
        );
        assert_eq!(data_of(&peer.frames[from..]), [b"held".as_slice()]);
    }

    /// A fence asked for after a stream's reset, on a connection that
    /// stays: it waits for the frame being written, nothing more of that
    /// stream leaves, and the other streams go on. Control
    /// `role-edit-unfenced`.
    #[tokio::test]
    async fn a_fence_after_a_reset_waits_for_the_frame_in_flight_and_the_connection_stays() {
        let (conn, mut peer, valve, _clock) = connected(3_600).await;
        let open = |label| conn.open_stream(PriorityClass::Interactive, label);
        let ended = open("mousse-grants").await.unwrap();
        let stays = open("terminal").await.unwrap();
        for stream in [&ended, &stays] {
            stream.writer.write(b"open").await.unwrap();
        }
        let opened = |peer: &Peer| data_of(&peer.frames).len() == 2;
        while !opened(&peer) {
            let got = within(
                "the opens",
                peer.read_until(|f| matches!(f, Frame::Data { .. })),
            );
            assert!(got.await);
        }

        valve.close();
        ended.writer.write(b"held").await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        ended.writer.write(b"queued").await.unwrap();
        stays.writer.write(b"other").await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        ended.writer.reset(ErrorCode::Cancelled);
        let fence = conn.fence();
        tokio::pin!(fence);
        assert!(
            tokio::time::timeout(Duration::from_millis(200), &mut fence)
                .await
                .is_err(),
            "the fence was answered while a frame was still held"
        );
        let from = peer.frames.len();
        valve.open();
        within("the fence", fence).await;
        stays.writer.write(b"last").await.unwrap();
        let last = |f: &Frame| matches!(f, Frame::Data { payload, .. } if payload == b"last");
        assert!(within("the other stream", peer.read_until(last)).await);
        assert_eq!(
            data_of(&peer.frames[from..]),
            [b"held".as_slice(), b"other", b"last"]
        );
        assert!(!conn.is_closing());
    }

    /// The peer's `GOAWAY` makes the handle read closing: nobody here
    /// called [`Connection::close`].
    #[tokio::test]
    async fn the_peers_goaway_reads_as_closing_at_once() {
        let (conn, mut peer, _valve, _clock) = connected(3_600).await;
        assert!(!conn.is_closing());
        peer.mux.close(ErrorCode::NoError);
        peer.flush().await;
        within("closing", async {
            while !conn.is_closing() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
    }

    /// A stream this side opened, on which the peer sent bytes that wait
    /// for the reader.
    async fn with_bytes_waiting() -> (Connection, Peer, MuxStream) {
        let (conn, mut peer, _valve, _clock) = connected(3_600).await;
        let stream = answered(&conn, &mut peer).await;
        peer.mux.send(stream.id(), b"late").unwrap();
        peer.flush().await;
        queued(&stream.reader.rx).await;
        (conn, peer, stream)
    }

    /// A stream this side opened, once the peer knows it.
    async fn answered(conn: &Connection, peer: &mut Peer) -> MuxStream {
        let stream = conn
            .open_stream(PriorityClass::Interactive, "terminal")
            .await
            .unwrap();
        stream.writer.write(b"open").await.unwrap();
        let open = peer.read_until(|f| matches!(f, Frame::Data { .. }));
        assert!(within("the open", open).await);
        stream
    }

    /// Once the driver put bytes in `rx`. It runs only while this waits.
    async fn queued(rx: &RxQueue) {
        within("the bytes", async {
            while rx.lock().chunks.is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await;
    }

    fn assert_closed(read: Result<Option<Vec<u8>>, NetError>, want: ErrorCode) {
        assert!(
            matches!(&read, Err(NetError::Closed(CloseReason::Local(code))) if *code == want),
            "{read:?}"
        );
    }

    /// A read waits, bytes come in for it, and this side closes before the
    /// read wakes: it ends with the close and gives none of them.
    #[tokio::test]
    async fn a_read_already_waiting_at_a_close_gives_nothing() {
        let (conn, mut peer, _valve, _clock) = connected(3_600).await;
        let mut stream = answered(&conn, &mut peer).await;
        let (id, rx) = (stream.id(), stream.reader.rx.clone());
        let mut read = Box::pin(stream.reader.read());
        let first =
            std::future::poll_fn(|cx| Poll::Ready(std::future::Future::poll(read.as_mut(), cx)))
                .await;
        assert!(first.is_pending(), "{first:?}");
        peer.mux.send(id, b"late").unwrap();
        peer.flush().await;
        queued(&rx).await;
        conn.close(ErrorCode::Cancelled);
        assert_closed(within("the read", read).await, ErrorCode::Cancelled);
    }

    /// The host closes a connection through its driver's commands (a grant
    /// removed, a way taken away). That stops the streams when the command
    /// is sent, not when the driver gets to it.
    #[tokio::test]
    async fn a_close_command_silences_the_streams_before_the_driver_runs() {
        let (conn, _peer, mut stream) = with_bytes_waiting().await;
        assert_eq!(conn.closed_here(), None);
        let _ = conn.cmd.send(Cmd::Close(ErrorCode::GrantRevoked));
        assert_eq!(conn.closed_here(), Some(ErrorCode::GrantRevoked));
        assert_eq!(stream.reader.take_queued(4), None);
        assert!(!stream.reader.wait_queued(4, |_| true).await);
        assert_closed(stream.reader.read().await, ErrorCode::GrantRevoked);
    }

    /// The peer closed first, so the connection was closing already: bytes
    /// that came before are still read, until this side closes it too.
    #[tokio::test]
    async fn a_close_after_the_peers_goaway_still_silences_the_streams() {
        let (conn, mut peer, mut stream) = with_bytes_waiting().await;
        peer.mux.send(stream.id(), b"r").unwrap();
        peer.mux.close(ErrorCode::Cancelled);
        peer.flush().await;
        within("the GOAWAY", async {
            while !conn.is_closing() {
                tokio::task::yield_now().await;
            }
        })
        .await;
        assert_eq!(conn.closed_here(), None);
        assert_eq!(stream.reader.take_queued(1).as_deref(), Some(&b"l"[..]));
        conn.close(ErrorCode::GrantRevoked);
        assert_closed(stream.reader.read().await, ErrorCode::GrantRevoked);
    }

    /// A close waits for a live permit held elsewhere: until the permit
    /// is dropped the connection reads as live, and afterwards no permit
    /// is given.
    #[tokio::test]
    async fn a_close_waits_for_the_live_permit_held() {
        let (conn, _peer, _valve, _clock) = connected(3_600).await;
        let conn = Arc::new(conn);
        let permit = conn.live_permit().expect("live");
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let closer = {
            let conn = conn.clone();
            std::thread::spawn(move || {
                conn.close(ErrorCode::Cancelled);
                let _ = done_tx.send(());
            })
        };
        assert!(
            done_rx.recv_timeout(Duration::from_millis(300)).is_err(),
            "the close went through while a permit was held"
        );
        assert!(!conn.is_closing());
        drop(permit);
        closer.join().unwrap();
        assert!(conn.is_closing());
        assert!(conn.live_permit().is_none());
    }

    /// The peer finishes its half, then resets the stream while this side's
    /// half is open and idle: the reader still learns of the reset, so
    /// whoever holds the stream can let it and its credit go.
    #[tokio::test]
    async fn a_reset_after_the_peers_fin_reaches_the_reader() {
        let (conn, mut peer, _valve, _clock) = connected(3_600).await;
        let mut stream = conn
            .open_stream(PriorityClass::Interactive, "terminal")
            .await
            .unwrap();
        let id = stream.id();
        stream.writer.write(b"open").await.unwrap();
        assert!(
            within(
                "the open",
                peer.read_until(|f| matches!(f, Frame::Data { .. }))
            )
            .await
        );
        peer.mux.finish(id).unwrap();
        peer.flush().await;
        assert_eq!(within("the FIN", stream.reader.read()).await.unwrap(), None);
        // The driver runs on with the stream half open.
        tokio::time::sleep(Duration::from_millis(100)).await;

        peer.mux.reset(id, ErrorCode::Cancelled).unwrap();
        peer.flush().await;
        assert_eq!(
            within("the reset", stream.reader.reset_by_peer()).await,
            ErrorCode::Cancelled
        );
    }

    /// This side resets a stream with a code and lets its reader go while
    /// DATA from the peer is in flight. Whichever the driver takes first,
    /// the reset or the DATA, the peer gets that code, never `CANCELLED`.
    /// The driver picks between them at random, so the race is run on many
    /// streams.
    #[tokio::test]
    async fn data_in_flight_at_a_local_reset_gets_the_resets_code() {
        let (conn, mut peer, _valve, _clock) = connected(3_600).await;
        for _ in 0..32 {
            let stream = conn
                .open_stream(PriorityClass::Interactive, "terminal")
                .await
                .unwrap();
            let id = stream.id();
            stream.writer.write(b"open").await.unwrap();
            assert!(
                within(
                    "the open",
                    peer.read_until(|f| matches!(f, Frame::Data { stream, .. } if *stream == id))
                )
                .await
            );
            // The peer's DATA waits in the pipe while, before the driver
            // runs again (one thread), this side resets and drops the stream.
            peer.mux.send(id, b"late").unwrap();
            peer.flush().await;
            stream.writer.reset(ErrorCode::GrantRevoked);
            drop(stream);
            assert!(
                within(
                    "the reset",
                    peer.read_until(|f| matches!(f, Frame::Reset { stream, .. } if *stream == id))
                )
                .await
            );
            let codes: Vec<ErrorCode> = peer
                .frames
                .iter()
                .filter_map(|f| match f {
                    Frame::Reset { stream, code } if *stream == id => Some(*code),
                    _ => None,
                })
                .collect();
            assert_eq!(
                codes,
                [ErrorCode::GrantRevoked],
                "late DATA changed the reset's code"
            );
        }
    }

    /// A connection whose stream admission comes from another configuration
    /// than its own limits (as `Caller::use_stream_admission` and
    /// `HostConfig::streams` allow): its mux keeps room for every place the
    /// admission gives, so a peer filling the app's places still opens bot
    /// streams, and the admission's caps still refuse the rest.
    #[tokio::test]
    async fn the_mux_keeps_room_for_every_place_of_a_shared_admission() {
        let own = |pairs: &[(&str, u64)]| Limits::DEFAULT.with_overrides(pairs).unwrap();
        // The connection's own limits: 1 app + 1 bot + 1 engine place, and
        // a mux that keeps 3 peer streams.
        let limits = own(&[
            ("STREAMS_PER_CONNECTION", 1),
            ("BOT_STREAMS_PER_CONNECTION", 1),
            ("OWN_STREAMS_PER_CONNECTION", 1),
            ("MAX_PEER_STREAMS", 3),
        ]);
        // The admission it is given: 2 app + 2 bot + 1 engine place.
        let admission = StreamAdmission::new(&own(&[
            ("STREAMS_PER_CONNECTION", 2),
            ("BOT_STREAMS_PER_CONNECTION", 2),
            ("OWN_STREAMS_PER_CONNECTION", 1),
        ]));
        let (conn, mut peer, _valve, _clock) =
            connected_limits(3_600, limits, admission.clone()).await;
        for label in [
            "mousse.sub",
            "mousse.sub",
            "mousse.botsub",
            "mousse.botview",
        ] {
            peer.mux
                .open_stream(PriorityClass::Interactive, label)
                .unwrap();
        }
        peer.flush().await;
        for n in 0..4 {
            let s = within(&format!("stream {n}"), conn.accept_stream())
                .await
                .unwrap();
            assert_eq!(
                s.label(),
                [
                    "mousse.sub",
                    "mousse.sub",
                    "mousse.botsub",
                    "mousse.botview"
                ][n]
            );
        }
        assert_eq!(admission.open_streams(), 2);
        assert_eq!(admission.bot_streams(), 2);
        // Past the admission's own caps, opens are still refused.
        let extra = peer
            .mux
            .open_stream(PriorityClass::Interactive, "mousse.botrpc")
            .unwrap();
        peer.flush().await;
        assert!(
            within(
                "the refusal",
                peer.read_until(|f| matches!(
                    f,
                    Frame::Reset { stream, code: ErrorCode::RefusedStream } if *stream == extra
                ))
            )
            .await
        );
    }

    #[tokio::test]
    async fn grown_app_streams_leave_credit_for_all_other_rooms() {
        let admission = StreamAdmission::new(&Limits::DEFAULT);
        let (conn, mut peer, _valve, _clock) = connected_with(3_600, admission.clone()).await;
        for _ in 0..14 {
            peer.mux
                .open_stream(PriorityClass::Bulk, "mousse.blob")
                .unwrap();
        }
        peer.flush().await;
        let mut app = Vec::new();
        for _ in 0..14 {
            app.push(within("App open", conn.accept_stream()).await.unwrap());
        }
        let data = vec![0; 64 * 1024];
        for stream in &mut app {
            let id = stream.id();
            for _ in 0..4 {
                peer.mux.send(id, &data).unwrap();
                peer.flush().await;
                let mut read = 0;
                while read < data.len() {
                    read += within("App DATA", stream.reader.read())
                        .await
                        .unwrap()
                        .unwrap()
                        .len();
                }
                assert!(
                    within(
                        "App credit",
                        peer.read_until(|f| matches!(
                            f, Frame::Credit { stream, .. } if *stream == id
                        ))
                    )
                    .await
                );
            }
        }
        assert!(
            peer.mux.send_credit(app[0].id()).unwrap()
                > u64::from(mousse_net_core::mux::INITIAL_CREDIT)
        );
        for label in ["mousse.botrpc", "mousse.hello", "mousse-punch"] {
            let local = conn
                .open_stream(PriorityClass::Interactive, label)
                .await
                .unwrap();
            let id = local.id();
            assert!(
                within(
                    "local room open",
                    peer.read_until(|f| matches!(
                        f, Frame::Open { stream, .. } if *stream == id
                    ))
                )
                .await
            );
            peer.mux
                .open_stream(PriorityClass::Interactive, label)
                .unwrap();
            peer.flush().await;
            let incoming = within("peer room open", conn.accept_stream())
                .await
                .unwrap();
            assert_eq!(incoming.label(), label);
        }
        let extra = peer
            .mux
            .open_stream(PriorityClass::Bulk, "mousse.blob")
            .unwrap();
        peer.flush().await;
        assert!(
            within(
                "App receive budget refusal",
                peer.read_until(|f| matches!(
                    f, Frame::Reset { stream, code: ErrorCode::RefusedStream } if *stream == extra
                ))
            )
            .await
        );
        assert_eq!(admission.refused_streams(), 1);
    }

    /// A peer splitting its data into one-byte DATA frames while nobody
    /// reads: the frames share receive buffers, so what waits costs about
    /// its bytes, not an allocation per frame. Every byte still arrives in
    /// order.
    #[tokio::test]
    async fn tiny_data_frames_share_receive_buffers() {
        const FRAMES: usize = 100_000;
        let admission = StreamAdmission::new(&Limits::DEFAULT);
        let (conn, mut peer, _valve, _clock) = connected_with(3_600, admission.clone()).await;
        let mut stream = conn
            .open_stream(PriorityClass::Interactive, "terminal")
            .await
            .unwrap();
        let id = stream.id();
        stream.writer.write(b"open").await.unwrap();
        assert!(
            within(
                "the open",
                peer.read_until(|f| matches!(f, Frame::Data { .. }))
            )
            .await
        );
        let mut wire = Vec::new();
        for i in 0..FRAMES {
            peer.mux.send(id, &[i as u8]).unwrap();
            while let Some(frame) = peer.mux.poll_transmit(Millis(0)) {
                wire.extend_from_slice(&frame);
            }
        }
        peer.tls.write_all(&wire).await.unwrap();
        peer.tls.flush().await.unwrap();
        within("every byte queued", async {
            while admission.queued_bytes() < FRAMES as u64 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await;

        let chunk = Limits::DEFAULT.io().rx_chunk_bytes();
        let held = admission.held_bytes();
        let bound = FRAMES as u64 + 2 * chunk;
        assert!(
            held <= bound,
            "{held} bytes held for {FRAMES} bytes, bound {bound}"
        );
        assert!(admission.peak_held_bytes() <= bound);

        let mut got = Vec::new();
        while got.len() < FRAMES {
            got.extend(
                within("a read", stream.reader.read())
                    .await
                    .unwrap()
                    .unwrap(),
            );
        }
        let want: Vec<u8> = (0..FRAMES).map(|i| i as u8).collect();
        assert!(got == want, "the bytes differ");
        assert_eq!(admission.queued_bytes(), 0);
        assert_eq!(admission.held_bytes(), 0);
    }

    /// A fake QUIC path: its ACK counter moves only when the test says.
    #[derive(Clone, Default)]
    struct FakePath(
        Arc<std::sync::atomic::AtomicU64>,
        Arc<std::sync::atomic::AtomicU64>,
        Arc<Mutex<(Duration, Duration)>>,
    );

    impl FakePath {
        fn probe(&self) -> PathProbe {
            let me = self.clone();
            PathProbe::new(move || {
                let (rtt, min_rtt) = *me.2.lock().unwrap();
                PathStats {
                    acks: me.0.load(std::sync::atomic::Ordering::SeqCst),
                    sent: me.1.load(std::sync::atomic::Ordering::SeqCst),
                    rtt,
                    min_rtt,
                }
            })
        }

        fn ack(&self) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }

        fn send(&self) {
            self.1.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_requested_quic_ping_follows_pending_writes_without_waiting_for_transport_acks() {
        let path = FakePath::default();
        let (conn, mut peer, _valve) = quic_path(&path).await;
        let stream = conn
            .open_stream(PriorityClass::Interactive, "rpc")
            .await
            .unwrap();
        path.send();
        stream.writer.write(b"before ping").await.unwrap();

        let ping = tokio::spawn(async move { conn.ping(Duration::from_millis(100)).await });
        assert!(peer.read_until(|f| matches!(f, Frame::Ping { .. })).await);
        assert_eq!(data_of(&peer.frames), [b"before ping".as_slice()]);
        peer.flush().await;
        assert!(ping.await.unwrap());
    }

    const DEAD_PATH_MS: u64 = 500;

    async fn quic_path(path: &FakePath) -> (Connection, Peer, Valve) {
        let limits = Limits::DEFAULT
            .with_overrides(&[("QUIC_DEAD_PATH_MS", DEAD_PATH_MS)])
            .unwrap();
        let (conn, peer, valve, _clock) = quic_path_limits(path, limits).await;
        (conn, peer, valve)
    }

    /// [`quic_path`] with the connection's own `limits`, and its clock.
    async fn quic_path_limits(
        path: &FakePath,
        limits: Limits,
    ) -> (Connection, Peer, Valve, Arc<ManualClock>) {
        let (conn, mut peer, valve, clock) = connected_probed(
            3_600,
            limits,
            StreamAdmission::new(&limits),
            Some(path.probe()),
        )
        .await;
        // The peer's frames after our HELLO clear any watchdog the HELLO
        // armed: from here the path is idle.
        peer.mux.ping();
        peer.flush().await;
        assert!(within("PONG", peer.read_until(|f| matches!(f, Frame::Pong { .. }))).await);
        // Our PONG armed it again; a frame from the peer clears it.
        peer.mux
            .send_control(
                ControlMessage::Hello {
                    major_version: VersionSupport::LOCAL.major,
                    minor_version: VersionSupport::LOCAL.minor,
                }
                .encode(),
            )
            .unwrap();
        peer.flush().await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        // The transport acknowledges what our side sent meanwhile (its
        // HELLO and PONG), as quinn would.
        path.send();
        path.ack();
        tokio::time::sleep(Duration::from_millis(30)).await;
        (conn, peer, valve, clock)
    }

    /// Data sent on a QUIC path that gets no acknowledgement closes it as
    /// unresponsive within the dead-path time, long before the mux's own
    /// liveness would, and without the close linger even while
    /// the writer is stuck on a pipe that takes nothing. Fails under
    /// `quic-no-dead-path` and `quic-dead-path-lingers`.
    #[tokio::test]
    async fn dead_path_no_acks_closes_within_the_dead_path_time() {
        let path = FakePath::default();
        let (conn, _peer, valve) = quic_path(&path).await;
        // The path is a black hole: nothing leaves, nothing is acknowledged.
        valve.close();
        let stream = within(
            "open",
            conn.open_stream(PriorityClass::Interactive, "terminal"),
        )
        .await
        .unwrap();
        let started = Instant::now();
        let writer = stream.writer;
        tokio::spawn(async move { writer.write(&vec![7; 100_000]).await });
        let reason = tokio::time::timeout(Duration::from_millis(DEAD_PATH_MS + 700), conn.closed())
            .await
            .expect("still open past the dead-path time");
        assert_eq!(reason, CloseReason::Unresponsive);
        let took = started.elapsed();
        assert!(
            took < Duration::from_millis(DEAD_PATH_MS + 700),
            "closed after {took:?}"
        );
    }

    #[tokio::test]
    async fn quic_bulk_in_flight_uses_ack_progress_without_mux_pings() {
        let path = FakePath::default();
        let (conn, mut peer, valve, clock) = quic_path_limits(&path, liveness_limits()).await;
        clock.freeze_mono();
        let stream = conn.open_stream(PriorityClass::Bulk, "file").await.unwrap();
        stream.writer.write(&vec![7; 128 << 10]).await.unwrap();
        assert!(
            within(
                "first bulk frame",
                peer.read_until(|f| matches!(f, Frame::Data { .. }))
            )
            .await
        );

        // Quinn is still draining the transfer. No return mux frames can
        // reach this side, but the transport keeps acknowledging packets.
        valve.close();
        let writer = tokio::spawn(async move { stream.writer.write(&vec![8; 1 << 20]).await });
        for _ in 0..4 {
            path.send();
            path.ack();
            after_mono(&clock, 5_000).await;
            assert!(!conn.is_closing(), "{:?}", conn.status());
        }

        // Remove ACK progress without changing the writer's backlog.
        assert_eq!(
            within("black-holed transfer closes", conn.closed()).await,
            CloseReason::Unresponsive
        );
        writer.abort();
    }

    /// A slow path whose QUIC acknowledgements keep coming stays open well
    /// past the dead-path time, though the peer sends nothing back on the
    /// mux. Fails if the watchdog ignores acknowledgements.
    #[tokio::test]
    async fn dead_path_acknowledgements_keep_a_quiet_path_open() {
        let path = FakePath::default();
        let (conn, _peer, _valve) = quic_path(&path).await;
        let stream = within(
            "open",
            conn.open_stream(PriorityClass::Interactive, "terminal"),
        )
        .await
        .unwrap();
        let until = Instant::now() + Duration::from_millis(3 * DEAD_PATH_MS);
        while Instant::now() < until {
            path.ack();
            path.send();
            stream.writer.write(&[1; 512]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(DEAD_PATH_MS / 5)).await;
        }
        assert!(
            !matches!(conn.status(), ConnStatus::Closed(_)),
            "{:?}",
            conn.status()
        );
    }

    impl FakePath {
        fn set_rtt(&self, rtt: Duration, min_rtt: Duration) {
            *self.2.lock().unwrap() = (rtt, min_rtt);
        }
    }

    /// The RTT-scaled window: three probe timeouts, from the floor up to
    /// the cap. A cellular path with srtt 1.5 s and deep queues gets the
    /// whole cap (an ACK 3.5 s late is no cut); a fast one keeps the floor.
    #[test]
    fn dead_path_window_scales_with_the_round_trip() {
        let floor = Duration::from_millis(3_000);
        let cap = Duration::from_millis(10_000);
        let stats = |rtt: u64, min: u64| PathStats {
            rtt: Duration::from_millis(rtt),
            min_rtt: Duration::from_millis(min),
            ..PathStats::default()
        };
        // No sample yet, loopback, a LAN, a good public path: the floor.
        assert_eq!(PathStats::default().dead_window(floor, cap), floor);
        assert_eq!(stats(1, 1).dead_window(floor, cap), floor);
        assert_eq!(stats(40, 30).dead_window(floor, cap), floor);
        assert_eq!(stats(120, 80).dead_window(floor, cap), floor);
        // A loaded cellular link: srtt 1.5 s over a 100 ms floor.
        assert_eq!(stats(1_500, 100).dead_window(floor, cap), cap);
        // In between: srtt 400 ms over 150 ms is 3 × (400 + 1000 + 25) ms.
        assert_eq!(
            stats(400, 150).dead_window(floor, cap),
            Duration::from_millis(4_275)
        );
        // A cap below the floor never shrinks the floor.
        assert_eq!(stats(1_500, 100).dead_window(floor, floor / 2), floor);
    }

    /// A slow path (srtt 300 ms over a 100 ms floor: a window of
    /// 3 × 1 125 ms) survives an ACK stall three times the floor that
    /// a fast path would not; a real cut on it still closes within that
    /// window; a fast path keeps the floor.
    #[tokio::test]
    async fn dead_path_slow_path_gets_a_longer_window() {
        let slow = Duration::from_millis(3_375);
        let path = FakePath::default();
        let (conn, _peer, _valve) = quic_path(&path).await;
        path.set_rtt(Duration::from_millis(300), Duration::from_millis(100));
        let stream = within(
            "open",
            conn.open_stream(PriorityClass::Interactive, "terminal"),
        )
        .await
        .unwrap();
        // A send whose ACK comes after 3 × the floor.
        path.send();
        stream.writer.write(&[1; 512]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(3 * DEAD_PATH_MS)).await;
        assert!(
            !matches!(conn.status(), ConnStatus::Closed(_)),
            "a slow path closed on a late ACK: {:?}",
            conn.status()
        );
        path.ack();
        tokio::time::sleep(Duration::from_millis(100)).await;
        // Now a cut: sends that nothing answers.
        let cut_at = Instant::now();
        path.send();
        stream.writer.write(&[2; 512]).await.unwrap();
        let reason = tokio::time::timeout(slow * 2, conn.closed())
            .await
            .expect("the cut was never found");
        let took = cut_at.elapsed();
        assert_eq!(reason, CloseReason::Unresponsive);
        assert!(
            took >= slow - Duration::from_millis(100) && took < slow + Duration::from_millis(400),
            "closed {took:?} after the cut, window {slow:?}"
        );
    }

    /// A fast path (srtt 1 ms) keeps the floor: a cut closes within it.
    #[tokio::test]
    async fn dead_path_fast_path_keeps_the_floor() {
        let path = FakePath::default();
        let (conn, _peer, _valve) = quic_path(&path).await;
        path.set_rtt(Duration::from_millis(1), Duration::from_millis(1));
        let stream = within(
            "open",
            conn.open_stream(PriorityClass::Interactive, "terminal"),
        )
        .await
        .unwrap();
        let cut_at = Instant::now();
        path.send();
        stream.writer.write(&[1; 512]).await.unwrap();
        let reason = within("closed", conn.closed()).await;
        let took = cut_at.elapsed();
        assert_eq!(reason, CloseReason::Unresponsive);
        assert!(
            took < Duration::from_millis(DEAD_PATH_MS + 250),
            "closed {took:?} after the cut"
        );
    }

    /// The watchdog's close names its reason on the transport, so the
    /// peer's log says why instead of "connection lost".
    #[tokio::test]
    async fn dead_path_close_tells_the_transport_why() {
        let closed: Arc<Mutex<Option<(u32, &'static str)>>> = Arc::default();
        let path = FakePath::default();
        let seen = closed.clone();
        let read = path.probe();
        let probe = PathProbe::new(move || read.stats())
            .with_close(move |code, reason| *seen.lock().unwrap() = Some((code, reason)));
        let limits = Limits::DEFAULT
            .with_overrides(&[("QUIC_DEAD_PATH_MS", DEAD_PATH_MS)])
            .unwrap();
        let (conn, mut peer, _valve, _clock) =
            connected_probed(3_600, limits, StreamAdmission::new(&limits), Some(probe)).await;
        peer.mux.ping();
        peer.flush().await;
        let stream = within(
            "open",
            conn.open_stream(PriorityClass::Interactive, "terminal"),
        )
        .await
        .unwrap();
        path.send();
        stream.writer.write(&[1; 512]).await.unwrap();
        assert_eq!(
            within("closed", conn.closed()).await,
            CloseReason::Unresponsive
        );
        assert_eq!(
            *closed.lock().unwrap(),
            Some((
                u32::from(ErrorCode::IdleTimeout.as_u16()),
                UNRESPONSIVE_REASON
            ))
        );
    }

    /// An idle QUIC path arms no watchdog: with no acknowledgements at all
    /// it stays open past several dead-path times.
    #[tokio::test]
    async fn dead_path_idle_path_arms_no_watchdog() {
        let path = FakePath::default();
        let (conn, _peer, _valve) = quic_path(&path).await;
        tokio::time::sleep(Duration::from_millis(3 * DEAD_PATH_MS)).await;
        assert!(
            !matches!(conn.status(), ConnStatus::Closed(_)),
            "{:?}",
            conn.status()
        );
    }

    /// A path that made progress until it was cut closes within the
    /// dead-path time of the cut, not of an earlier arm: acknowledgements
    /// from before the cut do not hold the close back, also while the
    /// writer is stuck and hands no new frame.
    #[tokio::test]
    async fn dead_path_cut_after_progress_closes_in_time() {
        let path = FakePath::default();
        let (conn, _peer, valve) = quic_path(&path).await;
        let stream = within(
            "open",
            conn.open_stream(PriorityClass::Interactive, "terminal"),
        )
        .await
        .unwrap();
        // Progress for a while: sends acknowledged.
        let until = Instant::now() + Duration::from_millis(DEAD_PATH_MS * 7 / 10);
        while Instant::now() < until {
            path.send();
            path.ack();
            stream.writer.write(&[1; 512]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // The cut: nothing leaves the pipe and nothing is acknowledged,
        // while the transport keeps sending probes.
        valve.close();
        let cut_at = Instant::now();
        let probing = {
            let path = path.clone();
            tokio::spawn(async move {
                loop {
                    path.send();
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
        };
        let reason = within("closed", conn.closed()).await;
        let took = cut_at.elapsed();
        probing.abort();
        assert_eq!(reason, CloseReason::Unresponsive);
        assert!(
            took < Duration::from_millis(DEAD_PATH_MS + 250),
            "closed {took:?} after the cut"
        );
    }

    /// A path cut right after everything it sent was acknowledged (the
    /// watchdog already slept again) closes once the mux's call probe
    /// (1 s) sends its PING, plus the dead-path time: not after the mux's
    /// own 1 s + 4 s.
    #[tokio::test]
    async fn dead_path_cut_after_all_was_acknowledged_closes_after_the_probe() {
        let path = FakePath::default();
        let (conn, _peer, valve) = quic_path(&path).await;
        let stream = within(
            "open",
            conn.open_stream(PriorityClass::Interactive, "terminal"),
        )
        .await
        .unwrap();
        path.send();
        stream.writer.write(&[1; 512]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        path.ack();
        // The next check sees it settled.
        tokio::time::sleep(Duration::from_millis(DEAD_PATH_MS / 6)).await;
        valve.close();
        let cut_at = Instant::now();
        let reason = within("closed", conn.closed()).await;
        let took = cut_at.elapsed();
        assert_eq!(reason, CloseReason::Unresponsive);
        assert!(
            took < Duration::from_millis(1_000 + DEAD_PATH_MS + 300),
            "closed {took:?} after the cut"
        );
    }

    /// A write queued on a stream with no credit arms the watchdog with
    /// nothing sent. A peer RESET of that stream then leaves nothing to
    /// wait for: with no more traffic the healthy path stays open.
    #[tokio::test]
    async fn dead_path_reset_of_a_credit_blocked_stream_leaves_the_path_open() {
        let path = FakePath::default();
        let (conn, mut peer, _valve) = quic_path(&path).await;
        let stream = within(
            "open",
            conn.open_stream(PriorityClass::Interactive, "terminal"),
        )
        .await
        .unwrap();
        let id = stream.id();
        // Use up the stream's credit; the peer reads it all and returns
        // none, and every packet is acknowledged.
        let credit = mousse_net_core::mux::INITIAL_CREDIT as usize;
        stream.writer.write(&vec![3; credit]).await.unwrap();
        let mut got = 0;
        while got < credit {
            let from = peer.frames.len();
            assert!(within("data", peer.read_until(|f| matches!(f, Frame::Data { .. }))).await);
            got += data_of(&peer.frames[from..])
                .iter()
                .map(|d| d.len())
                .sum::<usize>();
        }
        path.send();
        tokio::time::sleep(Duration::from_millis(50)).await;
        path.ack();
        // The watchdog settles and sleeps.
        tokio::time::sleep(Duration::from_millis(DEAD_PATH_MS + 200)).await;
        assert!(!matches!(conn.status(), ConnStatus::Closed(_)));
        // One more byte waits for credit: armed, nothing sent.
        stream.writer.write(&[4]).await.unwrap();
        // The peer resets the stream at once and says nothing more.
        peer.mux.reset(id, ErrorCode::Cancelled).unwrap();
        peer.flush().await;
        tokio::time::sleep(Duration::from_millis(3 * DEAD_PATH_MS)).await;
        assert!(
            !matches!(conn.status(), ConnStatus::Closed(_)),
            "{:?}",
            conn.status()
        );
    }

    /// A path that went quiet after its ACKs, then sends again just before
    /// the old progress time plus the dead-path time: the window counts
    /// from the new send, so the path is not closed before that send could
    /// be acknowledged.
    #[tokio::test]
    async fn dead_path_window_counts_from_the_first_unanswered_send() {
        let path = FakePath::default();
        let (conn, _peer, _valve) = quic_path(&path).await;
        let stream = within(
            "open",
            conn.open_stream(PriorityClass::Interactive, "terminal"),
        )
        .await
        .unwrap();
        // A send, and its ACK: progress, then quiet.
        stream.writer.write(&[1; 512]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
        path.send();
        path.ack();
        // Quiet until just before that progress plus the dead-path time.
        tokio::time::sleep(Duration::from_millis(DEAD_PATH_MS - 80)).await;
        // A new send whose ACK has not come yet.
        stream.writer.write(&[2; 512]).await.unwrap();
        path.send();
        tokio::time::sleep(Duration::from_millis(DEAD_PATH_MS / 2)).await;
        assert!(
            !matches!(conn.status(), ConnStatus::Closed(_)),
            "closed {:?} before the new send could be acknowledged",
            conn.status()
        );
        path.ack();
        tokio::time::sleep(Duration::from_millis(DEAD_PATH_MS)).await;
        assert!(!matches!(conn.status(), ConnStatus::Closed(_)));
    }

    /// A path that works one way only: our sends get no ACK while the peer
    /// keeps sending frames. The peer's frames do not hold back the close.
    #[tokio::test]
    async fn dead_path_peer_frames_do_not_hide_a_one_way_cut() {
        let path = FakePath::default();
        let (conn, mut peer, _valve) = quic_path(&path).await;
        let stream = within(
            "open",
            conn.open_stream(PriorityClass::Interactive, "terminal"),
        )
        .await
        .unwrap();
        stream.writer.write(&[1; 512]).await.unwrap();
        let sent_at = Instant::now();
        path.send();
        // The peer keeps talking; nothing we sent is acknowledged.
        let talking = tokio::spawn(async move {
            loop {
                peer.mux
                    .send_control(
                        ControlMessage::Hello {
                            major_version: VersionSupport::LOCAL.major,
                            minor_version: VersionSupport::LOCAL.minor,
                        }
                        .encode(),
                    )
                    .unwrap();
                peer.flush().await;
                tokio::time::sleep(Duration::from_millis(DEAD_PATH_MS / 10)).await;
            }
        });
        let reason = within("closed", conn.closed()).await;
        let took = sent_at.elapsed();
        talking.abort();
        assert_eq!(reason, CloseReason::Unresponsive);
        assert!(
            took < Duration::from_millis(DEAD_PATH_MS + 250),
            "closed {took:?} after the send"
        );
    }

    /// The limits of the mux-liveness tests below: the mux's own timers
    /// run on the manual clock, rechecked every 20 ms of real time. The TCP
    /// `PONG` wait is set below QUIC's, so a QUIC path that used it shows.
    fn liveness_limits() -> Limits {
        Limits::DEFAULT
            .with_overrides(&[
                ("QUIC_DEAD_PATH_MS", DEAD_PATH_MS),
                ("KEEPALIVE_MS", 1_000),
                ("LIVENESS_PONG_WAIT_MS", 4_000),
                ("CLOCK_RECHECK_MS", 20),
            ])
            .unwrap()
    }

    /// A slow direct QUIC path (srtt 1.5 s: a dead-path window of 10 s)
    /// whose transport keeps acknowledging, so its watchdog never fires.
    async fn slow_quic_path() -> (
        Connection,
        Peer,
        Arc<ManualClock>,
        tokio::task::JoinHandle<()>,
    ) {
        let path = FakePath::default();
        path.set_rtt(Duration::from_millis(1_500), Duration::from_millis(100));
        let (conn, peer, _valve, clock) = quic_path_limits(&path, liveness_limits()).await;
        let acks = tokio::spawn(async move {
            loop {
                path.ack();
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });
        (conn, peer, clock, acks)
    }

    /// Move the mux's (frozen) clock on by `ms` and let the driver see it.
    async fn after_mono(clock: &ManualClock, ms: u64) {
        clock.advance_mono(ms);
        tokio::time::sleep(Duration::from_millis(150)).await;
    }

    /// Send a small interactive call the peer never answers, and wait for
    /// the mux's liveness probe that follows it after 1 s.
    async fn unanswered_call(conn: &Connection, peer: &mut Peer, clock: &ManualClock) {
        clock.freeze_mono();
        let stream = within(
            "open",
            conn.open_stream(PriorityClass::Interactive, "terminal"),
        )
        .await
        .unwrap();
        stream.writer.write(b"ls\n").await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        after_mono(clock, Limits::DEFAULT.core().liveness_call_probe_ms()).await;
        assert!(within("PING", peer.read_until(|f| matches!(f, Frame::Ping { .. }))).await);
        std::mem::forget(stream);
    }

    fn is_open(conn: &Connection) -> bool {
        !matches!(conn.status(), ConnStatus::Closed(_))
    }

    /// On a slow QUIC path the mux waits longer than the dead-path window
    /// for its `PONG`: an interactive call whose `PONG` would take 6 s
    /// leaves the connection open (the TCP wait here, 1 s + 4 s, would have
    /// closed it).
    /// Fails if QUIC paths take the TCP `PONG` wait.
    #[tokio::test]
    async fn mux_liveness_slow_quic_call_outlasts_the_tcp_wait() {
        let (conn, mut peer, clock, acks) = slow_quic_path().await;
        unanswered_call(&conn, &mut peer, &clock).await;
        after_mono(&clock, 6_000).await;
        assert!(is_open(&conn), "{:?}", conn.status());
        acks.abort();
    }

    /// A quiet QUIC path's keepalive whose `PONG` would take 5 s leaves the
    /// connection open. Fails if QUIC paths take the TCP `PONG` wait.
    #[tokio::test]
    async fn mux_liveness_quiet_quic_keepalive_outlasts_the_tcp_wait() {
        let (conn, mut peer, clock, acks) = slow_quic_path().await;
        clock.freeze_mono();
        after_mono(&clock, 1_000).await;
        assert!(within("PING", peer.read_until(|f| matches!(f, Frame::Ping { .. }))).await);
        after_mono(&clock, 5_000).await;
        assert!(is_open(&conn), "{:?}", conn.status());
        acks.abort();
    }

    /// A wedged peer, whose transport acknowledges but whose mux never
    /// answers, still closes as unresponsive once the QUIC `PONG` wait
    /// (`QUIC_DEAD_PATH_MAX_MS` + 1 s) runs out. Fails if the mux's
    /// liveness check is dropped on QUIC paths.
    #[test]
    fn mux_liveness_quic_wait_covers_a_floor_above_the_cap() {
        // A floor configured above the cap is the real dead window
        // (`cap.max(floor)`), so the mux wait must outlast it too.
        let limits = Limits::DEFAULT
            .with_overrides(&[
                ("QUIC_DEAD_PATH_MS", 15_000),
                ("QUIC_DEAD_PATH_MAX_MS", 10_000),
            ])
            .unwrap();
        assert_eq!(quic_pong_wait_ms(&limits), 15_000 + QUIC_PONG_MARGIN_MS);
    }

    #[tokio::test]
    async fn mux_liveness_wedged_quic_peer_still_closes() {
        let (conn, mut peer, clock, acks) = slow_quic_path().await;
        unanswered_call(&conn, &mut peer, &clock).await;
        let wait = quic_pong_wait_ms(&liveness_limits());
        assert_eq!(wait, 11_000);
        after_mono(&clock, wait - 200).await;
        assert!(is_open(&conn), "{:?}", conn.status());
        after_mono(&clock, 400).await;
        assert_eq!(
            within("closed", conn.closed()).await,
            CloseReason::Unresponsive
        );
        acks.abort();
    }

    /// TCP and relay paths wait `LIVENESS_PONG_WAIT_MS` (4 s here): an
    /// unanswered call closes once it runs out. Fails if the longer QUIC
    /// wait reaches connections without a path probe.
    #[tokio::test]
    async fn mux_liveness_tcp_keeps_its_own_wait() {
        let (conn, mut peer, _valve, clock) = connected_limits(
            3_600,
            liveness_limits(),
            StreamAdmission::new(&liveness_limits()),
        )
        .await;
        unanswered_call(&conn, &mut peer, &clock).await;
        let wait = liveness_limits().core().liveness_pong_wait_ms();
        after_mono(&clock, wait - 200).await;
        assert!(is_open(&conn), "{:?}", conn.status());
        after_mono(&clock, 400).await;
        assert_eq!(
            within("closed", conn.closed()).await,
            CloseReason::Unresponsive
        );
    }
}
