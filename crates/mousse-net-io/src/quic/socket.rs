//! The shared UDP socket (Phase 7 §4.4).
//!
//! One UDP socket per address family (IPv6 with `IPV6_V6ONLY`) carries
//! relay observation, punch packets and QUIC. Byte 0 of each received
//! datagram (and of each GRO segment) picks where it goes:
//!
//! - `0x01` → the observation channel
//! - `0x02` → the punch channel
//! - bit 6 set → quinn, but only from a source allowed by
//!   [`Socket::allow_source`] (a punched tuple, §4.3)
//! - anything else → dropped
//!
//! QUIC never greases its fixed bit ([`super::outer::endpoint_config`]), so
//! every QUIC packet has bit 6 set and neither punch nor observation byte
//! does. Raw sends (probes, pings) go out on the same socket, so the NAT
//! mapping they open is the one QUIC uses.

use std::collections::HashMap;
use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::task::{ready, Context, Poll};
use std::time::Instant;

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, Endpoint, Runtime, ServerConfig, TokioRuntime, UdpPoller};
use tokio::sync::{mpsc, watch};

use mousse_net_core::conn_id::ConnId;
use mousse_net_core::punch::InitialProof;

use super::outer::endpoint_config;
use super::trace::{CloseRing, CloseSummary, PathTrace, RemoteTrace};

/// One watched QUIC connection ([`Socket::watch_close`]): names its inner
/// session once known, and reads its path's last receive synchronously.
#[derive(Clone, Debug)]
pub struct QuicWatch {
    socket: std::sync::Weak<Socket>,
    remote: SocketAddr,
    conn_id: Arc<std::sync::OnceLock<ConnId>>,
}

impl QuicWatch {
    /// The inner session's id, for the close summary (first one wins).
    pub fn set_conn_id(&self, id: ConnId) {
        let _ = self.conn_id.set(id);
    }

    /// How long ago a QUIC datagram last came from the path's remote
    /// address; `None` when none has, or the socket is gone.
    pub fn last_rx_age(&self) -> Option<std::time::Duration> {
        let socket = self.socket.upgrade()?;
        socket
            .trace
            .get(self.remote)?
            .last_rx_at
            .map(|at| at.elapsed())
    }
}

/// Where each QUIC connection's close summary goes.
pub type CloseSink = Arc<dyn Fn(&CloseSummary) + Send + Sync>;

/// Byte 0 of a relay observation datagram.
pub const OBSERVE_BYTE: u8 = 0x01;
/// Byte 0 of a punch packet.
pub const PUNCH_BYTE: u8 = 0x02;
/// The bit every QUIC packet sets in byte 0.
pub const QUIC_BIT: u8 = 0x40;
/// Datagrams queued per side channel before more are dropped.
pub const CHANNEL_DEPTH: usize = 64;
/// Most allowed sources kept at once (punched tuples; 3 per attempt, 4
/// attempts, with room for the other family).
pub const MAX_ALLOWED: usize = 32;

/// Where byte 0 sends a datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lane {
    /// Relay observation.
    Observe,
    /// Punch packet.
    Punch,
    /// QUIC.
    Quic,
    /// Nothing of ours.
    Drop,
}

/// The lane of a datagram that starts with `first`.
pub fn lane(first: Option<u8>) -> Lane {
    match first {
        Some(OBSERVE_BYTE) => Lane::Observe,
        Some(PUNCH_BYTE) => Lane::Punch,
        Some(b) if b & QUIC_BIT != 0 => Lane::Quic,
        _ => Lane::Drop,
    }
}

/// Whether a QUIC packet starting with `first` has a long header.
pub fn is_long_header(first: u8) -> bool {
    first & 0x80 != 0
}

/// Receive batches handled in one `poll_recv` before it yields.
pub const MAX_BATCHES_PER_POLL: usize = 32;

/// The rule every quinn send passes before any punch-layer filter: never
/// to an unspecified, multicast or broadcast address, or port 0.
pub fn default_destination_ok(to: SocketAddr) -> bool {
    let ip = to.ip().to_canonical();
    let bad = ip.is_unspecified()
        || ip.is_multicast()
        || matches!(ip, std::net::IpAddr::V4(v4) if v4.is_broadcast());
    to.port() != 0 && !bad
}

/// Decides whether quinn may send to a destination (§3 candidate rules,
/// supplied by the punch layer).
pub type SendFilter = Arc<dyn Fn(SocketAddr) -> bool + Send + Sync>;

/// A non-QUIC datagram handed to a side channel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Datagram {
    /// Its source.
    pub from: SocketAddr,
    /// Its bytes, byte 0 included.
    pub bytes: Vec<u8>,
}

/// The side channels' receiving ends, taken once by their owners.
#[derive(Debug)]
pub struct Inbound {
    /// Observation responses (`0x01`).
    pub observe: mpsc::Receiver<Datagram>,
    /// Punch packets (`0x02`).
    pub punch: mpsc::Receiver<Datagram>,
}

#[cfg(debug_assertions)]
type TestSendVia = Arc<Mutex<Option<(SocketAddr, Arc<tokio::net::UdpSocket>)>>>;

type InitialVerifier = Arc<dyn Fn(SocketAddr, InitialProof) -> bool + Send + Sync>;

#[derive(Debug)]
struct Probe {
    proof: InitialProof,
    reply_cid: Option<quinn::ConnectionId>,
    replied: bool,
}

/// Limits an early dial to proof Initials until the tuple replies.
pub(crate) struct InitialProbe {
    gate: Arc<Gate>,
    to: SocketAddr,
    proof: InitialProof,
}

impl Drop for InitialProbe {
    fn drop(&mut self) {
        self.gate.end_probe(self.to, self.proof);
    }
}

#[derive(Default)]
struct Gate {
    sources: Mutex<HashMap<SocketAddr, Instant>>,
    probes: Mutex<HashMap<SocketAddr, Probe>>,
}

const MIN_INITIAL_BYTES: usize = 1200;

fn destination_cid(packet: &[u8]) -> Option<&[u8]> {
    packet.get(6..6 + usize::from(*packet.get(5)?))
}

fn source_cid(packet: &[u8]) -> Option<quinn::ConnectionId> {
    let tail = packet.get(6 + destination_cid(packet)?.len()..)?;
    let (len, cid) = tail.split_first()?;
    let len = usize::from(*len);
    if !(1..=20).contains(&len) {
        return None;
    }
    Some(quinn::ConnectionId::new(cid.get(..len)?))
}

fn is_v1_initial(packet: &[u8]) -> bool {
    packet.first().is_some_and(|byte| byte & 0xf0 == 0xc0)
        && packet.get(1..5) == Some(&1u32.to_be_bytes())
}

/// QUIC v1 long-header Initial and the fixed-size proof CID.
fn initial_proof(packet: &[u8]) -> Option<InitialProof> {
    if packet.len() < MIN_INITIAL_BYTES
        || !is_v1_initial(packet)
        || usize::from(packet[5]) != size_of::<InitialProof>()
    {
        return None;
    }
    destination_cid(packet)?.try_into().ok()
}

impl Gate {
    fn lock(&self) -> MutexGuard<'_, HashMap<SocketAddr, Instant>> {
        self.sources.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn probes(&self) -> MutexGuard<'_, HashMap<SocketAddr, Probe>> {
        self.probes.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn end_probe(&self, to: SocketAddr, proof: InitialProof) {
        let mut probes = self.probes();
        if probes.get(&to).is_some_and(|probe| probe.proof == proof) {
            probes.remove(&to);
        }
    }

    fn allows_probe_reply(&self, from: SocketAddr, packet: &[u8]) -> bool {
        let Some(cid) = destination_cid(packet) else {
            return false;
        };
        let mut probes = self.probes();
        let Some(probe) = probes.get_mut(&from) else {
            return false;
        };
        if !probe.reply_cid.is_some_and(|expected| &*expected == cid) {
            return false;
        }
        if is_v1_initial(packet) && source_cid(packet).is_some() {
            probe.replied = true;
        }
        true
    }

    fn allows(&self, from: SocketAddr) -> bool {
        // Must-fail control (`quic-accept-unpunched`): every source passes.
        if cfg!(mousse_control = "quic-accept-unpunched") {
            return true;
        }
        let now = Instant::now();
        let mut map = self.lock();
        match map.get(&from) {
            Some(until) if *until > now => true,
            Some(_) => {
                map.remove(&from);
                false
            }
            None => false,
        }
    }
}

/// The quinn side of one family's socket: demultiplexes on receive.
struct Demux {
    inner: Arc<dyn AsyncUdpSocket>,
    send_filter: Arc<RwLock<Option<SendFilter>>>,
    initial_verifier: Arc<RwLock<Option<InitialVerifier>>>,
    gate: Arc<Gate>,
    observe: mpsc::Sender<Datagram>,
    punch: mpsc::Sender<Datagram>,
    /// Last receive and largest GSO batch per remote address.
    trace: Arc<PathTrace>,
    /// Tests: every send is dropped, as through a UDP black hole.
    #[cfg(debug_assertions)]
    cut: Arc<std::sync::atomic::AtomicBool>,
    #[cfg(debug_assertions)]
    drop_initial: Arc<std::sync::atomic::AtomicBool>,
    /// Tests: the last QUIC datagrams sent, for replay.
    #[cfg(debug_assertions)]
    sent: Arc<Mutex<std::collections::VecDeque<Vec<u8>>>>,
    #[cfg(debug_assertions)]
    send_via: TestSendVia,
}

impl fmt::Debug for Demux {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Demux").finish_non_exhaustive()
    }
}

impl Demux {
    fn send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        #[cfg(debug_assertions)]
        {
            if initial_proof(transmit.contents).is_some()
                && self
                    .drop_initial
                    .swap(false, std::sync::atomic::Ordering::Relaxed)
            {
                return Ok(());
            }
            let via = self
                .send_via
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            if let Some((_, socket)) = via.filter(|(target, _)| *target == transmit.destination) {
                let stride = transmit
                    .segment_size
                    .unwrap_or(transmit.contents.len())
                    .max(1);
                for packet in transmit.contents.chunks(stride) {
                    match socket.try_send_to(packet, transmit.destination) {
                        Ok(_) => {}
                        // The alternate test socket has its own readiness.
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                        Err(e) => return Err(e),
                    }
                }
                return Ok(());
            }
        }
        self.inner.try_send(transmit)
    }

    fn verifies_initial(&self, from: SocketAddr, packet: &[u8]) -> bool {
        let Some(proof) = initial_proof(packet) else {
            return false;
        };
        // Drop the hook lock before the callback acquires the punch state.
        let verifier = self
            .initial_verifier
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        verifier.is_some_and(|verify| verify(from, proof))
    }

    /// Keep in `buf` only the segments (of `stride` bytes, the last may be
    /// shorter) bound for quinn, moved to the front. Others go to their
    /// channel or are dropped. Returns the bytes kept.
    fn sort_segments(&self, from: SocketAddr, buf: &mut [u8], stride: usize) -> usize {
        let len = buf.len();
        let stride = if stride == 0 { len } else { stride };
        let mut read = 0;
        let mut write = 0;
        let mut quic_rx = false;
        while read < len {
            let end = len.min(read.saturating_add(stride));
            let seg_len = end - read;
            match lane(buf.get(read).copied()) {
                // Only long headers (bit 7: Initial, Handshake, 0-RTT,
                // Retry) need a punched source; short headers go to quinn,
                // which routes them by connection id and validates
                // migration itself (§4.3).
                Lane::Quic
                    if !is_long_header(buf[read])
                        || self.verifies_initial(from, &buf[read..end])
                        || self.gate.allows_probe_reply(from, &buf[read..end])
                        || self.gate.allows(from) =>
                {
                    buf.copy_within(read..end, write);
                    write += seg_len;
                    quic_rx = true;
                }
                Lane::Observe => {
                    let _ = self.observe.try_send(Datagram {
                        from,
                        bytes: buf[read..end].to_vec(),
                    });
                }
                Lane::Punch => {
                    let _ = self.punch.try_send(Datagram {
                        from,
                        bytes: buf[read..end].to_vec(),
                    });
                }
                Lane::Quic | Lane::Drop => {}
            }
            read = end;
        }
        if quic_rx {
            self.trace.received(from, Instant::now());
        }
        write
    }

    /// Filter the `n` received entries in place; returns how many are left,
    /// packed at the front.
    fn filter(&self, n: usize, bufs: &mut [IoSliceMut<'_>], meta: &mut [RecvMeta]) -> usize {
        let mut out = 0;
        for i in 0..n.min(bufs.len()).min(meta.len()) {
            let m = meta[i];
            let len = m.len.min(bufs[i].len());
            let kept = self.sort_segments(m.addr, &mut bufs[i][..len], m.stride);
            if kept == 0 {
                continue;
            }
            if out != i {
                let (front, back) = bufs.split_at_mut(i);
                let Some(dst) = front[out].get_mut(..kept) else {
                    continue;
                };
                dst.copy_from_slice(&back[0][..kept]);
            }
            meta[out] = RecvMeta { len: kept, ..m };
            out += 1;
        }
        out
    }
}

impl AsyncUdpSocket for Demux {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        // A destination the punch layer's candidate rules (§3) refuse is
        // dropped as if lost.
        let to = transmit.destination;
        #[cfg(debug_assertions)]
        if self.cut.load(std::sync::atomic::Ordering::Relaxed) {
            return Ok(());
        }
        let refused = !default_destination_ok(to)
            || self
                .send_filter
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
                .is_some_and(|f| !f(to));
        if refused {
            return Ok(());
        }
        let mut probes = transmit
            .contents
            .first()
            .filter(|b| is_long_header(**b))
            .map(|_| self.gate.probes());
        let probe = probes
            .as_mut()
            .and_then(|probes| probes.get_mut(&to))
            .filter(|probe| !probe.replied);
        let mut reply_cid = None;
        if let Some(probe) = &probe {
            reply_cid = source_cid(transmit.contents);
            if reply_cid.is_none()
                || probe
                    .reply_cid
                    .is_some_and(|expected| Some(expected) != reply_cid)
                || transmit.contents.len() != MIN_INITIAL_BYTES
                || transmit
                    .segment_size
                    .is_some_and(|size| size < MIN_INITIAL_BYTES)
                || initial_proof(transmit.contents) != Some(probe.proof)
            {
                return Ok(());
            }
        }
        #[cfg(debug_assertions)]
        {
            let mut sent = self.sent.lock().unwrap_or_else(|e| e.into_inner());
            let stride = transmit
                .segment_size
                .unwrap_or(transmit.contents.len())
                .max(1);
            for seg in transmit.contents.chunks(stride) {
                if sent.len() == 256 {
                    sent.pop_front();
                }
                sent.push_back(seg.to_vec());
            }
        }
        self.send(transmit)?;
        if let Some(probe) = probe {
            probe.reply_cid = reply_cid;
        }
        drop(probes);
        // Counted only once the send went out.
        let segments = transmit
            .segment_size
            .map_or(1, |size| transmit.contents.len().div_ceil(size.max(1)));
        self.trace.sent(to, segments);
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        // Bounded work per poll: a stream of datagrams that are all
        // dropped or diverted must not hold the worker.
        for _ in 0..MAX_BATCHES_PER_POLL {
            let n = ready!(self.inner.poll_recv(cx, bufs, meta))?;
            let kept = self.filter(n, bufs, meta);
            if kept > 0 {
                return Poll::Ready(Ok(kept));
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

/// One bound family.
struct Family {
    endpoint: Endpoint,
    raw: tokio::net::UdpSocket,
    local: SocketAddr,
}

enum State {
    /// Bind on first use.
    Idle,
    Bound {
        v4: Option<Arc<Family>>,
        v6: Option<Arc<Family>>,
    },
    /// Suspended: nothing binds until [`Socket::resume`].
    Suspended,
}

/// Where each family binds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SocketConfig {
    /// The IPv4 address and port (port 0 picks one).
    pub v4: SocketAddr,
    /// The IPv6 address and port.
    pub v6: SocketAddr,
}

impl Default for SocketConfig {
    fn default() -> Self {
        Self {
            v4: (Ipv4Addr::UNSPECIFIED, 0).into(),
            v6: (Ipv6Addr::UNSPECIFIED, 0).into(),
        }
    }
}

/// Why the socket could not be used.
#[derive(Debug)]
pub enum SocketError {
    /// Suspended ([`Socket::suspend`]).
    Suspended,
    /// Only punch (`0x02`) and observation (`0x01`) datagrams are sent raw.
    NotRaw,
    /// The OS refused.
    Io(io::Error),
    /// The fixed port is still held (by the old socket's last handles).
    PortBusy(SocketAddr),
}

/// One family moved to a new socket by [`Socket::network_changed`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rebound {
    /// The new local address.
    pub local: SocketAddr,
    /// The fixed port was taken, so an ephemeral one is used.
    pub fallback: bool,
}

/// Binds tried by [`Socket::resume`] on a fixed port, after the first.
pub const RESUME_TRIES: u32 = 10;
/// The pause between them.
pub const RESUME_RETRY: std::time::Duration = std::time::Duration::from_millis(50);

impl fmt::Display for SocketError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Suspended => f.write_str("the QUIC socket is suspended"),
            Self::NotRaw => f.write_str("only punch and observation datagrams are sent raw"),
            Self::Io(e) => write!(f, "QUIC socket: {e}"),
            Self::PortBusy(a) => write!(f, "QUIC socket: {a} is still in use"),
        }
    }
}

impl std::error::Error for SocketError {}

impl From<io::Error> for SocketError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// The endpoint's UDP socket, one per family, bound lazily.
pub struct Socket {
    config: SocketConfig,
    gate: Arc<Gate>,
    observe: mpsc::Sender<Datagram>,
    punch: mpsc::Sender<Datagram>,
    state: Mutex<State>,
    server: Mutex<Option<ServerConfig>>,
    send_filter: Arc<RwLock<Option<SendFilter>>>,
    initial_verifier: Arc<RwLock<Option<InitialVerifier>>>,
    generation: std::sync::atomic::AtomicU64,
    /// Bumped when a family may have become usable: a bind, a network
    /// change, a resume. Accept loops wait on it instead of polling.
    changed: watch::Sender<u64>,
    /// Last receive and largest GSO batch per remote address, across
    /// rebinds.
    trace: Arc<PathTrace>,
    /// The most recent QUIC close summaries, bounded.
    closes: Mutex<CloseRing>,
    /// Where each close summary also goes, if anywhere.
    close_sink: RwLock<Option<CloseSink>>,
    #[cfg(debug_assertions)]
    cut: Arc<std::sync::atomic::AtomicBool>,
    #[cfg(debug_assertions)]
    drop_initial: Arc<std::sync::atomic::AtomicBool>,
    #[cfg(debug_assertions)]
    sent: Arc<Mutex<std::collections::VecDeque<Vec<u8>>>>,
    /// Tests: the error every raw punch send fails with, as when the OS
    /// refuses this program the destination.
    #[cfg(debug_assertions)]
    refuse: Mutex<Option<io::ErrorKind>>,
    /// Tests: punch and QUIC sends can leave from another interface.
    #[cfg(debug_assertions)]
    send_via: TestSendVia,
}

impl fmt::Debug for Socket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Socket")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

fn bind_family(addr: SocketAddr) -> io::Result<std::net::UdpSocket> {
    use socket2::{Domain, Protocol, Type};
    let socket = socket2::Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    if addr.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    // Kernels may clamp these to the device's socket limits.
    let _ = socket.set_recv_buffer_size(2 * 1024 * 1024);
    let _ = socket.set_send_buffer_size(2 * 1024 * 1024);
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    Ok(socket.into())
}

impl Socket {
    /// What this socket saw of `remote`: its last QUIC receive and the
    /// largest GSO batch sent to it.
    pub fn remote_trace(&self, remote: SocketAddr) -> Option<RemoteTrace> {
        self.trace.get(remote)
    }

    /// Send every later close summary to `sink` too (a log line, say).
    pub fn set_close_sink(&self, sink: Option<CloseSink>) {
        *self.close_sink.write().unwrap_or_else(|e| e.into_inner()) = sink;
    }

    /// The most recent close summaries, oldest first (in memory only).
    pub fn recent_closes(&self) -> Vec<String> {
        self.closes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .lines()
    }

    /// The summary of `quic`, which ended with `reason`, from its counters
    /// and this socket's trace of its remote address.
    pub fn summarize(
        &self,
        quic: &quinn::Connection,
        conn_id: Option<ConnId>,
        path_kind: &'static str,
        reason: String,
    ) -> CloseSummary {
        let remote = quic.remote_address();
        let trace = self.trace.get(remote);
        let stats = quic.stats();
        CloseSummary {
            conn_id,
            path_kind,
            remote,
            last_rx_age: trace.and_then(|t| t.last_rx_at).map(|at| at.elapsed()),
            max_gso_segments: trace.map_or(0, |t| t.max_gso_segments),
            rtt: stats.path.rtt,
            cwnd: stats.path.cwnd,
            sent_packets: stats.path.sent_packets,
            lost_packets: stats.path.lost_packets,
            mtu: stats.path.current_mtu,
            reason,
        }
    }

    /// Keep `summary` in the ring and hand it to the sink.
    pub fn record_close(&self, summary: &CloseSummary) {
        self.closes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(summary.to_string());
        let sink = self
            .close_sink
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(sink) = sink {
            sink(summary);
        }
    }

    /// Trace `quic`'s remote address from now on and, when `quic` closes
    /// or is refused (before the inner handshake too), record one summary
    /// for it. The inner session's id joins it through
    /// [`QuicWatch::set_conn_id`]; a close before that is tagged
    /// `conn_id=-`. Needs a tokio runtime.
    pub fn watch_close(
        self: &Arc<Self>,
        quic: &quinn::Connection,
        path_kind: &'static str,
    ) -> QuicWatch {
        let remote = quic.remote_address();
        let traced = self.trace.track(remote);
        let watch = QuicWatch {
            socket: Arc::downgrade(self),
            remote,
            conn_id: Arc::default(),
        };
        let (me, id, quic) = (Arc::downgrade(self), watch.conn_id.clone(), quic.clone());
        tokio::spawn(async move {
            let reason = quic.closed().await;
            if let Some(me) = me.upgrade() {
                let summary = me.summarize(&quic, id.get().copied(), path_kind, reason.to_string());
                me.record_close(&summary);
                if traced {
                    me.trace.untrack(remote);
                }
            }
        });
        watch
    }

    /// A socket that binds on first use, and the receiving ends of its
    /// side channels.
    pub fn new(config: SocketConfig) -> (Arc<Self>, Inbound) {
        let (observe, observe_rx) = mpsc::channel(CHANNEL_DEPTH);
        let (punch, punch_rx) = mpsc::channel(CHANNEL_DEPTH);
        let socket = Arc::new(Self {
            config,
            gate: Arc::default(),
            observe,
            punch,
            state: Mutex::new(State::Idle),
            server: Mutex::new(None),
            send_filter: Arc::default(),
            initial_verifier: Arc::default(),
            generation: Default::default(),
            changed: watch::channel(0).0,
            trace: Arc::default(),
            closes: Mutex::default(),
            close_sink: RwLock::new(None),
            #[cfg(debug_assertions)]
            cut: Arc::default(),
            #[cfg(debug_assertions)]
            drop_initial: Arc::default(),
            #[cfg(debug_assertions)]
            sent: Arc::default(),
            #[cfg(debug_assertions)]
            refuse: Mutex::new(None),
            #[cfg(debug_assertions)]
            send_via: Arc::default(),
        });
        (
            socket,
            Inbound {
                observe: observe_rx,
                punch: punch_rx,
            },
        )
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn server(&self) -> MutexGuard<'_, Option<ServerConfig>> {
        self.server.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn configured(&self, ipv6: bool) -> SocketAddr {
        if ipv6 {
            self.config.v6
        } else {
            self.config.v4
        }
    }

    /// The demux and raw handle over a freshly bound socket.
    fn wrap(
        &self,
        std: std::net::UdpSocket,
    ) -> Result<(Arc<Demux>, tokio::net::UdpSocket, SocketAddr), SocketError> {
        let raw = tokio::net::UdpSocket::from_std(std.try_clone()?)?;
        let local = std.local_addr()?;
        let inner = TokioRuntime.wrap_udp_socket(std)?;
        let demux = Arc::new(Demux {
            inner,
            send_filter: self.send_filter.clone(),
            initial_verifier: self.initial_verifier.clone(),
            gate: self.gate.clone(),
            observe: self.observe.clone(),
            punch: self.punch.clone(),
            trace: self.trace.clone(),
            #[cfg(debug_assertions)]
            cut: self.cut.clone(),
            #[cfg(debug_assertions)]
            drop_initial: self.drop_initial.clone(),
            #[cfg(debug_assertions)]
            sent: self.sent.clone(),
            #[cfg(debug_assertions)]
            send_via: self.send_via.clone(),
        });
        Ok((demux, raw, local))
    }

    fn bind(&self, ipv6: bool) -> Result<Arc<Family>, SocketError> {
        self.family_on(bind_family(self.configured(ipv6))?)
    }

    fn family_on(&self, std: std::net::UdpSocket) -> Result<Arc<Family>, SocketError> {
        let (demux, raw, local) = self.wrap(std)?;
        let endpoint = Endpoint::new_with_abstract_socket(
            endpoint_config(),
            self.server().clone(),
            demux,
            Arc::new(TokioRuntime),
        )?;
        Ok(Arc::new(Family {
            endpoint,
            raw,
            local,
        }))
    }

    fn family(&self, ipv6: bool) -> Result<Arc<Family>, SocketError> {
        let mut state = self.state();
        if matches!(*state, State::Suspended) {
            return Err(SocketError::Suspended);
        }
        if matches!(*state, State::Idle) {
            *state = State::Bound { v4: None, v6: None };
        }
        let State::Bound { v4, v6 } = &mut *state else {
            return Err(SocketError::Suspended);
        };
        let slot = if ipv6 { v6 } else { v4 };
        if let Some(family) = slot {
            return Ok(family.clone());
        }
        let family = self.bind(ipv6)?;
        *slot = Some(family.clone());
        self.signal();
        Ok(family)
    }

    fn signal(&self) {
        self.changed.send_modify(|n| *n = n.wrapping_add(1));
    }

    /// A receiver that sees every later bind, network change and resume
    /// (see [`Socket::changed`]).
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.changed.subscribe()
    }

    /// The QUIC endpoint of a family, bound now if it was not. Needs a
    /// tokio runtime.
    pub fn endpoint(&self, ipv6: bool) -> Result<Endpoint, SocketError> {
        Ok(self.family(ipv6)?.endpoint.clone())
    }

    /// The endpoint for reaching `peer`.
    pub fn endpoint_for(&self, peer: SocketAddr) -> Result<Endpoint, SocketError> {
        self.endpoint(peer.is_ipv6())
    }

    /// The bound address of a family, binding it if needed.
    pub fn local_addr(&self, ipv6: bool) -> Result<SocketAddr, SocketError> {
        Ok(self.family(ipv6)?.local)
    }

    /// Effective receive and send buffer sizes, in bytes. Binds the
    /// family if needed, like [`Socket::local_addr`].
    pub fn buffer_sizes(&self, ipv6: bool) -> Result<(usize, usize), SocketError> {
        let family = self.family(ipv6)?;
        let socket = socket2::SockRef::from(&family.raw);
        Ok((socket.recv_buffer_size()?, socket.send_buffer_size()?))
    }

    /// Send a punch or observation datagram to `to` from the family's
    /// socket. QUIC packets go through quinn only.
    pub async fn send_raw(&self, bytes: &[u8], to: SocketAddr) -> Result<(), SocketError> {
        if !matches!(lane(bytes.first().copied()), Lane::Observe | Lane::Punch) {
            return Err(SocketError::NotRaw);
        }
        let family = self.family(to.is_ipv6())?;
        #[cfg(debug_assertions)]
        if self.cut.load(std::sync::atomic::Ordering::Relaxed) {
            return Ok(());
        }
        #[cfg(debug_assertions)]
        if lane(bytes.first().copied()) == Lane::Punch {
            let refused = *self.refuse.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(kind) = refused {
                return Err(io::Error::from(kind).into());
            }
            let via = self
                .send_via
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
                .filter(|(target, _)| *target == to);
            if let Some((_, other)) = via {
                other.send_to(bytes, to).await?;
                return Ok(());
            }
        }
        family.raw.send_to(bytes, to).await?;
        Ok(())
    }

    pub(crate) fn set_initial_verifier(&self, verify: InitialVerifier) {
        *self
            .initial_verifier
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Some(verify);
    }

    pub(crate) fn probe_initial(
        &self,
        to: SocketAddr,
        proof: InitialProof,
    ) -> Option<InitialProbe> {
        let mut probes = self.gate.probes();
        if probes.len() >= MAX_ALLOWED || probes.contains_key(&to) {
            return None;
        }
        probes.insert(
            to,
            Probe {
                proof,
                reply_cid: None,
                replied: false,
            },
        );
        Some(InitialProbe {
            gate: self.gate.clone(),
            to,
            proof,
        })
    }

    pub(crate) fn confirm_initial(&self, to: SocketAddr, proof: InitialProof) {
        self.gate.end_probe(to, proof);
    }

    /// Let QUIC packets from `from` through until `until` (a punched
    /// tuple). Allowing a source again moves its deadline. Past
    /// [`MAX_ALLOWED`] the entry closest to expiry is dropped.
    pub fn allow_source(&self, from: SocketAddr, until: Instant) {
        let mut map = self.gate.lock();
        let now = Instant::now();
        map.retain(|_, t| *t > now);
        if map.len() >= MAX_ALLOWED && !map.contains_key(&from) {
            if let Some(oldest) = map.iter().min_by_key(|(_, t)| **t).map(|(a, _)| *a) {
                map.remove(&oldest);
            }
        }
        map.insert(from, until);
    }

    /// Stop starting new QUIC connections from `from`: its long-header
    /// packets are dropped again. Connections already open keep working
    /// (short headers always reach quinn); close them on the connection.
    pub fn revoke(&self, from: SocketAddr) {
        self.gate.lock().remove(&from);
    }

    /// Forget every allowed source.
    pub fn revoke_all(&self) {
        self.gate.lock().clear();
    }

    /// Whether long-header QUIC packets (new connections) from `from` get
    /// through now. Short headers always do.
    pub fn is_allowed(&self, from: SocketAddr) -> bool {
        self.gate.allows(from)
    }

    /// Accept QUIC connections (host side) with `config`, or none. Applies
    /// to bound endpoints now and to later binds.
    pub fn set_server(&self, config: Option<ServerConfig>) {
        // State lock first, as in `family`, so stored and live agree.
        let state = self.state();
        *self.server() = config.clone();
        if let State::Bound { v4, v6 } = &*state {
            for family in [v4, v6].into_iter().flatten() {
                family.endpoint.set_server_config(config.clone());
            }
        }
    }

    /// How many times the socket was dropped for a network change or a
    /// suspend. Attempts from an older generation are stale.
    pub fn generation(&self) -> u64 {
        self.generation.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Replace the state with `next(current)` and clear the gate, server
    /// config and generation, all under the state lock so no bind slips
    /// in with the old config.
    fn drop_all(&self, next: impl FnOnce(&State) -> State) {
        let old = {
            let mut state = self.state();
            let replacement = next(&state);
            let old = std::mem::replace(&mut *state, replacement);
            self.gate.lock().clear();
            *self.server() = None;
            self.generation
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            old
        };
        if let State::Bound { v4, v6 } = old {
            for family in [v4, v6].into_iter().flatten() {
                family.endpoint.close(0u32.into(), b"");
            }
        }
    }

    /// The network changed (§5.4): drop the allowed sources and server
    /// config (the caller draws a new outer key and re-arms) and move each
    /// bound family to a new socket with [`Endpoint::rebind`]; open
    /// connections migrate with it. The endpoint is kept, not closed:
    /// quinn's close is final and quinn frees the old socket only once
    /// every handle is gone.
    ///
    /// A fixed port is still held by the old socket while it is being
    /// replaced, so a family on one falls back to an ephemeral port; the
    /// report says so, and the next change tries the fixed port again.
    pub fn network_changed(&self) -> Vec<Rebound> {
        let mut state = self.state();
        self.gate.lock().clear();
        *self.server() = None;
        self.generation
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut report = Vec::new();
        let State::Bound { v4, v6 } = &mut *state else {
            return report;
        };
        for (ipv6, slot) in [(false, v4), (true, v6)] {
            let Some(old) = slot.take() else { continue };
            match self.rebind(&old, ipv6) {
                Ok((family, rebound)) => {
                    *slot = Some(family);
                    report.push(rebound);
                }
                // No new socket at all: close this family; the next use
                // binds lazily.
                Err(_) => old.endpoint.close(0u32.into(), b""),
            }
        }
        drop(state);
        self.signal();
        report
    }

    fn rebind(&self, old: &Family, ipv6: bool) -> Result<(Arc<Family>, Rebound), SocketError> {
        let want = self.configured(ipv6);
        let (std, fallback) = match bind_family(want) {
            Ok(std) => (std, false),
            Err(e) if want.port() != 0 && e.kind() == io::ErrorKind::AddrInUse => {
                (bind_family(SocketAddr::new(want.ip(), 0))?, true)
            }
            Err(e) => return Err(e.into()),
        };
        let (demux, raw, local) = self.wrap(std)?;
        old.endpoint.rebind_abstract(demux)?;
        old.endpoint.set_server_config(None);
        let family = Arc::new(Family {
            endpoint: old.endpoint.clone(),
            raw,
            local,
        });
        Ok((family, Rebound { local, fallback }))
    }

    /// Set (or clear) the filter quinn's own sends must pass (§4.3), on
    /// top of [`default_destination_ok`]: a refused destination is dropped
    /// as if lost. The punch layer supplies the §3 candidate rules here.
    pub fn set_send_filter(&self, filter: Option<SendFilter>) {
        *self.send_filter.write().unwrap_or_else(|e| e.into_inner()) = filter;
    }

    /// Tests (debug builds only): drop every send (QUIC and raw) while `on`, as a
    /// UDP black hole between the peers would.
    #[cfg(debug_assertions)]
    pub fn test_cut(&self, on: bool) {
        self.cut.store(on, std::sync::atomic::Ordering::Relaxed);
    }

    /// Tests (debug builds only): lose the next proof Initial on the wire.
    #[cfg(debug_assertions)]
    pub fn test_drop_initial(&self) {
        self.drop_initial
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }

    /// Tests (debug builds only): make every raw punch send fail with
    /// `kind` (`None` lifts it), as an OS that refuses this program the
    /// destination would (macOS answers a send to the local network
    /// without the local network permission with "no route to host").
    /// Observation probes and QUIC packets still go.
    #[cfg(debug_assertions)]
    pub fn test_refuse(&self, kind: Option<io::ErrorKind>) {
        *self.refuse.lock().unwrap_or_else(|e| e.into_inner()) = kind;
    }

    /// Tests (debug builds only): punch and QUIC sends to `target` leave from
    /// `other` instead (`None` lifts it), as a device whose route to that
    /// address leaves from another interface. Replies to `other` are not
    /// read by this socket.
    #[cfg(debug_assertions)]
    pub fn test_send_via(&self, via: Option<(SocketAddr, Arc<tokio::net::UdpSocket>)>) {
        *self.send_via.lock().unwrap_or_else(|e| e.into_inner()) = via;
    }

    /// Tests (debug builds only): the last QUIC datagrams this socket
    /// sent (up to 256), oldest first.
    #[cfg(debug_assertions)]
    pub fn test_sent(&self) -> Vec<Vec<u8>> {
        let sent = self.sent.lock().unwrap_or_else(|e| e.into_inner());
        sent.iter().cloned().collect()
    }

    /// Going to the background (§5.4): close every QUIC connection and
    /// drop the sockets; nothing binds until [`Socket::resume`].
    pub fn suspend(&self) {
        self.drop_all(|_| State::Suspended);
    }

    /// Back in the foreground. A family on a fixed port binds now, with
    /// a short bounded retry while quinn lets go of the old socket; if it
    /// is still taken this returns [`SocketError::PortBusy`] and the next
    /// use tries again. Ephemeral families bind on next use.
    pub async fn resume(&self) -> Result<(), SocketError> {
        self.resume_if(|| true).await
    }

    /// [`Socket::resume`], only if `allowed()` holds when it is read under
    /// the state lock, in the same critical section that leaves
    /// "suspended". A caller that sets what `allowed` reads before it
    /// calls [`Socket::suspend`] can never be undone by this resume.
    pub async fn resume_if(&self, allowed: impl Fn() -> bool) -> Result<(), SocketError> {
        {
            let mut state = self.state();
            if !matches!(*state, State::Suspended) || !allowed() {
                return Ok(());
            }
            *state = State::Idle;
        }
        // Must-fail control (`resume-no-signal`): accept loops stay parked.
        if !cfg!(mousse_control = "resume-no-signal") {
            self.signal();
        }
        // Each family on its own, as in `network_changed`: one that cannot
        // bind does not keep the other from binding.
        let mut first_err = None;
        let mut bound_any = false;
        let mut fixed = 0;
        for ipv6 in [false, true] {
            let want = self.configured(ipv6);
            if want.port() == 0 {
                continue;
            }
            fixed += 1;
            match self.resume_family(ipv6, want).await {
                Ok(()) => bound_any = true,
                Err(SocketError::Suspended) => return Err(SocketError::Suspended),
                // Must-fail control (`resume-stops-at-first-family`).
                Err(e) if cfg!(mousse_control = "resume-stops-at-first-family") => return Err(e),
                Err(e) => {
                    first_err.get_or_insert(e);
                }
            }
        }
        // An error only when no fixed-port family came back.
        match first_err {
            Some(e) if !bound_any && fixed > 0 => Err(e),
            _ => Ok(()),
        }
    }

    async fn resume_family(&self, ipv6: bool, want: SocketAddr) -> Result<(), SocketError> {
        {
            let mut tries = 0;
            loop {
                // Re-check under the lock before each try: another call may
                // have bound this family, or suspended again. The family is
                // built and installed under the same lock, so a concurrent
                // `set_server` is applied to it or sees it.
                {
                    let mut state = self.state();
                    match &mut *state {
                        State::Suspended => return Err(SocketError::Suspended),
                        State::Bound { v4, v6 } if (if ipv6 { &*v6 } else { &*v4 }).is_some() => {
                            break
                        }
                        _ => {}
                    }
                    match bind_family(want) {
                        Ok(std) => {
                            let family = self.family_on(std)?;
                            if matches!(*state, State::Idle) {
                                *state = State::Bound { v4: None, v6: None };
                            }
                            if let State::Bound { v4, v6 } = &mut *state {
                                *(if ipv6 { v6 } else { v4 }) = Some(family);
                            }
                            drop(state);
                            self.signal();
                            break;
                        }
                        Err(e) if e.kind() != io::ErrorKind::AddrInUse => return Err(e.into()),
                        Err(_) if tries >= RESUME_TRIES => return Err(SocketError::PortBusy(want)),
                        Err(_) => tries += 1,
                    }
                }
                tokio::time::sleep(RESUME_RETRY).await;
            }
        }
        Ok(())
    }

    /// Whether a family is bound now (for tests and status).
    pub fn is_bound(&self, ipv6: bool) -> bool {
        match &*self.state() {
            State::Bound { v4, v6 } => if ipv6 { v6 } else { v4 }.is_some(),
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn demux() -> (Demux, Inbound) {
        let std = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        std.set_nonblocking(true).unwrap();
        let inner = TokioRuntime.wrap_udp_socket(std).unwrap();
        let (observe, observe_rx) = mpsc::channel(8);
        let (punch, punch_rx) = mpsc::channel(8);
        (
            Demux {
                inner,
                send_filter: Arc::default(),
                initial_verifier: Arc::default(),
                gate: Arc::default(),
                observe,
                punch,
                trace: Arc::default(),
                #[cfg(debug_assertions)]
                cut: Arc::default(),
                #[cfg(debug_assertions)]
                drop_initial: Arc::default(),
                #[cfg(debug_assertions)]
                sent: Arc::default(),
                #[cfg(debug_assertions)]
                send_via: Arc::default(),
            },
            Inbound {
                observe: observe_rx,
                punch: punch_rx,
            },
        )
    }

    #[test]
    fn byte_zero_picks_the_lane() {
        assert_eq!(lane(Some(0x01)), Lane::Observe);
        assert_eq!(lane(Some(0x02)), Lane::Punch);
        assert_eq!(lane(Some(0xc3)), Lane::Quic);
        assert_eq!(lane(Some(0x41)), Lane::Quic);
        assert_eq!(lane(Some(0x00)), Lane::Drop);
        assert_eq!(lane(Some(0x80)), Lane::Drop);
        assert_eq!(lane(None), Lane::Drop);
    }

    #[test]
    fn the_default_send_rule_drops_unroutable_destinations() {
        for bad in [
            "0.0.0.0:443",
            "224.0.0.1:443",
            "255.255.255.255:443",
            "[ff02::1]:443",
            "[::]:443",
            "192.0.2.1:0",
        ] {
            assert!(!default_destination_ok(bad.parse().unwrap()), "{bad}");
        }
        for ok in ["127.0.0.1:443", "192.0.2.1:443", "[2001:db8::1]:443"] {
            assert!(default_destination_ok(ok.parse().unwrap()), "{ok}");
        }
    }

    /// A GRO batch with mixed segments: punch and observation go to their
    /// channels, a long-header QUIC packet from an unpunched source is
    /// dropped while a short-header one passes (quinn routes it by
    /// connection id), and once the source is allowed both are kept in
    /// order (the short last one included). The first half fails under
    /// `quic-accept-unpunched`.
    #[tokio::test]
    async fn gro_segments_are_sorted_and_quic_needs_a_punched_source() {
        let (d, mut inbound) = demux();
        let from: SocketAddr = "192.0.2.7:4000".parse().unwrap();
        let batch = || {
            let mut b = Vec::new();
            b.extend_from_slice(&[0x02, 1, 1, 1]);
            b.extend_from_slice(&[0xc0, 2, 2, 2]);
            b.extend_from_slice(&[0x01, 3, 3, 3]);
            b.extend_from_slice(&[0x00, 4, 4, 4]);
            b.extend_from_slice(&[0x40, 5]);
            b
        };
        let mut buf = batch();
        let kept = d.sort_segments(from, &mut buf, 4);
        assert_eq!(&buf[..kept], &[0x40, 5], "unpunched long header kept");
        assert_eq!(inbound.punch.try_recv().unwrap().bytes, [0x02, 1, 1, 1]);
        assert_eq!(inbound.observe.try_recv().unwrap().bytes, [0x01, 3, 3, 3]);

        d.gate
            .lock()
            .insert(from, Instant::now() + std::time::Duration::from_secs(5));
        let mut buf = batch();
        let kept = d.sort_segments(from, &mut buf, 4);
        assert_eq!(&buf[..kept], &[0xc0, 2, 2, 2, 0x40, 5]);
    }

    #[tokio::test]
    async fn an_expired_source_is_refused() {
        let (d, _inbound) = demux();
        let from: SocketAddr = "192.0.2.7:4000".parse().unwrap();
        d.gate.lock().insert(from, Instant::now());
        if !cfg!(mousse_control = "quic-accept-unpunched") {
            assert!(!d.gate.allows(from));
        }
    }

    fn free_port(ip: std::net::IpAddr) -> Option<u16> {
        Some(
            std::net::UdpSocket::bind((ip, 0))
                .ok()?
                .local_addr()
                .ok()?
                .port(),
        )
    }

    /// A fixed-port resume brings back each family on its own: an IPv4
    /// bind failure does not keep IPv6 down, and an IPv6 bind failure does
    /// not fail the resume. Fails under `resume-stops-at-first-family`.
    #[tokio::test]
    async fn a_fixed_port_resume_treats_each_family_on_its_own() {
        let Some(v6_port) = free_port(Ipv6Addr::LOCALHOST.into()) else {
            eprintln!("skipped: no IPv6 loopback here");
            return;
        };
        let nowhere4: Ipv4Addr = "192.0.2.1".parse().unwrap();
        let nowhere6: Ipv6Addr = "2001:db8::7".parse().unwrap();
        // IPv6 only: the IPv4 address is not this machine's.
        let (socket, _inbound) = Socket::new(SocketConfig {
            v4: (nowhere4, 40_999).into(),
            v6: (Ipv6Addr::LOCALHOST, v6_port).into(),
        });
        socket.suspend();
        assert!(socket.resume().await.is_ok());
        assert!(socket.is_bound(true), "IPv6 stayed down");
        // IPv4 only: the IPv6 address is not this machine's.
        let v4_port = free_port(Ipv4Addr::LOCALHOST.into()).unwrap();
        let (socket, _inbound) = Socket::new(SocketConfig {
            v4: (Ipv4Addr::LOCALHOST, v4_port).into(),
            v6: (nowhere6, 40_999).into(),
        });
        socket.suspend();
        assert!(
            socket.resume().await.is_ok(),
            "an IPv6 failure failed the resume"
        );
        assert!(socket.is_bound(false));
    }
}
