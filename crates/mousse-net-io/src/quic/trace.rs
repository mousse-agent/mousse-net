//! What the shared UDP socket remembers about each direct QUIC path, and
//! the one line each QUIC connection leaves when it ends (Pillar 3
//! observability).
//!
//! - **Per remote address** ([`PathTrace`]): when a QUIC datagram last
//!   came from it (`last_rx_at`) and the most GSO segments one send to it
//!   carried (`max_gso_segments`). Updated in memory on the packet path,
//!   never written anywhere; at most [`MAX_TRACED`] addresses, the
//!   stalest forgotten first.
//! - **Per connection** ([`CloseSummary`]): one structured line when the
//!   QUIC connection closes or is refused, tagged with the inner session's
//!   `conn_id` (the same at both ends): path kind, age of the last receive,
//!   largest GSO batch, quinn's path counters and the close reason.
//! - **Ring** ([`CloseRing`]): the most recent summaries in memory, at
//!   most [`RING_BYTES`] of text, for a diagnostics dump; nothing is
//!   written per packet, and only the socket's sink decides whether a
//!   summary reaches a log.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::net::SocketAddr;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use mousse_net_core::conn_id::ConnId;

/// Remote addresses traced at once.
pub const MAX_TRACED: usize = 1_024;

/// Text the ring of recent close summaries keeps at most.
pub const RING_BYTES: usize = 256 * 1_024;

/// What the socket saw of one remote address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RemoteTrace {
    /// When a QUIC datagram from it was last let through to quinn.
    pub last_rx_at: Option<Instant>,
    /// The most segments one GSO send to it carried (1: no batching).
    pub max_gso_segments: usize,
    /// QUIC connections watching it (it is forgotten at zero).
    watchers: usize,
}

/// Per remote address traces, only for addresses a QUIC connection
/// registered ([`PathTrace::track`]): a datagram from anywhere else costs
/// one map lookup and changes nothing, so unverified traffic can neither
/// set `last_rx_at` nor grow the map. At most [`MAX_TRACED`] addresses.
#[derive(Debug, Default)]
pub struct PathTrace(Mutex<HashMap<SocketAddr, RemoteTrace>>);

impl PathTrace {
    fn lock(&self) -> MutexGuard<'_, HashMap<SocketAddr, RemoteTrace>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Start tracing `addr` for one more connection. Returns false when
    /// [`MAX_TRACED`] other addresses are traced already.
    pub fn track(&self, addr: SocketAddr) -> bool {
        let mut map = self.lock();
        let addr = canonical(addr);
        if let Some(t) = map.get_mut(&addr) {
            t.watchers += 1;
            return true;
        }
        if map.len() >= MAX_TRACED {
            return false;
        }
        map.insert(
            addr,
            RemoteTrace {
                last_rx_at: None,
                max_gso_segments: 0,
                watchers: 1,
            },
        );
        true
    }

    /// One connection stopped tracing `addr`.
    pub fn untrack(&self, addr: SocketAddr) {
        let mut map = self.lock();
        let addr = canonical(addr);
        if let Some(t) = map.get_mut(&addr) {
            t.watchers = t.watchers.saturating_sub(1);
            if t.watchers == 0 {
                map.remove(&addr);
            }
        }
    }

    /// A QUIC datagram from `from` went to quinn at `now`.
    pub fn received(&self, from: SocketAddr, now: Instant) {
        if let Some(t) = self.lock().get_mut(&canonical(from)) {
            t.last_rx_at = Some(now);
        }
    }

    /// A send of `segments` GSO segments to `to` went out.
    pub fn sent(&self, to: SocketAddr, segments: usize) {
        if let Some(t) = self.lock().get_mut(&canonical(to)) {
            t.max_gso_segments = t.max_gso_segments.max(segments);
        }
    }

    /// What was seen of `addr`, if it is traced.
    pub fn get(&self, addr: SocketAddr) -> Option<RemoteTrace> {
        self.lock().get(&canonical(addr)).copied()
    }

    /// Addresses traced now.
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    /// Whether nothing is traced.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// An IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) is its IPv4 form; any
/// other address, scope id and flow label included, stays as it is.
fn canonical(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(v4.into(), v6.port()),
            None => addr,
        },
        SocketAddr::V4(_) => addr,
    }
}

/// One QUIC connection's end, as one line.
#[derive(Clone, Debug, PartialEq)]
pub struct CloseSummary {
    /// The inner session's id (the same in the peer's summary), or none
    /// when the connection ended before the inner handshake.
    pub conn_id: Option<ConnId>,
    /// Which way and on what (`direct-in`, `direct-out`).
    pub path_kind: &'static str,
    /// The remote address the connection last used.
    pub remote: SocketAddr,
    /// How long before the close the last datagram came from it.
    pub last_rx_age: Option<Duration>,
    /// The most segments one GSO send to it carried.
    pub max_gso_segments: usize,
    /// Smoothed round-trip time.
    pub rtt: Duration,
    /// Congestion window, bytes.
    pub cwnd: u64,
    /// Packets sent on the path.
    pub sent_packets: u64,
    /// Packets declared lost on the path.
    pub lost_packets: u64,
    /// The path MTU in use.
    pub mtu: u16,
    /// Why it closed.
    pub reason: String,
}

impl fmt::Display for CloseSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let id = self
            .conn_id
            .map_or_else(|| "-".to_owned(), |c| c.to_string());
        let age = self
            .last_rx_age
            .map_or_else(|| "never".to_owned(), |a| format!("{}ms", a.as_millis()));
        write!(
            f,
            "quic closed conn_id={id} path={} remote={} last_rx_age={age} max_gso_segments={} rtt_ms={} cwnd={} sent={} lost={} mtu={} reason={:?}",
            self.path_kind,
            self.remote,
            self.max_gso_segments,
            self.rtt.as_millis(),
            self.cwnd,
            self.sent_packets,
            self.lost_packets,
            self.mtu,
            self.reason,
        )
    }
}

/// The most recent close summaries as text, [`RING_BYTES`] at most.
#[derive(Debug, Default)]
pub struct CloseRing {
    lines: VecDeque<String>,
    bytes: usize,
}

impl CloseRing {
    /// Keep `line`, forgetting the oldest past the cap.
    pub fn push(&mut self, line: String) {
        let line = if line.len() > RING_BYTES {
            line[..line.floor_char_boundary(RING_BYTES)].to_owned()
        } else {
            line
        };
        self.bytes += line.len();
        self.lines.push_back(line);
        while self.bytes > RING_BYTES {
            match self.lines.pop_front() {
                Some(old) => self.bytes -= old.len(),
                None => break,
            }
        }
    }

    /// The kept lines, oldest first.
    pub fn lines(&self) -> Vec<String> {
        self.lines.iter().cloned().collect()
    }

    /// Text kept now.
    pub fn bytes(&self) -> usize {
        self.bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_trace_keeps_the_last_receive_and_the_largest_batch() {
        let t = PathTrace::default();
        let a: SocketAddr = "192.0.2.1:4433".parse().unwrap();
        let t0 = Instant::now();
        // Untracked: nothing is kept.
        t.received(a, t0);
        t.sent(a, 3);
        assert_eq!(t.get(a), None);
        assert!(t.track(a));
        t.sent(a, 3);
        t.sent(a, 1);
        t.received(a, t0 + Duration::from_millis(5));
        // The mapped form is the same remote.
        let mapped: SocketAddr = "[::ffff:192.0.2.1]:4433".parse().unwrap();
        t.sent(mapped, 7);
        let got = t.get(a).unwrap();
        assert_eq!(got.max_gso_segments, 7);
        assert_eq!(got.last_rx_at, Some(t0 + Duration::from_millis(5)));
        assert_eq!(t.len(), 1);
        // Two watchers: gone only after both stop.
        assert!(t.track(mapped));
        t.untrack(a);
        assert!(t.get(a).is_some());
        t.untrack(a);
        assert!(t.is_empty());
    }

    #[test]
    fn a_scoped_ipv6_address_keeps_its_scope() {
        let t = PathTrace::default();
        let eth0 = SocketAddr::V6(std::net::SocketAddrV6::new(
            "fe80::1".parse().unwrap(),
            4433,
            0,
            2,
        ));
        let wlan0 = SocketAddr::V6(std::net::SocketAddrV6::new(
            "fe80::1".parse().unwrap(),
            4433,
            0,
            3,
        ));
        assert_eq!(canonical(eth0), eth0);
        assert!(t.track(eth0));
        t.received(wlan0, Instant::now());
        assert_eq!(t.get(eth0).unwrap().last_rx_at, None);
        assert_eq!(t.get(wlan0), None);
    }

    #[test]
    fn a_trace_holds_at_most_max_traced_addresses() {
        let t = PathTrace::default();
        for i in 0..(MAX_TRACED as u32) {
            assert!(t.track(SocketAddr::from(([10, 0, (i >> 8) as u8, i as u8], 1))));
        }
        assert!(!t.track(SocketAddr::from(([10, 9, 9, 9], 1))));
        assert_eq!(t.len(), MAX_TRACED);
    }

    #[test]
    fn the_ring_stays_under_its_cap() {
        let mut r = CloseRing::default();
        for i in 0..10_000 {
            r.push(format!(
                "quic closed conn_id=0000{i:04} {}",
                "x".repeat(200)
            ));
        }
        assert!(r.bytes() <= RING_BYTES);
        assert!(r.lines().last().unwrap().contains("conn_id=00009999"));
        r.push("y".repeat(RING_BYTES * 2));
        assert!(r.bytes() <= RING_BYTES);
    }

    #[test]
    fn a_summary_is_one_tagged_line() {
        let s = CloseSummary {
            conn_id: Some(ConnId([0xde, 0xad, 0xbe, 0xef])),
            path_kind: "direct-out",
            remote: "192.0.2.1:4433".parse().unwrap(),
            last_rx_age: Some(Duration::from_millis(1_234)),
            max_gso_segments: 10,
            rtt: Duration::from_millis(42),
            cwnd: 12_000,
            sent_packets: 100,
            lost_packets: 3,
            mtu: 1_200,
            reason: "timed out".into(),
        };
        let line = s.to_string();
        assert!(!line.contains('\n'));
        assert!(
            line.starts_with("quic closed conn_id=deadbeef path=direct-out"),
            "{line}"
        );
        assert!(
            line.contains("last_rx_age=1234ms max_gso_segments=10 rtt_ms=42"),
            "{line}"
        );
        assert!(line.ends_with("reason=\"timed out\""), "{line}");
    }
}
