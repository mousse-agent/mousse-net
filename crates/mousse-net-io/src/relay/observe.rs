//! Client side of relay UDP observation (spec `relay.md` 15): the leg's
//! observe token and the probe schedule that learns this socket's public
//! address from the relay.

use std::fmt;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use mousse_net_core::relay::observe::{build_probe, verify_response, OBSERVE_DATAGRAM_LEN};
use mousse_net_core::relay::ObserveSecret;

/// Probes go out at these offsets from the start.
pub const PROBE_AT_MS: [u64; 3] = [0, 200, 500];
/// No answer by then: no observation.
pub const OBSERVE_TIMEOUT_MS: u64 = 1_000;

/// A spliced leg's observe secret and the relay's UDP address. The secret
/// is zeroized on drop and never shown.
#[derive(Clone)]
pub struct ObserveToken {
    secret: ObserveSecret,
    relay_udp: SocketAddr,
}

impl ObserveToken {
    /// A token for `secret`, probing `relay_udp`.
    pub fn new(secret: ObserveSecret, relay_udp: SocketAddr) -> Self {
        Self { secret, relay_udp }
    }

    /// The relay's UDP observation address.
    pub fn relay_udp(&self) -> SocketAddr {
        self.relay_udp
    }
}

impl fmt::Debug for ObserveToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ObserveToken({}, ..)", self.relay_udp)
    }
}

/// The few datagram operations observation needs, so it runs on a plain
/// UDP socket now and on the shared QUIC socket later.
pub trait Datagram {
    /// Send `buf` to `to`.
    fn send_to(&self, buf: &[u8], to: SocketAddr) -> impl Future<Output = io::Result<usize>>;
    /// Receive one datagram.
    fn recv_from(&self, buf: &mut [u8]) -> impl Future<Output = io::Result<(usize, SocketAddr)>>;
}

impl Datagram for tokio::net::UdpSocket {
    fn send_to(&self, buf: &[u8], to: SocketAddr) -> impl Future<Output = io::Result<usize>> {
        tokio::net::UdpSocket::send_to(self, buf, to)
    }
    fn recv_from(&self, buf: &mut [u8]) -> impl Future<Output = io::Result<(usize, SocketAddr)>> {
        tokio::net::UdpSocket::recv_from(self, buf)
    }
}

/// A datagram socket used for observation. Observations on one
/// `Observer` run one at a time, so one observation never reads and drops
/// the replies another is waiting for.
#[derive(Debug)]
pub struct Observer<D> {
    socket: D,
    turn: tokio::sync::Mutex<()>,
}

impl<D: Datagram> Observer<D> {
    /// Observe through `socket`.
    pub fn new(socket: D) -> Self {
        Self {
            socket,
            turn: tokio::sync::Mutex::new(()),
        }
    }

    /// The socket.
    pub fn socket(&self) -> &D {
        &self.socket
    }

    /// Send probes for `token` at 0, 200 and 500 ms and return the address
    /// the relay saw in the first response whose MAC and nonce check, or
    /// `None` at 1000 ms. The 1000 ms count from when this observation's
    /// turn on the socket starts; sends and receives are both bounded by
    /// it, and nothing is accepted at or after it. Datagrams from anywhere
    /// but the relay's UDP address, and responses that do not check, are
    /// ignored.
    pub async fn observe(&self, token: &ObserveToken) -> Option<SocketAddr> {
        let _turn = self.turn.lock().await;
        let start = tokio::time::Instant::now();
        let deadline = start + Duration::from_millis(OBSERVE_TIMEOUT_MS);
        tokio::time::timeout_at(deadline, run(token, &self.socket, start, deadline))
            .await
            .ok()
            .flatten()
    }
}

async fn run<D: Datagram>(
    token: &ObserveToken,
    socket: &D,
    start: tokio::time::Instant,
    deadline: tokio::time::Instant,
) -> Option<SocketAddr> {
    let keys = token.secret.keys();
    let mut sent: Vec<[u8; 16]> = Vec::with_capacity(PROBE_AT_MS.len());
    let mut buf = [0u8; 2 * OBSERVE_DATAGRAM_LEN];
    loop {
        let next = PROBE_AT_MS
            .get(sent.len())
            .map(|ms| start + Duration::from_millis(*ms));
        if next.is_some_and(|at| at <= tokio::time::Instant::now()) {
            let nonce = crate::rng::random_bytes::<16>();
            let probe = build_probe(&keys, &nonce);
            // A failed send is like a lost probe.
            let _ = socket.send_to(&probe, token.relay_udp).await;
            sent.push(nonce);
            continue;
        }
        let wake = next.unwrap_or(deadline).min(deadline);
        tokio::select! {
            biased;
            () = tokio::time::sleep_until(wake) => {
                if tokio::time::Instant::now() >= deadline {
                    return None;
                }
            }
            got = socket.recv_from(&mut buf) => {
                let Ok((n, from)) = got else { continue };
                if from != token.relay_udp || tokio::time::Instant::now() >= deadline {
                    continue;
                }
                for nonce in &sent {
                    if let Ok(addr) = verify_response(&keys, nonce, &buf[..n]) {
                        return Some(addr);
                    }
                }
            }
        }
    }
}
