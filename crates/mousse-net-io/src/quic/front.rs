//! The UDP front (`serve --app --front`, `docs/front-udp.md`): the
//! desktop service owns every UDP socket the network can reach, and the
//! helper's QUIC runs over loopback through it, so the operating system's
//! firewall sees one program only.
//!
//! The helper binds one loopback socket per family on `127.0.0.1`. Each
//! datagram between it and the service carries a fixed 40-byte header
//! naming the true remote address, a direction and a per-run token:
//!
//! | Offset | Size | Field |
//! |---|---|---|
//! | 0 | 4 | magic `4D 46 55 01` |
//! | 4 | 1 | direction: 1 helper → service, 2 service → helper |
//! | 5 | 1 | family: 4 or 6 |
//! | 6 | 2 | remote port, big-endian, not 0 |
//! | 8 | 16 | remote IP: IPv4 in bytes 8..12, bytes 12..24 zero; or IPv6 |
//! | 24 | 16 | token |
//! | 40 | N | the UDP payload, 1 to [`MAX_PAYLOAD`] bytes |
//!
//! [`FrontUdp`] is the `quinn::AsyncUdpSocket` the [`Socket`](super::Socket)
//! demux runs over in front mode: it strips the header and hands the true
//! remote address to the demux, so observation, punch and QUIC work
//! unchanged.

use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use zeroize::Zeroizing;

/// The header's first four bytes: `"MFU\x01"`.
pub const MAGIC: [u8; 4] = *b"MFU\x01";
/// The header's length.
pub const HEADER_LEN: usize = 40;
/// Helper → service: the service sends the payload to the remote address.
pub const DIR_OUT: u8 = 1;
/// Service → helper: the payload came from the remote address.
pub const DIR_IN: u8 = 2;
/// The longest payload carried.
pub const MAX_PAYLOAD: usize = 65_000;
/// The token's length.
pub const TOKEN_LEN: usize = 16;

/// Datagrams read and dropped in one receive poll before it yields.
const MAX_DROPS_PER_POLL: usize = 64;

/// The per-run token. Never printed.
#[derive(Clone)]
pub struct FrontToken(Zeroizing<[u8; TOKEN_LEN]>);

impl FrontToken {
    /// A token from `bytes`.
    pub fn new(bytes: [u8; TOKEN_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Lowercase hex, for the `hello` reply only.
    pub fn hex(&self) -> Zeroizing<String> {
        let mut s = String::with_capacity(TOKEN_LEN * 2);
        for b in self.0.iter() {
            s.push_str(&format!("{b:02x}"));
        }
        Zeroizing::new(s)
    }

    /// Compared in constant time.
    fn matches(&self, other: &[u8]) -> bool {
        if other.len() != TOKEN_LEN {
            return false;
        }
        let mut diff = 0u8;
        for (a, b) in self.0.iter().zip(other) {
            diff |= a ^ b;
        }
        diff == 0
    }
}

impl fmt::Debug for FrontToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FrontToken(..)")
    }
}

/// Encode one datagram: header for `remote`, then `payload`.
pub fn encode(dir: u8, remote: SocketAddr, token: &FrontToken, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN + payload.len());
    out.extend_from_slice(&MAGIC);
    out.push(dir);
    out.push(if remote.is_ipv6() { 6 } else { 4 });
    out.extend_from_slice(&remote.port().to_be_bytes());
    let mut ip = [0u8; 16];
    match remote.ip() {
        IpAddr::V4(v4) => ip[..4].copy_from_slice(&v4.octets()),
        IpAddr::V6(v6) => ip.copy_from_slice(&v6.octets()),
    }
    out.extend_from_slice(&ip);
    out.extend_from_slice(&token.0[..]);
    out.extend_from_slice(payload);
    out
}

/// Why a loopback datagram was dropped. Never carries the token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Drop {
    /// Not from the pinned peer `127.0.0.1:<port>`.
    Source,
    /// No payload, or longer than the limits.
    Length,
    Magic,
    Direction,
    Family,
    /// Port 0, an IPv4 address with non-zero padding.
    Address,
    Token,
}

/// Check one datagram the helper received from `from` on the socket of
/// family `ipv6`, against the pinned `peer` and `token`. Returns the remote
/// address and the payload.
pub fn decode<'a>(
    buf: &'a [u8],
    from: SocketAddr,
    peer: SocketAddr,
    ipv6: bool,
    token: &FrontToken,
) -> Result<(SocketAddr, &'a [u8]), Drop> {
    // Must-fail control (`front-udp-any-peer`): any loopback port passes.
    if from != peer && !cfg!(mousse_control = "front-udp-any-peer") {
        return Err(Drop::Source);
    }
    if buf.len() <= HEADER_LEN || buf.len() > HEADER_LEN + MAX_PAYLOAD {
        return Err(Drop::Length);
    }
    if buf[0..4] != MAGIC {
        return Err(Drop::Magic);
    }
    // Must-fail control (`front-udp-reflect`): the helper's own outbound
    // datagrams, reflected back, pass.
    if buf[4] != DIR_IN && !(cfg!(mousse_control = "front-udp-reflect") && buf[4] == DIR_OUT) {
        return Err(Drop::Direction);
    }
    let family = buf[5];
    if family != if ipv6 { 6 } else { 4 } {
        return Err(Drop::Family);
    }
    let port = u16::from_be_bytes([buf[6], buf[7]]);
    if port == 0 {
        return Err(Drop::Address);
    }
    let raw = &buf[8..24];
    let ip: IpAddr = if ipv6 {
        let mut b = [0u8; 16];
        b.copy_from_slice(raw);
        Ipv6Addr::from(b).into()
    } else {
        if raw[4..].iter().any(|b| *b != 0) {
            return Err(Drop::Address);
        }
        Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3]).into()
    };
    // Must-fail control (`front-udp-skip-token`): any token passes.
    if !token.matches(&buf[24..40]) && !cfg!(mousse_control = "front-udp-skip-token") {
        return Err(Drop::Token);
    }
    Ok((SocketAddr::new(ip, port), &buf[HEADER_LEN..]))
}

/// What the service reported for one family (`front.udp.bound`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrontPeer {
    /// The port of the service's network socket: the helper's local port
    /// as peers see it.
    pub ext_port: u16,
    /// The port of the service's loopback socket on `127.0.0.1`.
    pub loop_port: u16,
}

/// One family's loopback socket on the helper side.
struct Loop {
    std: std::net::UdpSocket,
    port: u16,
    tokio: OnceLock<Arc<tokio::net::UdpSocket>>,
}

impl Loop {
    fn bind() -> io::Result<Self> {
        let std = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        std.set_nonblocking(true)?;
        let port = std.local_addr()?.port();
        Ok(Self {
            std,
            port,
            tokio: OnceLock::new(),
        })
    }

    /// The tokio handle, made on first use (needs a runtime).
    fn tokio(&self) -> io::Result<Arc<tokio::net::UdpSocket>> {
        if let Some(s) = self.tokio.get() {
            return Ok(s.clone());
        }
        let s = Arc::new(tokio::net::UdpSocket::from_std(self.std.try_clone()?)?);
        Ok(self.tokio.get_or_init(|| s).clone())
    }
}

/// The helper's side of the UDP front: its loopback sockets, the token,
/// and what the service bound for each family.
pub struct FrontLink {
    token: FrontToken,
    v4: Loop,
    v6: Loop,
    peers: Mutex<[Option<FrontPeer>; 2]>,
    gen: std::sync::atomic::AtomicU64,
}

impl fmt::Debug for FrontLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FrontLink")
            .field("v4_loop_port", &self.v4.port)
            .field("v6_loop_port", &self.v6.port)
            .finish_non_exhaustive()
    }
}

impl FrontLink {
    /// Bind both loopback sockets on `127.0.0.1`. Generation 1, nothing
    /// bound by the service yet.
    pub fn new(token: FrontToken) -> io::Result<Self> {
        Ok(Self {
            token,
            v4: Loop::bind()?,
            v6: Loop::bind()?,
            peers: Mutex::new([None, None]),
            gen: 1.into(),
        })
    }

    /// The token.
    pub fn token(&self) -> &FrontToken {
        &self.token
    }

    /// The helper's loopback port of a family.
    pub fn loop_port(&self, ipv6: bool) -> u16 {
        if ipv6 {
            self.v6.port
        } else {
            self.v4.port
        }
    }

    /// The current generation: the service answers it in `front.udp.bound`.
    pub fn gen(&self) -> u64 {
        self.gen.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Start a new generation (a rebind or suspend is being asked for).
    pub fn next_gen(&self) -> u64 {
        self.gen.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1
    }

    fn peers(&self) -> std::sync::MutexGuard<'_, [Option<FrontPeer>; 2]> {
        self.peers.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// What the service bound for a family.
    pub fn peer(&self, ipv6: bool) -> Option<FrontPeer> {
        self.peers()[usize::from(ipv6)]
    }

    /// Record what the service bound. Returns whether anything changed.
    pub fn set_peers(&self, v4: Option<FrontPeer>, v6: Option<FrontPeer>) -> bool {
        let mut peers = self.peers();
        let changed = peers[0] != v4 || peers[1] != v6;
        *peers = [v4, v6];
        changed
    }

    /// The service closed its network sockets (suspend): nothing is sent.
    pub fn clear_peers(&self) {
        *self.peers() = [None, None];
    }

    /// The socket for a family over what the service bound now.
    pub(super) fn socket(&self, ipv6: bool) -> io::Result<Arc<FrontUdp>> {
        let peer = self.peer(ipv6).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotConnected,
                "the desktop service has not bound UDP for this family",
            )
        })?;
        let lp = if ipv6 { &self.v6 } else { &self.v4 };
        let unspecified: IpAddr = if ipv6 {
            Ipv6Addr::UNSPECIFIED.into()
        } else {
            Ipv4Addr::UNSPECIFIED.into()
        };
        Ok(Arc::new(FrontUdp {
            sock: lp.tokio()?,
            token: self.token.clone(),
            peer: SocketAddr::from((Ipv4Addr::LOCALHOST, peer.loop_port)),
            ipv6,
            local: SocketAddr::new(unspecified, peer.ext_port),
            scratch: Mutex::new(vec![0u8; HEADER_LEN + MAX_PAYLOAD + 1]),
        }))
    }
}

/// One family's QUIC socket over the front.
pub(super) struct FrontUdp {
    sock: Arc<tokio::net::UdpSocket>,
    token: FrontToken,
    /// The service's loopback socket: the only source taken, the only
    /// destination used.
    peer: SocketAddr,
    ipv6: bool,
    /// The service's network port, as peers see it.
    local: SocketAddr,
    scratch: Mutex<Vec<u8>>,
}

impl fmt::Debug for FrontUdp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FrontUdp")
            .field("peer", &self.peer)
            .field("local", &self.local)
            .finish_non_exhaustive()
    }
}

impl FrontUdp {
    /// Send `payload` to `to` through the service.
    pub(super) async fn send_to(&self, payload: &[u8], to: SocketAddr) -> io::Result<()> {
        if to.is_ipv6() != self.ipv6 || payload.is_empty() || payload.len() > MAX_PAYLOAD {
            return Ok(());
        }
        let datagram = encode(DIR_OUT, to, &self.token, payload);
        self.sock.send_to(&datagram, self.peer).await.map(|_| ())
    }
}

#[derive(Debug)]
struct FrontPoller(Arc<tokio::net::UdpSocket>);

impl UdpPoller for FrontPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        self.0.poll_send_ready(cx)
    }
}

impl AsyncUdpSocket for FrontUdp {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(FrontPoller(self.sock.clone()))
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let to = transmit.destination;
        let stride = transmit
            .segment_size
            .unwrap_or(transmit.contents.len())
            .max(1);
        for seg in transmit.contents.chunks(stride) {
            if to.is_ipv6() != self.ipv6 || seg.len() > MAX_PAYLOAD {
                continue;
            }
            let datagram = encode(DIR_OUT, to, &self.token, seg);
            match self.sock.try_send_to(&datagram, self.peer) {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Err(e),
                // Lost on the way, as on the network.
                Err(_) => {}
            }
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let (Some(out), Some(m)) = (bufs.first_mut(), meta.first_mut()) else {
            return Poll::Ready(Ok(0));
        };
        let mut scratch = self.scratch.lock().unwrap_or_else(|e| e.into_inner());
        for _ in 0..MAX_DROPS_PER_POLL {
            let mut rb = tokio::io::ReadBuf::new(&mut scratch[..]);
            let from = match self.sock.poll_recv_from(cx, &mut rb) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(from)) => from,
                // A reset from an earlier send (Windows): not fatal.
                Poll::Ready(Err(_)) => continue,
            };
            let n = rb.filled().len();
            let Ok((remote, payload)) =
                decode(&scratch[..n], from, self.peer, self.ipv6, &self.token)
            else {
                continue;
            };
            if payload.len() > out.len() {
                continue;
            }
            out[..payload.len()].copy_from_slice(payload);
            *m = RecvMeta {
                addr: remote,
                len: payload.len(),
                stride: payload.len(),
                ecn: None,
                dst_ip: None,
            };
            return Poll::Ready(Ok(1));
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }

    fn max_transmit_segments(&self) -> usize {
        1
    }

    fn max_receive_segments(&self) -> usize {
        1
    }

    fn may_fragment(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token() -> FrontToken {
        FrontToken::new([7; TOKEN_LEN])
    }

    const PEER: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 50_000);

    fn inbound(remote: SocketAddr, payload: &[u8]) -> Vec<u8> {
        encode(DIR_IN, remote, &token(), payload)
    }

    #[test]
    fn a_good_datagram_gives_its_remote_and_payload() {
        let remote: SocketAddr = "203.0.113.5:4433".parse().unwrap();
        let d = inbound(remote, b"hi");
        assert_eq!(d.len(), HEADER_LEN + 2);
        assert_eq!(&d[..4], b"MFU\x01");
        assert_eq!(d[4], 2);
        assert_eq!(d[5], 4);
        assert_eq!(&d[6..8], &4433u16.to_be_bytes());
        assert_eq!(&d[8..12], &[203, 0, 113, 5]);
        assert!(d[12..24].iter().all(|b| *b == 0));
        assert_eq!(&d[24..40], &[7; 16]);
        assert_eq!(
            decode(&d, PEER, PEER, false, &token()),
            Ok((remote, &b"hi"[..]))
        );
        let v6: SocketAddr = "[2001:db8::1]:9".parse().unwrap();
        let d6 = inbound(v6, b"x");
        assert_eq!(decode(&d6, PEER, PEER, true, &token()), Ok((v6, &b"x"[..])));
    }

    /// Fails under `front-udp-any-peer`.
    #[test]
    fn another_loopback_port_is_dropped() {
        let d = inbound("203.0.113.5:1".parse().unwrap(), b"hi");
        let other = SocketAddr::from((Ipv4Addr::LOCALHOST, 50_001));
        assert_eq!(decode(&d, other, PEER, false, &token()), Err(Drop::Source));
    }

    /// Fails under `front-udp-skip-token`.
    #[test]
    fn a_wrong_token_is_dropped() {
        let d = encode(
            DIR_IN,
            "203.0.113.5:1".parse().unwrap(),
            &FrontToken::new([8; TOKEN_LEN]),
            b"hi",
        );
        assert_eq!(decode(&d, PEER, PEER, false, &token()), Err(Drop::Token));
    }

    /// Fails under `front-udp-reflect`.
    #[test]
    fn a_reflected_outbound_datagram_is_dropped() {
        let d = encode(DIR_OUT, "203.0.113.5:1".parse().unwrap(), &token(), b"hi");
        assert_eq!(
            decode(&d, PEER, PEER, false, &token()),
            Err(Drop::Direction)
        );
    }

    #[test]
    fn malformed_headers_are_dropped() {
        let good = inbound("203.0.113.5:1".parse().unwrap(), b"hi");
        let check = |d: &[u8], ipv6: bool| decode(d, PEER, PEER, ipv6, &token()).err();
        assert_eq!(check(&good[..HEADER_LEN], false), Some(Drop::Length));
        let mut bad = good.clone();
        bad[0] = b'X';
        assert_eq!(check(&bad, false), Some(Drop::Magic));
        assert_eq!(check(&good, true), Some(Drop::Family));
        let mut bad = good.clone();
        bad[6] = 0;
        bad[7] = 0;
        assert_eq!(check(&bad, false), Some(Drop::Address));
        let mut bad = good.clone();
        bad[20] = 1;
        assert_eq!(check(&bad, false), Some(Drop::Address));
        let mut bad = good.clone();
        bad[4] = 9;
        assert_eq!(check(&bad, false), Some(Drop::Direction));
    }

    #[test]
    fn the_token_never_shows_in_debug() {
        assert_eq!(format!("{:?}", token()), "FrontToken(..)");
    }
}
