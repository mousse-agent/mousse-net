//! The outer connection to a relay (§B.2): TLS 1.3 pinned to the relay id,
//! the hybrid key exchange required, a WebSocket on `/mousse-relay/1` with
//! the `mousse-relay.1` subprotocol, binary messages only.

use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};

/// The upgrade path (spec `relay.md` 2).
pub const RELAY_PATH: &str = "/mousse-relay/1";
/// The WebSocket subprotocol.
pub const RELAY_SUBPROTOCOL: &str = "mousse-relay.1";
/// The version 2 subprotocol (UDP observation, `relay.md` 15).
pub const RELAY_SUBPROTOCOL_2: &str = "mousse-relay.2";
/// The outer TLS ALPN.
pub const RELAY_ALPN: &[u8] = b"http/1.1";
use std::task::{ready, Context, Poll};
use std::time::Duration;

use futures_util::{Sink, SinkExt, Stream, StreamExt};
use mousse_net_core::identity::{PublicKey, RawSignature};
use mousse_net_core::relay::msg::{
    RELAY_MESSAGE_MAX, RELAY_VERSION, RELAY_VERSION_2, WS_MESSAGE_MAX,
};
use mousse_net_core::relay::proof::OUTER_EXPORTER_LABEL;
use mousse_net_core::relay::{check_pin, Binding, Mode, RelayCertError, RelayId, RelayMessage};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::Resumption;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime as PkiTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as TlsError, NamedGroup, SignatureScheme};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::{self, HeaderValue};
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

use super::RelayError;
use crate::tls::{provider, SCHEME};

/// Most bytes written per WebSocket message once spliced.
pub const WRITE_CHUNK: usize = 16 * 1024;

/// Where to dial a relay: the classified address, and the name for SNI
/// when it was a DNS name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayAddr {
    /// The address dialled.
    pub addr: SocketAddr,
    /// The DNS name it was resolved from, if any.
    pub name: Option<String>,
    /// The WebSocket front's path segment (`relay.md` 16): `addr` and
    /// `name` are then the front's, and the relay's TLS runs inside the
    /// front's WebSocket.
    pub front: Option<String>,
    /// Through a front, the relay's own IP when known (from a direct
    /// endpoint of the same relay): its UDP observation port is there.
    pub udp_ip: Option<IpAddr>,
}

/// The byte stream under the relay's TLS: TCP to the relay, or a
/// WebSocket front's binary messages.
pub enum RelayIo {
    /// Straight to the relay.
    Tcp(TcpStream),
    /// Through a front.
    Front(Box<crate::pipe::ws::WsPipe<crate::pipe::ws::Outer>>),
}

impl AsyncRead for RelayIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_read(cx, buf),
            Self::Front(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for RelayIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_write(cx, buf),
            Self::Front(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_flush(cx),
            Self::Front(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_shutdown(cx),
            Self::Front(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

/// Largest message from a front. Its message boundaries mean nothing (it
/// may send whatever one socket read gave it), and the bytes go straight
/// into the relay's TLS, which bounds its own records.
pub const FRONT_MESSAGE_MAX: usize = 1024 * 1024;

/// The front's WebSocket limits.
fn front_ws_config() -> WebSocketConfig {
    WebSocketConfig::default()
        .max_message_size(Some(FRONT_MESSAGE_MAX))
        .max_frame_size(Some(FRONT_MESSAGE_MAX))
}

/// The WebSocket limits on every relay connection.
pub fn ws_config() -> WebSocketConfig {
    WebSocketConfig::default()
        .max_message_size(Some(WS_MESSAGE_MAX))
        .max_frame_size(Some(WS_MESSAGE_MAX))
}

/// Client side: the relay's certificate key must hash to the pinned id,
/// and it must sign the handshake. The chain, the name and the dates are
/// ignored.
#[derive(Debug)]
struct RelayPin(RelayId);

fn pinned_key(pin: &RelayId, cert: &CertificateDer<'_>) -> Result<PublicKey, TlsError> {
    check_pin(cert.as_ref(), pin).map_err(|e| match e {
        RelayCertError::PinMismatch => TlsError::General(RELAY_PIN_MISMATCH.into()),
        RelayCertError::Malformed => {
            TlsError::InvalidCertificate(rustls::CertificateError::BadEncoding)
        }
    })
}

const RELAY_PIN_MISMATCH: &str = "relay key is not the pinned relay";

impl ServerCertVerifier for RelayPin {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: PkiTime,
    ) -> Result<ServerCertVerified, TlsError> {
        pinned_key(&self.0, end_entity)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::General("TLS 1.2 is not allowed".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        if dss.scheme != SCHEME {
            return Err(TlsError::PeerMisbehaved(
                rustls::PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme,
            ));
        }
        let key = pinned_key(&self.0, cert)?;
        let sig = RawSignature::from_der(dss.signature())
            .map_err(|_| TlsError::InvalidCertificate(rustls::CertificateError::BadSignature))?;
        key.verify(message, &sig)
            .map_err(|_| TlsError::InvalidCertificate(rustls::CertificateError::BadSignature))?;
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SCHEME]
    }
}

fn client_config(pin: RelayId) -> Result<Arc<ClientConfig>, RelayError> {
    let mut config = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| RelayError::Tls(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(RelayPin(pin)))
        .with_no_client_auth();
    config.alpn_protocols = vec![RELAY_ALPN.to_vec()];
    config.resumption = Resumption::disabled();
    config.enable_early_data = false;
    Ok(Arc::new(config))
}

type ClientTls = tokio_rustls::client::TlsStream<RelayIo>;

/// One outer connection to a relay, before it is spliced: relay messages
/// one per WebSocket message.
pub struct RelayLink<S = ClientTls> {
    ws: WebSocketStream<S>,
    relay: RelayId,
    binding: Binding,
    mode: Mode,
    boot_id: [u8; 16],
    /// The relay's identity key, from its pinned certificate.
    relay_key: Option<PublicKey>,
    /// The relay protocol version the upgrade selected.
    version: u64,
    /// The relay's UDP observation port (version 2 only).
    udp_port: Option<u16>,
    /// The relay's address (its UDP port is on the same IP).
    peer: SocketAddr,
    /// The relay's IP for UDP when `peer` is a front's.
    udp_ip: Option<IpAddr>,
}

impl<S> fmt::Debug for RelayLink<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RelayLink({:?})", self.mode)
    }
}

impl RelayLink<ClientTls> {
    /// Dial the relay pinned as `relay` at `addr`, upgrade, and read
    /// `RELAY_HELLO`, all within `within`. A wrong relay key fails before
    /// any relay message.
    pub async fn connect(
        addr: &RelayAddr,
        relay: RelayId,
        within: Duration,
    ) -> Result<Self, RelayError> {
        Self::connect_as(addr, relay, within, false).await
    }

    /// As [`RelayLink::connect`]; with `observe` it offers
    /// `mousse-relay.2, mousse-relay.1` and speaks the version the relay
    /// selected.
    pub async fn connect_as(
        addr: &RelayAddr,
        relay: RelayId,
        within: Duration,
        observe: bool,
    ) -> Result<Self, RelayError> {
        tokio::time::timeout(within, Self::connect_inner(addr, relay, observe))
            .await
            .map_err(|_| RelayError::Timeout)?
    }

    async fn connect_inner(
        addr: &RelayAddr,
        relay: RelayId,
        observe: bool,
    ) -> Result<Self, RelayError> {
        // Through a front the relay's IP is known only from a direct
        // endpoint of the same relay; without it there is no UDP address to
        // observe on, so speak version 1.
        let observe = observe && (addr.front.is_none() || addr.udp_ip.is_some());
        let io = match (&addr.front, &addr.name) {
            (Some(segment), Some(front)) => RelayIo::Front(Box::new(
                crate::pipe::ws::dial_front(front, addr.addr, segment, front_ws_config())
                    .await
                    .map_err(|e| RelayError::Upgrade(e.to_string()))?,
            )),
            (Some(_), None) => {
                return Err(RelayError::Upgrade("a relay front needs a DNS name".into()))
            }
            (None, _) => {
                let tcp = TcpStream::connect(addr.addr)
                    .await
                    .map_err(RelayError::Io)?;
                tcp.set_nodelay(true).map_err(RelayError::Io)?;
                RelayIo::Tcp(tcp)
            }
        };
        // Through a front this is the front's name. The relay's verifier
        // (`RelayPin`) checks only the pinned key and ignores the name.
        let name = match &addr.name {
            Some(name) => {
                ServerName::try_from(name.clone()).map_err(|e| RelayError::Tls(e.to_string()))?
            }
            None => ServerName::IpAddress(addr.addr.ip().into()),
        };
        let tls = TlsConnector::from(client_config(relay)?)
            .connect(name, io)
            .await
            .map_err(|e| {
                let text = e.to_string();
                if text.contains(RELAY_PIN_MISMATCH) {
                    RelayError::WrongRelay
                } else {
                    RelayError::Tls(text)
                }
            })?;
        let conn = tls.get_ref().1;
        let relay_key = conn
            .peer_certificates()
            .and_then(|certs| certs.first())
            .and_then(|cert| check_pin(cert.as_ref(), &relay).ok());
        let group = conn.negotiated_key_exchange_group().map(|g| g.name());
        if group != Some(NamedGroup::X25519MLKEM768) {
            return Err(RelayError::Tls(format!(
                "key exchange {group:?} is not the hybrid group"
            )));
        }
        if conn.alpn_protocol() != Some(RELAY_ALPN) {
            return Err(RelayError::Tls("ALPN http/1.1 was not negotiated".into()));
        }
        let mut exporter = [0u8; 32];
        conn.export_keying_material(&mut exporter, OUTER_EXPORTER_LABEL, None)
            .map_err(|e| RelayError::Tls(e.to_string()))?;
        let host = match &addr.name {
            Some(name) => format!("{name}:{}", addr.addr.port()),
            None => addr.addr.to_string(),
        };
        let mut request = format!("wss://{host}{RELAY_PATH}")
            .into_client_request()
            .map_err(|e| RelayError::Upgrade(e.to_string()))?;
        let offer = if observe {
            "mousse-relay.2, mousse-relay.1"
        } else {
            RELAY_SUBPROTOCOL
        };
        request
            .headers_mut()
            .insert("Sec-WebSocket-Protocol", HeaderValue::from_static(offer));
        let (ws, response) =
            tokio_tungstenite::client_async_with_config(request, tls, Some(ws_config()))
                .await
                .map_err(|e| RelayError::Upgrade(e.to_string()))?;
        let Some(version) = selected_version(response.headers(), observe) else {
            return Err(RelayError::Upgrade(
                "the relay did not select exactly one subprotocol we offered".into(),
            ));
        };
        let mut link = RelayLink {
            ws,
            relay,
            binding: Binding {
                nonce: [0; 32],
                exporter,
            },
            mode: Mode::SelfHosted,
            boot_id: [0; 16],
            relay_key,
            version,
            udp_port: None,
            peer: addr.addr,
            udp_ip: addr.udp_ip,
        };
        match link.recv().await? {
            RelayMessage::Hello {
                version: got,
                nonce,
                boot_id,
                mode,
                udp_port,
            } if got == version => {
                link.binding.nonce = nonce;
                link.mode = mode;
                link.boot_id = boot_id;
                link.udp_port = udp_port;
                Ok(link)
            }
            RelayMessage::Hello { version, .. } => {
                Err(RelayError::Protocol(format!("relay version {version}")))
            }
            other => Err(RelayError::Protocol(format!(
                "expected RELAY_HELLO, got type {}",
                other.kind()
            ))),
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> RelayLink<S> {
    /// The relay's identity key (its id is the pinned one).
    pub fn relay_key(&self) -> Option<PublicKey> {
        self.relay_key
    }

    /// The pinned relay id.
    pub fn relay(&self) -> RelayId {
        self.relay
    }

    /// What this connection's proofs are bound to.
    pub fn binding(&self) -> Binding {
        self.binding
    }

    /// The relay's mode.
    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// The relay's boot id.
    pub fn boot_id(&self) -> [u8; 16] {
        self.boot_id
    }

    /// The relay protocol version in use (1, or 2 with observation).
    pub fn version(&self) -> u64 {
        self.version
    }

    /// The relay's UDP observation address (version 2 only).
    pub fn udp_addr(&self) -> Option<SocketAddr> {
        self.udp_port
            .map(|port| SocketAddr::new(self.udp_ip.unwrap_or(self.peer.ip()), port))
    }

    /// The leg's observe token from a `SPLICED` observe `secret`.
    pub fn observe_token(
        &self,
        secret: Option<mousse_net_core::relay::ObserveSecret>,
    ) -> Option<super::ObserveToken> {
        Some(super::ObserveToken::new(secret?, self.udp_addr()?))
    }

    /// Send one relay message.
    pub async fn send(&mut self, msg: &RelayMessage) -> Result<(), RelayError> {
        self.ws
            .send(Message::binary(msg.encode()))
            .await
            .map_err(|e| RelayError::Io(io::Error::other(e)))
    }

    /// The next relay message. A close from the relay is
    /// [`RelayError::Closed`] with its code.
    pub async fn recv(&mut self) -> Result<RelayMessage, RelayError> {
        loop {
            match self.ws.next().await {
                Some(Ok(Message::Binary(b))) => {
                    if b.len() > RELAY_MESSAGE_MAX {
                        return Err(RelayError::Protocol("relay message too large".into()));
                    }
                    // Before the splice a message may carry the leg's
                    // observe secret (`SPLICED`): our copy is wiped once
                    // decoded. Bytes inside the WebSocket library's read
                    // buffer are its own and not wiped; nothing here logs
                    // a payload, and no logger is installed for it.
                    let mut bytes: Vec<u8> = b.into();
                    let msg = RelayMessage::decode_as(&bytes, self.version)
                        .map_err(|e| RelayError::Protocol(e.to_string()));
                    zeroize::Zeroize::zeroize(&mut bytes);
                    return msg;
                }
                Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_))) => continue,
                Some(Ok(Message::Text(_))) => {
                    return Err(RelayError::Protocol("text message".into()))
                }
                Some(Ok(Message::Close(frame))) => {
                    return Err(RelayError::Closed(frame.map(|f| u16::from(f.code))))
                }
                Some(Err(e)) => return Err(RelayError::Io(io::Error::other(e))),
                None => return Err(RelayError::Closed(None)),
            }
        }
    }

    /// Close with a code.
    pub async fn close(&mut self, code: u16) {
        use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode as WsCode;
        use tokio_tungstenite::tungstenite::protocol::CloseFrame;
        let _ = self
            .ws
            .close(Some(CloseFrame {
                code: WsCode::from(code),
                reason: "".into(),
            }))
            .await;
    }

    /// After `SPLICED`: the connection as a byte pipe for the peer TLS.
    pub fn into_pipe(self) -> WsPipe<S> {
        WsPipe::new(self.ws)
    }
}

/// How a spliced relay connection ended, once it has.
#[derive(Clone, Default, Debug)]
pub struct CloseWatch(Arc<Mutex<Option<u16>>>);

impl CloseWatch {
    /// The relay's close code, if one arrived.
    pub fn code(&self) -> Option<u16> {
        *self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn set(&self, code: u16) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(code);
    }
}

/// A spliced relay connection as a byte stream: each WebSocket message's
/// payload in order, writes in messages of at most [`WRITE_CHUNK`] bytes.
pub struct WsPipe<S = ClientTls> {
    ws: WebSocketStream<S>,
    pending: Vec<u8>,
    at: usize,
    eof: bool,
    closed: CloseWatch,
    observe: Option<super::ObserveToken>,
}

impl<S> fmt::Debug for WsPipe<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WsPipe")
    }
}

impl<S> WsPipe<S> {
    fn new(ws: WebSocketStream<S>) -> Self {
        Self {
            ws,
            pending: Vec::new(),
            at: 0,
            eof: false,
            closed: CloseWatch::default(),
            observe: None,
        }
    }

    /// Attach the leg's observe token.
    pub fn with_observe_token(mut self, token: Option<super::ObserveToken>) -> Self {
        self.observe = token;
        self
    }

    /// Take the leg's observe token (version 2 call legs only).
    pub fn take_observe_token(&mut self) -> Option<super::ObserveToken> {
        self.observe.take()
    }

    /// Where the relay's close code appears.
    pub fn close_watch(&self) -> CloseWatch {
        self.closed.clone()
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for WsPipe<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if this.at < this.pending.len() {
                let n = buf.remaining().min(this.pending.len() - this.at);
                buf.put_slice(&this.pending[this.at..this.at + n]);
                this.at += n;
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            match ready!(Pin::new(&mut this.ws).poll_next(cx)) {
                Some(Ok(Message::Binary(b))) => {
                    this.pending = b.into();
                    this.at = 0;
                }
                Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_))) => {}
                Some(Ok(Message::Text(_))) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "text message on a relay circuit",
                    )))
                }
                Some(Ok(Message::Close(frame))) => {
                    if let Some(f) = frame {
                        this.closed.set(u16::from(f.code));
                    }
                    this.eof = true;
                }
                Some(Err(e)) => return Poll::Ready(Err(io::Error::other(e))),
                None => this.eof = true,
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for WsPipe<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let ws = &mut self.ws;
        ready!(Pin::new(&mut *ws).poll_ready(cx)).map_err(io::Error::other)?;
        let n = buf.len().min(WRITE_CHUNK);
        Pin::new(&mut *ws)
            .start_send(Message::binary(buf[..n].to_vec()))
            .map_err(io::Error::other)?;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.ws)
            .poll_flush(cx)
            .map_err(io::Error::other)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.ws)
            .poll_close(cx)
            .map_err(io::Error::other)
    }
}

/// The relay version the upgrade response selected: exactly one
/// `Sec-WebSocket-Protocol` header whose whole value is one we offered
/// (`mousse-relay.2` only when `observe`), compared exactly.
fn selected_version(headers: &http::HeaderMap, observe: bool) -> Option<u64> {
    let mut all = headers.get_all("Sec-WebSocket-Protocol").iter();
    let one = all.next()?;
    if all.next().is_some() {
        return None;
    }
    match one.to_str().ok()? {
        RELAY_SUBPROTOCOL => Some(RELAY_VERSION),
        RELAY_SUBPROTOCOL_2 if observe => Some(RELAY_VERSION_2),
        _ => None,
    }
}

#[cfg(test)]
mod selected_tests {
    use super::*;

    fn headers(values: &[&str]) -> http::HeaderMap {
        let mut h = http::HeaderMap::new();
        for v in values {
            h.append("Sec-WebSocket-Protocol", v.parse().unwrap());
        }
        h
    }

    #[test]
    fn exactly_one_offered_value_is_accepted() {
        assert_eq!(
            selected_version(&headers(&["mousse-relay.1"]), true),
            Some(1)
        );
        assert_eq!(
            selected_version(&headers(&["mousse-relay.2"]), true),
            Some(2)
        );
        assert_eq!(selected_version(&headers(&["mousse-relay.2"]), false), None);
        assert_eq!(selected_version(&headers(&[]), true), None);
        assert_eq!(selected_version(&headers(&["Mousse-Relay.2"]), true), None);
        assert_eq!(
            selected_version(&headers(&["mousse-relay.2, mousse-relay.1"]), true),
            None
        );
        assert_eq!(
            selected_version(&headers(&["mousse-relay.1", "mousse-relay.2"]), true),
            None
        );
        assert_eq!(
            selected_version(&headers(&["mousse-relay.2", "mousse-relay.2"]), true),
            None
        );
    }
}
