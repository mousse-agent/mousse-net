//! One HTTP/1.1 request to Plus at a time: TLS 1.3 with the platform
//! verifier and no pin (Plus is not a trust anchor, A.2), one connection
//! per request (`Connection: close`).
//!
//! Plus may answer on several addresses (hosted Plus runs on more than one
//! machine). Each request looks the host up (a short cache), and races its
//! addresses through one [`EndpointPool`] per origin: ready is the TLS
//! handshake done. An address that fails, stalls past its time or whose
//! proxy answers 502, 503 or 504 (Plus behind it is down) cools off. A
//! request marked [`Replay::Safe`] (a read, or a write Plus dedupes by its
//! request id) is then sent once more on the next address, when there is
//! one; a [`Replay::Never`] request is not, once its bytes went out.
//!
//! Debug builds also speak plain HTTP to a loopback origin, for the test
//! stand-in; [`crate::check_plus_url`] refuses it everywhere else. There
//! ready is the TCP connect.

use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use mousse_net_io::pipe::Resolver;
use mousse_net_io::pool::{Ended, EndpointPool, Failure as Attempt};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::Instant;

use super::proto::{API_HEADER, API_VERSION, REQUEST_MAX};

/// How long a lookup of the Plus host is reused.
const LOOKUP_TTL: Duration = Duration::from_secs(30);

enum Conn {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for Conn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Conn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

/// A Plus origin, parsed.
#[derive(Clone, Debug)]
pub struct Origin {
    /// `https://host[:port]` as configured.
    pub text: String,
    tls: bool,
    host: String,
    port: u16,
}

impl Origin {
    /// Parse a URL [`crate::check_plus_url`] accepted.
    pub fn parse(text: &str) -> Result<Self, String> {
        let text = crate::check_plus_url(text)?;
        let (scheme, authority) = text.split_once("://").ok_or("no scheme")?;
        let tls = scheme == "https";
        let default = if tls { 443 } else { 80 };
        let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
            let (h, after) = v6.split_once(']').ok_or("bad IPv6 address")?;
            let port = match after.strip_prefix(':') {
                Some(p) => p.parse().map_err(|_| "bad port")?,
                None => default,
            };
            (h.to_owned(), port)
        } else {
            match authority.rsplit_once(':') {
                Some((h, p)) => (h.to_owned(), p.parse().map_err(|_| "bad port")?),
                None => (authority.to_owned(), default),
            }
        };
        Ok(Self {
            text,
            tls,
            host,
            port,
        })
    }

    fn authority(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let default = if self.tls { 443 } else { 80 };
        if self.port == default {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }
}

/// Why a request got no HTTP answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportError {
    /// Connect, TLS, write or read failed, or the answer was malformed.
    Io(String),
    /// No answer within `MOUSSE_NET_PLUS_TIMEOUT_MS`.
    Timeout,
    /// The request body is over `REQUEST_MAX` (a bug; never sent).
    TooLarge,
    /// The caller's gate closed before the request was written: nothing
    /// was sent.
    Withdrawn,
}

/// A caller's gate: asked once the connection is up, right before the
/// request is written; `false` withdraws it.
pub type Gate<'a> = &'a (dyn Fn() -> bool + Sync);

impl std::fmt::Display for TransportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TransportError::Io(e) => write!(f, "Plus could not be reached: {e}"),
            TransportError::Timeout => f.write_str("Plus did not answer in time"),
            TransportError::TooLarge => f.write_str("request too large"),
            TransportError::Withdrawn => f.write_str("request withdrawn before it was sent"),
        }
    }
}

/// An HTTP answer.
#[derive(Debug)]
pub struct Response {
    /// The status code.
    pub status: u16,
    /// Retry-After delay in seconds, when supplied by Plus.
    pub retry_after: Option<u64>,
    /// The body.
    pub body: Vec<u8>,
}

/// Outcome of opening a streaming HTTP/1.1 response.
pub enum StreamOpen {
    /// `200 OK`; read body chunks incrementally with [`EventStream::read_exact`].
    Open(EventStream),
    /// Non-200 HTTP answer (bounded CBOR error body already read).
    Error(Response),
}

/// An open HTTP/1.1 streaming response body (supports both
/// `Transfer-Encoding: chunked` and unframed `Connection: close`).
pub struct EventStream {
    conn: Conn,
    raw: Vec<u8>,
    chunked: bool,
    chunk_remaining: usize,
    chunk_need_crlf: bool,
    eof: bool,
    content_type: Option<String>,
}

impl EventStream {
    /// The `Content-Type` header sent by Plus, if any.
    pub fn content_type(&self) -> Option<&str> {
        self.content_type.as_deref()
    }

    /// Fill `out` completely from the decoded response body.
    /// Returns `Ok(true)` when filled, `Ok(false)` on clean EOF with zero
    /// bytes read for this call, or `Err` on truncation / framing error / I/O error.
    pub async fn read_exact(&mut self, out: &mut [u8]) -> Result<bool, TransportError> {
        let mut filled = 0;
        while filled < out.len() {
            let n = self.read_body(&mut out[filled..]).await?;
            if n == 0 {
                if filled == 0 {
                    return Ok(false);
                }
                return Err(TransportError::Io("stream frame cut short".into()));
            }
            filled += n;
        }
        Ok(true)
    }

    async fn read_body(&mut self, out: &mut [u8]) -> Result<usize, TransportError> {
        if self.eof {
            return Ok(0);
        }
        if !self.chunked {
            if !self.raw.is_empty() {
                let n = out.len().min(self.raw.len());
                out[..n].copy_from_slice(&self.raw[..n]);
                self.raw.drain(..n);
                return Ok(n);
            }
            let n = self
                .conn
                .read(out)
                .await
                .map_err(|e| TransportError::Io(e.to_string()))?;
            if n == 0 {
                self.eof = true;
            }
            return Ok(n);
        }
        // Incremental chunked transfer decoding (bounded header lines).
        loop {
            if self.chunk_remaining > 0 {
                if !self.raw.is_empty() {
                    let n = out.len().min(self.chunk_remaining).min(self.raw.len());
                    out[..n].copy_from_slice(&self.raw[..n]);
                    self.raw.drain(..n);
                    self.chunk_remaining -= n;
                    if self.chunk_remaining == 0 {
                        self.chunk_need_crlf = true;
                    }
                    return Ok(n);
                }
                self.fill_raw().await?;
                if self.eof {
                    return Err(TransportError::Io("chunked stream cut short".into()));
                }
                continue;
            }
            if self.chunk_need_crlf {
                if self.raw.len() < 2 {
                    self.fill_raw().await?;
                    if self.eof {
                        return Err(TransportError::Io("chunked stream missing CRLF".into()));
                    }
                    continue;
                }
                if &self.raw[..2] != b"\r\n" {
                    return Err(TransportError::Io("malformed chunk terminator".into()));
                }
                self.raw.drain(..2);
                self.chunk_need_crlf = false;
                continue;
            }
            if let Some(pos) = self.raw.windows(2).position(|w| w == b"\r\n") {
                if pos > 64 {
                    return Err(TransportError::Io("chunk size line too long".into()));
                }
                let line = std::str::from_utf8(&self.raw[..pos])
                    .map_err(|_| TransportError::Io("malformed chunk size".into()))?;
                let size_text = line.split(';').next().unwrap_or("").trim();
                let size = usize::from_str_radix(size_text, 16)
                    .map_err(|_| TransportError::Io("malformed chunk size".into()))?;
                self.raw.drain(..pos + 2);
                if size == 0 {
                    // Terminating zero chunk.
                    self.eof = true;
                    return Ok(0);
                }
                self.chunk_remaining = size;
                continue;
            }
            if self.raw.len() > 64 {
                return Err(TransportError::Io("chunk size line too long".into()));
            }
            self.fill_raw().await?;
            if self.eof {
                return Err(TransportError::Io("chunked stream cut short".into()));
            }
        }
    }

    async fn fill_raw(&mut self) -> Result<(), TransportError> {
        let mut buf = [0u8; 4096];
        let n = self
            .conn
            .read(&mut buf)
            .await
            .map_err(|e| TransportError::Io(e.to_string()))?;
        if n == 0 {
            self.eof = true;
        } else {
            self.raw.extend_from_slice(&buf[..n]);
        }
        Ok(())
    }
}

/// Sends requests to one Plus origin.
pub struct Transport {
    origin: Origin,
    tls: Option<Arc<rustls::ClientConfig>>,
    resolver: Arc<dyn Resolver>,
    pool: EndpointPool<SocketAddr>,
    /// The last lookup and when it was made.
    looked_up: Mutex<Option<(Instant, Vec<SocketAddr>)>>,
    pub(crate) log: crate::Log,
    timeout: Duration,
    answer_max: usize,
}

fn tls_config() -> Result<Arc<rustls::ClientConfig>, String> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = rustls_platform_verifier::Verifier::new(provider.clone())
        .map_err(|e| format!("platform verifier: {e}"))?;
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// What [`Transport::request_with`] sends.
#[derive(Clone, Copy, Debug)]
pub struct Sending<'a> {
    /// `PUT`, `POST`, ...
    pub method: &'static str,
    /// The body.
    pub body: &'a [u8],
    /// Its `Content-Type`.
    pub content_type: &'static str,
    /// The largest body allowed (a larger one is `TooLarge`, never sent).
    pub max: usize,
}

/// Whether a request may be sent again on another address once its bytes
/// went out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Replay {
    /// A read, or a write that carries a request id Plus dedupes.
    Safe,
    /// A write Plus would carry out twice (`/v1/link/start`, a deposit).
    Never,
}

/// How one send on one connection failed.
struct SendFailed {
    error: TransportError,
    /// Some of the answer had arrived.
    answered: bool,
}

impl Transport {
    /// A transport for `origin` that looks its host up with `resolver`.
    pub fn new(
        origin: Origin,
        settings: &crate::Settings,
        resolver: Arc<dyn Resolver>,
    ) -> Result<Self, String> {
        let tls = if origin.tls {
            Some(tls_config()?)
        } else {
            None
        };
        Ok(Self {
            origin,
            tls,
            resolver,
            pool: EndpointPool::new(),
            looked_up: Mutex::new(None),
            log: crate::no_log(),
            timeout: crate::ms(settings.timeout_ms),
            answer_max: settings.answer_max_bytes as usize,
        })
    }

    /// The origin.
    pub fn origin(&self) -> &Origin {
        &self.origin
    }

    /// Each Plus address's health.
    pub fn pool(&self) -> &EndpointPool<SocketAddr> {
        &self.pool
    }

    /// `GET` (no body) or `POST` (a CBOR body) `path`, with an optional
    /// `Authorization` value.
    pub async fn request(
        &self,
        path: &str,
        body: Option<&[u8]>,
        authorization: Option<&str>,
        replay: Replay,
    ) -> Result<Response, TransportError> {
        self.request_at(path, body, authorization, 0, Duration::ZERO, replay)
            .await
    }

    /// [`Transport::request`] at API minor `minor` (`Mousse-Plus-Api:
    /// 1.<minor>`), allowing `extra` beyond the usual time limit (a
    /// long-poll's wait).
    pub async fn request_at(
        &self,
        path: &str,
        body: Option<&[u8]>,
        authorization: Option<&str>,
        minor: u32,
        extra: Duration,
        replay: Replay,
    ) -> Result<Response, TransportError> {
        self.request_gated(path, body, authorization, minor, extra, None, replay)
            .await
    }

    /// [`Transport::request_at`] with a `gate`, asked after the connection
    /// (and TLS) is set up, right before the request is written: when it
    /// says no, nothing is written and the answer is `Withdrawn`.
    #[allow(clippy::too_many_arguments)]
    pub async fn request_gated(
        &self,
        path: &str,
        body: Option<&[u8]>,
        authorization: Option<&str>,
        minor: u32,
        extra: Duration,
        gate: Option<Gate<'_>>,
        replay: Replay,
    ) -> Result<Response, TransportError> {
        if body.is_some_and(|b| b.len() > REQUEST_MAX) {
            return Err(TransportError::TooLarge);
        }
        let method = if body.is_some() { "POST" } else { "GET" };
        let body = body.map(|b| (b, "application/cbor"));
        self.exchange(
            extra,
            path,
            method,
            body,
            authorization,
            minor,
            gate,
            replay,
        )
        .await
    }

    /// `method` `path` with `body` of `content_type` (up to `max` bytes),
    /// at API 1.0, allowing `extra` beyond the usual time limit (a large
    /// upload): for the routes that are not a `GET` or a CBOR `POST`
    /// (`PUT /v1/account/profile`, the raw image of `POST
    /// /v1/account/avatar`). These are never sent again once written.
    pub async fn request_with(
        &self,
        path: &str,
        send: Sending<'_>,
        authorization: Option<&str>,
        extra: Duration,
    ) -> Result<Response, TransportError> {
        self.request_with_gated(path, send, authorization, extra, None)
            .await
    }

    pub(crate) async fn request_with_gated(
        &self,
        path: &str,
        send: Sending<'_>,
        authorization: Option<&str>,
        extra: Duration,
        gate: Option<Gate<'_>>,
    ) -> Result<Response, TransportError> {
        if send.body.len() > send.max {
            return Err(TransportError::TooLarge);
        }
        self.exchange(
            extra,
            path,
            send.method,
            Some((send.body, send.content_type)),
            authorization,
            0,
            gate,
            Replay::Never,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn exchange(
        &self,
        extra: Duration,
        path: &str,
        method: &str,
        body: Option<(&[u8], &str)>,
        authorization: Option<&str>,
        minor: u32,
        gate: Option<Gate<'_>>,
        replay: Replay,
    ) -> Result<Response, TransportError> {
        let (body, content_type) = match body {
            Some((b, t)) => (Some(b), t),
            None => (None, ""),
        };
        let request = self.head(path, method, body, content_type, authorization, minor);
        let deadline = Instant::now() + self.timeout + extra;
        let addrs = tokio::time::timeout_at(deadline, self.addresses())
            .await
            .unwrap_or(Err(TransportError::Timeout))?;
        let mut failed: Option<SocketAddr> = None;
        for round in 0..2 {
            let left: Vec<SocketAddr> = match failed {
                Some(f) => addrs.iter().copied().filter(|a| *a != f).collect(),
                None => addrs.clone(),
            };
            // Sent again on another address if this one fails: then this
            // one gets half the usual time, so a stall leaves time for the
            // next.
            let again = round == 0 && replay == Replay::Safe && left.len() > 1;
            let budget = deadline.saturating_duration_since(Instant::now());
            let won = self
                .pool
                .race(left, budget, |addr| self.connect(addr))
                .await
                .map_err(|e| {
                    self.forget_lookup();
                    e.last().cloned().unwrap_or(TransportError::Timeout)
                })?;
            let until = match again {
                true => deadline.min(Instant::now() + self.timeout / 2 + extra),
                false => deadline,
            };
            let sent = tokio::time::timeout_at(
                until,
                send(won.conn, &request, body, self.answer_max, gate),
            )
            .await
            .unwrap_or(Err(SendFailed {
                error: TransportError::Timeout,
                answered: false,
            }));
            match sent {
                // A proxy in front of a Plus that is down or restarting
                // (502, 503, 504): that address failed, as a transport
                // error would.
                Ok(response) if matches!(response.status, 502..=504) => {
                    self.pool.ended(&won.target, won.established, Ended::Failed);
                    if !again {
                        return Ok(response);
                    }
                    (self.log)(&format!(
                        "Plus at {} answered {}; sending the request once more",
                        won.target, response.status
                    ));
                }
                Ok(response) => {
                    self.pool.ended(&won.target, won.established, Ended::Closed);
                    return Ok(response);
                }
                Err(f) => {
                    let failure =
                        matches!(f.error, TransportError::Io(_) | TransportError::Timeout);
                    if failure {
                        self.pool.ended(&won.target, won.established, Ended::Failed);
                    }
                    if !failure || !again || f.answered {
                        return Err(f.error);
                    }
                    (self.log)(&format!(
                        "Plus request to {} failed before an answer; sending it once more",
                        won.target
                    ));
                }
            }
            failed = Some(won.target);
        }
        Err(TransportError::Timeout)
    }

    /// The origin host's addresses: an IP literal as is, a name looked up
    /// (reused for [`LOOKUP_TTL`]).
    async fn addresses(&self) -> Result<Vec<SocketAddr>, TransportError> {
        if let Ok(ip) = self.origin.host.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, self.origin.port)]);
        }
        if let Some((at, addrs)) = &*self.looked_up.lock().unwrap_or_else(|e| e.into_inner()) {
            if at.elapsed() < LOOKUP_TTL {
                return Ok(addrs.clone());
            }
        }
        let addrs = self
            .resolver
            .resolve(&self.origin.host, self.origin.port)
            .await
            .map_err(|e| TransportError::Io(e.to_string()))?;
        if addrs.is_empty() {
            return Err(TransportError::Io(format!(
                "{} has no address",
                self.origin.host
            )));
        }
        *self.looked_up.lock().unwrap_or_else(|e| e.into_inner()) =
            Some((Instant::now(), addrs.clone()));
        Ok(addrs)
    }

    fn forget_lookup(&self) {
        *self.looked_up.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// TCP to `addr`, then TLS for the origin's name.
    async fn connect(&self, addr: SocketAddr) -> Result<Conn, Attempt<TransportError>> {
        let io = |e: std::io::Error| Attempt::Target(TransportError::Io(e.to_string()));
        let tcp = TcpStream::connect(addr).await.map_err(io)?;
        let _ = tcp.set_nodelay(true);
        let Some(config) = &self.tls else {
            return Ok(Conn::Plain(tcp));
        };
        let name = rustls::pki_types::ServerName::try_from(self.origin.host.clone())
            .map_err(|e| Attempt::Final(TransportError::Io(e.to_string())))?;
        let stream = tokio_rustls::TlsConnector::from(config.clone())
            .connect(name, tcp)
            .await
            .map_err(io)?;
        Ok(Conn::Tls(Box::new(stream)))
    }

    fn head(
        &self,
        path: &str,
        method: &str,
        body: Option<&[u8]>,
        content_type: &str,
        authorization: Option<&str>,
        minor: u32,
    ) -> String {
        let version = if minor == 0 {
            API_VERSION.to_owned()
        } else {
            format!("1.{minor}")
        };
        let mut head = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\n{API_HEADER}: {version}\r\nAccept: application/cbor\r\nConnection: close\r\n",
            self.origin.authority()
        );
        if let Some(auth) = authorization {
            head.push_str(&format!("Authorization: {auth}\r\n"));
        }
        if let Some(b) = body {
            head.push_str(&format!(
                "Content-Type: {content_type}\r\nContent-Length: {}\r\n",
                b.len()
            ));
        }
        head.push_str("\r\n");
        head
    }

    /// Open a streaming `POST` request (`Accept: application/octet-stream`).
    /// Connect, write, header read, and any non-200 error body read are bounded
    /// by `timeout`; once `200 OK` headers arrive, the returned [`EventStream`]
    /// has no overall body timeout.
    pub async fn open_stream(
        &self,
        path: &str,
        body: &[u8],
        authorization: Option<&str>,
        minor: u32,
        gate: Option<Gate<'_>>,
    ) -> Result<StreamOpen, TransportError> {
        if body.len() > REQUEST_MAX {
            return Err(TransportError::TooLarge);
        }
        let version = if minor == 0 {
            API_VERSION.to_owned()
        } else {
            format!("1.{minor}")
        };
        let mut head = format!(
            "POST {path} HTTP/1.1\r\nHost: {}\r\n{API_HEADER}: {version}\r\nAccept: application/octet-stream\r\nConnection: close\r\nContent-Type: application/cbor\r\nContent-Length: {}\r\n",
            self.origin.authority(),
            body.len()
        );
        if let Some(auth) = authorization {
            head.push_str(&format!("Authorization: {auth}\r\n"));
        }
        head.push_str("\r\n");

        let deadline = Instant::now() + self.timeout;
        let addrs = tokio::time::timeout_at(deadline, self.addresses())
            .await
            .unwrap_or(Err(TransportError::Timeout))?;
        let mut failed: Option<SocketAddr> = None;
        for round in 0..2 {
            let left: Vec<SocketAddr> = match failed {
                Some(f) => addrs.iter().copied().filter(|a| *a != f).collect(),
                None => addrs.clone(),
            };
            let again = round == 0 && left.len() > 1;
            let budget = deadline.saturating_duration_since(Instant::now());
            let won = self
                .pool
                .race(left, budget, |addr| self.connect(addr))
                .await
                .map_err(|e| {
                    self.forget_lookup();
                    e.last().cloned().unwrap_or(TransportError::Timeout)
                })?;
            let until = match again {
                true => deadline.min(Instant::now() + self.timeout / 2),
                false => deadline,
            };
            let opened = tokio::time::timeout_at(
                until,
                open_stream_on(won.conn, &head, body, self.answer_max, gate),
            )
            .await
            .unwrap_or(Err(SendFailed {
                error: TransportError::Timeout,
                answered: false,
            }));
            match opened {
                Ok(StreamOpen::Error(response)) if matches!(response.status, 502..=504) => {
                    self.pool.ended(&won.target, won.established, Ended::Failed);
                    if !again {
                        return Ok(StreamOpen::Error(response));
                    }
                    (self.log)(&format!(
                        "Plus at {} answered {}; opening event stream once more",
                        won.target, response.status
                    ));
                }
                Ok(StreamOpen::Error(response)) => {
                    self.pool.ended(&won.target, won.established, Ended::Closed);
                    return Ok(StreamOpen::Error(response));
                }
                Ok(StreamOpen::Open(stream)) => {
                    self.pool.ended(&won.target, won.established, Ended::Closed);
                    return Ok(StreamOpen::Open(stream));
                }
                Err(f) => {
                    let failure =
                        matches!(f.error, TransportError::Io(_) | TransportError::Timeout);
                    if failure {
                        self.pool.ended(&won.target, won.established, Ended::Failed);
                    }
                    if !failure || !again || f.answered {
                        return Err(f.error);
                    }
                    (self.log)(&format!(
                        "Plus stream open to {} failed before an answer; trying next address",
                        won.target
                    ));
                }
            }
            failed = Some(won.target);
        }
        Err(TransportError::Timeout)
    }
}

async fn open_stream_on(
    mut stream: Conn,
    head: &str,
    body: &[u8],
    answer_max: usize,
    gate: Option<Gate<'_>>,
) -> Result<StreamOpen, SendFailed> {
    let before = |e: std::io::Error| SendFailed {
        error: TransportError::Io(e.to_string()),
        answered: false,
    };
    let mut out = head.as_bytes().to_vec();
    out.extend_from_slice(body);
    if gate.is_some_and(|g| !g()) {
        return Err(SendFailed {
            error: TransportError::Withdrawn,
            answered: false,
        });
    }
    stream.write_all(&out).await.map_err(before)?;
    stream.flush().await.map_err(before)?;

    let after = |error: TransportError| SendFailed {
        error,
        answered: true,
    };
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > 16_384 {
            return Err(after(TransportError::Io(
                "response headers too large".into(),
            )));
        }
        let n = match stream.read(&mut chunk).await {
            Ok(n) => n,
            Err(e) if buf.is_empty() => return Err(before(e)),
            Err(e) => return Err(after(TransportError::Io(e.to_string()))),
        };
        if n == 0 {
            return if buf.is_empty() {
                Err(SendFailed {
                    error: TransportError::Io("closed before an answer".into()),
                    answered: false,
                })
            } else {
                Err(after(TransportError::Io(
                    "malformed answer: no header end".into(),
                )))
            };
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let bad = |why: &str| after(TransportError::Io(format!("malformed answer: {why}")));
    let head_str = std::str::from_utf8(&buf[..head_end]).map_err(|_| bad("header not text"))?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().ok_or_else(|| bad("no status line"))?;
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().unwrap_or("");
    if !version.starts_with("HTTP/1.") {
        return Err(bad("not HTTP/1"));
    }
    let status: u16 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| bad("no status"))?;
    let mut chunked = false;
    let mut content_type = None;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            return Err(bad("header line"));
        };
        let value = value.trim();
        if name.eq_ignore_ascii_case("transfer-encoding")
            && value.to_ascii_lowercase().contains("chunked")
        {
            chunked = true;
        } else if name.eq_ignore_ascii_case("content-type") {
            content_type = Some(value.to_owned());
        }
    }

    if status == 200 {
        let leftover = buf.split_off(head_end + 4);
        return Ok(StreamOpen::Open(EventStream {
            conn: stream,
            raw: leftover,
            chunked,
            chunk_remaining: 0,
            chunk_need_crlf: false,
            eof: false,
            content_type,
        }));
    }

    // Non-200 error answer: read bounded body completely and parse.
    loop {
        if let Some(response) = parse(&buf, false, answer_max).map_err(after)? {
            return Ok(StreamOpen::Error(response));
        }
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|e| after(TransportError::Io(e.to_string())))?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > answer_max + 16_384 {
            return Err(after(TransportError::Io("answer too large".into())));
        }
    }
    let response = parse(&buf, true, answer_max)
        .map_err(after)?
        .ok_or_else(|| bad("answer cut short"))?;
    Ok(StreamOpen::Error(response))
}

async fn send<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    head: &str,
    body: Option<&[u8]>,
    answer_max: usize,
    gate: Option<Gate<'_>>,
) -> Result<Response, SendFailed> {
    let before = |e: std::io::Error| SendFailed {
        error: TransportError::Io(e.to_string()),
        answered: false,
    };
    let mut out = head.as_bytes().to_vec();
    if let Some(b) = body {
        out.extend_from_slice(b);
    }
    // The last look, with the connection up: nothing is written once the
    // gate has closed.
    if gate.is_some_and(|g| !g()) {
        return Err(SendFailed {
            error: TransportError::Withdrawn,
            answered: false,
        });
    }
    stream.write_all(&out).await.map_err(before)?;
    stream.flush().await.map_err(before)?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 16_384];
    let after = |error: TransportError| SendFailed {
        error,
        answered: true,
    };
    loop {
        let n = match stream.read(&mut chunk).await {
            Ok(n) => n,
            Err(e) if buf.is_empty() => return Err(before(e)),
            Err(e) => return Err(after(TransportError::Io(e.to_string()))),
        };
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > answer_max + 16_384 {
            return Err(after(TransportError::Io("answer too large".into())));
        }
        if let Some(response) = parse(&buf, false, answer_max).map_err(after)? {
            return Ok(response);
        }
    }
    if buf.is_empty() {
        return Err(SendFailed {
            error: TransportError::Io("closed before an answer".into()),
            answered: false,
        });
    }
    parse(&buf, true, answer_max)
        .map_err(after)?
        .ok_or_else(|| after(TransportError::Io("answer cut short".into())))
}

/// Parse an HTTP/1.1 answer from `buf`; `None` while more is needed. At
/// `eof`, a body without a length runs to the end.
fn parse(buf: &[u8], eof: bool, answer_max: usize) -> Result<Option<Response>, TransportError> {
    let bad = |why: &str| TransportError::Io(format!("malformed answer: {why}"));
    let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
        return if eof {
            Err(bad("no header end"))
        } else {
            Ok(None)
        };
    };
    let head = std::str::from_utf8(&buf[..end]).map_err(|_| bad("header not text"))?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or_else(|| bad("no status line"))?;
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().unwrap_or("");
    if !version.starts_with("HTTP/1.") {
        return Err(bad("not HTTP/1"));
    }
    let status: u16 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| bad("no status"))?;
    let mut length = None;
    let mut retry_after = None;
    let mut chunked = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            return Err(bad("header line"));
        };
        let value = value.trim();
        if name.eq_ignore_ascii_case("content-length") {
            length = Some(value.parse::<usize>().map_err(|_| bad("content-length"))?);
        } else if name.eq_ignore_ascii_case("retry-after") {
            retry_after = value.parse().ok();
        } else if name.eq_ignore_ascii_case("transfer-encoding")
            && value.to_ascii_lowercase().contains("chunked")
        {
            chunked = true;
        }
    }
    let rest = &buf[end + 4..];
    let body = if chunked {
        match dechunk(rest, answer_max).map_err(|_| bad("chunked body"))? {
            Some(b) => b,
            None if eof => return Err(bad("chunked body cut short")),
            None => return Ok(None),
        }
    } else if let Some(len) = length {
        if len > answer_max {
            return Err(bad("answer too large"));
        }
        if rest.len() < len {
            return if eof {
                Err(bad("body cut short"))
            } else {
                Ok(None)
            };
        }
        rest[..len].to_vec()
    } else if eof {
        rest.to_vec()
    } else {
        return Ok(None);
    };
    if body.len() > answer_max {
        return Err(bad("answer too large"));
    }
    Ok(Some(Response {
        status,
        retry_after,
        body,
    }))
}

/// A whole chunked body, or `None` while more is needed. A chunk size past
/// `answer_max`, or a body growing past it, is an error before any
/// arithmetic on it.
fn dechunk(mut rest: &[u8], answer_max: usize) -> Result<Option<Vec<u8>>, ()> {
    let mut out = Vec::new();
    loop {
        let Some(line_end) = rest.windows(2).position(|w| w == b"\r\n") else {
            return Ok(None);
        };
        let size_text = std::str::from_utf8(&rest[..line_end]).map_err(|_| ())?;
        let size_text = size_text.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_text, 16).map_err(|_| ())?;
        rest = &rest[line_end + 2..];
        if size == 0 {
            return Ok(Some(out));
        }
        if size > answer_max || out.len().saturating_add(size) > answer_max {
            return Err(());
        }
        let Some(with_crlf) = size.checked_add(2) else {
            return Err(());
        };
        if rest.len() < with_crlf {
            return Ok(None);
        }
        out.extend_from_slice(&rest[..size]);
        rest = &rest[with_crlf..];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_with_a_length_or_chunks_parse_and_wait_for_more() {
        let full = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc";
        assert_eq!(parse(full, false, 100).unwrap().unwrap().body, b"abc");
        assert!(parse(&full[..full.len() - 1], false, 100)
            .unwrap()
            .is_none());
        assert!(parse(&full[..full.len() - 1], true, 100).is_err());
        let chunked = b"HTTP/1.1 409 Conflict\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n1\r\nc\r\n0\r\n\r\n";
        let r = parse(chunked, false, 100).unwrap().unwrap();
        assert_eq!((r.status, r.body.as_slice()), (409, &b"abc"[..]));
        let big = b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n";
        assert!(parse(big, false, 100).is_err());
    }

    #[test]
    fn a_huge_or_oversized_chunk_is_refused_not_overflowed() {
        // A chunk size of usize::MAX would wrap `size + 2` and slice past
        // the buffer.
        let huge = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\nab\r\n0\r\n\r\n",
            usize::MAX
        );
        assert!(parse(huge.as_bytes(), false, 100).is_err());
        assert!(parse(huge.as_bytes(), true, 100).is_err());
        // A chunk past the cap is refused while it is still arriving, not
        // waited for; chunks that each fit but together pass it too.
        let over = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n40\r\n";
        assert!(parse(over, false, 63).is_err());
        let two = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n2\r\ncd\r\n";
        assert!(parse(two, false, 3).is_err());
    }

    /// The gate is asked once the connection is up, right before the
    /// request is written: closed by then, not a byte goes out.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_gate_closed_while_connecting_sends_nothing() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Instant;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let connected = Arc::new(AtomicBool::new(false));
        let c = connected.clone();
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            c.store(true, Ordering::SeqCst);
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut got = Vec::new();
            let _ = std::io::Read::read_to_end(&mut s, &mut got);
            got
        });
        let origin = Origin::parse(&format!("http://127.0.0.1:{port}")).unwrap();
        let transport = Transport::new(
            origin,
            &crate::Settings::default(),
            crate::system_resolver(),
        )
        .unwrap();
        // Open until the server holds the connection (a key change while
        // the connection was being set up).
        let gate = || {
            let until = Instant::now() + Duration::from_secs(2);
            while Instant::now() < until {
                if connected.load(Ordering::SeqCst) {
                    return false;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            true
        };
        let r = transport
            .request_gated(
                "/v1/dir/delete",
                Some(b"slot"),
                Some("Bearer t"),
                0,
                Duration::ZERO,
                Some(&gate),
                Replay::Never,
            )
            .await;
        assert!(matches!(r, Err(TransportError::Withdrawn)), "{r:?}");
        assert!(server.join().unwrap().is_empty(), "bytes went out");
    }

    #[test]
    fn origins_keep_their_port() {
        let o = Origin::parse("https://plus.example:8443").unwrap();
        assert_eq!(
            (o.host.as_str(), o.port, o.tls),
            ("plus.example", 8443, true)
        );
        assert_eq!(o.authority(), "plus.example:8443");
        let o = Origin::parse("https://plus.example").unwrap();
        assert_eq!((o.port, o.authority()), (443, "plus.example".to_string()));
    }

    /// Gives fixed addresses for any name.
    struct Names(Vec<SocketAddr>);

    impl Resolver for Names {
        fn resolve<'a>(
            &'a self,
            _name: &'a str,
            _port: u16,
        ) -> mousse_net_io::pipe::ResolveFuture<'a> {
            Box::pin(async move { Ok(self.0.clone()) })
        }
    }

    /// What a stand-in does with each connection.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Mode {
        /// Answers with its body.
        Answer,
        /// Takes the TCP connection and does nothing more.
        Stall,
        /// Reads the request and closes without a byte of answer.
        Drop,
        /// Reads the request, sends half a status line and closes.
        Partial,
        /// Answers 502, as a proxy does when Plus behind it is down.
        BadGateway,
        /// Reads the request and then answers nothing, keeping the
        /// connection open (Plus stalled behind a proxy that took TLS).
        Hang,
    }

    /// A Plus stand-in on one address.
    struct StandIn {
        hits: Arc<std::sync::atomic::AtomicUsize>,
        task: tokio::task::JoinHandle<()>,
    }

    impl StandIn {
        fn hits(&self) -> usize {
            self.hits.load(std::sync::atomic::Ordering::SeqCst)
        }

        /// Stop listening: new connections are refused.
        async fn kill(self) {
            self.task.abort();
            let _ = self.task.await;
        }
    }

    async fn read_request<S: AsyncRead + Unpin>(s: &mut S) {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let Ok(n) = s.read(&mut chunk).await else {
                return;
            };
            if n == 0 {
                return;
            }
            buf.extend_from_slice(&chunk[..n]);
            if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
                let len = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .and_then(|v| v.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                if buf.len() >= end + 4 + len {
                    return;
                }
            }
        }
    }

    async fn serve<S: AsyncRead + AsyncWrite + Unpin>(mut s: S, mode: Mode, body: &str) {
        read_request(&mut s).await;
        if mode == Mode::Hang {
            std::future::pending::<()>().await;
        }
        let out = match mode {
            Mode::Answer => format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
            Mode::Partial => "HTTP/1.1 2".to_owned(),
            Mode::BadGateway => "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n".to_owned(),
            Mode::Drop | Mode::Stall | Mode::Hang => String::new(),
        };
        let _ = s.write_all(out.as_bytes()).await;
        let _ = s.shutdown().await;
    }

    async fn stand_in(
        listener: tokio::net::TcpListener,
        mode: Mode,
        body: &'static str,
        tls: Option<Arc<rustls::ServerConfig>>,
    ) -> StandIn {
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = hits.clone();
        let task = tokio::spawn(async move {
            let mut parked = Vec::new();
            while let Ok((tcp, _)) = listener.accept().await {
                counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if mode == Mode::Stall {
                    parked.push(tcp);
                    continue;
                }
                let tls = tls.clone();
                tokio::spawn(async move {
                    match tls {
                        None => serve(tcp, mode, body).await,
                        Some(config) => {
                            if let Ok(s) = tokio_rustls::TlsAcceptor::from(config).accept(tcp).await
                            {
                                serve(s, mode, body).await;
                            }
                        }
                    }
                });
            }
        });
        StandIn { hits, task }
    }

    /// Listeners on 127.0.0.1:P and 127.0.0.2:P (the same port).
    async fn two_listeners() -> (tokio::net::TcpListener, tokio::net::TcpListener, u16) {
        loop {
            let one = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = one.local_addr().unwrap().port();
            if let Ok(two) = tokio::net::TcpListener::bind(("127.0.0.2", port)).await {
                return (one, two, port);
            }
        }
    }

    fn addrs(port: u16) -> Vec<SocketAddr> {
        vec![
            SocketAddr::from(([127, 0, 0, 1], port)),
            SocketAddr::from(([127, 0, 0, 2], port)),
        ]
    }

    fn transport(url: &str, port: u16) -> Transport {
        let origin = Origin::parse(url).unwrap();
        Transport::new(
            origin,
            &crate::Settings::default(),
            Arc::new(Names(addrs(port))),
        )
        .unwrap()
    }

    fn degraded(t: &Transport, addr: SocketAddr) -> bool {
        matches!(
            t.pool().health(&addr),
            mousse_net_io::pool::TargetHealth::Degraded { .. }
        )
    }

    /// Plus on two addresses: the first stops listening mid-session; the
    /// next request is answered by the other at once, and the dead one is
    /// not tried again.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_dead_plus_address_is_skipped_within_the_stagger() {
        let (l1, l2, port) = two_listeners().await;
        let one = stand_in(l1, Mode::Answer, "one", None).await;
        let two = stand_in(l2, Mode::Answer, "two", None).await;
        let t = transport(&format!("http://localhost:{port}"), port);
        let r = t
            .request("/v1/relays", None, None, Replay::Safe)
            .await
            .unwrap();
        assert_eq!(r.body, b"one");
        one.kill().await;
        let t0 = Instant::now();
        let r = t
            .request("/v1/relays", None, None, Replay::Safe)
            .await
            .unwrap();
        assert_eq!(r.body, b"two");
        assert!(
            t0.elapsed() < mousse_net_io::pool::STAGGER,
            "{:?}",
            t0.elapsed()
        );
        assert!(degraded(&t, addrs(port)[0]));
        let r = t
            .request("/v1/relays", None, None, Replay::Safe)
            .await
            .unwrap();
        assert_eq!(r.body, b"two");
        assert_eq!(two.hits(), 2);
    }

    /// One address takes TCP and then stalls (a grey failure): its TLS
    /// never finishes, so the other one starts after the stagger and
    /// answers; the stalled one cools off and is not waited on again.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_plus_address_that_stalls_after_accept_is_cut_over_after_the_stagger() {
        use mousse_net_io::pool::STAGGER;
        let (root, server) = test_pki("plus.test");
        let (l1, l2, port) = two_listeners().await;
        let stalled = stand_in(l1, Mode::Stall, "one", Some(server.clone())).await;
        let _two = stand_in(l2, Mode::Answer, "two", Some(server)).await;
        let mut t = transport(&format!("https://plus.test:{port}"), port);
        t.tls = Some(root);
        let t0 = Instant::now();
        let r = t
            .request("/v1/relays", None, None, Replay::Safe)
            .await
            .unwrap();
        let took = t0.elapsed();
        assert_eq!(r.body, b"two");
        assert!(took >= STAGGER, "{took:?}");
        assert!(took < STAGGER + Duration::from_millis(500), "{took:?}");
        assert!(degraded(&t, addrs(port)[0]));
        let t1 = Instant::now();
        let r = t
            .request("/v1/relays", None, None, Replay::Safe)
            .await
            .unwrap();
        assert_eq!(r.body, b"two");
        assert!(t1.elapsed() < STAGGER, "{:?}", t1.elapsed());
        assert_eq!(stalled.hits(), 1);
    }

    /// A request that fails before any answer byte is sent once more on
    /// the other address; one that got part of an answer is not.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_request_lost_before_an_answer_is_sent_once_more_on_the_next_address() {
        let (l1, l2, port) = two_listeners().await;
        let dropping = stand_in(l1, Mode::Drop, "one", None).await;
        let two = stand_in(l2, Mode::Answer, "two", None).await;
        let t = transport(&format!("http://localhost:{port}"), port);
        let r = t
            .request("/v1/lease", Some(b"request id 1"), None, Replay::Safe)
            .await
            .unwrap();
        assert_eq!(r.body, b"two");
        assert_eq!((dropping.hits(), two.hits()), (1, 1));
        assert!(degraded(&t, addrs(port)[0]));

        let (l1, l2, port) = two_listeners().await;
        let partial = stand_in(l1, Mode::Partial, "one", None).await;
        let two = stand_in(l2, Mode::Answer, "two", None).await;
        let t = transport(&format!("http://localhost:{port}"), port);
        let r = t
            .request("/v1/lease", Some(b"request id 2"), None, Replay::Safe)
            .await;
        assert!(matches!(r, Err(TransportError::Io(_))), "{r:?}");
        assert_eq!((partial.hits(), two.hits()), (1, 0));
    }

    /// A proxy whose Plus is down answers 502: that address cools off and
    /// the request is answered by the other; with only that address, the
    /// 502 is the answer.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_bad_gateway_answer_moves_the_request_to_the_next_address() {
        let (l1, l2, port) = two_listeners().await;
        let proxy = stand_in(l1, Mode::BadGateway, "one", None).await;
        let two = stand_in(l2, Mode::Answer, "two", None).await;
        let t = transport(&format!("http://localhost:{port}"), port);
        let r = t
            .request("/v1/lease", Some(b"request id 3"), None, Replay::Safe)
            .await
            .unwrap();
        assert_eq!((r.status, r.body.as_slice()), (200, &b"two"[..]));
        assert_eq!((proxy.hits(), two.hits()), (1, 1));
        assert!(degraded(&t, addrs(port)[0]));

        let lone = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = lone.local_addr().unwrap().port();
        let _proxy = stand_in(lone, Mode::BadGateway, "one", None).await;
        let origin = Origin::parse(&format!("http://127.0.0.1:{port}")).unwrap();
        let t = Transport::new(
            origin,
            &crate::Settings::default(),
            crate::system_resolver(),
        )
        .unwrap();
        let r = t
            .request("/v1/relays", None, None, Replay::Safe)
            .await
            .unwrap();
        assert_eq!(r.status, 502);
    }

    /// An address that takes TLS and then answers nothing: a request that
    /// may be sent again gives it half the usual time, then the other
    /// address answers, all within the request's time; the stalled one
    /// cools off, so the next request goes straight to the other.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_stall_after_tls_cools_the_address_off_and_a_safe_request_moves_on() {
        let (root, server) = test_pki("plus.test");
        let (l1, l2, port) = two_listeners().await;
        let stalled = stand_in(l1, Mode::Hang, "one", Some(server.clone())).await;
        let _two = stand_in(l2, Mode::Answer, "two", Some(server)).await;
        let mut t = transport(&format!("https://plus.test:{port}"), port);
        t.tls = Some(root);
        t.timeout = Duration::from_secs(2);
        let t0 = Instant::now();
        let r = t
            .request("/v1/relays", None, None, Replay::Safe)
            .await
            .unwrap();
        let took = t0.elapsed();
        assert_eq!(r.body, b"two");
        assert!(took >= Duration::from_secs(1), "{took:?}");
        assert!(took < Duration::from_secs(2), "{took:?}");
        assert!(degraded(&t, addrs(port)[0]));
        let t1 = Instant::now();
        let r = t
            .request("/v1/relays", None, None, Replay::Safe)
            .await
            .unwrap();
        assert_eq!(r.body, b"two");
        assert!(
            t1.elapsed() < Duration::from_millis(500),
            "{:?}",
            t1.elapsed()
        );
        assert_eq!(stalled.hits(), 1);
    }

    /// A write Plus would carry out twice is not sent again once written:
    /// its error comes back, the address that lost it cools off, and the
    /// next request goes to the other address.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_write_that_is_not_safe_to_repeat_is_never_sent_twice() {
        let (l1, l2, port) = two_listeners().await;
        let dropping = stand_in(l1, Mode::Drop, "one", None).await;
        let two = stand_in(l2, Mode::Answer, "two", None).await;
        let t = transport(&format!("http://localhost:{port}"), port);
        let r = t
            .request("/v1/link/start", Some(b"start"), None, Replay::Never)
            .await;
        assert!(matches!(r, Err(TransportError::Io(_))), "{r:?}");
        assert_eq!((dropping.hits(), two.hits()), (1, 0));
        assert!(degraded(&t, addrs(port)[0]));
        let r = t
            .request("/v1/link/start", Some(b"start"), None, Replay::Never)
            .await
            .unwrap();
        assert_eq!(r.body, b"two");
        assert_eq!((dropping.hits(), two.hits()), (1, 1));
    }

    /// A test CA and a server config for `name` signed by it; the client
    /// config trusts only that CA.
    fn test_pki(name: &str) -> (Arc<rustls::ClientConfig>, Arc<rustls::ServerConfig>) {
        use rcgen::{
            BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
            KeyPair, KeyUsagePurpose,
        };
        use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
        let ca_key = KeyPair::generate().unwrap();
        let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca.distinguished_name
            .push(DnType::CommonName, "mousse-plus-client test root");
        ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca_cert = ca.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(ca, ca_key);
        let leaf_key = KeyPair::generate().unwrap();
        let mut leaf = CertificateParams::new(vec![name.to_owned()]).unwrap();
        leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        let leaf_cert = leaf.signed_by(&leaf_key, &issuer).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca_cert.der().clone()).unwrap();
        let mut client = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client.alpn_protocols = vec![b"http/1.1".to_vec()];
        let mut server = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf_cert.der().clone(), ca_cert.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
            )
            .unwrap();
        server.alpn_protocols = vec![b"http/1.1".to_vec()];
        (Arc::new(client), Arc::new(server))
    }
}
