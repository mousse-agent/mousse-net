//! One HTTP/1.1 request to Plus at a time: TLS 1.3 with the platform
//! verifier and no pin (Plus is not a trust anchor, A.2), one connection
//! per request (`Connection: close`).
//!
//! Debug builds also speak plain HTTP to a loopback origin, for the test
//! stand-in; [`crate::check_plus_url`] refuses it everywhere else.

use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use mousse_net_io::pipe::ws::{self, Outer, WsPipe};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

use super::proto::{API_HEADER, API_VERSION, REQUEST_MAX};

/// How long to stay on the WSS front before re-checking direct TCP/TLS.
const DIRECT_RECHECK_INTERVAL: Duration = Duration::from_secs(300);

/// A parsed WebSocket front URL for reaching Plus (`wss://host[:port]/path`,
/// or `ws://` on loopback in debug builds).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrontUrl {
    /// Original URL text.
    pub text: String,
    tls: bool,
    host: String,
    port: u16,
    path: String,
}

impl FrontUrl {
    /// Parse a URL [`crate::check_plus_front_url`] accepted.
    pub fn parse(text: &str) -> Result<Self, String> {
        let text = crate::check_plus_front_url(text)?;
        let (scheme, rest) = text.split_once("://").ok_or("no scheme")?;
        let (authority, path_rest) = rest.split_once('/').ok_or("no path")?;
        let tls = scheme == "wss";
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
        let path = format!("/{path_rest}");
        Ok(Self {
            text,
            tls,
            host,
            port,
            path,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Path {
    Direct,
    Front,
}

struct PathState {
    prefer_front: bool,
    last_direct_check: Option<Instant>,
    stalled: Option<(Path, Instant)>,
}

enum Conn {
    Plain(TcpStream),
    DirectTls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
    FrontPlain(Box<WsPipe<Outer>>),
    FrontTls(Box<tokio_rustls::client::TlsStream<WsPipe<Outer>>>),
}

impl AsyncRead for Conn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::DirectTls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
            Self::FrontPlain(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
            Self::FrontTls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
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
            Self::DirectTls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
            Self::FrontPlain(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
            Self::FrontTls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::DirectTls(s) => Pin::new(s.as_mut()).poll_flush(cx),
            Self::FrontPlain(s) => Pin::new(s.as_mut()).poll_flush(cx),
            Self::FrontTls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::DirectTls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
            Self::FrontPlain(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
            Self::FrontTls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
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

/// Sends requests to one Plus origin.
pub struct Transport {
    origin: Origin,
    tls: Option<Arc<rustls::ClientConfig>>,
    front: Option<FrontUrl>,
    pub(crate) log: crate::Log,
    path_state: Mutex<PathState>,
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

async fn stagger_connect<T, E>(
    delay: Duration,
    first: impl std::future::Future<Output = Result<T, E>>,
    second: impl std::future::Future<Output = Result<T, E>>,
) -> Result<(bool, T), E> {
    tokio::pin!(first, second);
    tokio::select! {
        biased;
        result = &mut first => return match result {
            Ok(conn) => Ok((true, conn)),
            Err(_) => second.await.map(|conn| (false, conn)),
        },
        _ = tokio::time::sleep(delay) => {}
    }
    tokio::select! {
        result = &mut first => match result {
            Ok(conn) => Ok((true, conn)),
            Err(_) => second.await.map(|conn| (false, conn)),
        },
        result = &mut second => match result {
            Ok(conn) => Ok((false, conn)),
            Err(_) => first.await.map(|conn| (true, conn)),
        },
    }
}

impl Transport {
    /// A transport for `origin` with no WSS front fallback.
    pub fn new(origin: Origin, settings: &crate::Settings) -> Result<Self, String> {
        Self::new_with_front(origin, settings, None)
    }

    /// A transport for `origin` with an optional WSS front fallback.
    ///
    /// A `wss://` front is ignored for plain `http://` loopback origins so
    /// tests against a local HTTP stand-in never dial the public Worker.
    pub fn new_with_front(
        origin: Origin,
        settings: &crate::Settings,
        front: Option<FrontUrl>,
    ) -> Result<Self, String> {
        let tls = if origin.tls {
            Some(tls_config()?)
        } else {
            None
        };
        let front = front.filter(|f| origin.tls || !f.tls);
        Ok(Self {
            origin,
            tls,
            front,
            log: crate::no_log(),
            path_state: Mutex::new(PathState {
                prefer_front: false,
                last_direct_check: None,
                stalled: None,
            }),
            timeout: crate::ms(settings.timeout_ms),
            answer_max: settings.answer_max_bytes as usize,
        })
    }

    /// The origin.
    pub fn origin(&self) -> &Origin {
        &self.origin
    }

    /// `GET` (no body) or `POST` (a CBOR body) `path`, with an optional
    /// `Authorization` value.
    pub async fn request(
        &self,
        path: &str,
        body: Option<&[u8]>,
        authorization: Option<&str>,
    ) -> Result<Response, TransportError> {
        self.request_at(path, body, authorization, 0, Duration::ZERO)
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
    ) -> Result<Response, TransportError> {
        self.request_gated(path, body, authorization, minor, extra, None)
            .await
    }

    /// [`Transport::request_at`] with a `gate`, asked after the connection
    /// (and TLS) is set up, right before the request is written: when it
    /// says no, nothing is written and the answer is `Withdrawn`.
    pub async fn request_gated(
        &self,
        path: &str,
        body: Option<&[u8]>,
        authorization: Option<&str>,
        minor: u32,
        extra: Duration,
        gate: Option<Gate<'_>>,
    ) -> Result<Response, TransportError> {
        if body.is_some_and(|b| b.len() > REQUEST_MAX) {
            return Err(TransportError::TooLarge);
        }
        let method = if body.is_some() { "POST" } else { "GET" };
        let body = body.map(|b| (b, "application/cbor"));
        self.exchange(extra, path, method, body, authorization, minor, gate)
            .await
    }

    /// `method` `path` with `body` of `content_type` (up to `max` bytes),
    /// at API 1.0, allowing `extra` beyond the usual time limit (a large
    /// upload): for the routes that are not a `GET` or a CBOR `POST`
    /// (`PUT /v1/account/profile`, the raw image of `POST
    /// /v1/account/avatar`).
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
    ) -> Result<Response, TransportError> {
        let (body, content_type) = match body {
            Some((b, t)) => (Some(b), t),
            None => (None, ""),
        };
        let request = self.head(path, method, body, content_type, authorization, minor);
        // Only the connect/TLS phase may fall back. Once `send` runs, a
        // request might already be on the wire, so a lost reply is never
        // retried blindly.
        let mut connected = None;
        let exchange = async {
            let (route, conn) = self.connect_with_fallback().await?;
            connected = Some(route);
            send(conn, &request, body, self.answer_max, gate).await
        };
        let result = tokio::time::timeout(self.timeout + extra, exchange)
            .await
            .unwrap_or(Err(TransportError::Timeout));
        if matches!(result, Err(TransportError::Io(_) | TransportError::Timeout)) {
            if let Some(route) = connected.filter(|_| self.front.is_some()) {
                let mut state = self.path_state.lock().unwrap_or_else(|e| e.into_inner());
                state.stalled = Some((route, Instant::now()));
                state.prefer_front = route == Path::Direct;
                state.last_direct_check = state.prefer_front.then(Instant::now);
                drop(state);
                (self.log)(&format!(
                    "Plus HTTP exchange failed via {route:?}, prefer alternate on next request"
                ));
            }
        }
        result
    }

    fn pick_order(&self) -> (Path, Option<Path>) {
        let Some(_) = &self.front else {
            return (Path::Direct, None);
        };
        let mut state = self.path_state.lock().unwrap_or_else(|e| e.into_inner());
        if state.prefer_front {
            let recheck_due = state
                .last_direct_check
                .is_none_or(|t| t.elapsed() >= DIRECT_RECHECK_INTERVAL);
            if recheck_due {
                state.last_direct_check = Some(Instant::now());
                (Path::Direct, Some(Path::Front))
            } else {
                (Path::Front, Some(Path::Direct))
            }
        } else {
            (Path::Direct, Some(Path::Front))
        }
    }

    fn record_connected(&self, path: Path) {
        let mut state = self.path_state.lock().unwrap_or_else(|e| e.into_inner());
        match path {
            Path::Direct => {
                state.prefer_front = false;
                state.last_direct_check = None;
            }
            Path::Front => {
                state.prefer_front = true;
                if state.last_direct_check.is_none() {
                    state.last_direct_check = Some(Instant::now());
                }
            }
        }
    }

    async fn connect_with_fallback(&self) -> Result<(Path, Conn), TransportError> {
        let (first, second) = self.pick_order();
        let Some(second) = second else {
            return self.connect_path(first).await.map(|conn| (first, conn));
        };
        // Only race connection setup. The winning connection alone carries
        // the request, including for mutations whose reply may be lost.
        // A fast TLS handshake can hide a stalled HTTP service. Give the
        // alternate a full half-budget before retrying that path.
        let stalled = self
            .path_state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .stalled;
        let delay = if stalled
            .is_some_and(|(path, at)| path == second && at.elapsed() < DIRECT_RECHECK_INTERVAL)
        {
            self.timeout / 2
        } else {
            (self.timeout / 3).min(Duration::from_millis(750))
        };
        let (path, conn) =
            stagger_connect(delay, self.connect_path(first), self.connect_path(second)).await?;
        let winner = if path { first } else { second };
        self.record_connected(winner);
        Ok((winner, conn))
    }

    async fn connect_path(&self, path: Path) -> Result<Conn, TransportError> {
        match path {
            Path::Direct => self.connect_direct().await,
            Path::Front => self.connect_front().await,
        }
    }

    async fn connect_direct(&self) -> Result<Conn, TransportError> {
        let io = |e: std::io::Error| TransportError::Io(e.to_string());
        let tcp = TcpStream::connect((self.origin.host.as_str(), self.origin.port))
            .await
            .map_err(io)?;
        let _ = tcp.set_nodelay(true);
        match &self.tls {
            None => Ok(Conn::Plain(tcp)),
            Some(config) => {
                let name = rustls::pki_types::ServerName::try_from(self.origin.host.clone())
                    .map_err(|e| TransportError::Io(e.to_string()))?;
                let stream = tokio_rustls::TlsConnector::from(config.clone())
                    .connect(name, tcp)
                    .await
                    .map_err(io)?;
                Ok(Conn::DirectTls(Box::new(stream)))
            }
        }
    }

    async fn connect_front(&self) -> Result<Conn, TransportError> {
        let front = self
            .front
            .as_ref()
            .ok_or_else(|| TransportError::Io("no Plus front configured".into()))?;
        let io = |e: std::io::Error| TransportError::Io(e.to_string());
        let addrs: Vec<_> = tokio::net::lookup_host((front.host.as_str(), front.port))
            .await
            .map_err(io)?
            .collect();
        if addrs.is_empty() {
            return Err(TransportError::Io("front host did not resolve".into()));
        }
        let mut last_err = None;
        let mut pipe = None;
        for addr in addrs {
            match ws::dial_front_ws(
                &front.host,
                addr,
                &front.path,
                front.tls,
                ws::front_config(),
            )
            .await
            {
                Ok(p) => {
                    pipe = Some(p);
                    break;
                }
                Err(e) => last_err = Some(TransportError::Io(e.to_string())),
            }
        }
        let pipe = pipe.ok_or_else(|| {
            last_err.unwrap_or_else(|| TransportError::Io("front unreachable".into()))
        })?;
        match &self.tls {
            None => Ok(Conn::FrontPlain(Box::new(pipe))),
            Some(config) => {
                let name = rustls::pki_types::ServerName::try_from(self.origin.host.clone())
                    .map_err(|e| TransportError::Io(e.to_string()))?;
                let stream = tokio_rustls::TlsConnector::from(config.clone())
                    .connect(name, pipe)
                    .await
                    .map_err(io)?;
                Ok(Conn::FrontTls(Box::new(stream)))
            }
        }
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
}

async fn send<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    head: &str,
    body: Option<&[u8]>,
    answer_max: usize,
    gate: Option<Gate<'_>>,
) -> Result<Response, TransportError> {
    let io = |e: std::io::Error| TransportError::Io(e.to_string());
    let mut out = head.as_bytes().to_vec();
    if let Some(b) = body {
        out.extend_from_slice(b);
    }
    // The last look, with the connection up: nothing is written once the
    // gate has closed.
    if gate.is_some_and(|g| !g()) {
        return Err(TransportError::Withdrawn);
    }
    stream.write_all(&out).await.map_err(io)?;
    stream.flush().await.map_err(io)?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 16_384];
    loop {
        let n = stream.read(&mut chunk).await.map_err(io)?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > answer_max + 16_384 {
            return Err(TransportError::Io("answer too large".into()));
        }
        if let Some(response) = parse(&buf, false, answer_max)? {
            return Ok(response);
        }
    }
    parse(&buf, true, answer_max)?.ok_or_else(|| TransportError::Io("answer cut short".into()))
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
    #[tokio::test(start_paused = true)]
    async fn stalled_direct_starts_front_early_and_failed_front_keeps_direct_alive() {
        let start = tokio::time::Instant::now();
        let delay = Duration::from_millis(750);
        let result =
            stagger_connect(delay, std::future::pending(), async { Ok::<_, ()>(42) }).await;
        assert_eq!(result, Ok((false, 42)));
        assert_eq!(start.elapsed(), delay);
        let slow = async {
            tokio::time::sleep(delay * 2).await;
            Ok(7)
        };
        assert_eq!(
            stagger_connect(delay, slow, async { Err(()) }).await,
            Ok((true, 7))
        );
    }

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
        let transport = Transport::new(origin, &crate::Settings::default()).unwrap();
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

    #[test]
    fn front_urls_parse_and_validate() {
        let f = FrontUrl::parse("wss://mousse-relay-front.example/plus").unwrap();
        assert_eq!(f.host, "mousse-relay-front.example");
        assert_eq!(f.port, 443);
        assert_eq!(f.path, "/plus");
        assert!(f.tls);
        let f = FrontUrl::parse("wss://front.example:8443/a/b").unwrap();
        assert_eq!(
            (f.host.as_str(), f.port, f.path.as_str()),
            ("front.example", 8443, "/a/b")
        );
        assert!(FrontUrl::parse("wss://front.example").is_err());
        assert!(FrontUrl::parse("wss://front.example/").is_err());
        assert!(FrontUrl::parse("wss://front.example/plus?x=1").is_err());
        assert!(FrontUrl::parse("wss://front.example:99999/plus").is_err());
        assert!(FrontUrl::parse("wss://front.example:abc/plus").is_err());
        assert!(FrontUrl::parse("wss://[::1/plus").is_err());
        assert!(FrontUrl::parse("ws://front.example/plus").is_err());
        assert_eq!(
            FrontUrl::parse("ws://127.0.0.1:9000/plus").is_ok(),
            cfg!(debug_assertions)
        );
        if cfg!(debug_assertions) {
            let v6 = FrontUrl::parse("ws://[::1]:9000/plus").unwrap();
            assert_eq!(
                (v6.host.as_str(), v6.port, v6.path.as_str()),
                ("::1", 9000, "/plus")
            );
            let origin = Origin::parse("http://127.0.0.1:9001").unwrap();
            let wss_front = FrontUrl::parse("wss://front.example/plus").unwrap();
            let t = Transport::new_with_front(origin, &crate::Settings::default(), Some(wss_front))
                .unwrap();
            assert!(
                t.front.is_none(),
                "wss front must be ignored for plain http origin"
            );
        }
    }

    /// Spawn a local `ws://` front server that pipes binary frames to a
    /// fresh HTTP/1.1 responder returning `body`. Returns `(front_url, hit_count)`.
    async fn spawn_ws_front(
        body: &'static [u8],
    ) -> (FrontUrl, Arc<std::sync::atomic::AtomicUsize>) {
        delayed_ws_front(body, Duration::ZERO).await
    }

    async fn delayed_ws_front(
        body: &'static [u8],
        delay: Duration,
    ) -> (FrontUrl, Arc<std::sync::atomic::AtomicUsize>) {
        use futures_util::{SinkExt, StreamExt};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio_tungstenite::tungstenite::Message;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = hits.clone();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                hits_bg.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    tokio::time::sleep(delay).await;
                    let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
                    let mut req = Vec::new();
                    while let Some(Ok(msg)) = ws.next().await {
                        if let Message::Binary(data) = msg {
                            req.extend_from_slice(&data);
                            if req.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                    let reply =
                        format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
                    let mut out = reply.into_bytes();
                    out.extend_from_slice(body);
                    let _ = ws.send(Message::Binary(out.into())).await;
                    let _ = ws.close(None).await;
                });
            }
        });
        let front = FrontUrl::parse(&format!("ws://127.0.0.1:{port}/plus")).unwrap();
        (front, hits)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn falls_back_to_front_sticks_and_rechecks_direct() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        // A port nothing listens on initially.
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_port = probe.local_addr().unwrap().port();
        drop(probe);

        let (front, front_hits) = spawn_ws_front(b"via-front").await;
        let origin = Origin::parse(&format!("http://127.0.0.1:{dead_port}")).unwrap();
        let transport =
            Transport::new_with_front(origin, &crate::Settings::default(), Some(front)).unwrap();

        // 1. Direct fails -> falls back to front and succeeds.
        let r = transport.request("/v1/relays", None, None).await.unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(r.body, b"via-front");
        assert_eq!(front_hits.load(Ordering::SeqCst), 1);
        assert!(transport.path_state.lock().unwrap().prefer_front);

        // 2. Now bring direct back up; while inside DIRECT_RECHECK_INTERVAL,
        // the transport stays on front.
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", dead_port))
            .await
            .unwrap();
        let direct_hits = Arc::new(AtomicUsize::new(0));
        let direct_hits_bg = direct_hits.clone();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                direct_hits_bg.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = s.read(&mut buf).await;
                    let _ = s
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nvia-direct")
                        .await;
                });
            }
        });

        let r = transport.request("/v1/relays", None, None).await.unwrap();
        assert_eq!(r.body, b"via-front");
        assert_eq!(front_hits.load(Ordering::SeqCst), 2);
        assert_eq!(direct_hits.load(Ordering::SeqCst), 0);

        // 3. After DIRECT_RECHECK_INTERVAL elapses, direct is tried again
        // and becomes preferred once it succeeds.
        transport.path_state.lock().unwrap().last_direct_check =
            Some(Instant::now() - DIRECT_RECHECK_INTERVAL - Duration::from_secs(1));
        let r = transport.request("/v1/relays", None, None).await.unwrap();
        assert_eq!(r.body, b"via-direct");
        assert_eq!(direct_hits.load(Ordering::SeqCst), 1);
        assert_eq!(front_hits.load(Ordering::SeqCst), 2);
        assert!(!transport.path_state.lock().unwrap().prefer_front);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn lost_reply_after_send_never_replays_on_front() {
        use std::sync::atomic::Ordering;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf).await;
                // Drop without replying after receiving the request bytes.
                drop(s);
            }
        });

        let (front, front_hits) = spawn_ws_front(b"next-read").await;
        let origin = Origin::parse(&format!("http://127.0.0.1:{port}")).unwrap();
        let transport =
            Transport::new_with_front(origin, &crate::Settings::default(), Some(front)).unwrap();

        let r = transport
            .request("/v1/dir/write", Some(b"payload"), None)
            .await;
        assert!(matches!(r, Err(TransportError::Io(_))), "{r:?}");
        assert_eq!(
            front_hits.load(Ordering::SeqCst),
            0,
            "must not blindly replay after request bytes were written"
        );
        assert_eq!(transport.pick_order().0, Path::Front);
        let next = transport.request("/read", None, None).await.unwrap();
        assert_eq!(next.body, b"next-read");
        assert_eq!(front_hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn timeout_rotates_only_the_next_request() {
        use std::sync::atomic::Ordering;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = Origin::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let (front, hits) = delayed_ws_front(b"next", Duration::from_millis(1100)).await;
        let mut transport =
            Transport::new_with_front(origin, &crate::Settings::default(), Some(front)).unwrap();
        transport.timeout = Duration::from_millis(500);
        let write = transport.request("/write", Some(b"payload"), None);
        let server = async {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0; 4096];
            assert!(socket.read(&mut buf).await.unwrap() > 0);
            socket
        };
        let (result, socket) =
            tokio::join!(write, tokio::time::timeout(Duration::from_secs(3), server));
        let _socket = socket.unwrap();
        assert!(matches!(result, Err(TransportError::Timeout)));
        assert_eq!(hits.load(Ordering::SeqCst), 0);
        transport.timeout = Duration::from_secs(4);
        let next = transport.request("/read", None, None).await.unwrap();
        assert_eq!(next.body, b"next");
    }
}
