//! The HTTP side of the live testkit clients (docs/phase4-live-test-api.md),
//! shared by `test_issuer_standin.rs` and the helper's `plus_standin.rs`.
//! Std only: it is included by several crates' tests.
//!
//! - The token (`X-Testkit-Token`) goes over plain HTTP only on a connection
//!   whose peer is a loopback address. A remote testkit is reached through a
//!   local tunnel (for example `ssh -L 8790:127.0.0.1:8790 host`). Without a
//!   token any host is allowed: the unauthenticated control case.
//! - One exchange (connect, write, every read) has one deadline, and an
//!   answer has a size cap.
//! - An answer must be complete: a short `Content-Length` body, a chunked
//!   body without its last chunk and trailer end, or a bare LF where CRLF
//!   belongs is an error.
//! - A [`Control`] is armed from creation, before `reset` is sent: if it is
//!   dropped while armed (a lost or invalid `reset` answer, a test panic, a
//!   failed `stop`) it sends `stop` again, a bounded number of times, and
//!   never panics. It is disarmed only by a `200` answer to `stop`.
#![allow(dead_code)]

use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

/// Budget of one ordinary control call, connect to last byte.
pub const CALL_BUDGET: Duration = Duration::from_secs(60);
/// Budget of one cleanup `stop` attempt.
pub const STOP_BUDGET: Duration = Duration::from_secs(10);
/// `stop` attempts on drop or while unwinding.
pub const STOP_TRIES: usize = 3;
/// Largest answer accepted, head and body.
pub const ANSWER_MAX: usize = 32 << 20;
/// Largest answer head, and largest chunk-size or trailer line.
const HEAD_MAX: usize = 64 << 10;

/// A parsed control URL `http://host[:port][/prefix]`.
#[derive(Clone, Debug, PartialEq)]
pub struct Target {
    /// Host without brackets.
    pub host: String,
    pub port: u16,
    /// `host[:port]` as written, for `Host:`.
    pub authority: String,
    /// Path prefix, without a trailing slash.
    pub prefix: String,
}

impl Target {
    pub fn parse(base: &str) -> Result<Self, String> {
        let base = base.trim().trim_end_matches('/');
        if base.bytes().any(|b| b.is_ascii_control() || b == b' ') {
            return Err("invalid whitespace in control URL".into());
        }
        let rest = base
            .strip_prefix("http://")
            .ok_or_else(|| "only http:// control URLs are supported".to_owned())?;
        let (authority, prefix) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, ""),
        };
        if authority.is_empty() || authority.contains('@') {
            return Err("bad authority in control URL".into());
        }
        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) if !authority.ends_with(']') => (
                h,
                p.parse::<u16>()
                    .map_err(|_| "bad port in control URL".to_owned())?,
            ),
            _ => (authority, 80),
        };
        Ok(Self {
            host: host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_owned(),
            port,
            authority: authority.to_owned(),
            prefix: prefix.to_owned(),
        })
    }
}

/// Whether a credentialed plain-HTTP request may go to `ip`.
pub fn token_allowed(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

fn timed_out(what: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        format!("{what}: exchange deadline passed"),
    )
}

fn left(deadline: Instant, what: &str) -> io::Result<Duration> {
    let d = deadline.saturating_duration_since(Instant::now());
    if d.is_zero() {
        Err(timed_out(what))
    } else {
        Ok(d)
    }
}

/// A connection to `target` before `deadline`; with a token only to a
/// loopback peer.
fn connect(target: &Target, with_token: bool, deadline: Instant) -> io::Result<TcpStream> {
    let addrs = if let Ok(ip) = target.host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, target.port)]
    } else {
        // The system resolver has no timeout parameter.
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let host = target.host.clone();
        let port = target.port;
        std::thread::Builder::new().spawn(move || {
            let _ = tx.send(
                (host.as_str(), port)
                    .to_socket_addrs()
                    .map(|it| it.collect::<Vec<_>>()),
            );
        })?;
        rx.recv_timeout(left(deadline, "resolve")?)
            .map_err(|_| timed_out("resolve"))??
    };
    let mut last = io::Error::new(io::ErrorKind::NotFound, "control host resolves to nothing");
    for addr in addrs {
        if with_token && !token_allowed(addr.ip()) {
            last = io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "refusing to send the testkit token over plain HTTP to {addr}: not loopback (use a local tunnel)"
                ),
            );
            continue;
        }
        match TcpStream::connect_timeout(&addr, left(deadline, "connect")?) {
            Ok(sock) => {
                let peer = sock.peer_addr()?;
                if with_token && !token_allowed(peer.ip()) {
                    last = io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("refusing to send the testkit token to non-loopback peer {peer}"),
                    );
                    continue;
                }
                return Ok(sock);
            }
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// The request bytes of one control call.
pub fn request(
    target: &Target,
    namespace: &str,
    token: Option<&str>,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
) -> Vec<u8> {
    let mut head = format!(
        "{method} {}/internal/test/{path} HTTP/1.1\r\nHost: {}\r\nAccept: application/json\r\nConnection: close\r\nX-Test-Namespace: {namespace}\r\n",
        target.prefix, target.authority
    );
    if let Some(t) = token {
        head.push_str(&format!("X-Testkit-Token: {t}\r\n"));
    }
    match body {
        Some(b) => head.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            b.len()
        )),
        None if method != "GET" => head.push_str("Content-Length: 0\r\n"),
        None => {}
    }
    head.push_str("\r\n");
    let mut out = head.into_bytes();
    if let Some(b) = body {
        out.extend_from_slice(b);
    }
    out
}

/// One exchange, all of it (connect, write, reads) within `budget`.
pub fn exchange(
    target: &Target,
    token: Option<&str>,
    req: &[u8],
    budget: Duration,
) -> io::Result<(u16, Vec<u8>)> {
    let deadline = Instant::now() + budget;
    let mut sock = connect(target, token.is_some(), deadline)?;
    let mut sent = 0;
    while sent < req.len() {
        sock.set_write_timeout(Some(left(deadline, "write")?))?;
        match sock.write(&req[sent..]) {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::WriteZero, "control closed")),
            Ok(n) => sent += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return Err(timed_out("write"))
            }
            Err(e) => return Err(e),
        }
    }
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        sock.set_read_timeout(Some(left(deadline, "read")?))?;
        let n = match sock.read(&mut chunk) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return Err(timed_out("read"))
            }
            Err(e) => return Err(e),
        };
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > ANSWER_MAX {
            return Err(bad("answer larger than the cap"));
        }
        if let Some(answer) = answer(&buf, n == 0)? {
            return Ok(answer);
        }
    }
}

fn bad(m: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, m.to_owned())
}

/// The end of the CRLF-terminated line at the start of `buf` (index of
/// its `\r`), `None` while incomplete; a bare LF is an error.
fn line_end(buf: &[u8]) -> io::Result<Option<usize>> {
    match buf.iter().position(|&b| b == b'\n') {
        Some(i) if i > HEAD_MAX => Err(bad("answer line too long")),
        Some(0) => Err(bad("bare LF in answer")),
        Some(i) if buf[i - 1] == b'\r' => {
            if buf[..i - 1].contains(&b'\r') {
                Err(bad("bare CR in answer"))
            } else {
                Ok(Some(i - 1))
            }
        }
        Some(_) => Err(bad("bare LF in answer")),
        None if buf.len() > HEAD_MAX => Err(bad("answer line too long")),
        None => Ok(None),
    }
}

/// One HTTP/1.1 answer in `buf`: `None` while it is incomplete. With
/// `eof` (nothing more will arrive) it is complete or an error.
pub fn answer(buf: &[u8], eof: bool) -> io::Result<Option<(u16, Vec<u8>)>> {
    match answer_inner(buf)? {
        Some((status, body, false)) => Ok(Some((status, body))),
        Some((status, body, true)) if eof => Ok(Some((status, body))),
        _ if eof => Err(bad("answer truncated at EOF")),
        _ => Ok(None),
    }
}

/// `(status, body, read-to-EOF)`; for a read-to-EOF body the bytes so far.
fn answer_inner(buf: &[u8]) -> io::Result<Option<(u16, Vec<u8>, bool)>> {
    let mut lines = Vec::new();
    let mut at = 0;
    loop {
        let Some(e) = line_end(&buf[at..])? else {
            return if at > HEAD_MAX {
                Err(bad("answer head too long"))
            } else {
                Ok(None)
            };
        };
        let line = &buf[at..at + e];
        at += e + 2;
        if at > HEAD_MAX {
            return Err(bad("answer head too long"));
        }
        if line.is_empty() {
            break;
        }
        lines.push(std::str::from_utf8(line).map_err(|_| bad("answer head is not UTF-8"))?);
    }
    let mut it = lines.into_iter();
    let status_line = it.next().ok_or_else(|| bad("empty answer head"))?;
    let mut parts = status_line.splitn(3, ' ');
    if !parts.next().is_some_and(|v| v.starts_with("HTTP/1.")) {
        return Err(bad("bad status line"));
    }
    let status: u16 = parts
        .next()
        .filter(|s| s.len() == 3)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| bad("bad status line"))?;
    let mut length: Option<usize> = None;
    let mut chunked = false;
    for line in it {
        let (k, v) = line.split_once(':').ok_or_else(|| bad("bad header line"))?;
        let (k, v) = (k.trim(), v.trim());
        if k.eq_ignore_ascii_case("content-length") {
            let n = v.parse::<usize>().map_err(|_| bad("bad Content-Length"))?;
            if length.is_some_and(|l| l != n) {
                return Err(bad("conflicting Content-Length"));
            }
            length = Some(n);
        } else if k.eq_ignore_ascii_case("transfer-encoding") {
            let last = v.rsplit(',').next().unwrap_or("").trim();
            if !last.eq_ignore_ascii_case("chunked") {
                return Err(bad("unsupported Transfer-Encoding"));
            }
            chunked = true;
        }
    }
    let rest = &buf[at..];
    if chunked {
        return Ok(dechunk(rest)?.map(|b| (status, b, false)));
    }
    match length {
        Some(n) if n > ANSWER_MAX => Err(bad("answer larger than the cap")),
        Some(n) if rest.len() >= n => Ok(Some((status, rest[..n].to_vec(), false))),
        Some(_) => Ok(None),
        None => Ok(Some((status, rest.to_vec(), true))),
    }
}

/// A whole chunked body (last chunk and trailer section included), or
/// `None` while incomplete.
fn dechunk(mut rest: &[u8]) -> io::Result<Option<Vec<u8>>> {
    let mut out = Vec::new();
    loop {
        let Some(e) = line_end(rest)? else {
            return Ok(None);
        };
        let text = std::str::from_utf8(&rest[..e]).map_err(|_| bad("bad chunk size"))?;
        let digits = text
            .split(';')
            .next()
            .unwrap_or("")
            .trim_matches([' ', '\t']);
        if digits.is_empty() || digits.len() > 8 || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(bad("bad chunk size"));
        }
        let size = usize::from_str_radix(digits, 16).map_err(|_| bad("bad chunk size"))?;
        rest = &rest[e + 2..];
        if size == 0 {
            // Trailer fields, then an empty line.
            loop {
                let Some(e) = line_end(rest)? else {
                    return Ok(None);
                };
                rest = &rest[e + 2..];
                if e == 0 {
                    return Ok(Some(out));
                }
            }
        }
        if size > ANSWER_MAX - out.len() {
            return Err(bad("answer larger than the cap"));
        }
        if rest.len() > size && rest[size] != b'\r'
            || rest.len() > size + 1 && rest[size + 1] != b'\n'
        {
            return Err(bad("chunk data not followed by CRLF"));
        }
        if rest.len() < size + 2 {
            return Ok(None);
        }
        out.extend_from_slice(&rest[..size]);
        rest = &rest[size + 2..];
    }
}

/// One namespace's control channel. Armed from creation; see the module
/// doc for the cleanup rules.
pub struct Control {
    pub target: Target,
    /// 32 lowercase hex characters, sent as `X-Test-Namespace`.
    pub namespace: String,
    token: Option<String>,
    armed: bool,
}

impl Control {
    /// An armed control channel; nothing is sent yet.
    pub fn new(target: Target, namespace: String, token: Option<String>) -> Self {
        Self {
            target,
            namespace,
            token,
            armed: true,
        }
    }

    /// One exchange with `/internal/test/<path>` within `budget`.
    pub fn exchange(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
        budget: Duration,
    ) -> io::Result<(u16, Vec<u8>)> {
        let req = request(
            &self.target,
            &self.namespace,
            self.token.as_deref(),
            method,
            path,
            body,
        );
        exchange(&self.target, self.token.as_deref(), &req, budget)
    }

    /// Whether `stop` is still owed.
    pub fn armed(&self) -> bool {
        self.armed
    }

    /// One `stop` attempt; disarms on `200` only.
    fn try_stop(&mut self) -> Result<(), String> {
        match self.exchange("POST", "stop", Some(b"{}"), STOP_BUDGET) {
            Ok((200, _)) => {
                self.armed = false;
                Ok(())
            }
            Ok((status, body)) => Err(format!(
                "answered {status}: {}",
                String::from_utf8_lossy(&body)
            )),
            Err(e) => Err(e.to_string()),
        }
    }

    /// Close the namespace. Not unwinding: one attempt, and a failure
    /// panics (the drop then retries). Unwinding: up to [`STOP_TRIES`]
    /// quiet attempts.
    pub fn stop(&mut self) {
        if !self.armed {
            return;
        }
        if std::thread::panicking() {
            // Drop performs the bounded cleanup during unwinding.
            return;
        }
        if let Err(e) = self.try_stop() {
            panic!(
                "external-plus: POST /internal/test/stop (namespace {}) at {}: {e}",
                self.namespace, self.target.authority
            );
        }
    }

    fn stop_quietly(&mut self) {
        for _ in 0..STOP_TRIES {
            if !self.armed || self.try_stop().is_ok() {
                return;
            }
        }
    }
}

impl Drop for Control {
    fn drop(&mut self) {
        self.stop_quietly();
    }
}
