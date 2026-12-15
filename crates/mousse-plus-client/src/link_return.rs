//! Link through the browser (`docs/phase34-design.md` A.3, "Return
//! links"): the one-time loopback listener the browser comes back to with the handoff code.
//!
//! It is bound on `127.0.0.1:0` before `link/start` and named to Plus as
//! the return target `http://127.0.0.1:<port>/plus/return`. Only a browser
//! navigation to `GET /plus/return?code=<8 characters from the code
//! alphabet>` gets an answer: a short neutral page. Its code is passed on
//! only when the navigation came from the Plus website (its `Referer`
//! origin is the origin of the browser URL; Plus sends `Referrer-Policy:
//! origin`). Everything else is closed unanswered. The owner drops the
//! listener when the link ends, which stops it.
//!
//! The `Referer` check keeps a page elsewhere from handing in a code of a
//! link its author approved in their own account; the person can still
//! paste the code when their browser sends no `Referer`.

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::{AbortHandle, JoinHandle, JoinSet};

use crate::proto::is_link_code;
use crate::{ms, Settings};

/// The path the browser comes back to.
pub const RETURN_PATH: &str = "/plus/return";

/// Connections served at once. When all are taken, the oldest that has not
/// sent a whole request yet is dropped for the new one. A browser opens a
/// few speculative connections that may never send anything.
const CONNECTIONS_MAX: usize = 8;

/// The page the browser shows, the same whether the code is taken or not:
/// Mousse itself says whether the link finished.
const PAGE: &str = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width\"><title>Mousse</title></head>\
<body><p>Return to Mousse.</p><p>If Mousse is still waiting, go back to the Plus page, \
choose Show code and paste the code into Mousse.</p></body></html>";

/// The loopback listener, bound and not yet serving.
pub struct Listener {
    listener: TcpListener,
    port: u16,
}

impl Listener {
    /// Bind `127.0.0.1:0`.
    pub async fn bind() -> io::Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let port = listener.local_addr()?.port();
        Ok(Self { listener, port })
    }

    /// The return target to name in `link/start` (key 4).
    pub fn target(&self) -> String {
        format!("http://127.0.0.1:{}{RETURN_PATH}", self.port)
    }

    /// Serve until the returned handle is dropped or `lifetime` passes.
    /// `on_code` gets every code a navigation from `origin` (the Plus
    /// website, see [`origin_of`]) brought, in arrival order. `settings`
    /// gives the request size and wait limits.
    pub fn serve(
        self,
        lifetime: Duration,
        origin: String,
        settings: Settings,
        on_code: impl Fn(String) + Send + Sync + 'static,
    ) -> Serving {
        let port = self.port;
        let on_code = Arc::new(on_code);
        let origin = Arc::new(origin);
        let task = tokio::spawn(async move {
            // Dropped with this task, which ends every connection with it.
            let mut connections = JoinSet::new();
            // Each connection, oldest first, and whether its whole request
            // is in.
            let mut slots: Vec<(AbortHandle, Arc<AtomicBool>)> = Vec::new();
            let deadline = tokio::time::sleep(lifetime);
            tokio::pin!(deadline);
            loop {
                let accepted = tokio::select! {
                    _ = &mut deadline => break,
                    accepted = self.listener.accept() => accepted,
                    Some(_) = connections.join_next(), if !connections.is_empty() => continue,
                };
                let Ok((sock, peer)) = accepted else {
                    // Out of descriptors and the like: try again shortly.
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                };
                if !peer_allowed(&peer) {
                    continue;
                }
                while connections.try_join_next().is_some() {}
                slots.retain(|(handle, _)| !handle.is_finished());
                if slots.len() >= CONNECTIONS_MAX {
                    match slots
                        .iter()
                        .position(|(_, got)| !got.load(Ordering::Relaxed))
                    {
                        Some(i) => slots.remove(i).0.abort(),
                        // All are answering a whole request: they end soon.
                        None => continue,
                    }
                }
                let on_code = on_code.clone();
                let origin = origin.clone();
                let got = Arc::new(AtomicBool::new(false));
                let flag = got.clone();
                let handle = connections.spawn(async move {
                    if let Some(code) = serve_one(sock, port, &origin, &settings, &flag).await {
                        on_code(code);
                    }
                });
                slots.push((handle, got));
            }
        });
        Serving { task, port }
    }
}

/// A serving listener; dropping it stops it and its connections.
pub struct Serving {
    task: JoinHandle<()>,
    port: u16,
}

impl Serving {
    /// The port it listens on.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Whether it has stopped serving.
    pub fn is_finished(&self) -> bool {
        self.task.is_finished()
    }
}

impl Drop for Serving {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Only this device may connect. The listener is bound to 127.0.0.1, so
/// this holds already; it is checked again here.
pub fn peer_allowed(peer: &SocketAddr) -> bool {
    peer.ip().is_loopback()
}

/// Read one request and answer it; the code it brought, if any. `got` is
/// set once the whole request is in.
async fn serve_one(
    mut sock: TcpStream,
    port: u16,
    origin: &str,
    settings: &Settings,
    got: &AtomicBool,
) -> Option<String> {
    let max = usize::try_from(settings.return_request_max_bytes).unwrap_or(16_384);
    let wait = ms(settings.return_wait_ms);
    let head = tokio::time::timeout(wait, read_head(&mut sock, max))
        .await
        .ok()??;
    got.store(true, Ordering::Relaxed);
    // Anything but the return navigation is closed unanswered.
    let code = match parse_request(&head, port, origin).ok()? {
        Return::Code(code) => Some(code),
        Return::Elsewhere => None,
    };
    let response = format!(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: text/html; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         Referrer-Policy: no-referrer\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Content-Security-Policy: default-src 'none'; frame-ancestors 'none'\r\n\
         Connection: close\r\n\r\n{PAGE}",
        PAGE.len()
    );
    let _ = tokio::time::timeout(wait, async {
        let _ = sock.write_all(response.as_bytes()).await;
        let _ = sock.shutdown().await;
    })
    .await;
    code
}

/// The request head (through the blank line), or `None` when it is larger
/// than `max` or the peer stops first. Nothing after it is read.
async fn read_head(sock: &mut TcpStream, max: usize) -> Option<Vec<u8>> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    loop {
        let n = sock.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > max {
            return None;
        }
        if let Some(end) = find(&buf, b"\r\n\r\n") {
            // A body or a second request is not expected: refuse it.
            if end + 4 != buf.len() {
                return Some(Vec::new());
            }
            return Some(buf);
        }
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// A return navigation.
#[derive(Debug, PartialEq, Eq)]
pub enum Return {
    /// From the Plus website, with its code.
    Code(String),
    /// From anywhere else, or without a `Referer`: it gets the page, its
    /// code is not used.
    Elsewhere,
}

/// Why a request is closed unanswered.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    /// Not HTTP as a browser sends it.
    Malformed,
    /// Well-formed, but not a navigation to the return path with a code.
    NotReturn,
}

/// Parse a request head (`head` ends with the blank line) for the listener
/// on `port`, whose browser URL has the origin `origin`.
///
/// Strict where it matters: CRLF line ends, one space between the request
/// line's three printable parts, HTTP/1.0 or 1.1, header names as tokens,
/// no body, exactly one `Host: 127.0.0.1:<port>` (a page that reached this
/// port through a rebound name says another host). Other header values may
/// hold any byte but CR, LF and NUL (cookies of other local apps). When
/// the browser sends `Sec-Fetch-*` headers, it must say a top-level
/// navigation (`Sec-Fetch-Mode: navigate`, `Sec-Fetch-Dest: document`),
/// which following Plus's redirect is, and fetches or images are not.
pub fn parse_request(head: &[u8], port: u16, origin: &str) -> Result<Return, Refused> {
    let head = head.strip_suffix(b"\r\n\r\n").ok_or(Refused::Malformed)?;
    let mut lines = split_crlf(head);
    let request_line = lines.next().ok_or(Refused::Malformed)?;
    if request_line.iter().any(|b| !(0x20..0x7f).contains(b)) {
        return Err(Refused::Malformed);
    }
    let request_line = std::str::from_utf8(request_line).map_err(|_| Refused::Malformed)?;
    let mut parts = request_line.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(Refused::Malformed);
    };
    if !matches!(version, "HTTP/1.1" | "HTTP/1.0") || method.is_empty() || target.is_empty() {
        return Err(Refused::Malformed);
    }
    let host = format!("127.0.0.1:{port}");
    let mut hosts = 0;
    let mut referer = None;
    let (mut fetch_headers, mut mode, mut dest) = (false, None, None);
    for line in lines {
        let colon = line
            .iter()
            .position(|b| *b == b':')
            .ok_or(Refused::Malformed)?;
        let (name, value) = (&line[..colon], &line[colon + 1..]);
        if name.is_empty() || !name.iter().copied().all(is_token) {
            return Err(Refused::Malformed);
        }
        if value.iter().any(|b| matches!(b, b'\r' | b'\n' | 0)) {
            return Err(Refused::Malformed);
        }
        let name = std::str::from_utf8(name)
            .map_err(|_| Refused::Malformed)?
            .to_ascii_lowercase();
        // The headers read below are checked as ASCII; others pass as bytes.
        let text = || {
            let value = value.trim_ascii();
            match value.iter().all(|b| (0x20..0x7f).contains(b)) {
                true => std::str::from_utf8(value).map_err(|_| Refused::Malformed),
                false => Err(Refused::Malformed),
            }
        };
        match name.as_str() {
            "host" => {
                hosts += 1;
                if text()? != host {
                    return Err(Refused::Malformed);
                }
            }
            "content-length" if text()? != "0" => return Err(Refused::Malformed),
            "transfer-encoding" => return Err(Refused::Malformed),
            "referer" => {
                if referer.is_some() {
                    return Err(Refused::Malformed);
                }
                referer = Some(text()?.to_owned());
            }
            n if n.starts_with("sec-fetch-") => {
                fetch_headers = true;
                let v = text()?.to_owned();
                match n {
                    "sec-fetch-mode" => mode = Some(v),
                    "sec-fetch-dest" => dest = Some(v),
                    _ => {}
                }
            }
            _ => {}
        }
    }
    if hosts != 1 {
        return Err(Refused::Malformed);
    }
    let navigation = !fetch_headers
        || (mode.as_deref() == Some("navigate") && dest.as_deref() == Some("document"));
    if method != "GET" || !navigation {
        return Err(Refused::NotReturn);
    }
    let code = target
        .strip_prefix(RETURN_PATH)
        .and_then(|rest| rest.strip_prefix("?code="))
        .filter(|code| is_link_code(code))
        .ok_or(Refused::NotReturn)?;
    let from_plus = referer
        .as_deref()
        .and_then(origin_of)
        .is_some_and(|o| o == origin);
    Ok(match from_plus {
        true => Return::Code(code.to_owned()),
        false => Return::Elsewhere,
    })
}

/// Lines of a head split at CRLF; a bare CR or LF makes a line malformed
/// (it fails the checks above as a control byte or a bad header name).
fn split_crlf(head: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut rest = Some(head);
    std::iter::from_fn(move || {
        let r = rest?;
        match find(r, b"\r\n") {
            Some(i) => {
                rest = Some(&r[i + 2..]);
                Some(&r[..i])
            }
            None => {
                rest = None;
                Some(r)
            }
        }
    })
}

/// RFC 9110 `tchar`.
fn is_token(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// The origin of an `http(s)://` URL as a browser writes it (and sends it
/// in `Referer`): `scheme://host[:port]`, lowercase, the port as a number
/// and left out when it is the scheme's default, an IPv4 address in dotted
/// decimal and an IPv6 one in its shortest form. `None` for anything a
/// browser would not open as such a URL, or would read differently: no
/// host, userinfo, a bad port or address, a percent-encoded or non-ASCII
/// host, a host that ends in a number but is no plain IPv4 address.
pub fn origin_of(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    let default = match scheme.as_str() {
        "https" => 443,
        "http" => 80,
        _ => return None,
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    let (host, port) = match authority.strip_prefix('[') {
        Some(v6) => {
            let (addr, after) = v6.split_once(']')?;
            let addr: std::net::Ipv6Addr = addr.parse().ok()?;
            let port = match after {
                "" => None,
                after => Some(after.strip_prefix(':')?),
            };
            (format!("[{}]", ipv6_text(&addr)), port)
        }
        None => {
            let (host, port) = match authority.rsplit_once(':') {
                Some((host, port)) => (host, Some(port)),
                None => (authority, None),
            };
            (host_name(host)?, port)
        }
    };
    // An empty port is the default one, as in a browser.
    let port = match port.filter(|p| !p.is_empty()) {
        None => None,
        Some(p) if p.bytes().all(|b| b.is_ascii_digit()) => {
            Some(p.parse::<u16>().ok()?).filter(|p| *p != default)
        }
        Some(_) => return None,
    };
    Some(match port {
        Some(port) => format!("{scheme}://{host}:{port}"),
        None => format!("{scheme}://{host}"),
    })
}

/// A host name or IPv4 address, lowercase; an IPv4 address in dotted
/// decimal only (a browser reads `0x7f.1` or `127.1` as an address too,
/// and writes it otherwise).
fn host_name(host: &str) -> Option<String> {
    let host = host.to_ascii_lowercase();
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b))
    {
        return None;
    }
    let last = host.trim_end_matches('.').rsplit('.').next().unwrap_or("");
    let numeric = !last.is_empty()
        && (last.bytes().all(|b| b.is_ascii_digit())
            || last
                .strip_prefix("0x")
                .is_some_and(|h| h.bytes().all(|b| b.is_ascii_hexdigit())));
    if numeric {
        let addr: std::net::Ipv4Addr = host.parse().ok()?;
        return (addr.to_string() == host).then_some(host);
    }
    Some(host)
}

/// An IPv6 address as a browser writes it in a URL: lowercase hex, the
/// first longest run of two or more zero groups as `::`.
fn ipv6_text(addr: &std::net::Ipv6Addr) -> String {
    let groups = addr.segments();
    let (mut best, mut run) = ((0, 0), (0, 0));
    for (i, g) in groups.iter().enumerate() {
        if *g == 0 {
            if run.1 == 0 {
                run.0 = i;
            }
            run.1 += 1;
            if run.1 > best.1 {
                best = run;
            }
        } else {
            run = (0, 0);
        }
    }
    let hex = |gs: &[u16]| {
        gs.iter()
            .map(|g| format!("{g:x}"))
            .collect::<Vec<_>>()
            .join(":")
    };
    if best.1 < 2 {
        return hex(&groups);
    }
    format!(
        "{}::{}",
        hex(&groups[..best.0]),
        hex(&groups[best.0 + best.1..])
    )
}

/// A code the person pasted: either case, with or without the middle
/// hyphen, spaces around it ignored; anything else is not a code. The
/// result is the code as it travels.
pub fn normalize_pasted(typed: &str) -> Option<String> {
    let typed = typed.trim();
    let joined: String = match typed.len() {
        8 => typed.to_owned(),
        9 if typed.as_bytes()[4] == b'-' => format!("{}{}", &typed[..4], &typed[5..]),
        _ => return None,
    };
    let code = joined.to_ascii_uppercase();
    is_link_code(&code).then_some(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ORIGIN: &str = "https://plus.example";
    const OK: &str = "GET /plus/return?code=BCDFGHJK HTTP/1.1";
    const HOST: &str = "Host: 127.0.0.1:4000";
    const REFERER: &str = "Referer: https://plus.example/";

    fn head(lines: &[&str]) -> Vec<u8> {
        format!("{}\r\n\r\n", lines.join("\r\n")).into_bytes()
    }

    fn parse(lines: &[&str]) -> Result<Return, Refused> {
        parse_request(&head(lines), 4000, ORIGIN)
    }

    #[test]
    fn the_return_navigation_from_plus_gives_its_code() {
        let code = Ok(Return::Code("BCDFGHJK".into()));
        assert_eq!(parse(&[OK, HOST, REFERER]), code);
        assert_eq!(
            parse(&[
                OK,
                HOST,
                "Referer: HTTPS://Plus.Example:443/link/r/abc",
                "Sec-Fetch-Mode: navigate",
                "Sec-Fetch-Dest: document",
                "Sec-Fetch-Site: cross-site",
                "Sec-Fetch-User: ?1",
            ]),
            code
        );
        let h = head(&[
            "GET /plus/return?code=ZXWVTSRQ HTTP/1.0",
            "host:127.0.0.1:4000",
            "referer:https://plus.example",
        ]);
        assert_eq!(
            parse_request(&h, 4000, ORIGIN),
            Ok(Return::Code("ZXWVTSRQ".into()))
        );
    }

    #[test]
    fn a_return_navigation_from_elsewhere_gets_the_page_but_no_code() {
        for referer in [
            None,
            Some("Referer: https://evil.example/"),
            Some("Referer: http://plus.example/"),
            Some("Referer: https://plus.example.evil.example/"),
            Some("Referer: https://plus.example:8443/"),
            Some("Referer: https://user@plus.example/"),
            Some("Referer: about:blank"),
            Some("Referer: "),
        ] {
            let mut lines = vec![OK, HOST];
            lines.extend(referer);
            assert_eq!(parse(&lines), Ok(Return::Elsewhere), "{referer:?}");
        }
    }

    #[test]
    fn anything_but_the_return_navigation_is_not_answered() {
        for line in [
            "GET / HTTP/1.1",
            "GET /favicon.ico HTTP/1.1",
            "GET /plus/return HTTP/1.1",
            "GET /plus/return?code=bcdfghjk HTTP/1.1",
            "GET /plus/return?code=BCDF-GHJK HTTP/1.1",
            "GET /plus/return?code=BCDFGHJKL HTTP/1.1",
            "GET /plus/return?code=BCDFGHJA HTTP/1.1",
            "GET /plus/return?code=BCDFGHJK&x=1 HTTP/1.1",
            "GET /plus/return?x=1&code=BCDFGHJK HTTP/1.1",
            "GET /plus/return/?code=BCDFGHJK HTTP/1.1",
            "GET /plus/returnx?code=BCDFGHJK HTTP/1.1",
            "GET http://127.0.0.1:4000/plus/return?code=BCDFGHJK HTTP/1.1",
            "POST /plus/return?code=BCDFGHJK HTTP/1.1",
            "HEAD /plus/return?code=BCDFGHJK HTTP/1.1",
        ] {
            assert_eq!(
                parse(&[line, HOST, REFERER]),
                Err(Refused::NotReturn),
                "{line}"
            );
        }
        // Fetches, images and frames say so in their Sec-Fetch headers.
        for fetch in [
            &["Sec-Fetch-Mode: no-cors", "Sec-Fetch-Dest: image"][..],
            &["Sec-Fetch-Mode: cors", "Sec-Fetch-Dest: empty"],
            &["Sec-Fetch-Mode: navigate", "Sec-Fetch-Dest: iframe"],
            &["Sec-Fetch-Mode: navigate"],
            &["Sec-Fetch-Dest: document"],
            &["Sec-Fetch-Site: cross-site"],
        ] {
            let mut lines = vec![OK, HOST, REFERER];
            lines.extend_from_slice(fetch);
            assert_eq!(parse(&lines), Err(Refused::NotReturn), "{fetch:?}");
        }
    }

    #[test]
    fn requests_not_as_a_browser_sends_them_are_malformed() {
        let cases: Vec<Vec<u8>> = vec![
            head(&[OK, REFERER]),
            head(&[OK, HOST, HOST, REFERER]),
            head(&[OK, "Host: localhost:4000", REFERER]),
            head(&[OK, "Host: 127.0.0.1:4001", REFERER]),
            head(&[OK, "Host: evil.example", REFERER]),
            head(&[OK, HOST, REFERER, REFERER]),
            head(&[OK, HOST, REFERER, "Content-Length: 5"]),
            head(&[OK, HOST, REFERER, "Transfer-Encoding: chunked"]),
            head(&[OK, HOST, REFERER, "Bad Header: x"]),
            head(&[OK, HOST, REFERER, "NoColon"]),
            head(&[OK, HOST, "Referer: https://plus.example/\u{e9}"]),
            head(&[OK, HOST, REFERER, "Sec-Fetch-Mode: navig\u{e9}te"]),
            head(&["GET  /plus/return?code=BCDFGHJK HTTP/1.1", HOST]),
            head(&["GET /plus/return?code=BCDFGHJK HTTP/2", HOST]),
            head(&["GET /plus/return?code=BCDFGHJK", HOST]),
            head(&["GET /plus/return?code=BCDFGHJK HTTP/1.1 x", HOST]),
            format!("{OK}\n{HOST}\n\n").into_bytes(),
            format!("{OK}\r\n{HOST}\r\n").into_bytes(),
            b"\xff\xfe\r\n\r\n".to_vec(),
            [
                OK.as_bytes(),
                b"\r\nX-Nul: a\0b\r\n",
                HOST.as_bytes(),
                b"\r\n\r\n",
            ]
            .concat(),
        ];
        for h in cases {
            assert!(
                parse_request(&h, 4000, ORIGIN).is_err(),
                "{}",
                String::from_utf8_lossy(&h)
            );
        }
    }

    #[test]
    fn other_headers_may_carry_any_byte_such_as_a_cookie() {
        let mut h = Vec::new();
        h.extend_from_slice(OK.as_bytes());
        h.extend_from_slice(b"\r\nCookie: session=\xc3\xa9\xff\x80; other=1\r\n");
        h.extend_from_slice(b"User-Agent: test\x7f\r\n");
        h.extend_from_slice(HOST.as_bytes());
        h.extend_from_slice(b"\r\n");
        h.extend_from_slice(REFERER.as_bytes());
        h.extend_from_slice(b"\r\n\r\n");
        assert_eq!(
            parse_request(&h, 4000, ORIGIN),
            Ok(Return::Code("BCDFGHJK".into()))
        );
    }

    #[test]
    fn origins_are_compared_without_case_path_or_default_port() {
        assert_eq!(
            origin_of("https://Plus.Example/link/r/x#v=1"),
            Some(ORIGIN.into())
        );
        assert_eq!(origin_of("https://plus.example:443"), Some(ORIGIN.into()));
        assert_eq!(
            origin_of("http://127.0.0.1:8080/x"),
            Some("http://127.0.0.1:8080".into())
        );
        assert_eq!(
            origin_of("http://plus.example:80/"),
            Some("http://plus.example".into())
        );
        for bad in [
            "",
            "plus.example",
            "ftp://plus.example",
            "https://",
            "https://a@b/",
            "https://:443/",
        ] {
            assert_eq!(origin_of(bad), None, "{bad}");
        }
    }

    /// The origin is the one a browser sends in `Referer`: the port as a
    /// number, without the default; addresses in their usual form.
    #[test]
    fn origins_are_written_as_a_browser_writes_them() {
        for (url, origin) in [
            ("https://plus.example:0443/link/r/x", ORIGIN),
            ("https://plus.example:/link/r/x", ORIGIN),
            ("https://plus.example:08443/x", "https://plus.example:8443"),
            ("http://127.0.0.1:080/", "http://127.0.0.1"),
            ("https://[::1]/x", "https://[::1]"),
            ("https://[0:0:0:0:0:0:0:1]:443/x", "https://[::1]"),
            (
                "https://[2001:DB8:0:0:1:0:0:1]/",
                "https://[2001:db8::1:0:0:1]",
            ),
            ("https://[::ffff:1.2.3.4]/", "https://[::ffff:102:304]"),
            (
                "https://[1:2:3:4:5:6:7:8]:8443",
                "https://[1:2:3:4:5:6:7:8]:8443",
            ),
            ("https://Plus_Edge.example/x", "https://plus_edge.example"),
        ] {
            assert_eq!(origin_of(url).as_deref(), Some(origin), "{url}");
        }
        for bad in [
            "https://[]/link/r/x",
            "https://[::1/x",
            "https://[::1]x/",
            "https://plus.example:99999/",
            "https://plus.example:44a/",
            "https://pl%75s.example/",
            "https://plus example/",
            "https://0x7f.0.0.1/",
            "https://127.1/",
            "https://1.2.3.999/",
            "https://plus.example:443:443/",
        ] {
            assert_eq!(origin_of(bad), None, "{bad}");
        }
    }

    #[test]
    fn only_loopback_peers_are_served() {
        assert!(peer_allowed(&"127.0.0.1:5000".parse().unwrap()));
        assert!(peer_allowed(&"[::1]:5000".parse().unwrap()));
        assert!(!peer_allowed(&"192.168.1.20:5000".parse().unwrap()));
        assert!(!peer_allowed(&"10.0.0.1:5000".parse().unwrap()));
        assert!(!peer_allowed(&"[fe80::1]:5000".parse().unwrap()));
    }

    #[test]
    fn pasted_codes_are_normalized_or_refused() {
        assert_eq!(normalize_pasted("BCDFGHJK"), Some("BCDFGHJK".into()));
        assert_eq!(normalize_pasted(" bcdf-ghjk\n"), Some("BCDFGHJK".into()));
        for bad in [
            "",
            "BCDFGHJ",
            "BCDFGHJKL",
            "BCD-FGHJK",
            "BCDF GHJK",
            "AEIOUAEI",
            "BCDFGHJ1",
            "ВCDFGHJK",
        ] {
            assert_eq!(normalize_pasted(bad), None, "{bad}");
        }
    }

    async fn send(port: u16, request: &[u8]) -> Vec<u8> {
        let mut sock = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let _ = sock.write_all(request).await;
        let mut out = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(10), sock.read_to_end(&mut out)).await;
        out
    }

    async fn start(lifetime: Duration) -> (Serving, tokio::sync::mpsc::UnboundedReceiver<String>) {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let listener = Listener::bind().await.unwrap();
        assert!(listener.target().starts_with("http://127.0.0.1:"));
        assert!(listener.target().ends_with(RETURN_PATH));
        let serving = listener.serve(lifetime, ORIGIN.into(), Settings::default(), move |c| {
            let _ = tx.send(c);
        });
        (serving, rx)
    }

    #[tokio::test]
    async fn the_listener_answers_the_return_navigation_and_passes_its_code_on() {
        let (serving, mut rx) = start(Duration::from_secs(60)).await;
        let port = serving.port();
        let host = format!("Host: 127.0.0.1:{port}");

        // Not the return navigation: closed unanswered, so a page can't
        // tell this port from any other.
        assert!(send(port, &head(&["GET /favicon.ico HTTP/1.1", &host]))
            .await
            .is_empty());
        let image = head(&[
            OK,
            &host,
            REFERER,
            "Sec-Fetch-Mode: no-cors",
            "Sec-Fetch-Dest: image",
        ]);
        assert!(send(port, &image).await.is_empty());
        // Malformed: closed unanswered.
        assert!(send(port, &head(&[OK, "Host: example.com"]))
            .await
            .is_empty());
        // Oversized: closed unanswered.
        let big = format!("X-Pad: {}", "a".repeat(40_000));
        assert!(send(port, &head(&[OK, &host, &big])).await.is_empty());
        // A body after the head: closed unanswered.
        let mut with_body = head(&[OK, &host, REFERER]);
        with_body.extend_from_slice(b"extra");
        assert!(send(port, &with_body).await.is_empty());
        // From another page, or without a Referer: the page, but no code.
        let out = send(port, &head(&[OK, &host, "Referer: https://evil.example/"])).await;
        assert!(out.starts_with(b"HTTP/1.1 200 OK"));
        assert!(send(port, &head(&[OK, &host]))
            .await
            .starts_with(b"HTTP/1.1 200 OK"));
        assert!(rx.try_recv().is_err(), "no code from refused requests");

        // A large cookie of another local app is fine.
        let cookie = format!("Cookie: a={}", "b".repeat(12_000));
        let out = send(port, &head(&[OK, &host, REFERER, &cookie])).await;
        let text = String::from_utf8(out).unwrap();
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
        assert!(text.contains("\r\nCache-Control: no-store\r\n"));
        assert!(text.contains("\r\nReferrer-Policy: no-referrer\r\n"));
        assert!(text.ends_with(PAGE));
        assert!(PAGE.contains("Return to Mousse."));
        assert!(!PAGE.contains("linked"), "says nothing of the result");
        assert_eq!(rx.recv().await.as_deref(), Some("BCDFGHJK"));

        // Dropped: the port no longer answers.
        drop(serving);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(TcpStream::connect(("127.0.0.1", port)).await.is_err());
    }

    #[tokio::test]
    async fn silent_connections_can_not_hold_every_slot() {
        let (serving, mut rx) = start(Duration::from_secs(60)).await;
        let port = serving.port();
        // More speculative connections than slots, none sending.
        let mut idle = Vec::new();
        for _ in 0..CONNECTIONS_MAX + 4 {
            idle.push(TcpStream::connect(("127.0.0.1", port)).await.unwrap());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        let host = format!("Host: 127.0.0.1:{port}");
        let out = send(port, &head(&[OK, &host, REFERER])).await;
        assert!(out.starts_with(b"HTTP/1.1 200 OK"));
        assert_eq!(rx.recv().await.as_deref(), Some("BCDFGHJK"));
        // A partial request is closed once the wait passes.
        let mut slow = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        slow.write_all(b"GET /plus/return").await.unwrap();
        let mut out = Vec::new();
        let read = tokio::time::timeout(
            Duration::from_millis(Settings::default().return_wait_ms + 3_000),
            slow.read_to_end(&mut out),
        )
        .await;
        assert!(read.is_ok(), "closed by the listener");
        assert!(out.is_empty());
    }

    #[tokio::test]
    async fn the_listener_stops_at_the_end_of_its_lifetime() {
        let (serving, _rx) = start(Duration::from_millis(100)).await;
        let port = serving.port();
        tokio::time::timeout(Duration::from_secs(10), async {
            while !serving.is_finished() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("stopped");
        assert!(TcpStream::connect(("127.0.0.1", port)).await.is_err());
    }
}
