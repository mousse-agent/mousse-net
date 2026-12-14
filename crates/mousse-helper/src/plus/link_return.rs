//! Link through the browser (design A.3, "Return links"): the one-time
//! loopback listener the browser comes back to with the handoff code.
//!
//! It is bound on `127.0.0.1:0` before `link/start` and named to Plus as
//! the return target `http://127.0.0.1:<port>/plus/return`. It answers only
//! `GET /plus/return?code=<8 characters from the code alphabet>` with a
//! short page, and passes the code on. Everything else is closed or
//! answered 404. The owner drops it when the link ends, which stops it.
//!
//! The handoff code is useless without the link's Plus key, so a code that
//! reaches this listener from elsewhere on the device can at most cost a
//! poll; still, requests are read strictly and with small limits.

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::{JoinHandle, JoinSet};

use crate::limits::{helper, ms};
use mousse_net_core::plus::is_link_code;

/// The path the browser comes back to.
pub const RETURN_PATH: &str = "/plus/return";

/// Connections served at once; more are closed at once. A browser opens a
/// few speculative connections that may never send anything.
const CONNECTIONS_MAX: usize = 8;

/// The page the browser shows.
const PAGE: &str = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width\"><title>Mousse</title></head>\
<body><p>Mousse is linked. You can close this tab.</p></body></html>";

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

    /// The return target to name in `link/start` (key 3).
    pub fn target(&self) -> String {
        format!("http://127.0.0.1:{}{RETURN_PATH}", self.port)
    }

    /// Serve until the returned handle is dropped or `lifetime` passes.
    /// `on_code` gets every well-formed code, in arrival order.
    pub fn serve(
        self,
        lifetime: Duration,
        on_code: impl Fn(String) + Send + Sync + 'static,
    ) -> Serving {
        let port = self.port;
        let on_code = Arc::new(on_code);
        let task = tokio::spawn(async move {
            // Dropped with this task, which ends every connection with it.
            let mut connections = JoinSet::new();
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
                if !peer_allowed(&peer) || connections.len() >= CONNECTIONS_MAX {
                    continue;
                }
                let on_code = on_code.clone();
                connections.spawn(async move {
                    if let Some(code) = serve_one(sock, port).await {
                        on_code(code);
                    }
                });
            }
        });
        Serving { task, port }
    }
}

/// A serving listener; dropping it stops it and its connections.
pub struct Serving {
    task: JoinHandle<()>,
    #[cfg_attr(not(test), allow(dead_code))]
    port: u16,
}

impl Serving {
    /// The port it listens on.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn port(&self) -> u16 {
        self.port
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

/// Read one request and answer it; the code it brought, if any.
async fn serve_one(mut sock: TcpStream, port: u16) -> Option<String> {
    let limits = helper();
    let max = usize::try_from(limits.plus_return_request_max_bytes()).unwrap_or(8_192);
    let wait = ms(limits.plus_return_wait_ms());
    let head = tokio::time::timeout(wait, read_head(&mut sock, max))
        .await
        .ok()??;
    let answer = match parse_request(&head, port) {
        Ok(code) => Some(code),
        Err(Refused::NotFound) => None,
        // Not HTTP as a browser sends it: closed unanswered.
        Err(Refused::Malformed) => return None,
    };
    let response = match &answer {
        Some(_) => format!(
            "HTTP/1.1 200 OK\r\n\
             Content-Type: text/html; charset=utf-8\r\n\
             Content-Length: {}\r\n\
             Cache-Control: no-store\r\n\
             Referrer-Policy: no-referrer\r\n\
             X-Content-Type-Options: nosniff\r\n\
             Content-Security-Policy: default-src 'none'; frame-ancestors 'none'\r\n\
             Connection: close\r\n\r\n{PAGE}",
            PAGE.len()
        ),
        None => "HTTP/1.1 404 Not Found\r\n\
                 Content-Length: 0\r\n\
                 Cache-Control: no-store\r\n\
                 Referrer-Policy: no-referrer\r\n\
                 Connection: close\r\n\r\n"
            .to_owned(),
    };
    let _ = tokio::time::timeout(wait, async {
        let _ = sock.write_all(response.as_bytes()).await;
        let _ = sock.shutdown().await;
    })
    .await;
    answer
}

/// The request head (through the blank line), or `None` when it is larger
/// than `max` or the peer stops first. Nothing after it is read.
async fn read_head(sock: &mut TcpStream, max: usize) -> Option<Vec<u8>> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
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

/// Why a request gets no code.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    /// Well-formed HTTP, but not the return request: answered 404.
    NotFound,
    /// Not well-formed, or carrying what the return request never does:
    /// closed unanswered.
    Malformed,
}

/// Parse a request head (`head` ends with the blank line) for the listener
/// on `port`: the handoff code of `GET /plus/return?code=<code>`.
///
/// Strict: CRLF line ends, one space between the request line's three
/// parts, HTTP/1.0 or 1.1, header names as tokens, no body, exactly one
/// `Host: 127.0.0.1:<port>` (a page that reached this port through a
/// rebound name says another host). A request with `Sec-Fetch-Mode` must
/// be a navigation: the browser follows Plus's redirect as one, while a
/// page that fetches the URL in the background says otherwise.
pub fn parse_request(head: &[u8], port: u16) -> Result<String, Refused> {
    let text = std::str::from_utf8(head).map_err(|_| Refused::Malformed)?;
    let text = text.strip_suffix("\r\n\r\n").ok_or(Refused::Malformed)?;
    let mut lines = text.split("\r\n");
    let request_line = lines.next().ok_or(Refused::Malformed)?;
    if request_line.bytes().any(|b| !(0x20..0x7f).contains(&b)) {
        return Err(Refused::Malformed);
    }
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
    for line in lines {
        let (name, value) = line.split_once(':').ok_or(Refused::Malformed)?;
        if name.is_empty() || !name.bytes().all(is_token) {
            return Err(Refused::Malformed);
        }
        if value
            .bytes()
            .any(|b| b != b'\t' && !(0x20..0x7f).contains(&b))
        {
            return Err(Refused::Malformed);
        }
        let value = value.trim_matches([' ', '\t']);
        match name.to_ascii_lowercase().as_str() {
            "host" => {
                hosts += 1;
                if value != host {
                    return Err(Refused::Malformed);
                }
            }
            "content-length" if value != "0" => return Err(Refused::Malformed),
            "transfer-encoding" => return Err(Refused::Malformed),
            "sec-fetch-mode" if value != "navigate" => return Err(Refused::NotFound),
            _ => {}
        }
    }
    if hosts != 1 {
        return Err(Refused::Malformed);
    }
    if method != "GET" {
        return Err(Refused::NotFound);
    }
    let code = target
        .strip_prefix(RETURN_PATH)
        .and_then(|rest| rest.strip_prefix("?code="))
        .ok_or(Refused::NotFound)?;
    if !is_link_code(code) {
        return Err(Refused::NotFound);
    }
    Ok(code.to_owned())
}

/// RFC 9110 `tchar`.
fn is_token(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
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

    fn head(lines: &[&str]) -> Vec<u8> {
        format!("{}\r\n\r\n", lines.join("\r\n")).into_bytes()
    }

    const OK: &str = "GET /plus/return?code=BCDFGHJK HTTP/1.1";

    #[test]
    fn the_return_request_gives_its_code() {
        let h = head(&[
            OK,
            "Host: 127.0.0.1:4000",
            "User-Agent: test",
            "Sec-Fetch-Mode: navigate",
        ]);
        assert_eq!(parse_request(&h, 4000), Ok("BCDFGHJK".into()));
        let h = head(&[
            "GET /plus/return?code=ZXWVTSRQ HTTP/1.0",
            "host:127.0.0.1:4000",
        ]);
        assert_eq!(parse_request(&h, 4000), Ok("ZXWVTSRQ".into()));
    }

    #[test]
    fn other_paths_methods_and_codes_get_no_code() {
        let host = "Host: 127.0.0.1:4000";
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
                parse_request(&head(&[line, host]), 4000),
                Err(Refused::NotFound),
                "{line}"
            );
        }
        // A page fetching the URL in the background, not a navigation.
        let h = head(&[OK, host, "Sec-Fetch-Mode: no-cors"]);
        assert_eq!(parse_request(&h, 4000), Err(Refused::NotFound));
    }

    #[test]
    fn requests_not_as_a_browser_sends_them_are_malformed() {
        let host = "Host: 127.0.0.1:4000";
        let cases: Vec<Vec<u8>> = vec![
            head(&[OK]),
            head(&[OK, host, host]),
            head(&[OK, "Host: localhost:4000"]),
            head(&[OK, "Host: 127.0.0.1:4001"]),
            head(&[OK, "Host: evil.example"]),
            head(&[OK, host, "Content-Length: 5"]),
            head(&[OK, host, "Transfer-Encoding: chunked"]),
            head(&[OK, host, "Bad Header: x"]),
            head(&[OK, host, "NoColon"]),
            head(&["GET  /plus/return?code=BCDFGHJK HTTP/1.1", host]),
            head(&["GET /plus/return?code=BCDFGHJK HTTP/2", host]),
            head(&["GET /plus/return?code=BCDFGHJK", host]),
            head(&["GET /plus/return?code=BCDFGHJK HTTP/1.1 x", host]),
            format!("{OK}\n{host}\n\n").into_bytes(),
            format!("{OK}\r\n{host}\r\n").into_bytes(),
            b"\xff\xfe\r\n\r\n".to_vec(),
        ];
        for h in cases {
            assert_eq!(
                parse_request(&h, 4000),
                Err(Refused::Malformed),
                "{}",
                String::from_utf8_lossy(&h)
            );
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

    #[tokio::test]
    async fn the_listener_answers_the_return_request_and_passes_its_code_on() {
        let listener = Listener::bind().await.unwrap();
        let target = listener.target();
        assert!(target.starts_with("http://127.0.0.1:") && target.ends_with(RETURN_PATH));
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let serving = listener.serve(Duration::from_secs(60), move |c| {
            let _ = tx.send(c);
        });
        let port = serving.port();
        let host = format!("Host: 127.0.0.1:{port}");

        // Wrong paths: 404, no code.
        let out = send(port, &head(&["GET /favicon.ico HTTP/1.1", &host])).await;
        assert!(
            out.starts_with(b"HTTP/1.1 404 "),
            "{}",
            String::from_utf8_lossy(&out)
        );
        // Malformed: closed unanswered.
        let out = send(port, &head(&[OK, "Host: example.com"])).await;
        assert!(out.is_empty());
        // Oversized: closed unanswered.
        let big = format!("X-Pad: {}", "a".repeat(9_000));
        let out = send(port, &head(&[OK, &host, &big])).await;
        assert!(out.is_empty());
        // A body after the head: closed unanswered.
        let mut with_body = head(&[OK, &host]);
        with_body.extend_from_slice(b"extra");
        assert!(send(port, &with_body).await.is_empty());
        assert!(rx.try_recv().is_err(), "no code from refused requests");

        let out = send(port, &head(&[OK, &host])).await;
        let text = String::from_utf8(out).unwrap();
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
        assert!(text.contains("\r\nCache-Control: no-store\r\n"));
        assert!(text.contains("\r\nReferrer-Policy: no-referrer\r\n"));
        assert!(text.ends_with(PAGE));
        assert!(PAGE.contains("Mousse is linked. You can close this tab."));
        assert_eq!(rx.recv().await.as_deref(), Some("BCDFGHJK"));

        // Dropped: the port no longer answers.
        drop(serving);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(TcpStream::connect(("127.0.0.1", port)).await.is_err());
    }

    #[tokio::test]
    async fn a_silent_connection_is_closed_after_the_wait_and_does_not_block_others() {
        let listener = Listener::bind().await.unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let serving = listener.serve(Duration::from_secs(60), move |c| {
            let _ = tx.send(c);
        });
        let port = serving.port();
        // Speculative connections that never send.
        let mut idle = Vec::new();
        for _ in 0..3 {
            idle.push(TcpStream::connect(("127.0.0.1", port)).await.unwrap());
        }
        let host = format!("Host: 127.0.0.1:{port}");
        let out = send(port, &head(&[OK, &host])).await;
        assert!(out.starts_with(b"HTTP/1.1 200 OK"));
        assert_eq!(rx.recv().await.as_deref(), Some("BCDFGHJK"));
        // A partial request is closed once the wait passes.
        let mut slow = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        slow.write_all(b"GET /plus/return").await.unwrap();
        let mut out = Vec::new();
        let read = tokio::time::timeout(
            Duration::from_millis(helper().plus_return_wait_ms() + 3_000),
            slow.read_to_end(&mut out),
        )
        .await;
        assert!(read.is_ok(), "closed by the listener");
        assert!(out.is_empty());
    }

    #[tokio::test]
    async fn the_listener_stops_at_the_end_of_its_lifetime() {
        let listener = Listener::bind().await.unwrap();
        let serving = listener.serve(Duration::from_millis(100), |_| {});
        let port = serving.port();
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(TcpStream::connect(("127.0.0.1", port)).await.is_err());
    }
}
