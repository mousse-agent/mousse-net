//! Shared helper and relay testkit transport with ephemeral loopback certificates.
#[path = "support/live_http.rs"]
mod live_http;

use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use live_http::{answer, check_auth, Control, Target, ANSWER_MAX};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

struct TestTls {
    root: CertificateDer<'static>,
    server: Arc<rustls::ServerConfig>,
}

static TLS: LazyLock<TestTls> = LazyLock::new(test_tls);

/// What the fixture does with one connection.
#[derive(Clone, Copy)]
enum Step {
    /// Read the request, write these bytes, close.
    Reply(&'static [u8]),
    /// Read the request, close without answering (a lost answer).
    Close,
    /// Read the request, write these bytes, then hold the socket open.
    Hang(&'static [u8]),
    /// Accept, then say nothing (no TLS handshake, no answer).
    Silent,
}

const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
const FAIL: &[u8] = b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n";

trait Conn: Read + Write {}
impl<T: Read + Write> Conn for T {}

fn test_tls() -> TestTls {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
    let ca_key = KeyPair::generate().unwrap();
    let mut ca = CertificateParams::default();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let root = ca.self_signed(&ca_key).unwrap().der().clone();
    let key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec!["localhost".to_owned()])
        .unwrap()
        .signed_by(&key, &Issuer::new(ca, ca_key))
        .unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
        .unwrap();
    TestTls {
        root,
        server: Arc::new(config),
    }
}

/// A loopback server playing `steps`, one connection each. It keeps
/// accepting after the script: each later connection's request is
/// recorded too (and closed unanswered), so a retry nobody expected is
/// seen. [`Fixture::shutdown`] (or drop) stops and joins it.
struct Fixture {
    target: Target,
    addr: SocketAddr,
    /// Request heads, in order.
    seen: Arc<Mutex<Vec<String>>>,
    /// Accepted connections.
    conns: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Fixture {
    fn new(steps: Vec<Step>) -> Self {
        Self::start(steps, false, "127.0.0.1")
    }

    /// TLS with the `localhost` leaf; the URL names `host`.
    fn tls(steps: Vec<Step>, host: &str) -> Self {
        Self::start(steps, true, host)
    }

    fn start(steps: Vec<Step>, tls: bool, host: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let conns = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let config = tls.then(|| TLS.server.clone());
        let (log, count, halt) = (seen.clone(), conns.clone(), stop.clone());
        let thread = std::thread::spawn(move || {
            let mut steps = steps.into_iter();
            loop {
                let Ok((sock, _)) = listener.accept() else {
                    return;
                };
                if halt.load(Ordering::SeqCst) {
                    return;
                }
                count.fetch_add(1, Ordering::SeqCst);
                let step = steps.next().unwrap_or(Step::Close);
                sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                if let Step::Silent = step {
                    std::thread::sleep(Duration::from_secs(2));
                    continue;
                }
                let mut conn: Box<dyn Conn> = match &config {
                    Some(c) => Box::new(rustls::StreamOwned::new(
                        rustls::ServerConnection::new(c.clone()).unwrap(),
                        sock,
                    )),
                    None => Box::new(sock),
                };
                let Some(head) = read_request(&mut conn) else {
                    continue;
                };
                log.lock().unwrap().push(head);
                match step {
                    Step::Reply(bytes) => {
                        let _ = conn.write_all(bytes);
                        let _ = conn.flush();
                    }
                    Step::Close | Step::Silent => {}
                    Step::Hang(bytes) => {
                        let _ = conn.write_all(bytes);
                        let _ = conn.flush();
                        std::thread::sleep(Duration::from_secs(2));
                    }
                }
            }
        });
        let target = Target::parse(&format!(
            "{}://{host}:{}/pre",
            if tls { "https" } else { "http" },
            addr.port()
        ))
        .unwrap();
        Self {
            target,
            addr,
            seen,
            conns,
            stop,
            thread: Some(thread),
        }
    }

    fn target(&self) -> Target {
        self.target.clone()
    }

    fn paths(&self) -> Vec<String> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .map(|h| h.split(' ').nth(1).unwrap_or("").to_owned())
            .collect()
    }

    /// Stop accepting and join: after this nothing more is recorded.
    fn shutdown(&mut self) {
        if let Some(thread) = self.thread.take() {
            self.stop.store(true, Ordering::SeqCst);
            // Wake the blocked accept.
            let _ = TcpStream::connect_timeout(&self.addr, Duration::from_secs(5));
            thread.join().unwrap();
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            self.shutdown();
        }
    }
}

/// One request's head (its body read and dropped); `None` when the
/// connection fails first (for example a refused TLS handshake).
fn read_request(conn: &mut dyn Conn) -> Option<String> {
    let mut req = Vec::new();
    let mut b = [0u8; 4096];
    let head_end = loop {
        if let Some(i) = req.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        match conn.read(&mut b) {
            Ok(0) | Err(_) => return None,
            Ok(n) => req.extend_from_slice(&b[..n]),
        }
    };
    let head = String::from_utf8_lossy(&req[..head_end]).into_owned();
    let length = head
        .lines()
        .find_map(|l| l.strip_prefix("Content-Length: "))
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(0);
    while req.len() < head_end + length {
        match conn.read(&mut b) {
            Ok(0) | Err(_) => break,
            Ok(n) => req.extend_from_slice(&b[..n]),
        }
    }
    Some(head)
}

fn control(target: Target, token: Option<&str>) -> Control {
    Control::new(target, "0".repeat(32), token.map(str::to_owned), None)
}

/// One GET through the shared exchange.
fn get(
    target: &Target,
    token: Option<&str>,
    ca: Option<&[u8]>,
    budget: Duration,
) -> std::io::Result<(u16, Vec<u8>)> {
    let req = live_http::request(target, &"0".repeat(32), token, "GET", "x", None);
    live_http::exchange(target, token, ca, &req, budget)
}

#[test]
fn live_http_answers_must_be_complete() {
    // Content-Length.
    let a = answer(OK, true).unwrap().unwrap();
    assert_eq!(a, (200, b"{}".to_vec()));
    let short = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabc";
    assert!(answer(short, false).unwrap().is_none());
    assert!(answer(short, true).is_err(), "short body at EOF");
    // No length: the body runs to EOF, and is complete only there.
    let open = b"HTTP/1.1 200 OK\r\n\r\nabc";
    assert!(answer(open, false).unwrap().is_none());
    assert_eq!(answer(open, true).unwrap().unwrap().1, b"abc");
    // Chunked, with an extension and a trailer.
    let chunked: &[u8] =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3;x=1\r\nabc\r\n2\r\nde\r\n0\r\nT: v\r\n\r\n";
    assert_eq!(answer(chunked, true).unwrap().unwrap().1, b"abcde");
    // Every proper prefix is incomplete, and an error at EOF.
    for n in 0..chunked.len() {
        assert!(
            answer(&chunked[..n], false).unwrap().is_none(),
            "prefix {n}"
        );
        assert!(answer(&chunked[..n], true).is_err(), "prefix {n} at EOF");
    }
    let head = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    for (body, what) in [
        ("3\r\nabc\r\n", "no last chunk"),
        ("3\r\nabc\r\n0\r\n", "no trailer end"),
        ("3\r\nabc\r\n0\r\nT: v\r\n", "trailer without end"),
    ] {
        let buf = format!("{head}{body}");
        assert!(answer(buf.as_bytes(), true).is_err(), "{what}");
    }
    for (body, what) in [
        ("3\r\nabcX\r\n0\r\n\r\n", "chunk data without CRLF"),
        ("3\nabc\r\n0\r\n\r\n", "bare LF after size"),
        ("zz\r\n", "bad size"),
        ("\r\n", "empty size"),
        ("123456789\r\n", "oversized size"),
        ("0\r\nT: v\n\r\n", "bare LF in trailer"),
    ] {
        let buf = format!("{head}{body}");
        assert!(answer(buf.as_bytes(), false).is_err(), "{what}");
    }
    assert!(answer(b"HTTP/1.1 200 OK\nContent-Length: 0\r\n\r\n", false).is_err());
    assert!(answer(b"HTTP/1.1 200 OK\r\nbroken\r\n\r\n", false).is_err());
    assert!(answer(b"SMTP 200 OK\r\n\r\n", false).is_err());
    assert!(
        answer(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n", false).is_err(),
        "only chunked"
    );
    let huge = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
        ANSWER_MAX + 1
    );
    assert!(answer(huge.as_bytes(), false).is_err(), "over the cap");
}

#[test]
fn live_http_control_urls() {
    let t = Target::parse("http://[::1]:8790/base/").unwrap();
    assert_eq!(
        (
            t.tls,
            t.host.as_str(),
            t.port,
            t.authority.as_str(),
            t.prefix.as_str()
        ),
        (false, "::1", 8790, "[::1]:8790", "/base")
    );
    assert_eq!(Target::parse("http://localhost").unwrap().port, 80);
    let t = Target::parse("https://testkit.example").unwrap();
    assert!(t.tls);
    assert_eq!(t.port, 443);
    assert!(Target::parse("ftp://127.0.0.1:1").is_err());
    assert!(Target::parse("http://u:p@127.0.0.1:1").is_err());
    assert!(Target::parse("http://127.0.0.1:x").is_err());
}

#[test]
fn live_http_token_needs_verified_https() {
    let http = Target::parse("http://127.0.0.1:1").unwrap();
    let https = Target::parse("https://localhost:1").unwrap();
    // The rule itself.
    assert!(
        check_auth(&http, false, false).is_ok(),
        "tokenless plain HTTP"
    );
    assert!(check_auth(&https, true, true).is_ok());
    for (t, token, ca) in [
        (&http, true, false),
        (&http, true, true),
        (&https, true, false),
        (&https, false, false),
    ] {
        assert_eq!(
            check_auth(t, token, ca).unwrap_err().kind(),
            ErrorKind::PermissionDenied
        );
    }

    // Refused before connecting: even on loopback, a token never goes over
    // plain HTTP, and the listener sees no connection, also not from the
    // drop's cleanup.
    let mut plain = Fixture::new(vec![]);
    let err = get(
        &plain.target(),
        Some("t"),
        Some(TLS.root.as_ref()),
        Duration::from_secs(5),
    )
    .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::PermissionDenied, "{err}");
    drop(control(plain.target(), Some("t")));
    // HTTPS without a CA to verify with.
    let mut tls = Fixture::tls(vec![], "localhost");
    for token in [Some("t"), None] {
        let err = get(&tls.target(), token, None, Duration::from_secs(5)).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::PermissionDenied, "{err}");
    }
    plain.shutdown();
    tls.shutdown();
    assert_eq!(plain.conns.load(Ordering::SeqCst), 0);
    assert_eq!(tls.conns.load(Ordering::SeqCst), 0);

    // Verified HTTPS: the token goes out; tokenless plain HTTP still works
    // and carries no token header.
    let mut tls = Fixture::tls(vec![Step::Reply(OK)], "localhost");
    assert_eq!(
        get(
            &tls.target(),
            Some("secret-t"),
            Some(TLS.root.as_ref()),
            Duration::from_secs(5)
        )
        .unwrap()
        .0,
        200
    );
    let mut plain = Fixture::new(vec![Step::Reply(OK)]);
    assert_eq!(
        get(&plain.target(), None, None, Duration::from_secs(5))
            .unwrap()
            .0,
        200
    );
    tls.shutdown();
    plain.shutdown();
    let heads = tls.seen.lock().unwrap().clone();
    assert_eq!(heads.len(), 1);
    assert!(heads[0].starts_with("GET /pre/internal/test/x "));
    assert!(heads[0].contains("X-Testkit-Token: secret-t\r\n"));
    assert!(!plain.seen.lock().unwrap()[0].contains("X-Testkit-Token"));
}

#[test]
fn live_http_tls_verifies_ca_and_host_name() {
    // An unrelated CA, and a name the leaf does not carry (it is for
    // `localhost` only): the handshake fails, no request is sent.
    let unrelated = test_tls();
    for (host, ca) in [("localhost", &unrelated.root), ("127.0.0.1", &TLS.root)] {
        let mut tls = Fixture::tls(vec![Step::Reply(OK)], host);
        let err = get(&tls.target(), Some("t"), Some(ca), Duration::from_secs(5)).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData, "{host}: {err}");
        tls.shutdown();
        assert!(tls.seen.lock().unwrap().is_empty(), "{host}");
    }
    assert!(get(
        &Target::parse("https://localhost:1").unwrap(),
        None,
        Some(b"not der"),
        Duration::from_secs(5)
    )
    .is_err());
}

#[test]
fn live_http_exchange_is_bounded() {
    // A server that sends half an answer and stalls.
    let fx = Fixture::new(vec![Step::Hang(
        b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nab",
    )]);
    let start = Instant::now();
    let err = get(&fx.target(), None, None, Duration::from_millis(300)).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::TimedOut, "{err}");
    assert!(start.elapsed() < Duration::from_secs(2));

    // The same deadline covers the TLS handshake and TLS reads.
    for step in [
        Step::Silent,
        Step::Hang(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nab"),
    ] {
        let fx = Fixture::tls(vec![step], "localhost");
        let start = Instant::now();
        let err = get(
            &fx.target(),
            Some("t"),
            Some(TLS.root.as_ref()),
            Duration::from_millis(300),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::TimedOut, "{err}");
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    // A server that closes mid-chunk: truncation at EOF is an error.
    let fx = Fixture::new(vec![Step::Reply(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n",
    )]);
    let err = get(&fx.target(), None, None, Duration::from_secs(5)).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidData, "{err}");
}

#[test]
fn live_http_cleanup_after_a_lost_reset_answer() {
    let mut fx = Fixture::new(vec![Step::Close, Step::Reply(OK)]);
    let ctl = control(fx.target(), None);
    assert!(ctl
        .exchange("POST", "reset", Some(b"{}"), Duration::from_secs(5))
        .is_err());
    assert!(ctl.armed());
    drop(ctl);
    fx.shutdown();
    assert_eq!(
        fx.paths(),
        ["/pre/internal/test/reset", "/pre/internal/test/stop"]
    );
}

#[test]
fn live_http_cleanup_retries_while_unwinding_after_an_invalid_reset() {
    let mut fx = Fixture::new(vec![
        Step::Reply(b"HTTP/1.1 200 OK\nbroken"),
        Step::Reply(FAIL),
        Step::Reply(OK),
    ]);
    let target = fx.target();
    let result = catch_unwind(AssertUnwindSafe(|| {
        let ctl = control(target, None);
        ctl.exchange("POST", "reset", Some(b"{}"), Duration::from_secs(5))
            .expect("reset answer is invalid");
    }));
    assert!(result.is_err());
    fx.shutdown();
    assert_eq!(
        fx.paths(),
        [
            "/pre/internal/test/reset",
            "/pre/internal/test/stop",
            "/pre/internal/test/stop"
        ]
    );
}

#[test]
fn live_http_stop_disarms_only_on_acknowledgement() {
    let mut fx = Fixture::new(vec![Step::Reply(FAIL), Step::Reply(OK)]);
    let mut ctl = control(fx.target(), None);
    let failed = catch_unwind(AssertUnwindSafe(|| ctl.stop()));
    assert!(failed.is_err(), "a refused stop panics outside unwinding");
    assert!(ctl.armed(), "still owed");
    drop(ctl);
    fx.shutdown();
    assert_eq!(fx.paths().len(), 2, "the drop retried once, then stopped");

    // The fixture keeps accepting through the drop, so a retry after the
    // acknowledgement would be recorded.
    let mut fx = Fixture::new(vec![Step::Reply(OK)]);
    let mut ctl = control(fx.target(), None);
    ctl.stop();
    assert!(!ctl.armed());
    drop(ctl);
    fx.shutdown();
    assert_eq!(
        fx.paths(),
        ["/pre/internal/test/stop"],
        "nothing after the acknowledgement"
    );
    assert_eq!(fx.conns.load(Ordering::SeqCst), 1);
}

#[test]
fn live_http_unwinding_cleanup_is_bounded_and_quiet() {
    // Nothing listens: the port's listener is closed before the control
    // exists, so every stop attempt is refused; the drop still returns.
    let port = {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let target = Target::parse(&format!("http://127.0.0.1:{port}")).unwrap();
    let start = Instant::now();
    let result = catch_unwind(AssertUnwindSafe(|| {
        let _ctl = control(target, None);
        panic!("test failure");
    }));
    assert!(result.is_err());
    assert!(start.elapsed() < Duration::from_secs(5));
}
