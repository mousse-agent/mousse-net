//! Shared helper and relay testkit transport, exercised on loopback.
#[path = "support/live_http.rs"]
mod live_http;

use std::io::{ErrorKind, Read, Write};
use std::net::TcpListener;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use live_http::{answer, token_allowed, Control, Target, ANSWER_MAX};

/// What the fixture does with one connection.
enum Step {
    /// Read the request, write these bytes, close.
    Reply(&'static [u8]),
    /// Read the request, close without answering (a lost answer).
    Close,
    /// Read the request, write these bytes, then hold the socket open.
    Hang(&'static [u8]),
}

const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
const FAIL: &[u8] = b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n";

/// A loopback server playing `steps`, one connection each, then closing
/// its listener (later connects are refused). Records each request.
fn fixture(steps: Vec<Step>) -> (Target, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    std::thread::spawn(move || {
        for step in steps {
            let Ok((mut sock, _)) = listener.accept() else {
                return;
            };
            sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut req = Vec::new();
            let mut b = [0u8; 4096];
            let head_end = loop {
                if let Some(i) = req.windows(4).position(|w| w == b"\r\n\r\n") {
                    break i + 4;
                }
                match sock.read(&mut b) {
                    Ok(0) | Err(_) => break req.len(),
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
                match sock.read(&mut b) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => req.extend_from_slice(&b[..n]),
                }
            }
            log.lock().unwrap().push(head);
            match step {
                Step::Reply(bytes) => {
                    let _ = sock.write_all(bytes);
                }
                Step::Close => {}
                Step::Hang(bytes) => {
                    let _ = sock.write_all(bytes);
                    std::thread::sleep(Duration::from_secs(3));
                }
            }
        }
    });
    let target = Target::parse(&format!("http://127.0.0.1:{port}/pre")).unwrap();
    (target, seen)
}

fn paths(seen: &Arc<Mutex<Vec<String>>>) -> Vec<String> {
    seen.lock()
        .unwrap()
        .iter()
        .map(|h| h.split(' ').nth(1).unwrap_or("").to_owned())
        .collect()
}

fn control(target: Target, token: Option<&str>) -> Control {
    Control::new(target, "0".repeat(32), token.map(str::to_owned))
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
            t.host.as_str(),
            t.port,
            t.authority.as_str(),
            t.prefix.as_str()
        ),
        ("::1", 8790, "[::1]:8790", "/base")
    );
    assert_eq!(Target::parse("http://localhost").unwrap().port, 80);
    assert!(Target::parse("https://127.0.0.1:1").is_err());
    assert!(Target::parse("http://u:p@127.0.0.1:1").is_err());
    assert!(Target::parse("http://127.0.0.1:x").is_err());
}

#[test]
fn live_http_token_only_to_loopback() {
    for ip in ["127.0.0.1", "127.8.9.10", "::1", "::ffff:127.0.0.1"] {
        assert!(token_allowed(ip.parse().unwrap()), "{ip}");
    }
    for ip in [
        "10.0.0.1",
        "192.0.2.1",
        "::ffff:192.0.2.1",
        "2001:db8::1",
        "0.0.0.0",
    ] {
        assert!(!token_allowed(ip.parse().unwrap()), "{ip}");
    }
    // Refused before any connect: nothing is sent to 192.0.2.1.
    // Its drop's cleanup is refused the same way.
    let remote = control(Target::parse("http://192.0.2.1:9").unwrap(), Some("t"));
    let err = remote
        .exchange("GET", "x", None, Duration::from_secs(5))
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::PermissionDenied);
    drop(remote);

    // Loopback: with a token it is sent; without one (the unauthenticated
    // case) no token header goes out.
    let (target, seen) = fixture(vec![Step::Reply(OK), Step::Reply(OK)]);
    for (path, token) in [("a", Some("secret-t")), ("b", None)] {
        let req = live_http::request(&target, &"0".repeat(32), token, "GET", path, None);
        let (status, _) =
            live_http::exchange(&target, token, &req, Duration::from_secs(5)).unwrap();
        assert_eq!(status, 200);
    }
    let heads = seen.lock().unwrap().clone();
    assert!(heads[0].starts_with("GET /pre/internal/test/a "));
    assert!(heads[0].contains("X-Testkit-Token: secret-t\r\n"));
    assert!(!heads[1].contains("X-Testkit-Token"));
}

#[test]
fn live_http_exchange_is_bounded() {
    // A server that sends half an answer and stalls.
    let (target, _) = fixture(vec![Step::Hang(
        b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nab",
    )]);
    let req = live_http::request(&target, &"0".repeat(32), None, "GET", "x", None);
    let start = Instant::now();
    let err = live_http::exchange(&target, None, &req, Duration::from_millis(300)).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::TimedOut, "{err}");
    assert!(start.elapsed() < Duration::from_secs(2));

    // A server that closes mid-chunk: truncation at EOF is an error.
    let (target, _) = fixture(vec![Step::Reply(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n",
    )]);
    let req = live_http::request(&target, &"0".repeat(32), None, "GET", "x", None);
    let err = live_http::exchange(&target, None, &req, Duration::from_secs(5)).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidData, "{err}");
}

#[test]
fn live_http_cleanup_after_a_lost_reset_answer() {
    let (target, seen) = fixture(vec![Step::Close, Step::Reply(OK)]);
    let ctl = control(target, None);
    assert!(ctl
        .exchange("POST", "reset", Some(b"{}"), Duration::from_secs(5))
        .is_err());
    assert!(ctl.armed());
    drop(ctl);
    assert_eq!(
        paths(&seen),
        ["/pre/internal/test/reset", "/pre/internal/test/stop"]
    );
}

#[test]
fn live_http_cleanup_retries_while_unwinding_after_an_invalid_reset() {
    let (target, seen) = fixture(vec![
        Step::Reply(b"HTTP/1.1 200 OK\nbroken"),
        Step::Reply(FAIL),
        Step::Reply(OK),
    ]);
    let result = catch_unwind(AssertUnwindSafe(|| {
        let ctl = control(target, None);
        ctl.exchange("POST", "reset", Some(b"{}"), Duration::from_secs(5))
            .expect("reset answer is invalid");
    }));
    assert!(result.is_err());
    assert_eq!(
        paths(&seen),
        [
            "/pre/internal/test/reset",
            "/pre/internal/test/stop",
            "/pre/internal/test/stop"
        ]
    );
}

#[test]
fn live_http_stop_disarms_only_on_acknowledgement() {
    let (target, seen) = fixture(vec![Step::Reply(FAIL), Step::Reply(OK)]);
    let mut ctl = control(target, None);
    let failed = catch_unwind(AssertUnwindSafe(|| ctl.stop()));
    assert!(failed.is_err(), "a refused stop panics outside unwinding");
    assert!(ctl.armed(), "still owed");
    drop(ctl);
    assert_eq!(paths(&seen).len(), 2, "the drop retried");

    let (target, seen) = fixture(vec![Step::Reply(OK)]);
    let mut ctl = control(target, None);
    ctl.stop();
    assert!(!ctl.armed());
    drop(ctl);
    assert_eq!(paths(&seen).len(), 1, "nothing after the acknowledgement");
}

#[test]
fn live_http_unwinding_cleanup_is_bounded_and_quiet() {
    // Nothing listens: every stop attempt fails; the drop still returns.
    let (target, _) = fixture(vec![]);
    std::thread::sleep(Duration::from_millis(50));
    let start = Instant::now();
    let result = catch_unwind(AssertUnwindSafe(|| {
        let _ctl = control(target, None);
        panic!("test failure");
    }));
    assert!(result.is_err());
    assert!(start.elapsed() < Duration::from_secs(5));
}
