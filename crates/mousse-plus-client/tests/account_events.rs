//! Integration tests for `mousse_plus_client::events::GroupsEvents`.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mousse_net_core::cbor::Value;
use mousse_net_core::identity::SoftwareKey;
use mousse_net_io::rng::os_rng;
use mousse_net_io::Clock;
use mousse_plus_client::events::{
    encode_frame, GroupsEvents, GroupsStreamConfig, GroupsStreamEvent, GroupsStreamState,
};
use mousse_plus_client::proto::PlusSigner;
use mousse_plus_client::{KeyLoad, Plus, PlusKeyStore, Settings};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Notify};

#[derive(Debug)]
struct TestClock(u64);
impl Clock for TestClock {
    fn now(&self) -> mousse_net_core::time::UnixTime {
        mousse_net_core::time::UnixTime(self.0)
    }
    fn mono(&self) -> mousse_net_core::time::Millis {
        mousse_net_core::time::Millis(self.0.saturating_mul(1000))
    }
}

struct TestSigner(SoftwareKey);
impl PlusSigner for TestSigner {
    fn public_key(&self) -> mousse_net_core::identity::PublicKey {
        self.0.public_key()
    }
    fn sign_raw(&self, message: &[u8]) -> Result<mousse_net_core::identity::RawSignature, String> {
        Ok(self.0.sign_raw(message))
    }
}

struct TestKeyStore(Arc<dyn PlusSigner>);
impl PlusKeyStore for TestKeyStore {
    fn load(&self) -> KeyLoad {
        KeyLoad::Key(self.0.clone())
    }
    fn has_set_aside(&self) -> bool {
        false
    }
    fn create(&self, _fresh: bool) -> Result<Arc<dyn PlusSigner>, String> {
        Ok(self.0.clone())
    }
    fn set_aside(&self, _now: u64) -> Result<(), String> {
        Ok(())
    }
}

fn new_plus_dir() -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("mousse-grp-ev-{}", uuid_hex()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn uuid_hex() -> String {
    let bytes = mousse_net_io::rng::random_bytes::<16>();
    mousse_net_io::store::hex(&bytes)
}

fn open_linked_plus(url: &str) -> (Arc<Plus>, std::path::PathBuf) {
    let dir = new_plus_dir();
    let endpoint = mousse_net_io::rng::random_bytes::<16>();
    let link_id = mousse_net_io::rng::random_bytes::<16>();
    let state = serde_json::json!({
        "version": 1,
        "origin": url,
        "endpoint_id": mousse_net_io::store::hex(&endpoint),
        "link_id": mousse_net_io::store::hex(&link_id),
    });
    std::fs::write(dir.join("plus.json"), serde_json::to_vec(&state).unwrap()).unwrap();
    let mut rng = os_rng();
    let signer: Arc<dyn PlusSigner> = Arc::new(TestSigner(SoftwareKey::generate(&mut rng)));
    let (ev_tx, _ev_rx) = mpsc::unbounded_channel();
    let plus = Plus::open(
        Some(url),
        &dir,
        Arc::new(TestClock(1_800_000_000)),
        Box::new(TestKeyStore(signer)),
        Settings::default(),
        mousse_plus_client::no_log(),
        ev_tx,
        mousse_plus_client::system_resolver(),
    )
    .unwrap()
    .unwrap();
    (plus, dir)
}

fn cbor_token(token: &str, expires_at: u64) -> Vec<u8> {
    mousse_net_core::cbor::encode(&Value::Map(vec![
        (1, Value::Text(token.into())),
        (2, Value::Uint(expires_at)),
    ]))
}

fn cbor_err(code: &str) -> Vec<u8> {
    mousse_net_core::cbor::encode(&Value::Map(vec![(1, Value::Text(code.into()))]))
}

async fn read_http_request(stream: &mut TcpStream) -> (String, String, Vec<u8>) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        let n = stream.read(&mut chunk).await.unwrap();
        if n == 0 {
            return (String::new(), String::new(), Vec::new());
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
    };
    let head = std::str::from_utf8(&buf[..head_end]).unwrap().to_owned();
    let mut content_len = 0usize;
    let mut auth = String::new();
    let mut path = String::new();
    for (i, line) in head.split("\r\n").enumerate() {
        if i == 0 {
            path = line.split_whitespace().nth(1).unwrap_or("").to_owned();
        } else if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().unwrap_or(0);
            } else if k.eq_ignore_ascii_case("authorization") {
                auth = v.trim().to_owned();
            }
        }
    }
    let mut body = buf.split_off(head_end + 4);
    while body.len() < content_len {
        let n = stream.read(&mut chunk).await.unwrap();
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_len);
    (path, auth, body)
}

async fn write_cbor_response(stream: &mut TcpStream, status: u16, body: &[u8]) {
    let head = format!(
        "HTTP/1.1 {status} OK\r\nContent-Type: application/cbor\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes()).await;
    let _ = stream.write_all(body).await;
    let _ = stream.flush().await;
}

async fn write_chunk(stream: &mut TcpStream, data: &[u8]) -> std::io::Result<()> {
    let hdr = format!("{:x}\r\n", data.len());
    stream.write_all(hdr.as_bytes()).await?;
    stream.write_all(data).await?;
    stream.write_all(b"\r\n").await?;
    stream.flush().await
}

fn groups_frame(seq: u64) -> Vec<u8> {
    encode_frame(vec![
        (1, Value::Text("groups".into())),
        (2, Value::Uint(seq)),
    ])
}

fn ping_frame() -> Vec<u8> {
    encode_frame(vec![(1, Value::Text("ping".into()))])
}

fn end_unauthorized_frame() -> Vec<u8> {
    encode_frame(vec![
        (1, Value::Text("end".into())),
        (2, Value::Text("unauthorized".into())),
    ])
}

#[tokio::test]
async fn chunked_stream_unknown_keys_and_stop_silences_stale_events() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let url = format!("http://{addr}");
    let events_hits = Arc::new(AtomicUsize::new(0));
    let hits = events_hits.clone();
    let gate = Arc::new(Notify::new());
    let gate_s = gate.clone();

    let server = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            let (path, _auth, body) = read_http_request(&mut s).await;
            match path.as_str() {
                "/v1/token" => {
                    write_cbor_response(&mut s, 200, &cbor_token("tok1", 1_800_000_900)).await;
                }
                "/v1/account/events" => {
                    assert_eq!(body, vec![0xa0], "must send empty CBOR map");
                    hits.fetch_add(1, Ordering::SeqCst);
                    let _ = s
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\n\r\n",
                        )
                        .await;
                    // Send extra key + unknown event name + real groups update.
                    let first = encode_frame(vec![
                        (1, Value::Text("groups".into())),
                        (2, Value::Uint(7)),
                        (9, Value::Text("extra".into())),
                    ]);
                    let _ = write_chunk(&mut s, &first).await;
                    let unknown = encode_frame(vec![(1, Value::Text("future".into()))]);
                    let _ = write_chunk(&mut s, &unknown).await;
                    let _ = write_chunk(&mut s, &ping_frame()).await;
                    let _ = write_chunk(&mut s, &groups_frame(8)).await;
                    gate_s.notified().await;
                    let _ = write_chunk(&mut s, &groups_frame(99)).await;
                }
                other => panic!("unexpected path {other}"),
            }
        }
    });

    let (plus, dir) = open_linked_plus(&url);
    let (handle, mut rx) = GroupsEvents::start(plus).unwrap();

    assert_eq!(
        rx.recv().await.unwrap(),
        GroupsStreamEvent {
            state: GroupsStreamState::Connecting,
            seq: None
        }
    );
    assert_eq!(
        rx.recv().await.unwrap(),
        GroupsStreamEvent {
            state: GroupsStreamState::Connected,
            seq: Some(7)
        }
    );
    assert_eq!(
        rx.recv().await.unwrap(),
        GroupsStreamEvent {
            state: GroupsStreamState::Connected,
            seq: Some(8)
        }
    );

    // Stop the handle first; any subsequent server frame must NOT be emitted.
    handle.stop();
    gate.notify_one();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(rx.try_recv().is_err(), "stale event leaked after stop()");
    assert_eq!(events_hits.load(Ordering::SeqCst), 1);

    server.abort();
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn older_plus_404_reports_unsupported_once_and_nudge_retries() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let url = format!("http://{addr}");
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_s = hits.clone();
    let upgraded = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let upgraded_s = upgraded.clone();

    let server = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            let (path, _, _) = read_http_request(&mut s).await;
            match path.as_str() {
                "/v1/token" => {
                    write_cbor_response(&mut s, 200, &cbor_token("tok1", 1_800_000_900)).await;
                }
                "/v1/account/events" => {
                    hits_s.fetch_add(1, Ordering::SeqCst);
                    if !upgraded_s.load(Ordering::SeqCst) {
                        write_cbor_response(&mut s, 404, &cbor_err("not_found")).await;
                    } else {
                        let _ = s
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n")
                            .await;
                        let _ = s.write_all(&groups_frame(12)).await;
                        let _ = s.flush().await;
                        tokio::time::sleep(Duration::from_secs(5)).await;
                    }
                }
                other => panic!("unexpected path {other}"),
            }
        }
    });

    let (plus, dir) = open_linked_plus(&url);
    let (handle, mut rx) = GroupsEvents::start_with_config(
        plus,
        GroupsStreamConfig {
            silence_timeout: Duration::from_secs(60),
            backoff_first: Duration::from_millis(50),
            backoff_max: Duration::from_millis(200),
            ..Default::default()
        },
    )
    .unwrap();

    // Connecting -> Unsupported (once).
    assert_eq!(
        rx.recv().await.unwrap().state,
        GroupsStreamState::Connecting
    );
    assert_eq!(
        rx.recv().await.unwrap().state,
        GroupsStreamState::Unsupported
    );

    // Must NOT retry on its own.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(hits.load(Ordering::SeqCst), 1, "client polled after 404");

    // Simulate Plus upgrade + app nudge: connects immediately.
    upgraded.store(true, Ordering::SeqCst);
    handle.nudge();
    assert_eq!(
        rx.recv().await.unwrap().state,
        GroupsStreamState::Connecting
    );
    assert_eq!(
        rx.recv().await.unwrap(),
        GroupsStreamEvent {
            state: GroupsStreamState::Connected,
            seq: Some(12)
        }
    );
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    handle.stop();
    server.abort();
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn renews_bearer_on_401_and_on_end_unauthorized_and_stops_on_unlinked() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let url = format!("http://{addr}");
    let token_no = Arc::new(AtomicUsize::new(0));
    let t_s = token_no.clone();
    let step = Arc::new(Mutex::new(VecDeque::from([
        "401_once",
        "groups_then_end",
        "groups_ok",
    ])));
    let step_s = step.clone();

    let server = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            let (path, auth, _) = read_http_request(&mut s).await;
            match path.as_str() {
                "/v1/token" => {
                    let n = t_s.fetch_add(1, Ordering::SeqCst) + 1;
                    if n <= 3 {
                        write_cbor_response(
                            &mut s,
                            200,
                            &cbor_token(&format!("tok{n}"), 1_800_000_900),
                        )
                        .await;
                    } else {
                        write_cbor_response(&mut s, 401, &cbor_err("unlinked")).await;
                    }
                }
                "/v1/account/events" => {
                    let action = step_s.lock().unwrap().pop_front().unwrap_or("unlinked");
                    match action {
                        "401_once" => {
                            assert_eq!(auth, "Bearer tok1");
                            write_cbor_response(&mut s, 401, &cbor_err("unauthorized")).await;
                        }
                        "groups_then_end" => {
                            assert_eq!(auth, "Bearer tok2");
                            let _ = s
                                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n")
                                .await;
                            let _ = s.write_all(&groups_frame(3)).await;
                            let _ = s.write_all(&end_unauthorized_frame()).await;
                            let _ = s.flush().await;
                        }
                        "groups_ok" => {
                            assert_eq!(auth, "Bearer tok3");
                            let _ = s
                                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n")
                                .await;
                            let _ = s.write_all(&groups_frame(4)).await;
                            let _ = s.write_all(&end_unauthorized_frame()).await;
                            let _ = s.flush().await;
                        }
                        _ => {
                            write_cbor_response(&mut s, 401, &cbor_err("unlinked")).await;
                        }
                    }
                }
                other => panic!("unexpected path {other}"),
            }
        }
    });

    let (plus, dir) = open_linked_plus(&url);
    let (_handle, mut rx) = GroupsEvents::start(plus.clone()).unwrap();

    let mut seqs = Vec::new();
    while let Ok(Some(ev)) = tokio::time::timeout(Duration::from_secs(5), rx.recv()).await {
        if let Some(s) = ev.seq {
            seqs.push(s);
        }
    }
    assert_eq!(seqs, vec![3, 4]);
    assert!(
        !plus.is_linked(),
        "unlinked response must revoke local link"
    );

    server.abort();
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn rejects_oversized_frame_and_reconnects_on_nudge() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let url = format!("http://{addr}");
    let attempt = Arc::new(AtomicUsize::new(0));
    let attempt_s = attempt.clone();

    let server = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            let (path, _, _) = read_http_request(&mut s).await;
            match path.as_str() {
                "/v1/token" => {
                    write_cbor_response(&mut s, 200, &cbor_token("tok1", 1_800_000_900)).await;
                }
                "/v1/account/events" => {
                    let n = attempt_s.fetch_add(1, Ordering::SeqCst) + 1;
                    let _ = s
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n")
                        .await;
                    if n == 1 {
                        // Valid canonical CBOR map of exactly 1025 bytes (> 1024) must be rejected.
                        let payload = mousse_net_core::cbor::encode(&Value::Map(vec![
                            (1, Value::Text("groups".into())),
                            (2, Value::Uint(999)),
                            (9, Value::Bytes(vec![0xaa; 1008])),
                        ]));
                        assert_eq!(payload.len(), 1025);
                        let _ = s.write_all(&1025u32.to_be_bytes()).await;
                        let _ = s.write_all(&payload).await;
                        let _ = s.flush().await;
                    } else {
                        let _ = s.write_all(&groups_frame(21)).await;
                        let _ = s.flush().await;
                        tokio::time::sleep(Duration::from_secs(5)).await;
                    }
                }
                other => panic!("unexpected path {other}"),
            }
        }
    });

    let (plus, dir) = open_linked_plus(&url);
    let (handle, mut rx) = GroupsEvents::start_with_config(
        plus,
        GroupsStreamConfig {
            silence_timeout: Duration::from_secs(60),
            backoff_first: Duration::from_secs(30),
            backoff_max: Duration::from_secs(60),
            ..Default::default()
        },
    )
    .unwrap();

    assert_eq!(
        rx.recv().await.unwrap().state,
        GroupsStreamState::Connecting
    );
    assert_eq!(
        rx.recv().await.unwrap().state,
        GroupsStreamState::Disconnected
    );
    // Cut the 30 s backoff short immediately with nudge().
    handle.nudge();
    assert_eq!(
        rx.recv().await.unwrap().state,
        GroupsStreamState::Connecting
    );
    assert_eq!(
        rx.recv().await.unwrap(),
        GroupsStreamEvent {
            state: GroupsStreamState::Connected,
            seq: Some(21)
        }
    );

    handle.stop();
    server.abort();
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test(start_paused = true)]
async fn idle_client_ten_minutes_with_pings_makes_no_new_request() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let url = format!("http://{addr}");
    let event_requests = Arc::new(AtomicUsize::new(0));
    let reqs_s = event_requests.clone();
    let ping_tx = Arc::new(Notify::new());
    let ping_s = ping_tx.clone();

    let server = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            let (path, _, _) = read_http_request(&mut s).await;
            match path.as_str() {
                "/v1/token" => {
                    write_cbor_response(&mut s, 200, &cbor_token("tok1", 1_800_000_900)).await;
                }
                "/v1/account/events" => {
                    reqs_s.fetch_add(1, Ordering::SeqCst);
                    let _ = s
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\n\r\n")
                        .await;
                    let _ = write_chunk(&mut s, &groups_frame(5)).await;
                    for _ in 0..24 {
                        ping_s.notified().await;
                        let _ = write_chunk(&mut s, &ping_frame()).await;
                    }
                    tokio::time::sleep(Duration::from_secs(60)).await;
                }
                other => panic!("unexpected path {other}"),
            }
        }
    });

    let (plus, dir) = open_linked_plus(&url);
    let (handle, mut rx) = GroupsEvents::start(plus).unwrap();

    assert_eq!(
        rx.recv().await.unwrap().state,
        GroupsStreamState::Connecting
    );
    assert_eq!(
        rx.recv().await.unwrap(),
        GroupsStreamEvent {
            state: GroupsStreamState::Connected,
            seq: Some(5)
        }
    );

    // Advance 10 full minutes (24 x 25 s pings, each well inside the 60 s silence timeout).
    for _ in 0..24 {
        tokio::time::advance(Duration::from_secs(25)).await;
        ping_tx.notify_one();
        tokio::task::yield_now().await;
    }

    assert_eq!(
        event_requests.load(Ordering::SeqCst),
        1,
        "idle client opened more than one stream over 10 minutes"
    );

    handle.stop();
    server.abort();
    let _ = std::fs::remove_dir_all(dir);
}

/// How often the client connects and mints a token in 1.2 s, against a server
/// that answers each stream with `answer`, holds it open for `lasts`, and closes.
async fn attempts(answer: Vec<u8>, lasts: Duration, steady_after: Duration) -> (usize, usize) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let (streams, tokens) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (streams_s, tokens_s) = (streams.clone(), tokens.clone());
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            let (streams, tokens, answer) = (streams_s.clone(), tokens_s.clone(), answer.clone());
            tokio::spawn(async move {
                if read_http_request(&mut s).await.0 == "/v1/token" {
                    let n = tokens.fetch_add(1, Ordering::SeqCst);
                    let token = cbor_token(&format!("tok{n}"), 1_800_000_900);
                    return write_cbor_response(&mut s, 200, &token).await;
                }
                streams.fetch_add(1, Ordering::SeqCst);
                let _ = s.write_all(&answer).await;
                let _ = s.flush().await;
                tokio::time::sleep(lasts).await;
            });
        }
    });
    let (plus, dir) = open_linked_plus(&url);
    let config = GroupsStreamConfig {
        backoff_first: Duration::from_millis(20),
        backoff_max: Duration::from_millis(160),
        steady_after,
        ..Default::default()
    };
    let (handle, _rx) = GroupsEvents::start_with_config(plus, config).unwrap();
    tokio::time::sleep(Duration::from_millis(1200)).await;
    handle.stop();
    server.abort();
    let _ = std::fs::remove_dir_all(dir);
    (
        streams.load(Ordering::SeqCst),
        tokens.load(Ordering::SeqCst),
    )
}

fn stream_of(frames: &[Vec<u8>]) -> Vec<u8> {
    let mut answer =
        b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n"
            .to_vec();
    frames
        .iter()
        .for_each(|frame| answer.extend_from_slice(frame));
    answer
}

const LONG: Duration = Duration::from_secs(60);

/// The waits are 20, 40, 80 and then 160 ms, each cut by up to a half.
#[tokio::test]
async fn streams_that_end_at_once_are_tried_less_and_less_often() {
    let (streams, _) = attempts(stream_of(&[groups_frame(1)]), Duration::ZERO, LONG).await;
    assert!((5..=20).contains(&streams), "{streams} streams");

    // Each end asks for a new token. At most every other one is at once.
    let ended = stream_of(&[groups_frame(1), end_unauthorized_frame()]);
    let (streams, tokens) = attempts(ended, Duration::ZERO, LONG).await;
    assert!((5..=40).contains(&streams), "{streams} streams");
    assert!(tokens <= 22, "{tokens} tokens");
}

#[tokio::test]
async fn a_server_that_asks_for_no_wait_is_waited_for_all_the_same() {
    let busy =
        b"HTTP/1.1 503 Busy\r\nRetry-After: 0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let (streams, _) = attempts(busy.to_vec(), Duration::ZERO, LONG).await;
    assert!((5..=20).contains(&streams), "{streams} streams");
}

/// After a stream that lasted, the first wait is short again.
#[tokio::test]
async fn a_stream_that_lasted_is_a_good_one() {
    let (lasts, steady) = (Duration::from_millis(80), Duration::from_millis(50));
    let (streams, _) = attempts(stream_of(&[groups_frame(1)]), lasts, steady).await;
    assert!(streams >= 9, "{streams} streams");
}

#[tokio::test]
async fn pings_without_a_first_number_do_not_hold_the_stream() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                if read_http_request(&mut s).await.0 == "/v1/token" {
                    let token = cbor_token("tok", 1_800_000_900);
                    return write_cbor_response(&mut s, 200, &token).await;
                }
                let _ = s.write_all(&stream_of(&[])).await;
                while s.write_all(&ping_frame()).await.is_ok() {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            });
        }
    });
    let (plus, dir) = open_linked_plus(&url);
    let config = GroupsStreamConfig {
        silence_timeout: Duration::from_millis(200),
        ..Default::default()
    };
    let (_handle, mut rx) = GroupsEvents::start_with_config(plus, config).unwrap();
    assert_eq!(
        rx.recv().await.unwrap().state,
        GroupsStreamState::Connecting
    );
    let next = tokio::time::timeout(Duration::from_secs(2), rx.recv()).await;
    assert_eq!(
        next.unwrap().unwrap().state,
        GroupsStreamState::Disconnected
    );
    server.abort();
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn dir_frames_reach_their_own_receiver_in_order() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let url = format!("http://{addr}");
    let dir_frame = |seq: u64, writer: u8| {
        encode_frame(vec![
            (1, Value::Text("dir".into())),
            (2, Value::Uint(seq)),
            (3, Value::Bytes(vec![writer; 16])),
        ])
    };
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            let (path, _auth, _body) = read_http_request(&mut s).await;
            match path.as_str() {
                "/v1/token" => {
                    write_cbor_response(&mut s, 200, &cbor_token("tok1", 1_800_000_900)).await;
                }
                "/v1/account/events" => {
                    let _ = s
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\n\r\n",
                        )
                        .await;
                    let _ = write_chunk(&mut s, &groups_frame(1)).await;
                    let _ = write_chunk(&mut s, &dir_frame(3, 5)).await;
                    let _ = write_chunk(&mut s, &dir_frame(1, 6)).await;
                    let end =
                        encode_frame(vec![(1, Value::Text("dir".into())), (2, Value::Uint(0))]);
                    let _ = write_chunk(&mut s, &end).await;
                    tokio::time::sleep(Duration::from_secs(30)).await;
                }
                other => panic!("unexpected path {other}"),
            }
        }
    });

    let (plus, dir) = open_linked_plus(&url);
    let (handle, mut rx, mut dirs) = GroupsEvents::start_with_dir(plus).unwrap();
    use mousse_plus_client::events::{DirChange, DirFrame};
    assert_eq!(
        dirs.recv().await.unwrap(),
        DirFrame::Writer(DirChange {
            writer: [5; 16],
            seq: 3
        })
    );
    assert_eq!(
        dirs.recv().await.unwrap(),
        DirFrame::Writer(DirChange {
            writer: [6; 16],
            seq: 1
        })
    );
    assert_eq!(dirs.recv().await.unwrap(), DirFrame::ReplayEnd);
    // Dir frames are not stream states.
    while let Ok(ev) = rx.try_recv() {
        assert!(matches!(
            ev.state,
            GroupsStreamState::Connecting | GroupsStreamState::Connected
        ));
    }
    handle.stop();
    server.abort();
    let _ = std::fs::remove_dir_all(dir);
}
