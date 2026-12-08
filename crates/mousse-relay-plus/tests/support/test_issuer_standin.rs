//! TEST FIXTURE ONLY: a stand-in for Plus's issuer, for the hosted relay's
//! tests, until the Plus team's double (P8) exists. Replace it with that
//! double when it lands.
//!
//! It holds a throwaway issuer key and does only what the relay needs, as
//! the contract (`docs/phase34-design.md` Part A) states it:
//!
//! - signs admission tokens and lease blocks (§A.12);
//! - answers `POST /v1/relay/boot` and `POST /v1/relay/report` (§A.9) on
//!   loopback, over plain HTTP, with Plus time in milliseconds;
//! - lists a lease as settled once it has received a final entry for it.
//!
//! It has no accounts, balances, caps or settlement rules: none of Plus's
//! internals. It never listens off loopback.
//!
//! With `MOUSSE_NET_TEST_PLUS_URL` set it serves nothing itself: it opens
//! a namespace on a live `plus-server` testkit and maps every method to a
//! `/internal/test/*` call (docs/phase4-live-test-api.md).

#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

use mousse_net_core::identity::{PublicKey, SoftwareKey};
use mousse_net_core::relay_hosted::records::{issuer_key_id, REPORT_MAX, REQUEST_MAX};
use mousse_net_core::relay_hosted::{
    AdmissionToken, BootAnswer, BootId, BootRecord, Class, ErrorBody, Handle, IssuerKeys,
    LeaseBlock, LeaseId, RateGroup, RelayId, ReportAnswer, ReportPart, SignedEnvelope,
};

/// One block's fields; [`TestIssuerStandIn::block`] signs it.
#[derive(Clone, Debug)]
pub struct BlockSpec {
    pub lease_id: LeaseId,
    pub relay_id: RelayId,
    pub boot_id: BootId,
    pub handle: Handle,
    pub class: Class,
    pub sequence: u64,
    pub rate_cap: u64,
    pub bytes: u64,
    pub not_before: u64,
    pub expires_at: u64,
    pub rate_group: RateGroup,
}

#[derive(Default)]
struct State {
    /// Report keys of the fleet's relays.
    relays: HashMap<RelayId, PublicKey>,
    /// Stored boot records, by relay and boot id.
    boots: HashMap<(RelayId, BootId), Vec<u8>>,
    /// Highest generation per relay, with its boot id.
    highest: HashMap<RelayId, (u64, BootId)>,
    /// Every boot body received, in order (also refused ones).
    boot_bodies: Vec<Vec<u8>>,
    /// Every report part stored, in arrival order.
    parts: Vec<ReportPart>,
    /// Stored report sequences per boot.
    stored: HashMap<(RelayId, BootId), BTreeSet<u64>>,
    /// The first final counters received per lease.
    finals: BTreeMap<LeaseId, (u64, u64)>,
    /// Plus time offset from this machine's clock, ms.
    offset_ms: i64,
    /// Answer this many next requests with 503 `internal`.
    fail_next: usize,
    /// Fail every request.
    down: bool,
    /// Wait this long before answering.
    delay_ms: u64,
    /// Answer boot announcements with 200 and a body that is not CBOR.
    bad_boot_answer: bool,
}

/// The stand-in. Dropping it stops its listener (live: closes its
/// namespace).
pub struct TestIssuerStandIn {
    issuer: SoftwareKey,
    addr: SocketAddr,
    state: Arc<Mutex<State>>,
    task: JoinHandle<()>,
    live: Option<Live>,
}

impl Drop for TestIssuerStandIn {
    fn drop(&mut self) {
        self.task.abort();
        if let Some(l) = &mut self.live {
            l.stop();
        }
    }
}

fn now_ms(offset: i64) -> u64 {
    let sys = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    (sys + offset).max(0) as u64
}

impl TestIssuerStandIn {
    /// Start on 127.0.0.1 with a throwaway issuer key from `seed`. With
    /// `MOUSSE_NET_TEST_PLUS_URL` set, open a namespace on that live
    /// testkit instead; `seed` is then ignored (the namespace has its own
    /// fresh issuer key).
    pub async fn start(seed: u8) -> Self {
        let issuer = SoftwareKey::generate(&mut ChaCha20Rng::from_seed([seed; 32]));
        if let Some(live) = Live::from_env() {
            return Self {
                issuer,
                addr: SocketAddr::from(([127, 0, 0, 1], 0)),
                state: Arc::new(Mutex::new(State::default())),
                task: tokio::spawn(async {}),
                live: Some(live),
            };
        }
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(Mutex::new(State::default()));
        let s = state.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((conn, _)) = listener.accept().await else {
                    return;
                };
                let s = s.clone();
                tokio::spawn(async move {
                    let _ = serve(conn, s).await;
                });
            }
        });
        Self {
            issuer,
            addr,
            state,
            task,
            live: None,
        }
    }

    /// The base URL for `MOUSSE_NET_RELAY_PLUS_URL`.
    pub fn url(&self) -> String {
        if let Some(l) = &self.live {
            return l.url.clone();
        }
        format!("http://{}", self.addr)
    }

    /// The throwaway issuer public key.
    pub fn issuer_public_key(&self) -> PublicKey {
        if let Some(l) = &self.live {
            return l.issuer;
        }
        self.issuer.public_key()
    }

    /// The issuer keys a relay pins for this stand-in.
    pub fn keys(&self) -> IssuerKeys {
        if let Some(l) = &self.live {
            return IssuerKeys::new([l.issuer]);
        }
        IssuerKeys::new([self.issuer.public_key()])
    }

    /// Add a relay to the fleet with its report key.
    pub fn add_relay(&self, relay_id: RelayId, report_key: PublicKey) {
        if let Some(l) = &self.live {
            return l.add_relay(relay_id, &report_key);
        }
        self.state
            .lock()
            .unwrap()
            .relays
            .insert(relay_id, report_key);
    }

    /// Plus time now, Unix ms.
    pub fn plus_now_ms(&self) -> u64 {
        if let Some(l) = &self.live {
            return l.plus_now_ms();
        }
        now_ms(self.state.lock().unwrap().offset_ms)
    }

    /// Plus time now, Unix seconds.
    pub fn plus_now(&self) -> u64 {
        self.plus_now_ms() / 1_000
    }

    /// Run Plus's clock `ms` ahead of this machine's (negative: behind).
    pub fn set_offset_ms(&self, ms: i64) {
        if let Some(l) = &self.live {
            return l.set_offset_ms(ms);
        }
        self.state.lock().unwrap().offset_ms = ms;
    }

    /// Answer the next `n` requests with 503.
    pub fn fail_next(&self, n: usize) {
        if let Some(l) = &self.live {
            return l.fault(format!(r#""fail_next":{n}"#));
        }
        self.state.lock().unwrap().fail_next = n;
    }

    /// Fail every request until set back.
    pub fn set_down(&self, down: bool) {
        if let Some(l) = &self.live {
            return l.fault(format!(r#""down":{down}"#));
        }
        self.state.lock().unwrap().down = down;
    }

    /// Answer boot announcements with 200 and an unreadable body.
    pub fn set_bad_boot_answer(&self, bad: bool) {
        if let Some(l) = &self.live {
            return l.fault(format!(r#""bad_boot_answer":{bad}"#));
        }
        self.state.lock().unwrap().bad_boot_answer = bad;
    }

    /// Wait `ms` before each answer.
    pub fn set_delay_ms(&self, ms: u64) {
        if let Some(l) = &self.live {
            return l.fault(format!(r#""delay_ms":{ms}"#));
        }
        self.state.lock().unwrap().delay_ms = ms;
    }

    /// Pretend a boot of `relay_id` with `generation` was already announced
    /// under another boot id.
    pub fn seed_generation(&self, relay_id: RelayId, generation: u64) {
        if let Some(l) = &self.live {
            return l.seed_generation(relay_id, generation);
        }
        self.state
            .lock()
            .unwrap()
            .highest
            .insert(relay_id, (generation, [0xee; 16]));
    }

    /// Forget the relay's generations (an operator resolving a rollback).
    pub fn clear_generations(&self, relay_id: RelayId) {
        if let Some(l) = &self.live {
            return l.clear_generations(relay_id);
        }
        self.state.lock().unwrap().highest.remove(&relay_id);
    }

    /// Every boot body received.
    pub fn boot_bodies(&self) -> Vec<Vec<u8>> {
        if let Some(l) = &self.live {
            return l.boot_bodies();
        }
        self.state.lock().unwrap().boot_bodies.clone()
    }

    /// Every report part stored.
    pub fn parts(&self) -> Vec<ReportPart> {
        if let Some(l) = &self.live {
            return l.parts();
        }
        self.state.lock().unwrap().parts.clone()
    }

    /// The first final counters received for `lease`.
    pub fn final_of(&self, lease: LeaseId) -> Option<(u64, u64)> {
        if let Some(l) = &self.live {
            return l.final_of(lease);
        }
        self.state.lock().unwrap().finals.get(&lease).copied()
    }

    /// Sign an admission token.
    pub fn token(
        &self,
        relay_id: RelayId,
        handle: Handle,
        not_before: u64,
        not_after: u64,
    ) -> Vec<u8> {
        let t = AdmissionToken {
            issuer_key_id: issuer_key_id(&self.issuer_public_key()),
            relay_id,
            handle,
            not_before,
            not_after,
        };
        self.sign(t.encode())
    }

    /// Sign a lease block.
    pub fn block(&self, b: &BlockSpec) -> Vec<u8> {
        let block = LeaseBlock {
            issuer_key_id: issuer_key_id(&self.issuer_public_key()),
            lease_id: b.lease_id,
            relay_id: b.relay_id,
            boot_id: b.boot_id,
            handle: b.handle,
            class: b.class,
            sequence: b.sequence,
            rate_cap: b.rate_cap,
            bytes: b.bytes,
            not_before: b.not_before,
            expires_at: b.expires_at,
            rate_group: b.rate_group,
        };
        self.sign(block.encode())
    }

    /// The signed envelope of `record`: signed here, or by the live
    /// namespace's issuer.
    fn sign(&self, record: Vec<u8>) -> Vec<u8> {
        match &self.live {
            Some(l) => l.sign(&record),
            None => SignedEnvelope::sign(record, &self.issuer).encode(),
        }
    }

    /// Whether this stand-in drives a live testkit server.
    pub fn is_live(&self) -> bool {
        self.live.is_some()
    }
}

fn error(status: u16, code: &str) -> (u16, Vec<u8>) {
    (
        status,
        ErrorBody {
            code: code.into(),
            retry_after_secs: None,
        }
        .encode(),
    )
}

async fn serve(mut conn: TcpStream, state: Arc<Mutex<State>>) -> std::io::Result<()> {
    let mut raw = Vec::new();
    let mut buf = [0u8; 8_192];
    let (path, version, ctype, body) = loop {
        let n = conn.read(&mut buf).await?;
        if n == 0 {
            return Ok(());
        }
        raw.extend_from_slice(&buf[..n]);
        let mut headers = [httparse::EMPTY_HEADER; 32];
        let mut req = httparse::Request::new(&mut headers);
        let Ok(httparse::Status::Complete(head)) = req.parse(&raw) else {
            if raw.len() > 16_384 + REPORT_MAX {
                return Ok(());
            }
            continue;
        };
        let header = |name: &str| {
            req.headers
                .iter()
                .find(|h| h.name.eq_ignore_ascii_case(name))
                .map(|h| String::from_utf8_lossy(h.value).into_owned())
        };
        let len: usize = header("content-length")
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(0);
        if raw.len() >= head + len {
            break (
                req.path.unwrap_or("").to_owned(),
                header("mousse-plus-api"),
                header("content-type"),
                raw[head..head + len].to_vec(),
            );
        }
    };
    let (delay, fail) = {
        let mut s = state.lock().unwrap();
        let fail = s.down || s.fail_next > 0;
        s.fail_next = s.fail_next.saturating_sub(1);
        (s.delay_ms, fail)
    };
    if delay > 0 {
        tokio::time::sleep(Duration::from_millis(delay)).await;
    }
    let (status, answer) = if fail {
        // Record what arrived, then fail.
        if path == "/v1/relay/boot" {
            state.lock().unwrap().boot_bodies.push(body.clone());
        }
        error(503, "internal")
    } else if version.as_deref() != Some("1.0") {
        error(400, "version")
    } else if ctype.as_deref() != Some("application/cbor") {
        error(400, "invalid")
    } else {
        match path.as_str() {
            "/v1/relay/boot" => boot(&state, body),
            "/v1/relay/report" => report(&state, body),
            _ => error(404, "not_found"),
        }
    };
    let head = format!(
        "HTTP/1.1 {status} X\r\nContent-Type: application/cbor\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        answer.len()
    );
    conn.write_all(head.as_bytes()).await?;
    conn.write_all(&answer).await?;
    conn.shutdown().await
}

fn open(body: &[u8], max: usize) -> Result<SignedEnvelope, (u16, Vec<u8>)> {
    if body.len() > max {
        return Err(error(413, "too_large"));
    }
    SignedEnvelope::decode(body).map_err(|_| error(400, "invalid"))
}

fn boot(state: &Mutex<State>, body: Vec<u8>) -> (u16, Vec<u8>) {
    let mut s = state.lock().unwrap();
    s.boot_bodies.push(body.clone());
    if s.bad_boot_answer {
        return (200, b"not cbor".to_vec());
    }
    let env = match open(&body, REQUEST_MAX) {
        Ok(e) => e,
        Err(e) => return e,
    };
    let Ok(rec) = BootRecord::decode(&env.record) else {
        return error(400, "invalid");
    };
    let Some(key) = s.relays.get(&rec.relay_id).copied() else {
        return error(401, "unauthorized");
    };
    if env.verify(&key).is_err() {
        return error(401, "unauthorized");
    }
    let id = (rec.relay_id, rec.boot_id);
    if s.boots.get(&id) == Some(&env.record) {
        // A repeat of a stored record is acknowledged (§A.9 duty 2).
    } else {
        if let Some((g, other)) = s.highest.get(&rec.relay_id) {
            if rec.generation <= *g && *other != rec.boot_id {
                return error(409, "stale_generation");
            }
        }
        s.highest
            .insert(rec.relay_id, (rec.generation, rec.boot_id));
        s.boots.insert(id, env.record.clone());
    }
    (
        200,
        BootAnswer {
            plus_time_ms: now_ms(s.offset_ms),
        }
        .encode(),
    )
}

fn report(state: &Mutex<State>, body: Vec<u8>) -> (u16, Vec<u8>) {
    let mut s = state.lock().unwrap();
    let env = match open(&body, REPORT_MAX) {
        Ok(e) => e,
        Err(e) => return e,
    };
    let Ok(part) = ReportPart::decode(&env.record) else {
        return error(400, "invalid");
    };
    let Some(key) = s.relays.get(&part.relay_id).copied() else {
        return error(401, "unauthorized");
    };
    if env.verify(&key).is_err() {
        return error(401, "unauthorized");
    }
    let id = (part.relay_id, part.boot_id);
    if !s.boots.contains_key(&id) {
        return error(409, "unknown_boot");
    }
    for e in &part.entries {
        if e.is_final {
            s.finals
                .entry(e.lease_id)
                .or_insert((e.to_target, e.to_caller));
        }
    }
    let settled: Vec<LeaseId> = part
        .entries
        .iter()
        .filter(|e| s.finals.contains_key(&e.lease_id))
        .map(|e| e.lease_id)
        .collect();
    let stored = s.stored.entry(id).or_default();
    stored.insert(part.sequence);
    let highest = *stored.iter().next_back().unwrap_or(&0);
    s.parts.push(part);
    (
        200,
        ReportAnswer {
            highest_sequence: highest,
            settled,
            stop: vec![],
            plus_time_ms: now_ms(s.offset_ms),
        }
        .encode(),
    )
}

// ---------------------------------------------------------------------------
// Live mode: a real plus-server built with its `testkit` feature, driven
// through `/internal/test/*` (docs/phase4-live-test-api.md). Chosen when
// `MOUSSE_NET_TEST_PLUS_URL` is set. Std only: this file is included by
// several crates' tests, some without a JSON or hex crate.

const LIVE_URL_ENV: &str = "MOUSSE_NET_TEST_PLUS_URL";
const LIVE_TOKEN_ENV: &str = "MOUSSE_NET_TEST_PLUS_TOKEN";
const LIVE_REQUIRED_ENV: &str = "MOUSSE_NET_TEST_PLUS_REQUIRED";
const LIVE_IO_TIMEOUT: Duration = Duration::from_secs(60);

/// A parsed JSON value (numbers kept as their text).
#[derive(Clone, Debug, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Num(String),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

static JSON_NULL: Json = Json::Null;

impl Json {
    fn parse(text: &str) -> Result<Json, String> {
        let b = text.as_bytes();
        let mut i = 0;
        let v = json_value(b, &mut i)?;
        json_ws(b, &mut i);
        if i != b.len() {
            return Err(format!("trailing text at {i}"));
        }
        Ok(v)
    }

    /// The member `key` of an object; `Null` when absent.
    fn get(&self, key: &str) -> &Json {
        match self {
            Json::Obj(m) => m
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v)
                .unwrap_or(&JSON_NULL),
            _ => &JSON_NULL,
        }
    }

    fn str(&self) -> &str {
        match self {
            Json::Str(s) => s,
            v => panic!("external-plus: expected a string, got {v:?}"),
        }
    }

    fn u64(&self) -> u64 {
        match self {
            Json::Num(n) => n
                .parse()
                .unwrap_or_else(|_| panic!("external-plus: expected a u64, got {n}")),
            v => panic!("external-plus: expected a number, got {v:?}"),
        }
    }

    fn list(&self) -> &[Json] {
        match self {
            Json::Arr(a) => a,
            v => panic!("external-plus: expected a list, got {v:?}"),
        }
    }

    fn bytes(&self) -> Vec<u8> {
        live_unhex(self.str())
    }

    fn array<const N: usize>(&self) -> [u8; N] {
        self.bytes()
            .try_into()
            .unwrap_or_else(|_| panic!("external-plus: expected {N} bytes of hex, got {self:?}"))
    }
}

fn json_ws(b: &[u8], i: &mut usize) {
    while *i < b.len() && matches!(b[*i], b' ' | b'\t' | b'\n' | b'\r') {
        *i += 1;
    }
}

fn json_value(b: &[u8], i: &mut usize) -> Result<Json, String> {
    json_ws(b, i);
    let Some(&c) = b.get(*i) else {
        return Err("unexpected end".into());
    };
    let lit = |i: &mut usize, word: &str, v: Json| {
        if b[*i..].starts_with(word.as_bytes()) {
            *i += word.len();
            Ok(v)
        } else {
            Err(format!("bad literal at {i}"))
        }
    };
    match c {
        b'n' => lit(i, "null", Json::Null),
        b't' => lit(i, "true", Json::Bool(true)),
        b'f' => lit(i, "false", Json::Bool(false)),
        b'"' => json_string(b, i).map(Json::Str),
        b'[' => {
            *i += 1;
            let mut out = Vec::new();
            json_ws(b, i);
            if b.get(*i) == Some(&b']') {
                *i += 1;
                return Ok(Json::Arr(out));
            }
            loop {
                out.push(json_value(b, i)?);
                json_ws(b, i);
                match b.get(*i) {
                    Some(b',') => *i += 1,
                    Some(b']') => {
                        *i += 1;
                        return Ok(Json::Arr(out));
                    }
                    _ => return Err(format!("expected , or ] at {i}")),
                }
            }
        }
        b'{' => {
            *i += 1;
            let mut out = Vec::new();
            json_ws(b, i);
            if b.get(*i) == Some(&b'}') {
                *i += 1;
                return Ok(Json::Obj(out));
            }
            loop {
                json_ws(b, i);
                if b.get(*i) != Some(&b'"') {
                    return Err(format!("expected a key at {i}"));
                }
                let key = json_string(b, i)?;
                json_ws(b, i);
                if b.get(*i) != Some(&b':') {
                    return Err(format!("expected : at {i}"));
                }
                *i += 1;
                out.push((key, json_value(b, i)?));
                json_ws(b, i);
                match b.get(*i) {
                    Some(b',') => *i += 1,
                    Some(b'}') => {
                        *i += 1;
                        return Ok(Json::Obj(out));
                    }
                    _ => return Err(format!("expected , or }} at {i}")),
                }
            }
        }
        b'-' | b'0'..=b'9' => {
            let start = *i;
            while *i < b.len() && matches!(b[*i], b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9') {
                *i += 1;
            }
            Ok(Json::Num(
                String::from_utf8_lossy(&b[start..*i]).into_owned(),
            ))
        }
        _ => Err(format!("unexpected byte at {i}")),
    }
}

/// A string starting at `b[*i] == '"'`.
fn json_string(b: &[u8], i: &mut usize) -> Result<String, String> {
    *i += 1;
    let mut out: Vec<u8> = Vec::new();
    loop {
        let Some(&c) = b.get(*i) else {
            return Err("unterminated string".into());
        };
        *i += 1;
        match c {
            b'"' => return String::from_utf8(out).map_err(|_| "string not UTF-8".into()),
            b'\\' => {
                let Some(&e) = b.get(*i) else {
                    return Err("unterminated escape".into());
                };
                *i += 1;
                let ch = match e {
                    b'"' => '"',
                    b'\\' => '\\',
                    b'/' => '/',
                    b'b' => '\u{8}',
                    b'f' => '\u{c}',
                    b'n' => '\n',
                    b'r' => '\r',
                    b't' => '\t',
                    b'u' => {
                        let hex = |i: &mut usize| -> Result<u32, String> {
                            let h = b.get(*i..*i + 4).ok_or("short \\u escape")?;
                            *i += 4;
                            u32::from_str_radix(std::str::from_utf8(h).map_err(|_| "bad \\u")?, 16)
                                .map_err(|_| "bad \\u escape".to_owned())
                        };
                        let mut u = hex(i)?;
                        if (0xd800..0xdc00).contains(&u) && b[*i..].starts_with(b"\\u") {
                            *i += 2;
                            let low = hex(i)?;
                            u = 0x10000 + ((u - 0xd800) << 10) + (low.wrapping_sub(0xdc00) & 0x3ff);
                        }
                        char::from_u32(u).unwrap_or('\u{fffd}')
                    }
                    _ => return Err("bad escape".into()),
                };
                let mut tmp = [0u8; 4];
                out.extend_from_slice(ch.encode_utf8(&mut tmp).as_bytes());
            }
            _ => out.push(c),
        }
    }
}

fn live_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn live_not_hex(text: &str) -> ! {
    panic!("external-plus: not hex: {text:?}")
}

fn live_unhex(text: &str) -> Vec<u8> {
    if !text.is_ascii() || !text.len().is_multiple_of(2) {
        live_not_hex(text);
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap_or_else(|_| live_not_hex(text)))
        .collect()
}

/// 32 random lowercase hex characters, from std's per-process random
/// hasher keys, the clock, the process id and a counter.
fn live_namespace() -> String {
    use std::hash::{BuildHasher, Hasher};
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    (0..2u64)
        .map(|half| {
            let mut h = std::collections::hash_map::RandomState::new().build_hasher();
            h.write_u64(half);
            h.write_u128(nanos);
            h.write_u32(std::process::id());
            h.write_u64(n);
            format!("{:016x}", h.finish())
        })
        .collect()
}

/// One HTTP/1.1 answer in `buf`: `None` while it is incomplete. With
/// `eof` (nothing more will arrive) it is complete or an error.
fn live_answer(buf: &[u8], eof: bool) -> std::io::Result<Option<(u16, Vec<u8>)>> {
    let bad = |m: &str| std::io::Error::new(std::io::ErrorKind::InvalidData, m.to_owned());
    let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
        return if eof {
            Err(bad("no HTTP answer"))
        } else {
            Ok(None)
        };
    };
    let head = std::str::from_utf8(&buf[..end]).map_err(|_| bad("answer head is not UTF-8"))?;
    let mut lines = head.split("\r\n");
    let status: u16 = lines
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| bad("bad status line"))?;
    let mut length = None;
    let mut chunked = false;
    for line in lines {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let (k, v) = (k.trim(), v.trim());
        if k.eq_ignore_ascii_case("content-length") {
            length = Some(v.parse::<usize>().map_err(|_| bad("bad Content-Length"))?);
        } else if k.eq_ignore_ascii_case("transfer-encoding")
            && v.to_ascii_lowercase().contains("chunked")
        {
            chunked = true;
        }
    }
    let rest = &buf[end + 4..];
    if chunked {
        return match live_dechunk(rest) {
            Some(body) => Ok(Some((status, body))),
            None if eof => Err(bad("truncated chunked answer")),
            None => Ok(None),
        };
    }
    match length {
        Some(n) if rest.len() >= n => Ok(Some((status, rest[..n].to_vec()))),
        Some(_) if eof => Err(bad("truncated answer")),
        None if eof => Ok(Some((status, rest.to_vec()))),
        _ => Ok(None),
    }
}

/// A whole chunked body, or `None` while incomplete.
fn live_dechunk(mut rest: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line_end = rest.windows(2).position(|w| w == b"\r\n")?;
        let size_text = std::str::from_utf8(&rest[..line_end]).ok()?;
        let size = usize::from_str_radix(size_text.split(';').next()?.trim(), 16).ok()?;
        rest = &rest[line_end + 2..];
        if size == 0 {
            return Some(out);
        }
        if rest.len() < size + 2 {
            return None;
        }
        out.extend_from_slice(&rest[..size]);
        rest = &rest[size + 2..];
    }
}

/// One namespace on a live testkit server.
struct Live {
    host: String,
    port: u16,
    authority: String,
    prefix: String,
    namespace: String,
    token: Option<String>,
    /// The namespace's own Plus origin, from `reset`.
    url: String,
    issuer: PublicKey,
    stopped: bool,
}

impl Live {
    /// The live namespace when `MOUSSE_NET_TEST_PLUS_URL` is set: a fresh
    /// namespace id, then `POST /internal/test/reset`.
    fn from_env() -> Option<Self> {
        let base = match std::env::var(LIVE_URL_ENV) {
            Ok(v) if !v.trim().is_empty() => v.trim().trim_end_matches('/').to_owned(),
            _ => {
                assert!(
                    std::env::var(LIVE_REQUIRED_ENV).as_deref() != Ok("1"),
                    "{LIVE_REQUIRED_ENV}=1 but {LIVE_URL_ENV} is not set: a live check must not run against the in-memory stand-in"
                );
                return None;
            }
        };
        let rest = base.strip_prefix("http://").unwrap_or_else(|| {
            panic!("external-plus: unsupported {LIVE_URL_ENV} {base:?}: only http:// control URLs")
        });
        let (authority, prefix) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, ""),
        };
        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) if !authority.ends_with(']') => (
                h,
                p.parse::<u16>().unwrap_or_else(|_| {
                    panic!("external-plus: bad port in {LIVE_URL_ENV} {base:?}")
                }),
            ),
            _ => (authority, 80),
        };
        let mut live = Self {
            host: host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_owned(),
            port,
            authority: authority.to_owned(),
            prefix: prefix.to_owned(),
            namespace: live_namespace(),
            token: std::env::var(LIVE_TOKEN_ENV).ok().filter(|t| !t.is_empty()),
            url: String::new(),
            // Replaced by the namespace's key below.
            issuer: SoftwareKey::generate(&mut ChaCha20Rng::from_seed([0; 32])).public_key(),
            stopped: false,
        };
        let answer = live.post("reset", "{}".into());
        live.url = answer.get("url").str().trim_end_matches('/').to_owned();
        let key = answer.get("issuer_public_key").bytes();
        live.issuer = PublicKey::from_sec1(&key)
            .unwrap_or_else(|_| panic!("external-plus: reset answered a bad issuer key"));
        Some(live)
    }

    /// Send one request to `/internal/test/<path>`.
    fn exchange(
        &self,
        method: &str,
        path: &str,
        body: Option<&str>,
    ) -> std::io::Result<(u16, Vec<u8>)> {
        use std::io::{Read, Write};
        let mut sock = std::net::TcpStream::connect((self.host.as_str(), self.port))?;
        sock.set_read_timeout(Some(LIVE_IO_TIMEOUT))?;
        sock.set_write_timeout(Some(LIVE_IO_TIMEOUT))?;
        let mut head = format!(
            "{method} {}/internal/test/{path} HTTP/1.1\r\nHost: {}\r\nAccept: application/json\r\nConnection: close\r\nX-Test-Namespace: {}\r\n",
            self.prefix, self.authority, self.namespace
        );
        if let Some(t) = &self.token {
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
            out.extend_from_slice(b.as_bytes());
        }
        sock.write_all(&out)?;
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            let n = sock.read(&mut chunk)?;
            buf.extend_from_slice(&chunk[..n]);
            if let Some(answer) = live_answer(&buf, n == 0)? {
                return Ok(answer);
            }
        }
    }

    /// One call; panics on anything but 200 (doc: status codes).
    fn call(&self, method: &str, path: &str, body: Option<String>) -> Json {
        let full = format!("/internal/test/{path}");
        match self.exchange(method, path, body.as_deref()) {
            Ok((200, answer)) => {
                let text = String::from_utf8_lossy(&answer);
                if text.trim().is_empty() {
                    return Json::Obj(Vec::new());
                }
                Json::parse(&text).unwrap_or_else(|e| {
                    panic!("external-plus: {method} {full} answered JSON that does not parse ({e}): {text}")
                })
            }
            Ok((404, _)) => panic!("testkit endpoint missing: {full}"),
            Ok((501, answer)) => {
                let text = String::from_utf8_lossy(&answer).into_owned();
                let detail = match Json::parse(&text) {
                    Ok(v) => match v.get("detail") {
                        Json::Str(d) => d.clone(),
                        _ => text,
                    },
                    Err(_) => text,
                };
                panic!("external-plus: unsupported {full}: {detail}")
            }
            Ok((status, answer)) => panic!(
                "external-plus: {method} {full} (namespace {}) answered {status}: {}",
                self.namespace,
                String::from_utf8_lossy(&answer)
            ),
            Err(e) => panic!("external-plus: {method} {full} at {}: {e}", self.authority),
        }
    }

    fn get(&self, path: &str) -> Json {
        self.call("GET", path, None)
    }

    fn post(&self, path: &str, body: String) -> Json {
        self.call("POST", path, Some(body))
    }

    fn add_relay(&self, relay_id: RelayId, report_key: &PublicKey) {
        self.post(
            "relay/fleet",
            format!(
                r#"{{"relay_id":"{}","report_key":"{}"}}"#,
                live_hex(&relay_id),
                live_hex(report_key.as_bytes())
            ),
        );
    }

    fn plus_now_ms(&self) -> u64 {
        self.get("relay/time").get("plus_time_ms").u64()
    }

    fn set_offset_ms(&self, ms: i64) {
        self.post("relay/clock", format!(r#"{{"offset_ms":{ms}}}"#));
    }

    /// `POST /internal/test/relay/faults` with one `"name": value` member.
    fn fault(&self, member: String) {
        self.post("relay/faults", format!("{{{member}}}"));
    }

    fn seed_generation(&self, relay_id: RelayId, generation: u64) {
        self.post(
            "relay/generation",
            format!(
                r#"{{"relay_id":"{}","generation":{generation}}}"#,
                live_hex(&relay_id)
            ),
        );
    }

    fn clear_generations(&self, relay_id: RelayId) {
        self.post(
            "relay/generation/clear",
            format!(r#"{{"relay_id":"{}"}}"#, live_hex(&relay_id)),
        );
    }

    fn boot_bodies(&self) -> Vec<Vec<u8>> {
        let answer = self.get("relay/boot_bodies");
        answer
            .get("bodies")
            .list()
            .iter()
            .map(Json::bytes)
            .collect()
    }

    fn parts(&self) -> Vec<ReportPart> {
        let answer = self.get("relay/parts");
        answer
            .get("parts")
            .list()
            .iter()
            .map(|p| {
                ReportPart::decode(&p.bytes()).unwrap_or_else(|_| {
                    panic!("external-plus: a stored report part does not decode")
                })
            })
            .collect()
    }

    fn final_of(&self, lease: LeaseId) -> Option<(u64, u64)> {
        let answer = self.get("relay/finals");
        answer
            .get("finals")
            .list()
            .iter()
            .find(|f| f.get("lease_id").array::<16>() == lease)
            .map(|f| (f.get("to_target").u64(), f.get("to_caller").u64()))
    }

    /// The signed envelope of `record`, signed by the namespace's issuer.
    fn sign(&self, record: &[u8]) -> Vec<u8> {
        let answer = self.post(
            "issuer/sign",
            format!(r#"{{"record":"{}"}}"#, live_hex(record)),
        );
        answer.get("envelope").bytes()
    }

    /// Close the namespace. Once; while unwinding, errors are ignored.
    fn stop(&mut self) {
        if self.stopped {
            return;
        }
        self.stopped = true;
        if std::thread::panicking() {
            let _ = self.exchange("POST", "stop", Some("{}"));
        } else {
            self.post("stop", "{}".into());
        }
    }
}
