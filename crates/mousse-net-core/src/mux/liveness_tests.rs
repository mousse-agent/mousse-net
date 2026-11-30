//! The liveness check on a whole mux, and on two muxes over a simulated
//! link: what a dead peer costs a waiting call and a quiet link, and what
//! must not trip it (a slow relay, a long handler).

#[cfg(target_arch = "wasm32")]
use wasm_bindgen_test::wasm_bindgen_test as test;

use std::collections::VecDeque;

use super::*;

const PROBE: u64 = Limits::DEFAULT.liveness_call_probe_ms();
const WAIT: u64 = Limits::DEFAULT.liveness_pong_wait_ms();
const KEEPALIVE: u64 = Limits::DEFAULT.keepalive_ms();

fn decode(bytes: &[u8]) -> Frame {
    decode_frame(bytes).unwrap().unwrap().0
}

/// A caller with one call sent at 0 and nothing heard since.
fn waiting_caller() -> Mux {
    let mut m = Mux::new(MuxRole::Caller, Millis(0));
    let s = m.open_stream(PriorityClass::Interactive, "rpc").unwrap();
    m.send(s, b"request").unwrap();
    while m.poll_transmit(Millis(0)).is_some() {}
    m
}

/// The probe `PING` a waiting call sends, and its opaque bytes.
fn probe_ping(m: &mut Mux) -> [u8; 8] {
    m.on_timeout(Millis(PROBE - 1)).unwrap();
    assert_eq!(m.poll_transmit(Millis(PROBE - 1)), None, "probe too early");
    assert_eq!(m.poll_timeout(), Some(Millis(PROBE)));
    m.on_timeout(Millis(PROBE)).unwrap();
    let bytes = m.poll_transmit(Millis(PROBE)).expect("a probe PING");
    let Frame::Ping { opaque } = decode(&bytes) else {
        panic!("not a PING");
    };
    opaque
}

fn unresponsive(probe: Probe, waited_ms: u64) -> MuxError {
    MuxError {
        code: ErrorCode::IdleTimeout,
        liveness: Some(LivenessFailure { probe, waited_ms }),
    }
}

#[test]
fn a_missing_pong_closes_a_waiting_call_as_unresponsive() {
    let mut m = waiting_caller();
    probe_ping(&mut m);
    assert_eq!(m.poll_timeout(), Some(Millis(PROBE + WAIT)));
    m.on_timeout(Millis(PROBE + WAIT - 1)).unwrap();
    assert_eq!(
        m.on_timeout(Millis(PROBE + WAIT)),
        Err(unresponsive(Probe::Call, PROBE + WAIT))
    );
    // It says so to the peer with the nearest wire code.
    assert_eq!(
        m.poll_transmit(Millis(PROBE + WAIT)),
        Some(
            Frame::GoAway {
                code: ErrorCode::IdleTimeout
            }
            .encode()
        )
    );
}

#[test]
fn a_timely_pong_keeps_the_call_open() {
    let mut m = waiting_caller();
    let opaque = probe_ping(&mut m);
    let pong = Frame::Pong { opaque }.encode();
    assert_eq!(
        m.receive(&pong, Millis(PROBE + WAIT - 1)).unwrap(),
        vec![MuxEvent::Pong { rtt_ms: WAIT - 1 }]
    );
    m.on_timeout(Millis(PROBE + WAIT)).unwrap();
    assert!(!m.is_closing());
    // Answered: no more probes until something else needs an answer.
    assert_eq!(m.poll_timeout(), Some(Millis(PROBE + KEEPALIVE)));
}

#[test]
fn a_late_pong_does_not_undo_the_close() {
    let mut m = waiting_caller();
    let opaque = probe_ping(&mut m);
    assert_eq!(
        m.on_timeout(Millis(PROBE + WAIT)),
        Err(unresponsive(Probe::Call, PROBE + WAIT))
    );
    let pong = Frame::Pong { opaque }.encode();
    assert_eq!(m.receive(&pong, Millis(PROBE + WAIT + 1)), Ok(Vec::new()));
    assert!(m.is_closing());
}

#[test]
fn any_frame_from_the_peer_answers_a_probe() {
    let mut m = waiting_caller();
    probe_ping(&mut m);
    // The reply arrives before the PONG would.
    let reply = Frame::Data {
        stream: StreamId(1),
        payload: b"reply".to_vec(),
    }
    .encode();
    m.receive(&reply, Millis(PROBE + WAIT - 1)).unwrap();
    m.on_timeout(Millis(PROBE + WAIT)).unwrap();
    assert!(!m.is_closing());
}

/// Sending on a stream the peer already finished waits for nothing: the
/// reply to a finished request is not a call.
#[test]
fn a_reply_to_a_finished_request_is_not_a_call() {
    let mut h = Mux::new(MuxRole::Host, Millis(0));
    h.receive(
        &Frame::Open {
            stream: StreamId(1),
            class: PriorityClass::Interactive,
            label: "rpc".into(),
        }
        .encode(),
        Millis(0),
    )
    .unwrap();
    h.receive(
        &Frame::Fin {
            stream: StreamId(1),
        }
        .encode(),
        Millis(0),
    )
    .unwrap();
    h.send(StreamId(1), b"reply").unwrap();
    h.finish(StreamId(1)).unwrap();
    while h.poll_transmit(Millis(0)).is_some() {}
    assert_eq!(h.poll_timeout(), Some(Millis(KEEPALIVE)));
}

/// Two muxes over a link with a one-way delay, run 10 ms at a time. The
/// host echoes what it receives, unless it holds its reply (a long
/// handler), and can be paused (the machine stops: nothing is read,
/// written or timed).
struct Link {
    c: Mux,
    h: Mux,
    one_way: u64,
    now: u64,
    to_h: VecDeque<(u64, Vec<u8>)>,
    to_c: VecDeque<(u64, Vec<u8>)>,
    host_paused: bool,
    /// Echo data back this long after it arrives.
    handler_ms: u64,
    pending_replies: VecDeque<(u64, StreamId, Vec<u8>)>,
    echoed: Vec<u8>,
    pings_from_caller: usize,
}

impl Link {
    fn new(one_way: u64, handler_ms: u64) -> Self {
        Self {
            c: Mux::new(MuxRole::Caller, Millis(0)),
            h: Mux::new(MuxRole::Host, Millis(0)),
            one_way,
            now: 0,
            to_h: VecDeque::new(),
            to_c: VecDeque::new(),
            host_paused: false,
            handler_ms,
            pending_replies: VecDeque::new(),
            echoed: Vec::new(),
            pings_from_caller: 0,
        }
    }

    fn call(&mut self, bytes: &[u8]) {
        let s = self
            .c
            .open_stream(PriorityClass::Interactive, "rpc")
            .unwrap();
        self.c.send(s, bytes).unwrap();
        self.c.finish(s).unwrap();
    }

    /// Run until `end` or a failure (which side, what, when).
    fn run(&mut self, end: u64) -> Result<(), (MuxRole, MuxError, u64)> {
        while self.now < end {
            self.now += 10;
            let now = Millis(self.now);
            let at = self.now;
            let fail = |role| move |e| (role, e, at);
            while self.to_c.front().is_some_and(|(due, _)| *due <= at) {
                let (_, bytes) = self.to_c.pop_front().unwrap();
                for event in self.c.receive(&bytes, now).map_err(fail(MuxRole::Caller))? {
                    if let MuxEvent::Data { bytes, stream } = event {
                        self.c.release(stream, bytes.len() as u64);
                        self.echoed.extend(bytes);
                    }
                }
            }
            if !self.host_paused {
                while self.to_h.front().is_some_and(|(due, _)| *due <= at) {
                    let (_, bytes) = self.to_h.pop_front().unwrap();
                    for event in self.h.receive(&bytes, now).map_err(fail(MuxRole::Host))? {
                        match event {
                            MuxEvent::Data { stream, bytes } => {
                                self.h.release(stream, bytes.len() as u64);
                                self.pending_replies.push_back((
                                    at + self.handler_ms,
                                    stream,
                                    bytes,
                                ));
                            }
                            MuxEvent::Finished { stream } => {
                                self.pending_replies.push_back((
                                    at + self.handler_ms,
                                    stream,
                                    Vec::new(),
                                ));
                            }
                            _ => {}
                        }
                    }
                }
                while self
                    .pending_replies
                    .front()
                    .is_some_and(|(due, _, _)| *due <= at)
                {
                    let (_, stream, bytes) = self.pending_replies.pop_front().unwrap();
                    if bytes.is_empty() {
                        let _ = self.h.finish(stream);
                    } else {
                        let _ = self.h.send(stream, &bytes);
                    }
                }
                if self.h.poll_timeout().is_some_and(|t| t <= now) {
                    self.h.on_timeout(now).map_err(fail(MuxRole::Host))?;
                }
                while let Some(bytes) = self.h.poll_transmit(now) {
                    self.to_c.push_back((at + self.one_way, bytes));
                }
            }
            if self.c.poll_timeout().is_some_and(|t| t <= now) {
                self.c.on_timeout(now).map_err(fail(MuxRole::Caller))?;
            }
            while let Some(bytes) = self.c.poll_transmit(now) {
                if matches!(decode(&bytes), Frame::Ping { .. }) {
                    self.pings_from_caller += 1;
                }
                self.to_h.push_back((at + self.one_way, bytes));
            }
        }
        Ok(())
    }
}

/// The caller's verdict once the host stops at `from` with a call
/// waiting: unresponsive, within the call bound (plus the 10 ms tick).
fn caller_detects_a_paused_host(link: &mut Link) {
    link.host_paused = true;
    let from = link.now;
    link.call(b"after the pause");
    let (role, error, at) = link
        .run(from + 60_000)
        .expect_err("a dead peer must be noticed");
    assert_eq!(role, MuxRole::Caller);
    assert_eq!(error.code, ErrorCode::IdleTimeout);
    assert_eq!(error.liveness.map(|l| l.probe), Some(Probe::Call));
    assert!(
        at - from <= PROBE + WAIT + 20,
        "noticed after {} ms",
        at - from
    );
}

#[test]
fn a_waiting_call_learns_of_a_paused_peer_within_the_call_bound() {
    let mut link = Link::new(5, 0);
    link.call(b"warm up");
    link.run(1_000).unwrap();
    caller_detects_a_paused_host(&mut link);
}

#[test]
fn a_quiet_link_learns_of_a_paused_peer_within_keepalive_and_the_wait() {
    let mut link = Link::new(5, 0);
    link.call(b"warm up");
    link.run(1_000).unwrap();
    link.host_paused = true;
    let (role, error, at) = link.run(60_000).expect_err("a dead peer must be noticed");
    assert_eq!(role, MuxRole::Caller);
    assert_eq!(error.liveness.map(|l| l.probe), Some(Probe::Quiet));
    // The caller last sent its FIN in the first tick.
    assert!(at <= 10 + KEEPALIVE + WAIT + 20, "noticed at {at} ms");
}

/// A relay with a 3.8 s round trip, below the wait, and a 2 s handler:
/// each reply comes 5.8 s after its call, past the call bound, but the
/// probe's PONG comes within the wait. A minute of calls never trips the
/// check; then a paused peer still does, in time.
#[test]
fn a_slow_relay_does_not_trip_the_check() {
    let mut link = Link::new(1_900, 2_000);
    let mut sent = Vec::new();
    for i in 0..8u8 {
        let request = [b'r', i];
        link.call(&request);
        sent.extend(request);
        let next = link.now + 7_500;
        link.run(next).unwrap();
    }
    assert_eq!(link.echoed, sent, "every call was answered");
    caller_detects_a_paused_host(&mut link);
}

/// A handler that takes 40 s, past the keepalive, while the peer's
/// transport answers each probe: no trip, and the reply arrives. A paused
/// peer is still noticed afterwards.
#[test]
fn a_long_handler_does_not_trip_the_check() {
    let mut link = Link::new(200, 40_000);
    link.call(b"slow");
    link.run(41_000).unwrap();
    assert_eq!(link.echoed, b"slow");
    // One probe for the call, then keepalives only: no probe storm.
    assert!(link.pings_from_caller <= 4, "{}", link.pings_from_caller);
    caller_detects_a_paused_host(&mut link);
}
