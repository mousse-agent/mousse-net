//! The liveness check on a whole mux, and on two muxes over a simulated
//! link: what a dead peer costs a waiting call and a quiet link, and what
//! must not trip it (a slow relay, a long handler, a bulk upload on a slow
//! uplink, a receiver that stops reading).

#[cfg(target_arch = "wasm32")]
use wasm_bindgen_test::wasm_bindgen_test as test;

use std::collections::{BTreeSet, VecDeque};

use super::*;

const PROBE: u64 = Limits::DEFAULT.liveness_call_probe_ms();
const WAIT: u64 = Limits::DEFAULT.liveness_pong_wait_ms();
const KEEPALIVE: u64 = Limits::DEFAULT.keepalive_ms();
/// When a waiting caller's probe runs out: the probe, the wait, and 1 ms for
/// its 7-byte request still unreturned at the slow-link rate.
const DUE: u64 = PROBE + WAIT + 1;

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
    assert_eq!(m.poll_timeout(), Some(Millis(DUE)));
    m.on_timeout(Millis(DUE - 1)).unwrap();
    assert_eq!(
        m.on_timeout(Millis(DUE)),
        Err(unresponsive(Probe::Call, DUE))
    );
    // It says so to the peer with the nearest wire code.
    assert_eq!(
        m.poll_transmit(Millis(DUE)),
        Some(
            Frame::GoAway {
                code: ErrorCode::IdleTimeout
            }
            .encode()
        )
    );
}

/// A frame the peer sent before the call reached it (here a control message
/// already on its way) is no answer to the call: the call is still probed,
/// one probe wait after that frame, and closed when nothing more comes. A
/// path that froze just after it came up stayed open until the keepalive.
#[test]
fn a_frame_already_on_its_way_does_not_answer_a_call() {
    let mut m = waiting_caller();
    let early = Frame::Control {
        payload: vec![0xa0],
    }
    .encode();
    m.receive(&early, Millis(5)).unwrap();
    assert_eq!(
        m.poll_timeout(),
        Some(Millis(5 + PROBE)),
        "no probe for the call"
    );
    m.on_timeout(Millis(5 + PROBE)).unwrap();
    let bytes = m.poll_transmit(Millis(5 + PROBE)).expect("a probe PING");
    assert!(matches!(decode(&bytes), Frame::Ping { .. }));
    m.on_timeout(Millis(5 + DUE - 1)).unwrap();
    // The wait is reported from the call's send.
    assert_eq!(
        m.on_timeout(Millis(5 + DUE)),
        Err(unresponsive(Probe::Call, 5 + DUE))
    );
}

/// On a transport with its own dead-path check (direct QUIC) a frame still
/// answers a waiting call, as before: no probe traffic for that check to
/// take for progress.
#[test]
fn a_watched_transport_keeps_any_frame_as_an_answer() {
    let mut m = Mux::new(MuxRole::Caller, Millis(0));
    m.set_transport_watched();
    let s = m.open_stream(PriorityClass::Interactive, "rpc").unwrap();
    m.send(s, b"request").unwrap();
    while m.poll_transmit(Millis(0)).is_some() {}
    let early = Frame::Control {
        payload: vec![0xa0],
    }
    .encode();
    m.receive(&early, Millis(5)).unwrap();
    assert_eq!(m.poll_timeout(), Some(Millis(KEEPALIVE)));
}

/// A reply on the call's own stream answers it: no probe follows.
#[test]
fn a_reply_on_the_calls_stream_answers_it() {
    let mut m = waiting_caller();
    let reply = Frame::Data {
        stream: StreamId(1),
        payload: b"ok".to_vec(),
    }
    .encode();
    m.receive(&reply, Millis(5)).unwrap();
    assert_eq!(m.poll_timeout(), Some(Millis(KEEPALIVE)));
}

/// A stream this side sent on long ago and the peer never answered on (a
/// terminal's input without echo) does not make a new call look unanswered:
/// the call answered on its own stream needs no probe.
#[test]
fn an_old_unanswered_stream_does_not_hold_a_new_call() {
    let mut m = waiting_caller();
    // The old call gets its probe and the PONG: the link is fine.
    let opaque = probe_ping(&mut m);
    m.receive(&Frame::Pong { opaque }.encode(), Millis(PROBE + 10))
        .unwrap();
    // A new call, answered on its own stream 50 ms later.
    let t0 = 3_000;
    let s = m.open_stream(PriorityClass::Interactive, "rpc").unwrap();
    m.send(s, b"again").unwrap();
    while m.poll_transmit(Millis(t0)).is_some() {}
    let reply = Frame::Data {
        stream: s,
        payload: b"ok".to_vec(),
    }
    .encode();
    m.receive(&reply, Millis(t0 + 50)).unwrap();
    assert_eq!(
        m.poll_timeout(),
        Some(Millis(t0 + KEEPALIVE)),
        "a probe for an answered call"
    );
}

#[test]
fn a_timely_pong_keeps_the_call_open() {
    let mut m = waiting_caller();
    let opaque = probe_ping(&mut m);
    let pong = Frame::Pong { opaque }.encode();
    assert_eq!(
        m.receive(&pong, Millis(DUE - 1)).unwrap(),
        vec![MuxEvent::Pong {
            rtt_ms: DUE - 1 - PROBE
        }]
    );
    m.on_timeout(Millis(DUE)).unwrap();
    assert!(!m.is_closing());
    // Answered: no more probes until something else needs an answer.
    assert_eq!(m.poll_timeout(), Some(Millis(PROBE + KEEPALIVE)));
}

#[test]
fn a_late_pong_does_not_undo_the_close() {
    let mut m = waiting_caller();
    let opaque = probe_ping(&mut m);
    assert_eq!(
        m.on_timeout(Millis(DUE)),
        Err(unresponsive(Probe::Call, DUE))
    );
    let pong = Frame::Pong { opaque }.encode();
    assert_eq!(m.receive(&pong, Millis(DUE + 1)), Ok(Vec::new()));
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
    m.receive(&reply, Millis(DUE - 1)).unwrap();
    m.on_timeout(Millis(DUE)).unwrap();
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
/// host echoes what it receives on `rpc` streams, unless it holds its reply
/// (a long handler), and takes in `upload` streams without a word; it can
/// stop reading for a while (its app is busy: no credit goes back) and can
/// be paused (the machine stops: nothing is read, written or timed).
///
/// The caller's uplink can have a rate: frames go out one after another at
/// that rate, and the caller hands out frames only while its socket buffer
/// (`SNDBUF`) has room, as a writer blocked on a full socket does.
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
    /// Caller to host bytes per millisecond (`None`: no limit).
    up_rate: Option<u64>,
    /// When the uplink has sent everything handed to it.
    up_free: u64,
    /// Streams the host takes in without echoing.
    sinks: BTreeSet<u32>,
    /// Bytes taken in on them.
    uploaded: usize,
    /// The host reads nothing before this time (no credit goes back).
    host_reads_from: u64,
    unread: Vec<(StreamId, u64)>,
    /// The network carries nothing in this time, both ways ([`Stall`]).
    stall: Option<Stall>,
}

/// A time the network carries nothing, on a connection that lives on (Wi-Fi
/// roaming or fading). TCP sends lost bytes again after `rto_ms`, then after
/// twice that, and so on, so they arrive with the first try after `until`,
/// not at `until`; what was sent behind them waits for them.
#[derive(Clone, Copy)]
struct Stall {
    from: u64,
    until: u64,
    rto_ms: u64,
    /// When each direction first lost something: to the host, to the caller.
    lost_at: [Option<u64>; 2],
}

impl Stall {
    /// When bytes sent at `at` leave for good.
    fn sent(&mut self, direction: usize, at: u64) -> u64 {
        if at < self.from || (at >= self.until && self.lost_at[direction].is_none()) {
            return at;
        }
        let mut again = *self.lost_at[direction].get_or_insert(at);
        let mut wait = self.rto_ms;
        while again < self.until {
            again += wait;
            wait *= 2;
        }
        again.max(at)
    }
}

/// A socket buffer as large as Linux grows one (4 MiB): more than the
/// peer's credit ever lets the mux hand out.
const SNDBUF: u64 = 4 << 20;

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
            up_rate: None,
            up_free: 0,
            sinks: BTreeSet::new(),
            uploaded: 0,
            host_reads_from: 0,
            unread: Vec::new(),
            stall: None,
        }
    }

    /// `sent`, or later when the network is down then.
    fn leaves(&mut self, direction: usize, sent: u64) -> u64 {
        match &mut self.stall {
            Some(stall) => stall.sent(direction, sent),
            None => sent,
        }
    }

    /// Start an upload of `bytes` on a bulk stream.
    fn upload(&mut self, bytes: usize) {
        let s = self.c.open_stream(PriorityClass::Bulk, "upload").unwrap();
        self.c.send(s, &vec![7u8; bytes]).unwrap();
        self.c.finish(s).unwrap();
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
                            MuxEvent::StreamOpened { stream, label, .. } if label == "upload" => {
                                self.sinks.insert(stream.0);
                            }
                            MuxEvent::Data { stream, bytes } if self.sinks.contains(&stream.0) => {
                                self.uploaded += bytes.len();
                                self.unread.push((stream, bytes.len() as u64));
                            }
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
                if at >= self.host_reads_from {
                    for (stream, n) in std::mem::take(&mut self.unread) {
                        self.h.release(stream, n);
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
                    let sent = self.leaves(1, at);
                    self.to_c.push_back((sent + self.one_way, bytes));
                }
            }
            if self.c.poll_timeout().is_some_and(|t| t <= now) {
                self.c.on_timeout(now).map_err(fail(MuxRole::Caller))?;
            }
            loop {
                // A full socket takes nothing more: the writer waits.
                if let Some(rate) = self.up_rate {
                    if self.up_free.saturating_sub(at) * rate >= SNDBUF {
                        break;
                    }
                }
                let Some(bytes) = self.c.poll_transmit(now) else {
                    break;
                };
                if matches!(decode(&bytes), Frame::Ping { .. }) {
                    self.pings_from_caller += 1;
                }
                let sent = match self.up_rate {
                    Some(rate) => {
                        self.up_free = self.up_free.max(at) + (bytes.len() as u64).div_ceil(rate);
                        self.up_free
                    }
                    None => at,
                };
                let sent = self.leaves(0, sent);
                self.to_h.push_back((sent + self.one_way, bytes));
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

/// 1 Mbit/s caller to host: 125 bytes a millisecond.
const ONE_MBIT: u64 = 125;
const UPLOAD: usize = 4_500_000;

/// A 4.5 MB upload on a 1 Mbit/s uplink (about 36 s), with a quiet call
/// every 5 s on the same link. The PING a waiting call sends goes out behind
/// whatever the socket holds, but the host's CREDIT comes back every 64 KiB
/// it reads (about every 0.5 s here), and any frame answers a probe: the
/// check never trips, the upload and every call finish.
#[test]
fn a_bulk_upload_on_a_slow_uplink_does_not_trip_the_check() {
    let mut link = Link::new(20, 0);
    link.up_rate = Some(ONE_MBIT);
    link.upload(UPLOAD);
    let mut sent = Vec::new();
    for i in 0..10u8 {
        let request = [b'q', i];
        link.call(&request);
        sent.extend(request);
        let next = link.now + 5_000;
        link.run(next).unwrap();
    }
    assert_eq!(link.uploaded, UPLOAD, "the upload finished");
    assert_eq!(link.echoed, sent, "every quiet call was answered");
    caller_detects_a_paused_host(&mut link);
}

/// The same upload while the host's app stops reading for 10 s: no CREDIT
/// comes back, the caller's credit runs out and its socket drains, and the
/// probe's PONG (answered by the host's transport, not its app) gets back
/// within the wait. No trip; the upload finishes once the host reads again.
#[test]
fn a_receiver_that_stops_reading_does_not_trip_the_check() {
    let mut link = Link::new(20, 0);
    link.up_rate = Some(ONE_MBIT);
    link.upload(UPLOAD);
    link.run(5_000).unwrap();
    link.host_reads_from = 15_000;
    link.run(50_000).unwrap();
    assert_eq!(link.uploaded, UPLOAD, "the upload finished");
    assert!(link.pings_from_caller >= 1, "the stall was probed");
    caller_detects_a_paused_host(&mut link);
}

/// Four uploads at once on a 264 kbit/s uplink (33 bytes a millisecond):
/// four streams' credit, 1 MiB, waits in the socket, and the host's first
/// CREDIT comes only once 64 KiB of one stream got through, about 8 s in.
/// The probe's wait allows for that queue, so the check never trips, also
/// while the host's app stops reading for 10 s; a paused peer is still
/// noticed afterwards.
#[test]
fn several_uploads_on_a_very_slow_uplink_do_not_trip_the_check() {
    let mut link = Link::new(20, 0);
    link.up_rate = Some(33);
    for _ in 0..4 {
        link.upload(1_000_000);
    }
    link.call(b"quiet");
    link.run(40_000).unwrap();
    link.host_reads_from = 50_000;
    link.run(140_000).unwrap();
    assert_eq!(link.uploaded, 4_000_000, "every upload finished");
    assert_eq!(link.echoed, b"quiet");
    caller_detects_a_paused_host(&mut link);
}

/// The network between two healthy computers goes quiet for some seconds
/// (Wi-Fi) with a call waiting: the TCP connection survives, so the link
/// does too, and the call is answered. TCP's own wait between tries doubles,
/// so the answer can come well after the network is back: after 4 s of
/// nothing, at 6.2 s with a first retry after 200 ms (usual on Linux), at
/// 4.5 s with one after 300 ms (usual on Windows). Real timers vary. Checked
/// from a call and from the keepalive of a quiet link.
#[test]
fn a_short_network_stall_does_not_trip_the_check() {
    for rto_ms in [200, 300] {
        for down_ms in [2_000, 4_000, 6_000, 9_000] {
            for quiet in [false, true] {
                let mut link = Link::new(5, 0);
                link.call(b"warm up");
                link.run(1_000).unwrap();
                let from = if quiet { KEEPALIVE } else { link.now };
                link.stall = Some(Stall {
                    from,
                    until: from + down_ms,
                    rto_ms,
                    lost_at: [None, None],
                });
                let mut sent = b"warm up".to_vec();
                if !quiet {
                    link.call(b" in the stall");
                    sent.extend(b" in the stall");
                }
                let ran = link.run(from + 30_000);
                assert_eq!(
                    ran,
                    Ok(()),
                    "{down_ms} ms down, first retry after {rto_ms} ms, quiet {quiet}"
                );
                assert_eq!(link.echoed, sent);
                link.stall = None;
                caller_detects_a_paused_host(&mut link);
            }
        }
    }
}
