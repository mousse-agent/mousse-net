//! The punch attempt state machines (wire.md 14.2), caller and host side.
//!
//! Pure: the I/O layer feeds in the answer, received datagrams, the current
//! [`Millis`] and a random source for ping nonces, and sends the
//! [`Transmit`]s it gets back. Nothing here reads a clock or opens a socket.
//!
//! - Pings go out in waves at [`PING_WAVES_MS`] from the start of pinging,
//!   [`PING_SPACING_MS`] apart across targets: at most [`MAX_PINGS`] pings
//!   to the 8 candidates and [`MAX_LEARNED_PINGS`] to at most
//!   [`MAX_LEARNED`] learned tuples, [`MAX_TOTAL_PINGS`] in all, and at
//!   most as many acks per side. A repeated ping nonce is dropped.
//! - Every ping carries a fresh random nonce; an ack echoes it. A tuple is
//!   working only after return routability: this side pinged it with nonce
//!   N and a valid proof came back from it, in an ACK or a QUIC Initial.
//!   A ping alone never makes a tuple working.
//! - The source of a ping must pass the candidate rules
//!   ([`check_target`]) before it is acked, pinged back or learned.
//! - The caller's attempt ends [`ATTEMPT_DEADLINE_MS`] after the offer, or
//!   after [`NO_PATH_DEADLINE_MS`] with no pings when its observation failed
//!   and neither side has a LAN or global IPv6 candidate.
//! - The host keeps at most [`MAX_ARMED`] armed attempts, one per grant
//!   and none within [`GRANT_COOLDOWN_MS`] of the grant's last one unless
//!   that one won, each for
//!   [`ARMED_EXPIRY_MS`] after its answer, dropped at once when its grant
//!   is removed, its relayed connection closes, or it wins.

use std::net::SocketAddr;

use rand_core::CryptoRng;
use subtle::ConstantTimeEq;

use super::candidate::{
    check_candidate, check_target, filter_candidates, loopback_lan, Candidate, CandidateDrop,
    LanScope, MAX_CANDIDATES,
};
use super::classify::AddrClass;
use super::message::{Answer, AnswerStatus, AttemptSecret, Offer, OuterPin, PunchAttemptId};
use super::packet::{
    peek_attempt, InitialProof, PacketKind, PunchKeys, PunchPacket, PunchRole, PUNCH_NONCE_LEN,
    PUNCH_PACKET_LEN,
};
use crate::grants::GrantId;
use crate::time::Millis;
use crate::ConnectionId;

/// Ping wave offsets from the start of pinging, in milliseconds.
pub const PING_WAVES_MS: [u64; 7] = [0, 100, 250, 500, 900, 1400, 2000];

/// Spacing between the pings of one wave to successive targets.
pub const PING_SPACING_MS: u64 = 20;

/// Most pings one side sends to advertised candidates in one attempt.
pub const MAX_PINGS: usize = MAX_CANDIDATES * PING_WAVES_MS.len();

/// Most learned tuples (sources of valid pings that are not candidates)
/// one attempt pings, in slots of their own beyond the 8 candidates.
pub const MAX_LEARNED: usize = 2;

/// Most pings to learned tuples (ping-backs and their waves).
pub const MAX_LEARNED_PINGS: usize = MAX_LEARNED * PING_WAVES_MS.len();

/// Most pings one side sends in one attempt, all targets together (70);
/// also the most acks it sends and the most ping nonces it remembers.
pub const MAX_TOTAL_PINGS: usize = MAX_PINGS + MAX_LEARNED_PINGS;

/// After an attempt is armed for a grant, the next one for the same grant
/// is refused `busy` until this long after the earlier one was armed: its
/// armed lifetime plus a backoff of the same length.
pub const GRANT_COOLDOWN_MS: u64 = 2 * ARMED_EXPIRY_MS;

/// The caller's hard deadline, from the offer.
pub const ATTEMPT_DEADLINE_MS: u64 = 4000;

/// When an attempt with no possible path ends, from the offer.
pub const NO_PATH_DEADLINE_MS: u64 = 1000;

/// How long the host keeps an attempt armed after its answer.
pub const ARMED_EXPIRY_MS: u64 = 5000;

/// Most armed attempts per host endpoint. A source tuple works for at most
/// one of them.
pub const MAX_ARMED: usize = 4;

/// What a busy host tells the caller to wait, in seconds.
pub const BUSY_RETRY_AFTER_SECS: u64 = 5;

/// Most QUIC connects a caller runs in parallel: the first working tuples.
pub const MAX_PARALLEL_CONNECTS: usize = 3;

/// One datagram to send.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Transmit {
    /// Where to.
    pub to: SocketAddr,
    /// A sealed punch packet.
    pub packet: [u8; PUNCH_PACKET_LEN],
}

/// What one side knows about its own network when an attempt starts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalView {
    /// The relay observed this side's public UDP address.
    pub observed: bool,
    /// This side's `lan` way and LAN interfaces: a peer's `lan` address is
    /// pinged only when the way is on and the address is on-link.
    pub lan: LanScope,
}

/// What a received datagram did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PacketOutcome {
    /// An ack to send, for a valid ping.
    pub reply: Option<Transmit>,
    /// A ping back to a new source, to prove it.
    pub ping_back: Option<Transmit>,
    /// A tuple that became working with this datagram (return routability
    /// proved).
    pub learned: Option<SocketAddr>,
}

/// Why an attempt ended without a direct path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PunchFailure {
    /// The hard deadline passed.
    Deadline,
    /// Observation failed and neither side has a LAN candidate.
    NoPath,
    /// The host answered with a status other than go: its code.
    Refused(u64),
    /// The answer named another attempt.
    WrongAttempt,
}

/// Where a caller's attempt stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttemptStatus {
    /// Waiting for the answer, or pinging.
    Running,
    /// A QUIC path through a working tuple won.
    Won,
    /// Ended without a direct path; stay on the relay.
    Failed(PunchFailure),
}

/// A candidate that may work with no relay observation: an eligible
/// (candidate rules of wire.md 14.1) LAN address or global IPv6 address.
fn path_without_observation(c: Candidate, lan: &LanScope) -> bool {
    if loopback_lan(c, lan).is_some() {
        return true;
    }
    match check_candidate(c) {
        Ok((_, AddrClass::Lan)) => true,
        Ok((c, AddrClass::Public)) => c.ip.is_ipv6(),
        _ => false,
    }
}

/// This side's own candidates, capped at [`MAX_CANDIDATES`]. Without an
/// observation, an eligible LAN or global IPv6 candidate past the cap takes
/// the last place, so the cap never removes the only usable path.
fn cap_own(candidates: &[Candidate], observed: bool, lan: &LanScope) -> Vec<Candidate> {
    let mut out: Vec<Candidate> = candidates.iter().take(MAX_CANDIDATES).copied().collect();
    if !observed && !out.iter().any(|c| path_without_observation(*c, lan)) {
        let later = candidates
            .iter()
            .skip(MAX_CANDIDATES)
            .find(|c| path_without_observation(**c, lan));
        if let (Some(&c), Some(last)) = (later, out.last_mut()) {
            *last = c;
        }
    }
    out
}

/// Most proven tuples one attempt keeps: every candidate and learned slot.
/// The driver runs at most [`MAX_PARALLEL_CONNECTS`] QUIC handshakes at a
/// time from this list and moves to the next one when a handshake fails.
pub const MAX_WORKING: usize = MAX_CANDIDATES + MAX_LEARNED;

fn normalize(addr: SocketAddr) -> SocketAddr {
    Candidate::new(addr).normalized().socket_addr()
}

/// One ping target: an advertised candidate or a learned tuple.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Slot {
    Advertised(usize),
    Learned(usize),
}

/// The ping schedule and packet handling one side runs.
#[derive(Debug)]
struct SentPing {
    to: SocketAddr,
    nonce: [u8; PUNCH_NONCE_LEN],
    at: Millis,
    rtt_ms: Option<u64>,
    initial: Option<InitialProof>,
}

#[derive(Debug)]
struct Pinger {
    role: PunchRole,
    attempt: PunchAttemptId,
    keys: PunchKeys,
    lan: LanScope,
    /// The peer's accepted candidates, at most [`MAX_CANDIDATES`].
    targets: Vec<SocketAddr>,
    /// Sources of valid pings that are no candidate, at most
    /// [`MAX_LEARNED`]; kept from before the answer too.
    learned: Vec<SocketAddr>,
    /// `(offset ms, slot)`, sorted by offset.
    schedule: Vec<(u64, Slot)>,
    next: usize,
    start: Option<Millis>,
    /// Every ping sent, with a normalized destination.
    sent: Vec<SentPing>,
    sent_advertised: usize,
    sent_learned: usize,
    /// Pings sent to each learned slot, ping-back included.
    learned_sent: Vec<usize>,
    acks: usize,
    /// Valid acks received (each echoing a ping this side sent).
    acks_in: usize,
    /// Pings sent, valid pings received and valid acks received, by the
    /// class of the peer's address ([`ByClass`]).
    sent_by: ByClass,
    pings_in_by: ByClass,
    acks_in_by: ByClass,
    /// Authentic pings of this attempt whose source the candidate rules
    /// refused: not answered.
    pings_refused: usize,
    /// Authentic acks of this attempt that echo no ping this side sent to
    /// the address they came from: not counted.
    acks_unmatched: usize,
    /// Nonces of the valid pings received: a repeat is dropped.
    seen: Vec<[u8; PUNCH_NONCE_LEN]>,
    working: Vec<SocketAddr>,
    initial_probes: Vec<(SocketAddr, InitialProof)>,
    learn_cap: usize,
}

fn wave_offsets() -> Vec<u64> {
    let mut waves = PING_WAVES_MS.to_vec();
    if cfg!(mousse_control = "punch-unbounded-packets") {
        // The control build keeps pinging every 500 ms past the last wave.
        let last = PING_WAVES_MS[PING_WAVES_MS.len() - 1];
        waves.extend((1..=8).map(|k| last + 500 * k));
    }
    waves
}

fn within(count: usize, cap: usize) -> bool {
    count < cap || cfg!(mousse_control = "punch-unbounded-packets")
}

impl Pinger {
    fn new(
        role: PunchRole,
        attempt: PunchAttemptId,
        keys: PunchKeys,
        lan: LanScope,
        learn_cap: usize,
    ) -> Self {
        Self {
            role,
            attempt,
            keys,
            lan,
            targets: Vec::new(),
            learned: Vec::new(),
            schedule: Vec::new(),
            next: 0,
            start: None,
            sent: Vec::new(),
            sent_advertised: 0,
            sent_learned: 0,
            learned_sent: Vec::new(),
            acks: 0,
            acks_in: 0,
            sent_by: ByClass::default(),
            pings_in_by: ByClass::default(),
            acks_in_by: ByClass::default(),
            pings_refused: 0,
            acks_unmatched: 0,
            seen: Vec::new(),
            working: Vec::new(),
            initial_probes: Vec::new(),
            learn_cap,
        }
    }

    /// The waves of `slot` (spaced as the `index`-th target) still ahead of
    /// `elapsed` ms.
    fn waves_for(index: usize, slot: Slot, after: Option<u64>) -> Vec<(u64, Slot)> {
        wave_offsets()
            .into_iter()
            .map(|w| w + PING_SPACING_MS * index as u64)
            .filter(|&at| after.is_none_or(|e| at > e))
            .map(|at| (at, slot))
            .collect()
    }

    /// Start pinging `targets` (already filtered) at `now`, and every tuple
    /// learned so far.
    fn begin(&mut self, targets: Vec<SocketAddr>, now: Millis) {
        let cap = if cfg!(mousse_control = "punch-unbounded-candidates") {
            usize::MAX
        } else {
            MAX_CANDIDATES
        };
        self.targets = targets.into_iter().take(cap).collect();
        // A learned tuple that is also a candidate is pinged as a candidate.
        let mut kept = Vec::new();
        let mut kept_sent = Vec::new();
        for (j, l) in self.learned.iter().enumerate() {
            if !self.targets.contains(l) {
                kept.push(*l);
                kept_sent.push(self.learned_sent.get(j).copied().unwrap_or(0));
            }
        }
        self.learned = kept;
        self.learned_sent = kept_sent;
        let mut schedule = Vec::new();
        for i in 0..self.targets.len() {
            schedule.extend(Self::waves_for(i, Slot::Advertised(i), None));
        }
        for j in 0..self.learned.len() {
            schedule.extend(Self::waves_for(
                self.targets.len() + j,
                Slot::Learned(j),
                None,
            ));
        }
        schedule.sort_by_key(|&(at, _)| at);
        self.schedule = schedule;
        self.next = 0;
        self.start = Some(now);
    }

    fn seal(&self, kind: PacketKind, nonce: [u8; PUNCH_NONCE_LEN]) -> [u8; PUNCH_PACKET_LEN] {
        PunchPacket {
            kind,
            role: self.role,
            nonce,
            attempt: self.attempt,
        }
        .seal(&self.keys)
    }

    /// A ping to `to` with a fresh nonce, if that slot kind's budget allows.
    fn ping<R: CryptoRng + ?Sized>(
        &mut self,
        rng: &mut R,
        to: SocketAddr,
        learned: bool,
        now: Millis,
    ) -> Option<Transmit> {
        if learned {
            if !within(self.sent_learned, MAX_LEARNED_PINGS) {
                return None;
            }
            self.sent_learned += 1;
        } else {
            if !within(self.sent_advertised, MAX_PINGS) {
                return None;
            }
            self.sent_advertised += 1;
        }
        let mut nonce = [0u8; PUNCH_NONCE_LEN];
        rng.fill_bytes(&mut nonce);
        self.sent.push(SentPing {
            to: normalize(to),
            nonce,
            at: now,
            rtt_ms: None,
            initial: (self.role == PunchRole::Host).then(|| self.keys.initial_proof(&nonce)),
        });
        self.sent_by.add(to);
        Some(Transmit {
            to,
            packet: self.seal(PacketKind::Ping, nonce),
        })
    }

    fn poll<R: CryptoRng + ?Sized>(&mut self, rng: &mut R, now: Millis) -> Vec<Transmit> {
        let Some(start) = self.start else {
            return Vec::new();
        };
        let mut out = Vec::new();
        while let Some(&(at, slot)) = self.schedule.get(self.next) {
            if start.plus(at) > now {
                break;
            }
            self.next += 1;
            let sent = match slot {
                Slot::Advertised(i) => self.ping(rng, self.targets[i], false, now),
                Slot::Learned(j) => {
                    // Seven pings per learned tuple, its ping-back included.
                    let per_tuple = self.learned_sent.get(j).copied().unwrap_or(0);
                    if within(per_tuple, PING_WAVES_MS.len()) {
                        let sent = self.ping(rng, self.learned[j], true, now);
                        if sent.is_some() {
                            self.learned_sent[j] += 1;
                        }
                        sent
                    } else {
                        None
                    }
                }
            };
            out.extend(sent);
        }
        out
    }

    fn next_ping(&self) -> Option<Millis> {
        let start = self.start?;
        self.schedule.get(self.next).map(|&(at, _)| start.plus(at))
    }

    /// A new source takes a learned slot and joins the remaining ping waves
    /// like a candidate, so a lost ping-back is retried (wire.md 14.2).
    /// Before the answer it waits for [`Pinger::begin`]. Returns whether it
    /// got a slot.
    fn learn_source(&mut self, source: SocketAddr, now: Millis) -> bool {
        if self.learned.len() >= MAX_LEARNED {
            return false;
        }
        let j = self.learned.len();
        self.learned.push(source);
        self.learned_sent.push(0);
        if let Some(start) = self.start {
            let index = self.targets.len() + j;
            let mut rest = self.schedule.split_off(self.next);
            rest.extend(Self::waves_for(
                index,
                Slot::Learned(j),
                Some(now.since(start)),
            ));
            rest.sort_by_key(|&(at, _)| at);
            self.schedule.extend(rest);
        }
        true
    }

    fn stats(&self, dropped: &[(CandidateDrop, usize)]) -> PingStats {
        PingStats {
            targets: self.targets.len(),
            dropped: dropped.to_vec(),
            pings_sent: self.sent.len(),
            pings_in: self.seen.len(),
            acks_in: self.acks_in,
            working: self.working.len(),
            acks_out: self.acks,
            sent_by: self.sent_by,
            pings_in_by: self.pings_in_by,
            acks_in_by: self.acks_in_by,
            pings_refused: self.pings_refused,
            acks_unmatched: self.acks_unmatched,
        }
    }

    fn on_packet<R: CryptoRng + ?Sized>(
        &mut self,
        rng: &mut R,
        from: SocketAddr,
        bytes: &[u8],
        now: Millis,
    ) -> PacketOutcome {
        let Ok(packet) = PunchPacket::open(bytes, &self.keys) else {
            return PacketOutcome::default();
        };
        if packet.attempt != self.attempt || packet.role == self.role {
            return PacketOutcome::default();
        }
        let mut outcome = PacketOutcome::default();
        match packet.kind {
            PacketKind::Ping => {
                // The source must pass the candidate rules before anything
                // is sent to it.
                let Ok((source, _)) = check_target(Candidate::new(from), &self.lan) else {
                    self.pings_refused = self.pings_refused.saturating_add(1);
                    return outcome;
                };
                // A repeated nonce is a replay (the peer draws a new one per
                // ping): it costs nothing. The peer sends at most
                // MAX_TOTAL_PINGS, so a full record drops the rest.
                if (self.seen.contains(&packet.nonce)
                    && !cfg!(mousse_control = "punch-replayed-pings"))
                    || !within(self.seen.len(), MAX_TOTAL_PINGS)
                {
                    return outcome;
                }
                self.seen.push(packet.nonce);
                let source = source.socket_addr();
                self.pings_in_by.add(source);
                if self.role == PunchRole::Caller
                    && self.initial_probes.len() < MAX_CANDIDATES + MAX_LEARNED
                    && !self.initial_probes.iter().any(|(addr, _)| *addr == source)
                {
                    self.initial_probes
                        .push((source, self.keys.initial_proof(&packet.nonce)));
                }
                if within(self.acks, MAX_TOTAL_PINGS) {
                    self.acks += 1;
                    outcome.reply = Some(Transmit {
                        to: from,
                        packet: self.seal(PacketKind::Ack, packet.nonce),
                    });
                }
                let known = self.working.contains(&source)
                    || self.targets.contains(&source)
                    || self.learned.contains(&source);
                if !known && self.learn_source(source, now) {
                    outcome.ping_back = self.ping(rng, from, true, now);
                    if outcome.ping_back.is_some() {
                        if let Some(n) = self.learned_sent.last_mut() {
                            *n += 1;
                        }
                    }
                }
            }
            PacketKind::Ack => {
                let from = normalize(from);
                let Some(sent) = self
                    .sent
                    .iter_mut()
                    .find(|ping| ping.to == from && ping.nonce == packet.nonce)
                else {
                    self.acks_unmatched = self.acks_unmatched.saturating_add(1);
                    return outcome;
                };
                self.acks_in = self.acks_in.saturating_add(1);
                self.acks_in_by.add(from);
                if !self.working.contains(&from) && self.working.len() < self.learn_cap {
                    self.working.push(from);
                    sent.rtt_ms = Some(now.since(sent.at));
                    outcome.learned = Some(from);
                }
            }
        }
        outcome
    }
}

/// The caller's side of one attempt.
#[derive(Debug)]
pub struct CallerAttempt {
    pinger: Pinger,
    /// When the offer went out: the 4 s deadline runs from here.
    started: Millis,
    /// Set when no offer was sent (no observation and no eligible LAN or
    /// global IPv6 candidate): the attempt ends at this time.
    no_path_end: Option<Millis>,
    host_pin: Option<OuterPin>,
    answered: bool,
    status: AttemptStatus,
    /// The host's candidates this side dropped, by reason.
    dropped: Vec<(CandidateDrop, usize)>,
}

impl CallerAttempt {
    /// Start an attempt (step 1 of wire.md 14.2) once observation ended
    /// at `now`; it began at `observing_since`. Draws the attempt id and
    /// secret and builds the offer. `candidates` are this side's own (only
    /// the first [`MAX_CANDIDATES`] are offered); `caller_pin` pins the
    /// outer key drawn for this attempt.
    ///
    /// If observation failed and no own candidate is an eligible LAN or
    /// global IPv6 address, there is no offer: the attempt ends with
    /// [`PunchFailure::NoPath`] [`NO_PATH_DEADLINE_MS`] after
    /// `observing_since`.
    pub fn start<R: CryptoRng + ?Sized>(
        rng: &mut R,
        observing_since: Millis,
        now: Millis,
        caller_pin: OuterPin,
        candidates: &[Candidate],
        view: LocalView,
    ) -> (Self, Option<Offer>) {
        let attempt = PunchAttemptId::generate(rng);
        let secret = AttemptSecret::generate(rng);
        let keys = PunchKeys::derive(&attempt, &secret);
        let candidates = cap_own(candidates, view.observed, &view.lan);
        let own_path = candidates
            .iter()
            .any(|c| path_without_observation(*c, &view.lan));
        let no_path = !view.observed && !own_path;
        let mut me = Self {
            pinger: Pinger::new(
                PunchRole::Caller,
                attempt,
                keys,
                view.lan.clone(),
                MAX_WORKING,
            ),
            started: now,
            no_path_end: no_path.then(|| observing_since.plus(NO_PATH_DEADLINE_MS)),
            host_pin: None,
            answered: false,
            status: AttemptStatus::Running,
            dropped: Vec::new(),
        };
        if no_path {
            me.check_time(now);
            return (me, None);
        }
        let offer = Offer {
            attempt,
            secret,
            caller_pin,
            candidates,
        };
        (me, Some(offer))
    }

    /// The attempt id.
    pub fn id(&self) -> PunchAttemptId {
        self.pinger.attempt
    }

    /// Where the attempt stands.
    pub fn status(&self) -> AttemptStatus {
        self.status
    }

    /// The host's outer pin, once a go answer arrived.
    pub fn host_pin(&self) -> Option<&OuterPin> {
        self.host_pin.as_ref()
    }

    /// The QUIC connect targets in the order they answered. At most [`MAX_WORKING`]. The driver runs at most
    /// [`MAX_PARALLEL_CONNECTS`] handshakes at a time and takes the next
    /// one when a handshake fails.
    pub fn working(&self) -> &[SocketAddr] {
        &self.pinger.working
    }

    /// A relayed candidate with a fresh authenticated host ping. The
    /// Initial can echo that challenge while ordinary pings keep probing.
    pub fn initial_probe(&self) -> Option<(SocketAddr, InitialProof)> {
        if self.status != AttemptStatus::Running {
            return None;
        }
        self.pinger
            .initial_probes
            .iter()
            .copied()
            .find(|(to, _)| self.pinger.targets.contains(to) && !self.pinger.working.contains(to))
    }

    /// RTT in milliseconds of the first matching ACK received on this tuple.
    pub fn punch_rtt_ms(&self, to: SocketAddr) -> Option<u64> {
        self.pinger
            .sent
            .iter()
            .filter(|ping| ping.to == to)
            .find_map(|ping| ping.rtt_ms)
    }

    /// The targets this attempt pings (the host's accepted candidates).
    pub fn targets(&self) -> &[SocketAddr] {
        &self.pinger.targets
    }

    /// What this attempt saw so far: counts only, for a diagnostic line.
    pub fn stats(&self) -> PingStats {
        self.pinger.stats(&self.dropped)
    }

    /// Whether the host's answer arrived.
    pub fn answered(&self) -> bool {
        self.answered
    }

    fn fail(&mut self, why: PunchFailure) {
        if self.status == AttemptStatus::Running {
            self.status = AttemptStatus::Failed(why);
        }
    }

    /// The host's answer arrived (step 3).
    pub fn on_answer(&mut self, answer: &Answer, now: Millis) {
        // The deadline is checked against the event's time first.
        self.check_time(now);
        if self.status != AttemptStatus::Running || self.answered || self.no_path_end.is_some() {
            return;
        }
        self.answered = true;
        if answer.attempt != self.pinger.attempt {
            self.fail(PunchFailure::WrongAttempt);
            return;
        }
        let AnswerStatus::Go {
            host_pin,
            candidates,
        } = &answer.status
        else {
            self.fail(PunchFailure::Refused(answer.status.code()));
            return;
        };
        let filtered = filter_candidates(candidates, &self.pinger.lan);
        self.dropped = count_drops(&filtered);
        let accepted = filtered.accepted;
        self.host_pin = Some(*host_pin);
        self.pinger.begin(
            accepted.into_iter().map(|(c, _)| c.socket_addr()).collect(),
            now,
        );
    }

    fn check_time(&mut self, now: Millis) {
        if let Some(end) = self.no_path_end {
            if now >= end {
                self.fail(PunchFailure::NoPath);
            }
        } else if now.since(self.started) >= ATTEMPT_DEADLINE_MS {
            self.fail(PunchFailure::Deadline);
        }
    }

    /// Pings due by `now`; also ends the attempt at its deadline.
    pub fn poll<R: CryptoRng + ?Sized>(&mut self, rng: &mut R, now: Millis) -> Vec<Transmit> {
        self.check_time(now);
        if self.status != AttemptStatus::Running {
            return Vec::new();
        }
        self.pinger.poll(rng, now)
    }

    /// A datagram whose byte 0 is `0x02` arrived from `from`.
    pub fn on_datagram<R: CryptoRng + ?Sized>(
        &mut self,
        rng: &mut R,
        from: SocketAddr,
        bytes: &[u8],
        now: Millis,
    ) -> PacketOutcome {
        self.check_time(now);
        if self.status != AttemptStatus::Running {
            return PacketOutcome::default();
        }
        self.pinger.on_packet(rng, from, bytes, now)
    }

    /// When to call [`CallerAttempt::poll`] next.
    pub fn next_wake(&self) -> Option<Millis> {
        if self.status != AttemptStatus::Running {
            return None;
        }
        let end = self
            .no_path_end
            .unwrap_or(self.started.plus(ATTEMPT_DEADLINE_MS));
        Some(self.pinger.next_ping().map_or(end, |p| p.min(end)))
    }

    /// A QUIC path through a working tuple passed the outer handshake and
    /// step 1 at `now`: the attempt is over. A path that completes at or
    /// after the deadline does not win; the attempt fails instead.
    pub fn won(&mut self, now: Millis) {
        self.check_time(now);
        if self.status == AttemptStatus::Running {
            self.status = AttemptStatus::Won;
        }
    }
}

/// What the host needs to answer one offer.
#[derive(Debug)]
pub struct ArmRequest<'a> {
    /// The decoded offer.
    pub offer: &'a Offer,
    /// The relayed connection the offer came on.
    pub conn: ConnectionId,
    /// The live grant that connection is bound to.
    pub grant: GrantId,
    /// The host's outer pin for this attempt.
    pub host_pin: OuterPin,
    /// The host's own candidates.
    pub candidates: &'a [Candidate],
    /// What the host knows about its own network.
    pub view: LocalView,
}

/// One armed attempt as the host's QUIC admission sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArmedInfo {
    /// The attempt.
    pub attempt: PunchAttemptId,
    /// The caller's outer pin: the outer handshake must present it.
    pub caller_pin: OuterPin,
    /// The relayed connection: the inner accept expects its caller.
    pub conn: ConnectionId,
    /// The grant.
    pub grant: GrantId,
}

#[derive(Debug)]
struct Armed {
    info: ArmedInfo,
    pinger: Pinger,
    expires: Millis,
    /// The caller's candidates the host dropped, by reason.
    dropped: Vec<(CandidateDrop, usize)>,
}

/// The host's armed attempts.
#[derive(Debug, Default)]
pub struct HostPunch {
    armed: Vec<Armed>,
    /// When each grant may arm again, and the attempt that set it; one
    /// entry per grant, pruned once passed.
    cooldown: Vec<(GrantId, Millis, PunchAttemptId)>,
    /// The last attempts that ended, newest last, at most [`MAX_ENDED`]:
    /// what each saw and how it ended, for [`HostPunch::report`].
    ended: Vec<(PunchAttemptId, PingStats, AttemptEnd)>,
}

/// Most ended attempts a host remembers for [`HostPunch::report`].
pub const MAX_ENDED: usize = 2 * MAX_ARMED;

/// What one side's pinging saw in one attempt: counts only, never an
/// address, so it may be logged.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PingStats {
    /// The peer's candidates this side accepted and pinged.
    pub targets: usize,
    /// The peer's candidates this side dropped, by reason, in first-seen
    /// order.
    pub dropped: Vec<(CandidateDrop, usize)>,
    /// Pings this side sent (to candidates and learned tuples).
    pub pings_sent: usize,
    /// Valid pings received from the peer (distinct nonces).
    pub pings_in: usize,
    /// Valid acks received for this side's pings.
    pub acks_in: usize,
    /// Tuples that proved return routability.
    pub working: usize,
    /// Acks this side sent for the peer's valid pings.
    pub acks_out: usize,
    /// Pings sent, by the class of the address they went to.
    pub sent_by: ByClass,
    /// Valid pings received, by the class of their source.
    pub pings_in_by: ByClass,
    /// Valid acks received, by the class of their source.
    pub acks_in_by: ByClass,
    /// Authentic pings of this attempt whose source the candidate rules
    /// refused (an address off this side's subnets, or of a forbidden
    /// class): received, never answered.
    pub pings_refused: usize,
    /// Authentic acks of this attempt that echo no ping this side sent to
    /// the address they came from (an answer from another address than
    /// the one pinged): received, not counted.
    pub acks_unmatched: usize,
}

/// A count per class of peer address: `lan` (private IPv4, or loopback
/// where it stands in for the LAN), `public` IPv4 and IPv6.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ByClass {
    /// Private (LAN) IPv4.
    pub lan: usize,
    /// Public IPv4.
    pub public: usize,
    /// IPv6.
    pub v6: usize,
}

impl ByClass {
    fn add(&mut self, addr: SocketAddr) {
        let ip = Candidate::new(addr).normalized().ip;
        let n = if ip.is_ipv6() {
            &mut self.v6
        } else if ip.is_loopback() || super::classify::classify(ip) == AddrClass::Lan {
            &mut self.lan
        } else {
            &mut self.public
        };
        *n = n.saturating_add(1);
    }
}

/// How a host's armed attempt ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttemptEnd {
    /// A QUIC path through it registered.
    Won,
    /// Its armed lifetime passed with no path.
    Expired,
    /// Its grant was removed.
    GrantRemoved,
    /// Its relayed connection closed.
    ConnectionClosed,
    /// Every attempt was cancelled (a network change, a suspend, the switch).
    Cancelled,
}

impl AttemptEnd {
    /// Stable snake_case name.
    pub fn name(self) -> &'static str {
        match self {
            Self::Won => "won",
            Self::Expired => "expired",
            Self::GrantRemoved => "grant_removed",
            Self::ConnectionClosed => "connection_closed",
            Self::Cancelled => "cancelled",
        }
    }
}

/// The dropped candidates of `filtered`, counted by reason.
fn count_drops(filtered: &super::candidate::Filtered) -> Vec<(CandidateDrop, usize)> {
    let mut out: Vec<(CandidateDrop, usize)> = Vec::new();
    for (_, why) in &filtered.dropped {
        match out.iter_mut().find(|(w, _)| w == why) {
            Some((_, n)) => *n += 1,
            None => out.push((*why, 1)),
        }
    }
    out
}

impl HostPunch {
    /// No attempt armed.
    pub fn new() -> Self {
        Self::default()
    }

    /// How many attempts are armed (after expiry at the last call).
    pub fn armed(&self) -> usize {
        self.armed.len()
    }

    fn expire(&mut self, now: Millis) {
        self.end_where(|a| now >= a.expires, AttemptEnd::Expired);
        self.cooldown.retain(|(_, until, _)| now < *until);
    }

    /// Disarm every attempt `gone` picks, remembering how each ended.
    fn end_where(&mut self, gone: impl Fn(&Armed) -> bool, how: AttemptEnd) {
        let mut i = 0;
        while i < self.armed.len() {
            if gone(&self.armed[i]) {
                let a = self.armed.remove(i);
                if self.ended.len() >= MAX_ENDED {
                    self.ended.remove(0);
                }
                self.ended
                    .push((a.info.attempt, a.pinger.stats(&a.dropped), how));
            } else {
                i += 1;
            }
        }
    }

    /// Cancel every armed attempt (a network change, a suspend, the
    /// switch) and forget the grants' cooldowns.
    pub fn cancel_all(&mut self) {
        self.end_where(|_| true, AttemptEnd::Cancelled);
        self.cooldown.clear();
    }

    /// What `attempt` saw so far and, once it ended, how (after expiry at
    /// `now`); `None` when it is neither armed nor among the last
    /// [`MAX_ENDED`] that ended.
    pub fn report(
        &mut self,
        attempt: PunchAttemptId,
        now: Millis,
    ) -> Option<(PingStats, Option<AttemptEnd>)> {
        self.expire(now);
        if let Some(a) = self.armed.iter().find(|a| a.info.attempt == attempt) {
            return Some((a.pinger.stats(&a.dropped), None));
        }
        self.ended
            .iter()
            .rev()
            .find(|(id, _, _)| *id == attempt)
            .map(|(_, stats, how)| (stats.clone(), Some(*how)))
    }

    /// Answer an offer (step 2): arm the attempt and start pinging the
    /// caller's accepted candidates at once, or refuse it.
    pub fn arm(&mut self, req: ArmRequest<'_>, now: Millis) -> Answer {
        self.expire(now);
        let attempt = req.offer.attempt;
        let answer = |status| Answer { attempt, status };
        // One attempt per grant at a time, and a cooldown that cancelling
        // and re-arming does not reset. The cooldown is reported first: it
        // is the earliest time this grant can arm.
        let unlimited = cfg!(mousse_control = "punch-grant-unlimited");
        let grant_busy = !unlimited && self.armed.iter().any(|a| a.info.grant == req.grant);
        let cooling = self
            .cooldown
            .iter()
            .find(|(g, _, _)| *g == req.grant && !unlimited);
        if let Some(&(_, until, _)) = cooling {
            return answer(AnswerStatus::Busy {
                retry_after: until.since(now).div_ceil(1000).max(1),
            });
        }
        if grant_busy
            || self.armed.len() >= MAX_ARMED
            || self.armed.iter().any(|a| a.info.attempt == attempt)
            // An attempt id names at most one cooldown, so a late win
            // clears only the wait its own attempt set.
            || self.cooldown.iter().any(|(_, _, a)| *a == attempt)
        {
            return answer(AnswerStatus::Busy {
                retry_after: BUSY_RETRY_AFTER_SECS,
            });
        }
        let own = cap_own(req.candidates, req.view.observed, &req.view.lan);
        let filtered = filter_candidates(&req.offer.candidates, &req.view.lan);
        let dropped = count_drops(&filtered);
        let accepted = filtered.accepted;
        let own_lan = own
            .iter()
            .any(|c| path_without_observation(*c, &req.view.lan));
        let peer_lan = accepted
            .iter()
            .any(|(c, _)| path_without_observation(*c, &req.view.lan));
        if !req.view.observed && !own_lan && !peer_lan {
            return answer(AnswerStatus::NoUdp);
        }
        let keys = PunchKeys::derive(&attempt, &req.offer.secret);
        let mut pinger = Pinger::new(PunchRole::Host, attempt, keys, req.view.lan, MAX_WORKING);
        pinger.begin(
            accepted.into_iter().map(|(c, _)| c.socket_addr()).collect(),
            now,
        );
        self.cooldown
            .push((req.grant, now.plus(GRANT_COOLDOWN_MS), attempt));
        self.armed.push(Armed {
            info: ArmedInfo {
                attempt,
                caller_pin: req.offer.caller_pin,
                conn: req.conn,
                grant: req.grant,
            },
            pinger,
            expires: now.plus(ARMED_EXPIRY_MS),
            dropped,
        });
        answer(AnswerStatus::Go {
            host_pin: req.host_pin,
            candidates: own,
        })
    }

    /// Pings due by `now`, across every armed attempt.
    pub fn poll<R: CryptoRng + ?Sized>(&mut self, rng: &mut R, now: Millis) -> Vec<Transmit> {
        self.expire(now);
        let mut out = Vec::new();
        for a in &mut self.armed {
            out.extend(a.pinger.poll(rng, now));
        }
        out
    }

    /// When to call [`HostPunch::poll`] next.
    pub fn next_wake(&self) -> Option<Millis> {
        self.armed
            .iter()
            .map(|a| a.pinger.next_ping().map_or(a.expires, |p| p.min(a.expires)))
            .min()
    }

    /// A datagram whose byte 0 is `0x02` arrived from `from`. Unknown,
    /// expired or forged packets and the host's own role are dropped.
    pub fn on_datagram<R: CryptoRng + ?Sized>(
        &mut self,
        rng: &mut R,
        from: SocketAddr,
        bytes: &[u8],
        now: Millis,
    ) -> PacketOutcome {
        self.expire(now);
        let Some(id) = peek_attempt(bytes) else {
            return PacketOutcome::default();
        };
        // One attempt per tuple: a source already working for another live
        // attempt is not served for this one.
        let source = normalize(from);
        if self
            .armed
            .iter()
            .any(|a| a.info.attempt != id && a.pinger.working.contains(&source))
        {
            return PacketOutcome::default();
        }
        match self.armed.iter_mut().find(|a| a.info.attempt == id) {
            Some(a) => a.pinger.on_packet(rng, from, bytes, now),
            None => PacketOutcome::default(),
        }
    }

    /// Accept a host challenge echoed in a QUIC Initial from its exact tuple.
    pub fn prove_initial(
        &mut self,
        from: SocketAddr,
        proof: InitialProof,
        now: Millis,
    ) -> Option<ArmedInfo> {
        self.expire(now);
        let from = normalize(from);
        if self.armed.iter().any(|a| a.pinger.working.contains(&from)) {
            return None;
        }
        let armed = self.armed.iter_mut().find(|a| {
            a.pinger.working.len() < a.pinger.learn_cap
                && a.pinger.sent.iter().any(|ping| {
                    ping.to == from
                        && ping
                            .initial
                            .is_some_and(|expected| bool::from(expected.ct_eq(&proof)))
                })
        })?;
        armed.pinger.working.push(from);
        Some(armed.info)
    }

    /// The armed attempt for which `from` is a working tuple, if any.
    /// QUIC packets from any other source
    /// are dropped (wire.md 14.2).
    pub fn punched(&self, from: SocketAddr, now: Millis) -> Option<ArmedInfo> {
        let from = normalize(from);
        self.armed
            .iter()
            .find(|a| now < a.expires && a.pinger.working.contains(&from))
            .map(|a| a.info)
    }

    /// The attempt won: disarm it.
    pub fn won(&mut self, attempt: PunchAttemptId) {
        // A win clears its grant's cooldown, so a quick return re-arms at
        // once; a lost or expired attempt keeps it. Keyed by the attempt,
        // so a win reported just after the attempt expired still counts.
        self.cooldown.retain(|(_, _, a)| *a != attempt);
        self.end_where(|a| a.info.attempt == attempt, AttemptEnd::Won);
    }

    /// A grant was removed: disarm its attempts.
    pub fn grant_removed(&mut self, grant: GrantId) {
        self.end_where(|a| a.info.grant == grant, AttemptEnd::GrantRemoved);
    }

    /// Cancel one armed attempt (for example when its peer's `quic://direct`
    /// route is removed on the host).
    pub fn cancel(&mut self, attempt: PunchAttemptId) {
        self.end_where(|a| a.info.attempt == attempt, AttemptEnd::Cancelled);
    }

    /// A relayed connection closed: disarm the attempts offered on it.
    pub fn connection_closed(&mut self, conn: ConnectionId) {
        self.end_where(|a| a.info.conn == conn, AttemptEnd::ConnectionClosed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::punch::candidate::LanInterface;
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng;

    fn addr(text: &str) -> SocketAddr {
        text.parse().expect("socket address")
    }

    fn cand(text: &str) -> Candidate {
        Candidate::new(addr(text))
    }

    fn rng() -> ChaCha20Rng {
        ChaCha20Rng::seed_from_u64(99)
    }

    fn open() -> LocalView {
        LocalView {
            observed: true,
            lan: LanScope {
                loopback: false,
                lan_way: true,
                interfaces: vec![LanInterface {
                    addr: "192.168.1.2".parse().expect("ip"),
                    prefix: 24,
                }],
            },
        }
    }

    fn blind() -> LocalView {
        LocalView {
            observed: false,
            ..open()
        }
    }

    fn eight() -> Vec<Candidate> {
        (1..=8).map(|i| cand(&format!("8.8.8.{i}:4000"))).collect()
    }

    fn start(view: LocalView, own: &[Candidate]) -> (CallerAttempt, Offer) {
        let mut rng = ChaCha20Rng::seed_from_u64(7);
        let (caller, offer) =
            CallerAttempt::start(&mut rng, Millis(0), Millis(0), OuterPin([1; 32]), own, view);
        (caller, offer.expect("an offer"))
    }

    fn go(offer: &Offer, candidates: Vec<Candidate>) -> Answer {
        Answer {
            attempt: offer.attempt,
            status: AnswerStatus::Go {
                host_pin: OuterPin([2; 32]),
                candidates,
            },
        }
    }

    fn arm(host: &mut HostPunch, offer: &Offer, own: &[Candidate], now: u64) -> Answer {
        arm_for(host, offer, own, now, 9)
    }

    fn arm_for(
        host: &mut HostPunch,
        offer: &Offer,
        own: &[Candidate],
        now: u64,
        grant: u64,
    ) -> Answer {
        host.arm(
            ArmRequest {
                offer,
                conn: ConnectionId(grant),
                grant: GrantId(grant),
                host_pin: OuterPin([2; 32]),
                candidates: own,
                view: open(),
            },
            Millis(now),
        )
    }

    #[test]
    fn an_initial_proof_is_bound_to_the_challenged_tuple_and_attempt() {
        let caller_addr = addr("8.8.4.4:4000");
        let host_addr = addr("9.9.9.9:4000");
        let (mut caller, offer) = start(open(), &[Candidate::new(caller_addr)]);
        let mut host = HostPunch::new();
        let answer = arm(&mut host, &offer, &[Candidate::new(host_addr)], 0);
        let mut rng = rng();
        let ping = host.poll(&mut rng, Millis(0))[0];
        let _ = caller.on_datagram(&mut rng, host_addr, &ping.packet, Millis(1));
        assert!(
            caller.initial_probe().is_none(),
            "the relayed answer is still required"
        );
        caller.on_answer(&answer, Millis(2));
        let (target, proof) = caller.initial_probe().expect("fresh host challenge");
        assert_eq!(target, host_addr);
        assert!(caller.working().is_empty());
        assert!(host
            .prove_initial(addr("8.8.4.4:4001"), proof, Millis(3))
            .is_none());
        let mut wrong = proof;
        wrong[0] ^= 1;
        assert!(host.prove_initial(caller_addr, wrong, Millis(3)).is_none());
        assert!(host.punched(caller_addr, Millis(3)).is_none());
        let armed = host.prove_initial(caller_addr, proof, Millis(4)).unwrap();
        assert_eq!(armed.attempt, offer.attempt);
        assert_eq!(host.punched(caller_addr, Millis(4)), Some(armed));
        assert!(host.prove_initial(caller_addr, proof, Millis(5)).is_none());
        assert!(host
            .prove_initial(caller_addr, proof, Millis(ARMED_EXPIRY_MS))
            .is_none());
    }

    /// Run a caller to its deadline, polling every millisecond.
    fn all_pings(attempt: &mut CallerAttempt) -> Vec<(u64, Transmit)> {
        let mut r = rng();
        let mut out = Vec::new();
        for t in 0..=ATTEMPT_DEADLINE_MS {
            out.extend(attempt.poll(&mut r, Millis(t)).into_iter().map(|x| (t, x)));
        }
        out
    }

    #[test]
    fn waves_follow_the_schedule_and_the_budget() {
        let (mut caller, offer) = start(open(), &[cand("8.8.4.4:4000")]);
        caller.on_answer(&go(&offer, eight()), Millis(0));
        let pings = all_pings(&mut caller);
        assert_eq!(pings.len(), MAX_PINGS);
        let first: Vec<u64> = pings
            .iter()
            .filter(|(_, x)| x.to == addr("8.8.8.1:4000"))
            .map(|(t, _)| *t)
            .collect();
        assert_eq!(first, PING_WAVES_MS);
        let last: Vec<u64> = pings
            .iter()
            .filter(|(_, x)| x.to == addr("8.8.8.8:4000"))
            .map(|(t, _)| *t)
            .collect();
        assert_eq!(last, PING_WAVES_MS.map(|w| w + 140));
        // Every ping has its own nonce.
        let mut nonces: Vec<[u8; 8]> = pings
            .iter()
            .map(|(_, x)| x.packet[8..16].try_into().expect("8 bytes"))
            .collect();
        nonces.sort_unstable();
        nonces.dedup();
        assert_eq!(nonces.len(), MAX_PINGS);
        assert_eq!(
            caller.status(),
            AttemptStatus::Failed(PunchFailure::Deadline)
        );
    }

    /// A caller ping with nonce `n`, sealed under the offer's keys.
    fn caller_ping(offer: &Offer, n: u64) -> [u8; PUNCH_PACKET_LEN] {
        PunchPacket {
            kind: PacketKind::Ping,
            role: PunchRole::Caller,
            nonce: n.to_be_bytes(),
            attempt: offer.attempt,
        }
        .seal(&PunchKeys::derive(&offer.attempt, &offer.secret))
    }

    #[test]
    fn acks_and_ping_backs_are_bounded_too() {
        let mut r = rng();
        let (_, offer) = start(open(), &[cand("8.8.4.4:4000")]);
        let mut host = HostPunch::new();
        arm(&mut host, &offer, &[cand("9.9.9.9:4000")], 0);
        let (mut acks, mut backs) = (0, 0);
        for i in 0..(MAX_TOTAL_PINGS + 10) {
            let from = addr(&format!("8.8.4.4:{}", 2000 + i));
            let out = host.on_datagram(&mut r, from, &caller_ping(&offer, i as u64), Millis(1));
            acks += usize::from(out.reply.is_some());
            backs += usize::from(out.ping_back.is_some());
        }
        assert_eq!(acks, MAX_TOTAL_PINGS);
        assert_eq!(backs, MAX_LEARNED);
        // Waves to the learned tuples stay within their own budget, and the
        // candidate's waves within theirs.
        let sent: Vec<Transmit> = (1..=ARMED_EXPIRY_MS)
            .flat_map(|t| host.poll(&mut r, Millis(t)))
            .collect();
        let to_candidate = sent.iter().filter(|x| x.to == addr("8.8.4.4:4000")).count();
        assert_eq!(to_candidate, PING_WAVES_MS.len());
        assert!(sent.len() - to_candidate + backs <= MAX_LEARNED_PINGS);
    }

    #[test]
    fn replayed_pings_cost_nothing() {
        let mut r = rng();
        let (_, offer) = start(open(), &[cand("8.8.4.4:4000")]);
        let mut host = HostPunch::new();
        arm(&mut host, &offer, &[cand("9.9.9.9:4000")], 0);
        let ping = caller_ping(&offer, 1);
        let first = host.on_datagram(&mut r, addr("8.8.4.4:5000"), &ping, Millis(1));
        assert!(first.reply.is_some() && first.ping_back.is_some());
        for port in 5000..5100 {
            let again =
                host.on_datagram(&mut r, addr(&format!("8.8.4.4:{port}")), &ping, Millis(2));
            assert_eq!(again, PacketOutcome::default());
        }
        // A fresh nonce still gets its ack.
        let fresh = host.on_datagram(
            &mut r,
            addr("8.8.4.4:5000"),
            &caller_ping(&offer, 2),
            Millis(3),
        );
        assert!(fresh.reply.is_some());
    }

    #[test]
    fn a_source_learned_before_the_answer_joins_the_waves() {
        let mut r = rng();
        let (mut caller, offer) = start(open(), &[cand("8.8.4.4:4000")]);
        let mut host = HostPunch::new();
        let answer = arm(&mut host, &offer, &[cand("9.9.9.9:4000")], 0);
        // The host's ping arrives from a port it did not advertise, before
        // the answer reaches the caller.
        let host_ping = host.poll(&mut r, Millis(0))[0];
        let real = addr("9.9.9.9:62000");
        let out = caller.on_datagram(&mut r, real, &host_ping.packet, Millis(5));
        assert!(out.reply.is_some());
        assert_eq!(out.ping_back.map(|x| x.to), Some(real));
        caller.on_answer(&answer, Millis(20));
        let to_real = (20..=ATTEMPT_DEADLINE_MS)
            .flat_map(|t| caller.poll(&mut r, Millis(t)))
            .filter(|x| x.to == real)
            .count();
        // Seven pings in all to the learned tuple, the ping-back included.
        assert_eq!(1 + to_real, PING_WAVES_MS.len());
    }

    #[test]
    fn a_learned_slot_is_kept_even_with_eight_candidates() {
        let mut r = rng();
        let (_, offer) = start(open(), &eight());
        let mut host = HostPunch::new();
        arm(&mut host, &offer, &[cand("9.9.9.9:4000")], 0);
        let out = host.on_datagram(
            &mut r,
            addr("8.8.8.1:61000"),
            &caller_ping(&offer, 1),
            Millis(150),
        );
        assert!(out.ping_back.is_some());
        let later = (151..=ARMED_EXPIRY_MS)
            .flat_map(|t| host.poll(&mut r, Millis(t)))
            .filter(|x| x.to == addr("8.8.8.1:61000"))
            .count();
        assert!(later >= 4, "{later}");
    }

    #[test]
    fn the_cap_keeps_an_eligible_path_without_observation() {
        let mut own: Vec<Candidate> = eight();
        own.push(cand("[2a01:4f8::9]:4000"));
        let (_, offer) = blind_start(&own, 0, 1000);
        let offer = offer.expect("the IPv6 candidate justifies an offer");
        assert_eq!(offer.candidates.len(), MAX_CANDIDATES);
        assert_eq!(offer.candidates[7], cand("[2a01:4f8::9]:4000"));
        // With an observation the plain first eight are kept.
        let (_, offer) = start(open(), &own);
        assert_eq!(offer.candidates, eight());
        // The host does the same instead of answering no UDP.
        let (_, offer) = start(open(), &[cand("8.8.4.4:4000")]);
        let mut host = HostPunch::new();
        let answer = host.arm(
            ArmRequest {
                offer: &offer,
                conn: ConnectionId(1),
                grant: GrantId(1),
                host_pin: OuterPin([2; 32]),
                candidates: &own,
                view: blind(),
            },
            Millis(0),
        );
        let AnswerStatus::Go { candidates, .. } = answer.status else {
            panic!("go expected, got {:?}", answer.status);
        };
        assert_eq!(candidates[7], cand("[2a01:4f8::9]:4000"));
    }

    #[test]
    fn every_proven_tuple_is_kept_not_only_three() {
        let mut r = rng();
        let (mut caller, offer) = start(open(), &[cand("8.8.4.4:4000")]);
        let mut host = HostPunch::new();
        let answer = arm(&mut host, &offer, &eight(), 0);
        caller.on_answer(&answer, Millis(0));
        let mut pings = Vec::new();
        for t in 0..=200 {
            pings.extend(caller.poll(&mut r, Millis(t)));
        }
        let mut seen = Vec::new();
        pings.retain(|p| {
            let new = !seen.contains(&p.to);
            seen.push(p.to);
            new
        });
        for p in &pings {
            let ack = host
                .on_datagram(&mut r, addr("8.8.4.4:4000"), &p.packet, Millis(201))
                .reply
                .expect("ack");
            caller.on_datagram(&mut r, p.to, &ack.packet, Millis(202));
        }
        assert_eq!(caller.working().len(), MAX_CANDIDATES);
    }

    #[test]
    fn a_cooling_grant_hears_its_cooldown_even_when_the_endpoint_is_full() {
        let mut rng = ChaCha20Rng::seed_from_u64(8);
        let offers: Vec<Offer> = (0..5)
            .map(|_| {
                CallerAttempt::start(
                    &mut rng,
                    Millis(0),
                    Millis(0),
                    OuterPin([1; 32]),
                    &[cand("8.8.4.4:4000")],
                    open(),
                )
                .1
                .expect("an offer")
            })
            .collect();
        let mut host = HostPunch::new();
        for (i, offer) in offers.iter().take(4).enumerate() {
            assert_eq!(arm_for(&mut host, offer, &[], 0, i as u64).status.code(), 0);
        }
        assert_eq!(
            arm_for(&mut host, &offers[4], &[], 1000, 0).status,
            AnswerStatus::Busy {
                retry_after: (GRANT_COOLDOWN_MS - 1000) / 1000
            }
        );
        assert_eq!(
            arm_for(&mut host, &offers[4], &[], 1000, 7).status,
            AnswerStatus::Busy {
                retry_after: BUSY_RETRY_AFTER_SECS
            }
        );
    }

    #[test]
    fn one_attempt_per_grant_and_a_cooldown_across_attempts() {
        let mut rng = ChaCha20Rng::seed_from_u64(5);
        let offers: Vec<Offer> = (0..3)
            .map(|_| {
                CallerAttempt::start(
                    &mut rng,
                    Millis(0),
                    Millis(0),
                    OuterPin([1; 32]),
                    &[cand("8.8.4.4:4000")],
                    open(),
                )
                .1
                .expect("an offer")
            })
            .collect();
        let mut host = HostPunch::new();
        assert_eq!(arm_for(&mut host, &offers[0], &[], 0, 3).status.code(), 0);
        // A second attempt for the same grant is busy while the first runs.
        assert_eq!(arm_for(&mut host, &offers[1], &[], 100, 3).status.code(), 1);
        // Cancelling does not reset the cooldown.
        host.connection_closed(ConnectionId(3));
        let busy = arm_for(&mut host, &offers[1], &[], 1000, 3);
        assert_eq!(
            busy.status,
            AnswerStatus::Busy {
                retry_after: (GRANT_COOLDOWN_MS - 1000) / 1000
            }
        );
        // Another grant is not affected.
        assert_eq!(
            arm_for(&mut host, &offers[2], &[], 1000, 4).status.code(),
            0
        );
        // After the cooldown the grant may try again.
        assert_eq!(
            arm_for(&mut host, &offers[1], &[], GRANT_COOLDOWN_MS, 3)
                .status
                .code(),
            0
        );
    }

    #[test]
    fn a_won_punch_re_arms_at_once_and_a_lost_one_waits() {
        let mut rng = ChaCha20Rng::seed_from_u64(6);
        let offers: Vec<Offer> = (0..4)
            .map(|_| {
                CallerAttempt::start(
                    &mut rng,
                    Millis(0),
                    Millis(0),
                    OuterPin([1; 32]),
                    &[cand("8.8.4.4:4000")],
                    open(),
                )
                .1
                .expect("an offer")
            })
            .collect();
        let mut host = HostPunch::new();
        // Grant 3 wins: its next attempt arms at once.
        assert_eq!(arm_for(&mut host, &offers[0], &[], 0, 3).status.code(), 0);
        host.won(offers[0].attempt);
        assert_eq!(
            arm_for(&mut host, &offers[1], &[], 1000, 3).status.code(),
            0
        );
        // Grant 4 expires with no path: its next attempt still waits.
        assert_eq!(arm_for(&mut host, &offers[2], &[], 0, 4).status.code(), 0);
        let busy = arm_for(&mut host, &offers[3], &[], ARMED_EXPIRY_MS, 4);
        assert_eq!(
            busy.status,
            AnswerStatus::Busy {
                retry_after: (GRANT_COOLDOWN_MS - ARMED_EXPIRY_MS) / 1000
            }
        );
        // A win reported just after its attempt expired still clears the
        // wait (grant 3's second attempt, armed at 1000).
        let late = 1000 + ARMED_EXPIRY_MS;
        assert_eq!(host.armed(), 1);
        host.poll(&mut rng, Millis(late));
        assert_eq!(host.armed(), 0);
        host.won(offers[1].attempt);
        assert_eq!(
            arm_for(&mut host, &offers[0], &[], late + 1, 3)
                .status
                .code(),
            0
        );
        // A reused attempt id is refused while its cooldown lives, so a
        // late win for it cannot clear another grant's wait.
        assert_eq!(
            arm_for(&mut host, &offers[0], &[], late + 2, 5)
                .status
                .code(),
            1
        );
    }

    #[test]
    fn caller_and_host_learn_each_other_by_return_routability() {
        let mut r = rng();
        let (mut caller, offer) = start(open(), &[cand("8.8.4.4:4000")]);
        let mut host = HostPunch::new();
        let answer = arm(&mut host, &offer, &[cand("9.9.9.9:4000")], 10);
        let host_pings = host.poll(&mut r, Millis(10));
        assert_eq!(host_pings.len(), 1);
        assert_eq!(host_pings[0].to, addr("8.8.4.4:4000"));
        caller.on_answer(&answer, Millis(30));
        let ping = caller.poll(&mut r, Millis(30))[0];
        assert_eq!(ping.to, addr("9.9.9.9:4000"));

        // A symmetric NAT gives the caller another port. Its ping alone
        // teaches the host nothing; the host acks and pings it back.
        let real = addr("8.8.4.4:61000");
        let out = host.on_datagram(&mut r, real, &ping.packet, Millis(31));
        assert_eq!(out.learned, None);
        assert_eq!(host.punched(real, Millis(31)), None);
        let ack = out.reply.expect("ack");
        assert_eq!(ack.to, real);
        assert_eq!(ack.packet[8..16], ping.packet[8..16]);
        let back = out.ping_back.expect("ping back");
        assert_eq!(back.to, real);

        // The host's ack echoes the caller's nonce from the pinged tuple.
        let got = caller.on_datagram(&mut r, addr("9.9.9.9:4000"), &ack.packet, Millis(40));
        assert_eq!(got.learned, Some(addr("9.9.9.9:4000")));
        assert_eq!(caller.working(), [addr("9.9.9.9:4000")]);
        assert_eq!(caller.punch_rtt_ms(addr("9.9.9.9:4000")), Some(10));

        // The caller acks the ping-back; the host learns the real port.
        let reply = caller
            .on_datagram(&mut r, addr("9.9.9.9:4000"), &back.packet, Millis(41))
            .reply
            .expect("caller ack");
        let out = host.on_datagram(&mut r, real, &reply.packet, Millis(42));
        assert_eq!(out.learned, Some(real));
        assert_eq!(
            host.punched(real, Millis(42)).expect("punched").caller_pin,
            OuterPin([1; 32])
        );

        // The caller's own ping reflected back is dropped.
        let own = caller.on_datagram(&mut r, addr("1.2.3.4:5000"), &ping.packet, Millis(43));
        assert_eq!(own, PacketOutcome::default());
        caller.won(Millis(43));
        assert_eq!(caller.status(), AttemptStatus::Won);
        host.won(offer.attempt);
        assert_eq!(host.punched(real, Millis(44)), None);
    }

    #[test]
    fn replayed_or_misdirected_acks_teach_nothing() {
        let mut r = rng();
        let (mut caller, offer) = start(open(), &[cand("8.8.4.4:4000")]);
        let mut host = HostPunch::new();
        let answer = arm(&mut host, &offer, &[cand("9.9.9.9:4000")], 0);
        caller.on_answer(&answer, Millis(0));
        let ping = caller.poll(&mut r, Millis(0))[0];
        let ack = host
            .on_datagram(&mut r, addr("8.8.4.4:4000"), &ping.packet, Millis(1))
            .reply
            .expect("ack");
        // The right ack from another source: never pinged with that nonce.
        let elsewhere = caller.on_datagram(&mut r, addr("7.7.7.7:4000"), &ack.packet, Millis(2));
        assert_eq!(elsewhere.learned, None);
        // An ack with a nonce never sent.
        let keys = PunchKeys::derive(&offer.attempt, &offer.secret);
        let made_up = PunchPacket {
            kind: PacketKind::Ack,
            role: PunchRole::Host,
            nonce: [0xee; 8],
            attempt: offer.attempt,
        }
        .seal(&keys);
        let out = caller.on_datagram(&mut r, addr("9.9.9.9:4000"), &made_up, Millis(3));
        assert_eq!(out, PacketOutcome::default());
        assert!(caller.working().is_empty());
        // A valid ping from the host marks nothing working either.
        let host_ping = PunchPacket {
            kind: PacketKind::Ping,
            role: PunchRole::Host,
            nonce: [1; 8],
            attempt: offer.attempt,
        }
        .seal(&keys);
        let out = caller.on_datagram(&mut r, addr("9.9.9.9:4000"), &host_ping, Millis(4));
        assert!(out.reply.is_some());
        assert_eq!(out.learned, None);
        assert!(caller.working().is_empty());
    }

    #[test]
    fn forged_pings_teach_nothing() {
        let mut r = rng();
        let (_, offer) = start(open(), &[cand("8.8.4.4:4000")]);
        let mut host = HostPunch::new();
        arm(&mut host, &offer, &[], 0);
        let wrong_keys = PunchKeys::derive(&offer.attempt, &AttemptSecret::from_bytes([0; 32]));
        let forged = PunchPacket {
            kind: PacketKind::Ping,
            role: PunchRole::Caller,
            nonce: [0; 8],
            attempt: offer.attempt,
        }
        .seal(&wrong_keys);
        let from = addr("6.6.6.6:4000");
        assert_eq!(
            host.on_datagram(&mut r, from, &forged, Millis(1)),
            PacketOutcome::default()
        );
        assert_eq!(host.punched(from, Millis(1)), None);
    }

    #[test]
    fn pings_from_forbidden_sources_get_nothing_back() {
        let mut r = rng();
        let (mut caller, offer) = start(open(), &[cand("8.8.4.4:4000")]);
        let mut host = HostPunch::new();
        let answer = arm(&mut host, &offer, &[cand("9.9.9.9:4000")], 0);
        caller.on_answer(&answer, Millis(0));
        let ping = caller.poll(&mut r, Millis(0))[0];
        for from in [
            "127.0.0.1:4000",
            "169.254.169.254:4000",
            "100.100.1.1:41641",
            "8.8.4.4:53",
            "8.8.4.4:11211",
            "10.9.9.9:4000",
        ] {
            let out = host.on_datagram(&mut r, addr(from), &ping.packet, Millis(1));
            assert_eq!(out, PacketOutcome::default(), "{from}");
        }
        // An on-link LAN source is fine.
        let out = host.on_datagram(&mut r, addr("192.168.1.7:4000"), &ping.packet, Millis(1));
        assert!(out.reply.is_some() && out.ping_back.is_some());
    }

    #[test]
    fn a_working_tuple_serves_one_attempt_only() {
        let mut r = rng();
        let mut host = HostPunch::new();
        let mut rng7 = ChaCha20Rng::seed_from_u64(3);
        let mut pair = Vec::new();
        for _ in 0..2 {
            let (mut caller, offer) = CallerAttempt::start(
                &mut rng7,
                Millis(0),
                Millis(0),
                OuterPin([1; 32]),
                &[cand("8.8.4.4:4000")],
                open(),
            );
            let offer = offer.expect("an offer");
            let grant = 10 + pair.len() as u64;
            let answer = arm_for(&mut host, &offer, &[cand("9.9.9.9:4000")], 0, grant);
            caller.on_answer(&answer, Millis(0));
            pair.push((caller, offer));
        }
        // The first attempt proves 8.8.4.4:61000 by a ping-back.
        let tuple = addr("8.8.4.4:61000");
        let ping = pair[0].0.poll(&mut r, Millis(0))[0];
        let back = host
            .on_datagram(&mut r, tuple, &ping.packet, Millis(1))
            .ping_back
            .expect("ping back");
        let reply = pair[0]
            .0
            .on_datagram(&mut r, addr("9.9.9.9:4000"), &back.packet, Millis(2))
            .reply
            .expect("ack");
        let out = host.on_datagram(&mut r, tuple, &reply.packet, Millis(3));
        assert_eq!(out.learned, Some(tuple));
        // A ping for the second attempt from the same tuple is dropped.
        let other = pair[1].0.poll(&mut r, Millis(0))[0];
        let out = host.on_datagram(&mut r, tuple, &other.packet, Millis(4));
        assert_eq!(out, PacketOutcome::default());
        assert_eq!(
            host.punched(tuple, Millis(4)).map(|i| i.attempt),
            Some(pair[0].1.attempt)
        );
    }

    #[test]
    fn host_armed_set_is_bounded_and_cancelled() {
        let mut host = HostPunch::new();
        let mut rng = ChaCha20Rng::seed_from_u64(1);
        let mut offers = Vec::new();
        for _ in 0..5 {
            let (_, offer) = CallerAttempt::start(
                &mut rng,
                Millis(0),
                Millis(0),
                OuterPin([1; 32]),
                &[cand("8.8.4.4:4000")],
                open(),
            );
            offers.push(offer.expect("an offer"));
        }
        let arm = |host: &mut HostPunch, i: usize, conn: u64, now: u64| {
            host.arm(
                ArmRequest {
                    offer: &offers[i],
                    conn: ConnectionId(conn),
                    grant: GrantId(conn),
                    host_pin: OuterPin([2; 32]),
                    candidates: &[],
                    view: open(),
                },
                Millis(now),
            )
            .status
            .code()
        };
        for i in 0..4 {
            assert_eq!(arm(&mut host, i, i as u64, 0), 0);
        }
        assert_eq!(arm(&mut host, 4, 4, 0), 1);
        host.grant_removed(GrantId(0));
        host.connection_closed(ConnectionId(1));
        assert_eq!(host.armed(), 2);
        assert_eq!(arm(&mut host, 4, 4, 0), 0);
        host.poll(&mut rng, Millis(ARMED_EXPIRY_MS));
        assert_eq!(host.armed(), 0);
    }

    fn blind_start(own: &[Candidate], since: u64, now: u64) -> (CallerAttempt, Option<Offer>) {
        let mut rng = ChaCha20Rng::seed_from_u64(7);
        CallerAttempt::start(
            &mut rng,
            Millis(since),
            Millis(now),
            OuterPin([1; 32]),
            own,
            blind(),
        )
    }

    #[test]
    fn no_observation_and_no_eligible_path_sends_no_offer_and_ends_at_one_second() {
        let mut r = rng();
        // Observation began at 100 and failed at 600: no offer, the end is
        // 1 s after observation began.
        let (mut caller, offer) = blind_start(&[cand("9.9.9.9:4000")], 100, 600);
        assert!(offer.is_none());
        assert_eq!(caller.next_wake(), Some(Millis(1100)));
        assert!(caller.poll(&mut r, Millis(1099)).is_empty());
        assert_eq!(caller.status(), AttemptStatus::Running);
        assert!(caller.poll(&mut r, Millis(1100)).is_empty());
        assert_eq!(caller.status(), AttemptStatus::Failed(PunchFailure::NoPath));

        // An ineligible LAN candidate (link-local, or a service port) is no
        // path either.
        for own in ["169.254.10.20:4000", "192.168.1.9:5353", "[fe80::1]:4000"] {
            let (_, offer) = blind_start(&[cand(own)], 0, 1000);
            assert!(offer.is_none(), "{own}");
        }

        // An eligible LAN or global IPv6 candidate of the caller's own
        // sends the offer and runs to the 4 s deadline.
        for own in ["192.168.1.9:4000", "[2a01:4f8::9]:4000"] {
            let (mut caller, offer) = blind_start(&[cand(own)], 0, 1000);
            assert!(offer.is_some(), "{own}");
            caller.poll(&mut r, Millis(2000));
            assert_eq!(caller.status(), AttemptStatus::Running, "{own}");
            assert_eq!(caller.next_wake(), Some(Millis(5000)), "{own}");
        }
    }

    #[test]
    fn deadlines_are_checked_against_the_event_time_first() {
        // An answer that arrives at the deadline does not start pinging.
        let (mut caller, offer) = start(open(), &[cand("8.8.4.4:4000")]);
        caller.on_answer(
            &go(&offer, vec![cand("9.9.9.9:4000")]),
            Millis(ATTEMPT_DEADLINE_MS),
        );
        assert_eq!(
            caller.status(),
            AttemptStatus::Failed(PunchFailure::Deadline)
        );
        assert!(caller.targets().is_empty());

        // A handshake completing just before the deadline wins.
        let (mut caller, offer) = start(open(), &[cand("8.8.4.4:4000")]);
        caller.on_answer(&go(&offer, vec![cand("9.9.9.9:4000")]), Millis(10));
        caller.won(Millis(3999));
        assert_eq!(caller.status(), AttemptStatus::Won);

        // One completing after it does not, even before any poll.
        let (mut caller, offer) = start(open(), &[cand("8.8.4.4:4000")]);
        caller.on_answer(&go(&offer, vec![cand("9.9.9.9:4000")]), Millis(10));
        caller.won(Millis(4001));
        assert_eq!(
            caller.status(),
            AttemptStatus::Failed(PunchFailure::Deadline)
        );
    }

    #[test]
    fn a_learned_source_joins_the_ping_waves() {
        let mut r = rng();
        let (mut caller, offer) = start(open(), &[cand("8.8.4.4:4000")]);
        let mut host = HostPunch::new();
        arm(&mut host, &offer, &[cand("9.9.9.9:4000")], 0);
        let answer = go(&offer, vec![cand("9.9.9.9:4000")]);
        caller.on_answer(&answer, Millis(0));
        let ping = caller.poll(&mut r, Millis(0))[0];
        let real = addr("8.8.4.4:61000");
        // The ping-back is lost; later waves retry it.
        assert!(host
            .on_datagram(&mut r, real, &ping.packet, Millis(150))
            .ping_back
            .is_some());
        let later: Vec<Transmit> = (151..=ARMED_EXPIRY_MS)
            .flat_map(|t| host.poll(&mut r, Millis(t)))
            .filter(|x| x.to == real)
            .collect();
        assert_eq!(later.len(), 5);
    }

    #[test]
    fn forbidden_and_off_link_candidates_are_never_pinged() {
        let (mut caller, offer) = start(open(), &[cand("8.8.4.4:4000")]);
        caller.on_answer(
            &go(
                &offer,
                vec![
                    cand("127.0.0.1:4000"),
                    cand("169.254.169.254:80"),
                    cand("100.100.100.100:4000"),
                    cand("10.0.0.1:5353"),
                    cand("10.0.0.1:4000"),
                    cand("192.168.2.1:4000"),
                ],
            ),
            Millis(0),
        );
        assert!(all_pings(&mut caller).is_empty());

        // With the lan way off, even an on-link LAN candidate is skipped.
        let mut view = open();
        view.lan.lan_way = false;
        let (mut caller, offer) = start(view, &[cand("8.8.4.4:4000")]);
        caller.on_answer(&go(&offer, vec![cand("192.168.1.9:4000")]), Millis(0));
        assert!(all_pings(&mut caller).is_empty());
    }

    #[test]
    fn refused_and_wrong_answers_end_the_attempt() {
        let (mut caller, offer) = start(open(), &[]);
        caller.on_answer(
            &Answer {
                attempt: offer.attempt,
                status: AnswerStatus::Busy { retry_after: 5 },
            },
            Millis(5),
        );
        assert_eq!(
            caller.status(),
            AttemptStatus::Failed(PunchFailure::Refused(1))
        );
        let (mut caller, _) = start(open(), &[]);
        caller.on_answer(
            &Answer {
                attempt: PunchAttemptId([0; 16]),
                status: AnswerStatus::Disabled,
            },
            Millis(5),
        );
        assert_eq!(
            caller.status(),
            AttemptStatus::Failed(PunchFailure::WrongAttempt)
        );
    }

    #[test]
    fn host_without_udp_says_so() {
        let (_, offer) = start(open(), &[cand("8.8.4.4:4000")]);
        let mut host = HostPunch::new();
        let answer = host.arm(
            ArmRequest {
                offer: &offer,
                conn: ConnectionId(1),
                grant: GrantId(1),
                host_pin: OuterPin([2; 32]),
                candidates: &[],
                view: blind(),
            },
            Millis(0),
        );
        assert_eq!(answer.status, AnswerStatus::NoUdp);
        assert_eq!(host.armed(), 0);
    }

    /// Each side's stats count what it saw: the caller drops the host's
    /// off-link LAN candidate and its own forbidden one by reason, counts
    /// its pings and the host's ack; the host counts the caller's ping.
    #[test]
    fn stats_count_drops_pings_and_acks() {
        let mut r = rng();
        let (mut caller, offer) = start(open(), &[cand("8.8.4.4:4000")]);
        let mut host = HostPunch::new();
        let answer = arm(&mut host, &offer, &[cand("9.9.9.9:4000")], 0);
        let AnswerStatus::Go { host_pin, .. } = answer.status else {
            panic!("{answer:?}")
        };
        // The host's list as the caller gets it: one public, one LAN on
        // another subnet, one tailnet.
        let answer = Answer {
            attempt: offer.attempt,
            status: AnswerStatus::Go {
                host_pin,
                candidates: vec![
                    cand("9.9.9.9:4000"),
                    cand("10.9.9.9:4000"),
                    cand("100.64.0.1:4000"),
                ],
            },
        };
        caller.on_answer(&answer, Millis(0));
        let ping = caller.poll(&mut r, Millis(0))[0];
        let ack = host
            .on_datagram(&mut r, addr("8.8.4.4:4000"), &ping.packet, Millis(1))
            .reply
            .expect("ack");
        caller.on_datagram(&mut r, addr("9.9.9.9:4000"), &ack.packet, Millis(2));
        let stats = caller.stats();
        assert_eq!(stats.targets, 1);
        assert_eq!(
            stats.dropped,
            vec![
                (CandidateDrop::OffLink, 1),
                (CandidateDrop::Class(AddrClass::Tailnet), 1)
            ]
        );
        assert_eq!((stats.pings_sent, stats.acks_in, stats.working), (1, 1, 1));
        assert_eq!(stats.pings_in, 0);
        let (host_stats, end) = host.report(offer.attempt, Millis(3)).expect("armed");
        assert_eq!(end, None);
        assert_eq!(host_stats.pings_in, 1);
        assert_eq!(host_stats.targets, 1);
    }

    /// An attempt's report stays after it ends, with how it ended: expired,
    /// won, cancelled.
    /// [`start`] with its own seed: a distinct attempt id.
    fn seeded(seed: u64, own: &[Candidate]) -> (CallerAttempt, Offer) {
        let mut rng = ChaCha20Rng::seed_from_u64(seed);
        let (caller, offer) = CallerAttempt::start(
            &mut rng,
            Millis(0),
            Millis(0),
            OuterPin([1; 32]),
            own,
            open(),
        );
        (caller, offer.expect("an offer"))
    }

    #[test]
    fn a_host_remembers_how_each_attempt_ended() {
        let mut host = HostPunch::new();
        let (_, expired) = seeded(1, &[cand("8.8.4.4:4000")]);
        arm_for(&mut host, &expired, &[cand("9.9.9.9:4000")], 0, 1);
        let (_, won) = seeded(2, &[cand("8.8.4.5:4000")]);
        arm_for(&mut host, &won, &[cand("9.9.9.9:4000")], 0, 2);
        let (_, cancelled) = seeded(3, &[cand("8.8.4.6:4000")]);
        arm_for(&mut host, &cancelled, &[cand("9.9.9.9:4000")], 0, 3);
        host.won(won.attempt);
        let end = |host: &mut HostPunch, id, at| host.report(id, Millis(at)).map(|(_, e)| e);
        assert_eq!(end(&mut host, won.attempt, 1), Some(Some(AttemptEnd::Won)));
        assert_eq!(end(&mut host, expired.attempt, 1), Some(None));
        host.cancel_all();
        assert_eq!(
            end(&mut host, cancelled.attempt, 1),
            Some(Some(AttemptEnd::Cancelled))
        );
        // Cancelled before it could expire.
        assert_eq!(
            end(&mut host, expired.attempt, ARMED_EXPIRY_MS),
            Some(Some(AttemptEnd::Cancelled))
        );
        // A cancel forgets the cooldowns, as a fresh machine did.
        let (_, next) = seeded(4, &[cand("8.8.4.4:4000")]);
        let again = arm_for(&mut host, &next, &[cand("9.9.9.9:4000")], 2, 1);
        assert!(matches!(again.status, AnswerStatus::Go { .. }), "{again:?}");
        host.report(next.attempt, Millis(ARMED_EXPIRY_MS + 2))
            .map(|(_, e)| assert_eq!(e, Some(AttemptEnd::Expired)))
            .expect("remembered");
        // At most MAX_ENDED are remembered.
        for i in 0..MAX_ENDED as u64 {
            let (_, o) = seeded(100 + i, &[cand("8.8.4.4:4000")]);
            arm_for(
                &mut host,
                &o,
                &[cand("9.9.9.9:4000")],
                20_000 * (i + 1),
                10 + i,
            );
            host.cancel_all();
        }
        assert!(host.report(won.attempt, Millis(400_000)).is_none());
    }

    /// The counters that tell "never received", "not answered" and "not
    /// counted" apart: a ping from a source the rules refuse is counted as
    /// refused and gets no ack; an authentic ack from an address that was
    /// not pinged is counted as unmatched and makes nothing working; each
    /// count is kept by the class of the peer address.
    #[test]
    fn refused_pings_and_unmatched_acks_are_counted_apart() {
        let mut r = rng();
        let (mut caller, offer) = start(open(), &[cand("8.8.4.4:4000")]);
        let mut host = HostPunch::new();
        let answer = arm(&mut host, &offer, &[cand("9.9.9.9:4000")], 0);
        caller.on_answer(&answer, Millis(0));
        let ping = caller.poll(&mut r, Millis(0))[0];
        // The host gets it from an address off its subnet: refused.
        let out = host.on_datagram(&mut r, addr("10.9.9.9:4000"), &ping.packet, Millis(1));
        assert_eq!(out, PacketOutcome::default());
        // From the address the caller offered: answered.
        let ack = host
            .on_datagram(&mut r, addr("8.8.4.4:4000"), &ping.packet, Millis(1))
            .reply
            .expect("ack");
        let (hs, _) = host.report(offer.attempt, Millis(2)).expect("armed");
        assert_eq!((hs.pings_refused, hs.pings_in, hs.acks_out), (1, 1, 1));
        assert_eq!(hs.pings_in_by.public, 1);
        // The caller gets that ack from another address than it pinged.
        caller.on_datagram(&mut r, addr("9.9.9.8:4000"), &ack.packet, Millis(3));
        let cs = caller.stats();
        assert_eq!((cs.acks_in, cs.acks_unmatched, cs.working), (0, 1, 0));
        // And from the one it pinged: counted.
        caller.on_datagram(&mut r, addr("9.9.9.9:4000"), &ack.packet, Millis(4));
        let cs = caller.stats();
        assert_eq!((cs.acks_in, cs.acks_unmatched, cs.working), (1, 1, 1));
        assert_eq!(cs.acks_in_by.public, 1);
        assert_eq!(cs.sent_by.public, 1);
    }

    /// What 14 sent, 7 received, 0 acks means. A caller keeps two of the
    /// host's candidates and pings each in all 7 waves (14); the host
    /// keeps one of the caller's and pings it in all 7 waves, which all
    /// arrive (7), each answered with an ack (7 sent). Three ways the
    /// caller's datagrams can fail give exactly that same caller-side
    /// result; only the host's own counts tell them apart:
    /// - never received: the host counts no ping from the caller;
    /// - received from an address the host never pinged (the caller's
    ///   route leaves from another interface): the host counts the pings
    ///   and pings back, and the caller's acks are `unmatched`;
    /// - refused by source (an address off the host's subnets): the host
    ///   counts them as `refused`, answers none and pings nothing back.
    #[test]
    fn fourteen_seven_zero_has_three_causes_only_the_host_tells_apart() {
        #[derive(Clone, Copy, Debug)]
        enum Way {
            Lost,
            OtherSource,
            RefusedSource,
        }
        let caller_at = addr("192.168.1.30:50000");
        let host_lan = cand("192.168.1.40:40000");
        let host_public = cand("9.9.9.9:40000");
        for way in [Way::Lost, Way::OtherSource, Way::RefusedSource] {
            let mut r = rng();
            let (mut caller, offer) = start(open(), &[Candidate::new(caller_at)]);
            let mut host = HostPunch::new();
            let mut answer = arm(&mut host, &offer, &[host_lan, host_public], 0);
            // The caller kept both host candidates as offered.
            if let AnswerStatus::Go { candidates, .. } = &mut answer.status {
                *candidates = vec![host_lan, host_public];
            }
            caller.on_answer(&answer, Millis(0));
            let source = match way {
                Way::Lost | Way::OtherSource => addr("192.168.1.31:50000"),
                Way::RefusedSource => addr("10.8.0.2:50000"),
            };
            for t in 0..=ATTEMPT_DEADLINE_MS {
                let now = Millis(t);
                for x in host.poll(&mut r, now) {
                    // Host to caller: always arrives (from the host's LAN
                    // address, as the caller pinged).
                    if x.to != caller_at {
                        continue;
                    }
                    let out = caller.on_datagram(&mut r, host_lan.socket_addr(), &x.packet, now);
                    if let (Some(ack), false) = (out.reply, matches!(way, Way::Lost)) {
                        host.on_datagram(&mut r, source, &ack.packet, now);
                    }
                }
                for x in caller.poll(&mut r, now) {
                    if !matches!(way, Way::Lost) {
                        host.on_datagram(&mut r, source, &x.packet, now);
                    }
                }
            }
            let cs = caller.stats();
            assert_eq!(
                (
                    cs.targets,
                    cs.pings_sent,
                    cs.pings_in,
                    cs.acks_out,
                    cs.acks_in
                ),
                (2, 14, 7, 7, 0),
                "{way:?}: {cs:?}"
            );
            assert_eq!(
                caller.status(),
                AttemptStatus::Failed(PunchFailure::Deadline)
            );
            let (hs, _) = host.report(offer.attempt, Millis(1)).expect("armed");
            match way {
                Way::Lost => assert_eq!(
                    (hs.pings_in, hs.acks_unmatched, hs.pings_refused),
                    (0, 0, 0)
                ),
                Way::OtherSource => {
                    assert_eq!(hs.pings_in, 14, "{hs:?}");
                    assert_eq!(hs.acks_unmatched, 7, "{hs:?}");
                    assert!(hs.pings_sent > 7, "pinged the other source back: {hs:?}");
                }
                Way::RefusedSource => {
                    assert_eq!(
                        (hs.pings_in, hs.pings_refused, hs.acks_out),
                        (0, 14, 0),
                        "{hs:?}"
                    );
                    assert_eq!(hs.acks_unmatched, 7, "{hs:?}");
                }
            }
        }
    }
}
