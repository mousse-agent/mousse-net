//! The `punch` drill: direct QUIC hole punching (Phase 7) in a seeded
//! datagram world.
//!
//! Two devices (in the `shared-ip` variants three: two hosts behind one NAT
//! box, called at once; and, in one variant, an attacker) sit behind NAT boxes with
//! seeded mapping and filtering behaviour (endpoint-independent,
//! address-dependent, address-and-port-dependent), a mapping timeout and
//! hairpinning on or off. Links add a seeded delay (so datagrams reorder) and,
//! in the lossy variants, loss; a device's UDP can be blocked outright. The
//! devices drive the real core machines: the relay's [`Relay`] answers
//! observe probes for the tokens its `SPLICED` handed out, and each side runs
//! [`CallerAttempt`] or [`HostPunch`] with the candidate rules of
//! [`check_target`]. QUIC is modelled as one long-header Initial from the
//! caller to a working tuple and its reply: the session counts as connected
//! when both crossed both NATs.
//!
//! Checked on every datagram and step:
//!
//! - no punch or QUIC datagram to an address the sender's candidate rules
//!   forbid;
//! - each side's pings and acks per attempt stay within the attempt's
//!   budget;
//! - the relay answers a probe only for a live token, at most once per
//!   nonce, and never with more bytes than the probe;
//! - no punch datagram outside its attempt's offer/answer exchange (before
//!   it, or after a grant removal disarmed it);
//! - every attempt has its verdict by its deadline, and, on loss-free
//!   runs, the verdict the NAT table of the design (§4.5) predicts;
//! - a caller's QUIC path completes only on a tuple that reaches the host
//!   it called.
//!
//! The devices' I/O layer is the drill's own; the planted bugs live there.
//!
//! [`Relay`]: mousse_net_core::relay::machine::Relay
//! [`CallerAttempt`]: mousse_net_core::punch::CallerAttempt
//! [`HostPunch`]: mousse_net_core::punch::HostPunch
//! [`check_target`]: mousse_net_core::punch::check_target

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use mousse_net_core::grants::GrantId;
use mousse_net_core::identity::SoftwareKey;
use mousse_net_core::punch::attempt::MAX_TOTAL_PINGS;
use mousse_net_core::punch::{
    check_target, peek_attempt, Answer, AnswerStatus, ArmRequest, AttemptStatus, CallerAttempt,
    Candidate, HostPunch, LanInterface, LanScope, LocalView, Offer, OuterPin, PunchAttemptId,
    PunchFailure, Transmit, PUNCH_MAGIC,
};
use mousse_net_core::relay::machine::{
    AuthorizedKey, ConnId, IpKey, Now, Output, Relay, RelayConfig,
};
use mousse_net_core::relay::observe::{self, ObserveKeys, OBSERVE_DATAGRAM_LEN};
use mousse_net_core::relay::{
    Binding, Class, RelayClientKey, RelayId, RelayLimits, RelayMessage, RELAY_VERSION_2,
};
use mousse_net_core::time::{Millis, UnixTime};
use mousse_net_core::ConnectionId;

use crate::sim::Sim;
use crate::{Bug, Invariant};

pub(crate) const PUNCH_VARIANTS: &[&str] = &[
    "cone-cone",
    "public-public",
    "symmetric-restricted",
    "cone-symmetric",
    "symmetric-symmetric",
    "symmetric-port-restricted",
    "same-lan",
    "same-lan-hairpin",
    "mapping-timeout",
    "blocked-no-path",
    "blocked-with-v6",
    "forged-probe",
    "stale-token",
    "v1-relay",
    "no-punch-peer",
    "candidate-flood",
    "revoke-mid-attempt",
    "network-change",
    "both-directions",
    "lossy",
    "offsite-overlap",
    "offsite-ad-restricted",
    "offsite-ad-port-restricted",
    "shared-ip",
    "shared-ip-symmetric",
    "shared-ip-same-port",
    "shared-ip-ad-port-restricted",
];

const WALL0: u64 = 1_790_000_000;
const RELAY_UDP: u16 = 3478;
const OBSERVE_TIMEOUT_MS: u64 = 1_000;
/// The caller's deadline from its offer, and the end of observation.
const ATTEMPT_MS: u64 = 4_000;
/// How long the drill runs past the last attempt's start.
const TAIL_MS: u64 = 3_000;
const QUIC_INITIAL: u8 = 0xc3;
const QUIC_LEN: usize = 1_200;
const MAX_CONNECTS: usize = 3;
const INITIAL_RTO_MS: u64 = 250;

fn relay_addr() -> SocketAddr {
    SocketAddr::from(([46, 3, 3, 3], RELAY_UDP))
}

/// How a NAT box picks or checks a mapping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// Endpoint-independent.
    Ei,
    /// Address-dependent.
    Ad,
    /// Address-and-port-dependent.
    Apd,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::Ei => "ei",
            Kind::Ad => "ad",
            Kind::Apd => "apd",
        }
    }

    /// The part of `remote` this kind keys on.
    fn key(self, remote: SocketAddr) -> Option<SocketAddr> {
        match self {
            Kind::Ei => None,
            Kind::Ad => Some(SocketAddr::new(remote.ip(), 0)),
            Kind::Apd => Some(remote),
        }
    }
}

struct Mapping {
    internal: SocketAddr,
    key: Option<SocketAddr>,
    port: u16,
    last: u64,
    /// Remotes this mapping sent to (for filtering).
    sent_to: Vec<SocketAddr>,
}

struct Nat {
    public: Ipv4Addr,
    mapping: Kind,
    filtering: Kind,
    timeout: u64,
    hairpin: bool,
    /// A new mapping keeps the internal port when no mapping uses it yet.
    preserve: bool,
    next_port: u16,
    maps: Vec<Mapping>,
}

impl Nat {
    fn live(&self, m: &Mapping, now: u64) -> bool {
        now < m.last.saturating_add(self.timeout)
    }

    /// Translate an outgoing datagram; returns the public source.
    fn outbound(
        &mut self,
        internal: SocketAddr,
        remote: SocketAddr,
        now: u64,
        keep_expired: bool,
    ) -> SocketAddr {
        let key = self.mapping.key(remote);
        let timeout = self.timeout;
        if !keep_expired {
            self.maps.retain(|m| now < m.last.saturating_add(timeout));
        }
        let i = match self
            .maps
            .iter()
            .position(|m| m.internal == internal && m.key == key)
        {
            Some(i) => i,
            None => {
                let wanted = internal.port();
                let port = if self.preserve && !self.maps.iter().any(|m| m.port == wanted) {
                    wanted
                } else {
                    let mut p = self.next_port;
                    while self.maps.iter().any(|m| m.port == p) {
                        p = p.wrapping_add(1).max(20_000);
                    }
                    self.next_port = p.wrapping_add(1).max(20_000);
                    p
                };
                self.maps.push(Mapping {
                    internal,
                    key,
                    port,
                    last: now,
                    sent_to: Vec::new(),
                });
                self.maps.len() - 1
            }
        };
        let m = &mut self.maps[i];
        m.last = now;
        if !m.sent_to.contains(&remote) {
            m.sent_to.push(remote);
        }
        SocketAddr::new(IpAddr::V4(self.public), m.port)
    }

    /// Let an incoming datagram to `port` from `remote` in; returns the
    /// internal address.
    fn inbound(
        &mut self,
        port: u16,
        remote: SocketAddr,
        now: u64,
        keep_expired: bool,
    ) -> Option<SocketAddr> {
        let filtering = self.filtering;
        let i = self.maps.iter().position(|m| m.port == port)?;
        if !keep_expired && !self.live(&self.maps[i], now) {
            return None;
        }
        let m = &mut self.maps[i];
        let allowed = match filtering {
            Kind::Ei => true,
            Kind::Ad => m.sent_to.iter().any(|r| r.ip() == remote.ip()),
            Kind::Apd => m.sent_to.contains(&remote),
        };
        allowed.then(|| {
            m.last = now;
            m.internal
        })
    }
}

/// One device's network place.
struct Node {
    name: &'static str,
    /// The UDP socket's IPv4 address (private behind a NAT).
    v4: SocketAddr,
    nat: Option<usize>,
    /// A global IPv6 socket, not behind any NAT.
    v6: Option<SocketAddr>,
    blocked: bool,
    lan_way: bool,
}

impl Node {
    fn lan(&self) -> LanScope {
        LanScope {
            lan_way: self.lan_way,
            loopback: false,
            interfaces: if self.nat.is_some() {
                vec![LanInterface {
                    addr: self.v4.ip(),
                    prefix: 24,
                }]
            } else {
                Vec::new()
            },
        }
    }
}

/// Where a datagram goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Dest {
    Node(usize),
    Relay,
    /// A public address: the receiving NAT (or the relay) is applied when
    /// the datagram arrives, not when it is sent.
    Public(SocketAddr),
}

struct Dgram {
    to: Dest,
    /// The source the receiver sees.
    from: SocketAddr,
    bytes: Vec<u8>,
}

/// What a send was, for the checks.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SendKind {
    Probe,
    Punch,
    Quic,
}

/// A device's observation through the relay.
struct Obs {
    keys: Option<ObserveKeys>,
    /// Every nonce sent: each resend draws a fresh one, so a probe an
    /// attacker replayed first cannot use up the answer.
    nonces: Vec<[u8; 16]>,
    started: u64,
    result: Option<SocketAddr>,
    done: bool,
}

/// The caller side of one attempt, as the drill's I/O layer holds it.
struct Calling {
    /// Who calls.
    caller: usize,
    /// Who is called.
    peer: usize,
    attempt: Option<CallerAttempt>,
    /// The attempt's deadline: offer + 4 s, or the end of observation.
    deadline: u64,
    dialed: Vec<SocketAddr>,
    /// When the Initials were last sent (QUIC retransmits them).
    last_initial: u64,
    refused: bool,
    /// Raw candidates of the host's answer (the `punch-raw-candidates` bug).
    raw: Vec<Candidate>,
    /// The QUIC connection completed.
    connected: bool,
    /// The tuple it completed on, and when.
    won_via: Option<(SocketAddr, u64)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Expect {
    Works,
    Fails,
    NoOffer,
    Refused,
    Any,
}

#[derive(Clone, Debug)]
enum Action {
    ObserveStart(usize),
    ObserveResend(usize),
    ObserveTimeout(usize),
    Offer {
        call: usize,
        bytes: Vec<u8>,
    },
    Answer {
        call: usize,
        bytes: Vec<u8>,
    },
    Refused {
        call: usize,
    },
    Revoke {
        host: usize,
    },
    NetChange {
        node: usize,
    },
    Forge,
    /// The drill's own check of an attempt's verdict at its deadline.
    Deadline {
        call: usize,
    },
    /// Mapping timeout: a datagram to a mapping idle past its timeout.
    Expired {
        node: usize,
    },
}

/// The relay box: a real [`Relay`] with one circuit spliced between the
/// caller and each host; each leg's `SPLICED` carries that device's observe
/// secret.
struct RelayBox {
    relay: Relay,
    /// Token id → whether its circuit is still open (as the drill knows).
    live: BTreeMap<[u8; 16], bool>,
    /// (token id, nonce) answered.
    answered: BTreeSet<([u8; 16], [u8; 16])>,
    /// Token id → keys, for the `relay-answers-dead-token` bug.
    keys: BTreeMap<[u8; 16], ObserveKeys>,
    /// The caller's leg of the first circuit, and that circuit's two tokens.
    caller_leg: u64,
    first_tokens: Vec<[u8; 16]>,
}

fn now_at(ms: u64) -> Now {
    Now {
        mono: Millis(ms),
        wall: UnixTime(WALL0 + ms / 1_000),
    }
}

impl RelayBox {
    /// Boot, register `hosts` hosts (devices 1, 2, ...), and splice one
    /// call from the caller (device 0) to each. Returns the box and each
    /// device's observe keys: the caller's from its first circuit (its
    /// public mapping toward the relay is the same for every token).
    fn boot(sim: &mut Sim, v2: bool, hosts: usize) -> (Self, Vec<Option<ObserveKeys>>) {
        let key = |sim: &mut Sim| SoftwareKey::generate(&mut sim.rng);
        let relay_key = key(sim);
        let targets: Vec<RelayClientKey> =
            (0..hosts).map(|_| RelayClientKey::new(key(sim))).collect();
        let caller = RelayClientKey::new(key(sim));
        let listed: Vec<AuthorizedKey> = targets
            .iter()
            .map(|t| AuthorizedKey::listed(t.fingerprint()))
            .collect();
        let mut relay = Relay::new(
            RelayConfig {
                relay_key: relay_key.public_key(),
                boot_id: [7; 16],
                limits: RelayLimits::DEFAULT,
            },
            &listed,
            &[],
        );
        relay.set_udp_port(Some(RELAY_UDP));
        let id = RelayId::of(&relay_key.public_key());
        let version = if v2 { RELAY_VERSION_2 } else { 1 };
        let mut bindings: BTreeMap<u64, Binding> = BTreeMap::new();
        let open = |relay: &mut Relay, sim: &mut Sim, conn: u64, version: u64| -> Binding {
            let exporter = [conn as u8; 32];
            let outs = relay.open_as(
                ConnId(conn),
                IpKey([conn as u8; 16]),
                exporter,
                version,
                now_at(0),
                &mut sim.rng,
            );
            let nonce = outs.iter().find_map(|o| match o {
                Output::Send { message, .. } => match RelayMessage::decode_as(message, version) {
                    Ok(RelayMessage::Hello { nonce, .. }) => Some(nonce),
                    _ => None,
                },
                _ => None,
            });
            let nonce = nonce.expect("RELAY_HELLO");
            Binding { nonce, exporter }
        };
        let send = |relay: &mut Relay, sim: &mut Sim, conn: u64, msg: &RelayMessage| {
            relay.receive(ConnId(conn), &msg.encode(), now_at(0), &mut sim.rng)
        };
        let decode = |outs: &[Output], conn: u64, version: u64| -> Vec<RelayMessage> {
            outs.iter()
                .filter_map(|o| match o {
                    Output::Send { conn: c, message } if c.0 == conn => {
                        RelayMessage::decode_as(message, version).ok()
                    }
                    _ => None,
                })
                .collect()
        };
        let mut keys = vec![None];
        let mut all = Vec::new();
        let mut first: Vec<[u8; 16]> = Vec::new();
        for (j, target) in targets.iter().enumerate() {
            // Caller keys are per pairing (relay.md): the first host keeps the
            // key drawn above, each further one gets its own.
            let caller = if j == 0 {
                caller.clone()
            } else {
                RelayClientKey::new(key(sim))
            };
            // Host j registers on `reg`, the caller calls on `call`, and the
            // host accepts on `accept`.
            let base = 10 * j as u64;
            let (reg, call, accept) = (base + 1, base + 2, base + 3);
            let b = open(&mut relay, sim, reg, 1);
            bindings.insert(reg, b);
            let msg = RelayMessage::Register {
                key: target.public_key(),
                proof: target.register_proof(&id, &bindings[&reg]),
                hosted: None,
            };
            send(&mut relay, sim, reg, &msg);
            let msg = RelayMessage::AllowSet {
                sequence: 1,
                callers: vec![caller.fingerprint()],
                invitations: vec![],
            };
            send(&mut relay, sim, reg, &msg);
            let handle = target.handle(&id);
            let b = open(&mut relay, sim, call, version);
            bindings.insert(call, b);
            let msg = RelayMessage::Call {
                handle,
                key: caller.public_key(),
                proof: caller.call_proof(&id, &handle, &bindings[&call], Class::Interactive),
                class: Class::Interactive,
            };
            let outs = send(&mut relay, sim, call, &msg);
            let circuit = decode(&outs, reg, 1)
                .into_iter()
                .find_map(|m| match m {
                    RelayMessage::Incoming { circuit, .. } => Some(circuit),
                    _ => None,
                })
                .expect("INCOMING");
            let b = open(&mut relay, sim, accept, version);
            bindings.insert(accept, b);
            let msg = RelayMessage::Accept {
                handle,
                circuit,
                proof: target.accept_proof(&id, &circuit, &bindings[&accept]),
            };
            let outs = send(&mut relay, sim, accept, &msg);
            let secret = |conn: u64| {
                decode(&outs, conn, version)
                    .into_iter()
                    .find_map(|m| match m {
                        RelayMessage::Spliced { observe } => observe,
                        _ => None,
                    })
                    .map(|s| s.keys())
            };
            let (mine, theirs) = (secret(call), secret(accept));
            if j == 0 {
                keys[0] = mine.clone();
                first = [&mine, &theirs]
                    .into_iter()
                    .flatten()
                    .map(|k| k.token_id)
                    .collect();
            }
            keys.push(theirs.clone());
            all.extend([mine, theirs]);
        }
        let mut b = Self {
            relay,
            live: BTreeMap::new(),
            answered: BTreeSet::new(),
            keys: BTreeMap::new(),
            caller_leg: 2,
            first_tokens: first,
        };
        for k in all.iter().flatten() {
            b.live.insert(k.token_id, true);
            b.keys.insert(k.token_id, k.clone());
        }
        (b, keys)
    }

    /// The caller's leg of the first circuit closes: that circuit and its
    /// two tokens die; other circuits' tokens live on.
    fn close_leg(&mut self, sim: &mut Sim) {
        let now = now_at(sim.now);
        self.relay
            .closed(ConnId(self.caller_leg), now, &mut sim.rng);
        for token in &self.first_tokens {
            if let Some(live) = self.live.get_mut(token) {
                *live = false;
            }
        }
    }
}

struct Drive<'a> {
    sim: &'a mut Sim,
    variant: &'static str,
    nodes: Vec<Node>,
    nats: Vec<Nat>,
    relay: RelayBox,
    obs: Vec<Obs>,
    /// Every call: the caller's side of its attempt.
    calls: Vec<Calling>,
    hosts: Vec<HostPunch>,
    /// Peer-without-punch hosts.
    no_punch: Vec<bool>,
    queue: BTreeMap<(u64, u64), Dgram>,
    actions: BTreeMap<(u64, u64), Action>,
    seq: u64,
    loss: u32,
    delay: (u64, u64),
    /// (node, attempt) pairs inside an offer/answer exchange.
    exchange: BTreeSet<(usize, PunchAttemptId)>,
    /// (node, attempt) → (pings, acks) sent.
    budget: BTreeMap<(usize, PunchAttemptId), (usize, usize)>,
    /// Attempt → the host that armed it and its caller's pin.
    armed_by: BTreeMap<PunchAttemptId, usize>,
    /// Per host: whether the caller's grant was removed, and when.
    revoked: Vec<Option<u64>>,
    /// (host, attempt) → tuple: Initials answered, handshake not done.
    admitting: BTreeMap<(usize, PunchAttemptId), SocketAddr>,
    /// The mapping-timeout check ran.
    expiry_checked: bool,
    /// The observed mapping the mapping-timeout check found expired.
    expired_mapping: Option<SocketAddr>,
    /// Per device: candidates beyond its real ones (candidate flood, an
    /// interface on another subnet).
    extra: Vec<Vec<Candidate>>,
    end: u64,
}

fn grant_of(caller: usize) -> GrantId {
    GrantId(10 + caller as u64)
}

impl<'a> Drive<'a> {
    fn failed(&self) -> bool {
        self.sim.check.violation.is_some()
    }

    fn at(&mut self, t: u64, action: Action) {
        self.seq += 1;
        self.actions.insert((t.max(self.sim.now), self.seq), action);
    }

    fn sim_delay(&mut self) -> u64 {
        let (lo, hi) = self.delay;
        self.sim.range(lo, hi)
    }

    // ---- network ----------------------------------------------------------

    /// Route a datagram from `node`'s socket `local` to `to`. `None` drops it.
    fn route(
        &mut self,
        node: usize,
        local: SocketAddr,
        to: SocketAddr,
    ) -> Option<(Dest, SocketAddr)> {
        let now = self.sim.now;
        if self.nodes[node].blocked {
            return None;
        }
        if to.is_ipv6() {
            if !local.is_ipv6() {
                return None;
            }
            let dst = self.nodes.iter().position(|n| n.v6 == Some(to))?;
            return (!self.nodes[dst].blocked).then_some((Dest::Node(dst), local));
        }
        if local.is_ipv6() {
            return None;
        }
        // Same LAN: straight to the other device behind the same box.
        if let Some(n) = self.nodes[node].nat {
            if let Some(dst) = self
                .nodes
                .iter()
                .position(|d| d.nat == Some(n) && d.v4 == to)
            {
                return (!self.nodes[dst].blocked).then_some((Dest::Node(dst), local));
            }
        }
        // Planted bug: the NAT box keeps mappings past their timeout.
        let keep = self.sim.bug(Bug::NatKeepsExpiredMappings);
        let src = match self.nodes[node].nat {
            Some(n) => {
                if IpAddr::V4(self.nats[n].public) == to.ip() && !self.nats[n].hairpin {
                    let _ = self.nats[n].outbound(local, to, now, keep);
                    return None;
                }
                self.nats[n].outbound(local, to, now, keep)
            }
            None => local,
        };
        Some((Dest::Public(to), src))
    }

    /// An incoming datagram from `src` to public address `to`.
    fn deliver_in(&mut self, src: SocketAddr, to: SocketAddr) -> Option<(Dest, SocketAddr)> {
        let now = self.sim.now;
        if to == relay_addr() {
            return Some((Dest::Relay, src));
        }
        if let Some(dst) = self
            .nodes
            .iter()
            .position(|d| d.nat.is_none() && d.v4 == to)
        {
            return (!self.nodes[dst].blocked).then_some((Dest::Node(dst), src));
        }
        let n = self
            .nats
            .iter()
            .position(|n| IpAddr::V4(n.public) == to.ip())?;
        let keep = self.sim.bug(Bug::NatKeepsExpiredMappings);
        let internal = self.nats[n].inbound(to.port(), src, now, keep)?;
        let dst = self
            .nodes
            .iter()
            .position(|d| d.nat == Some(n) && d.v4 == internal)?;
        (!self.nodes[dst].blocked).then_some((Dest::Node(dst), src))
    }

    fn enqueue(&mut self, to: Dest, from: SocketAddr, bytes: Vec<u8>) {
        if self.sim.chance(self.loss) {
            return;
        }
        let at = self.sim.now + self.sim_delay();
        self.seq += 1;
        self.queue.insert((at, self.seq), Dgram { to, from, bytes });
    }

    fn socket_for(&self, node: usize, to: SocketAddr) -> Option<SocketAddr> {
        if to.is_ipv6() {
            self.nodes[node].v6
        } else {
            Some(self.nodes[node].v4)
        }
    }

    /// Send from `node` to `to`, after the checks.
    fn send(&mut self, node: usize, to: SocketAddr, bytes: Vec<u8>, kind: SendKind) {
        if matches!(kind, SendKind::Punch | SendKind::Quic) {
            let lan = self.nodes[node].lan();
            if let Err(why) = check_target(Candidate::new(to), &lan) {
                self.sim.fail(
                    Invariant::PunchCandidateRules,
                    format!(
                        "{} sent a datagram to {to}, which its candidate rules drop ({})",
                        self.nodes[node].name,
                        why.name()
                    ),
                );
                return;
            }
        }
        if matches!(kind, SendKind::Punch | SendKind::Quic) {
            if let Some(why) = independently_forbidden(&self.nodes[node], to) {
                self.sim.fail(
                    Invariant::PunchCandidateRules,
                    format!(
                        "{} sent a datagram to {to}, which the drill's own rules forbid ({why})",
                        self.nodes[node].name
                    ),
                );
                return;
            }
        }
        if kind == SendKind::Punch {
            self.check_punch_send(node, &bytes);
        }
        let Some(local) = self.socket_for(node, to) else {
            return;
        };
        if let Some((dest, from)) = self.route(node, local, to) {
            self.enqueue(dest, from, bytes);
        }
    }

    fn check_punch_send(&mut self, node: usize, bytes: &[u8]) {
        let Some(attempt) = peek_attempt(bytes) else {
            return;
        };
        if !self.exchange.contains(&(node, attempt)) {
            self.sim.fail(
                Invariant::PunchInExchange,
                format!(
                    "{} sent a punch packet for {attempt:?} outside its offer/answer exchange",
                    self.nodes[node].name
                ),
            );
            return;
        }
        let entry = self.budget.entry((node, attempt)).or_insert((0, 0));
        if bytes[5] == 1 {
            entry.0 += 1;
        } else {
            entry.1 += 1;
        }
        let (pings, acks) = *entry;
        if pings > MAX_TOTAL_PINGS || acks > MAX_TOTAL_PINGS {
            self.sim.fail(
                Invariant::PunchBudget,
                format!(
                    "{} sent {pings} pings and {acks} acks for {attempt:?} (cap {MAX_TOTAL_PINGS} each)",
                    self.nodes[node].name
                ),
            );
        }
    }

    fn send_all(&mut self, node: usize, out: Vec<Transmit>) {
        for t in out {
            self.send(node, t.to, t.packet.to_vec(), SendKind::Punch);
        }
    }

    // ---- observation ------------------------------------------------------

    fn observe_start(&mut self, node: usize) {
        let now = self.sim.now;
        self.obs[node].done = false;
        self.obs[node].result = None;
        self.obs[node].nonces.clear();
        self.obs[node].started = now;
        self.sim.note(
            self.nodes[node].name,
            format_args!(
                "observe start{}",
                if self.obs[node].keys.is_some() {
                    ""
                } else {
                    " (no token)"
                }
            ),
        );
        self.observe_send(node);
        self.at(now + 300, Action::ObserveResend(node));
        self.at(now + 600, Action::ObserveResend(node));
        self.at(now + OBSERVE_TIMEOUT_MS, Action::ObserveTimeout(node));
    }

    fn observe_send(&mut self, node: usize) {
        if self.obs[node].done {
            return;
        }
        let mut nonce = [0u8; 16];
        rand_core::Rng::fill_bytes(&mut self.sim.rng, &mut nonce);
        if let Some(keys) = &self.obs[node].keys {
            let probe = observe::build_probe(keys, &nonce);
            self.obs[node].nonces.push(nonce);
            self.send(node, relay_addr(), probe.to_vec(), SendKind::Probe);
        }
    }

    fn observe_done(&mut self, node: usize, result: Option<SocketAddr>) {
        if self.obs[node].done {
            return;
        }
        self.obs[node].done = true;
        self.obs[node].result = result;
        match result {
            Some(a) => self
                .sim
                .note(self.nodes[node].name, format_args!("observed {a}")),
            None => self
                .sim
                .note(self.nodes[node].name, format_args!("observation failed")),
        }
        // Every call of this device starts at once on the one observation.
        for call in 0..self.calls.len() {
            let c = &self.calls[call];
            if c.caller == node && c.attempt.is_none() && c.deadline == 0 {
                self.start_attempt(call);
            }
        }
    }

    /// The relay got a datagram.
    fn at_relay(&mut self, from: SocketAddr, bytes: Vec<u8>) {
        let now = now_at(self.sim.now);
        let mut answer = self.relay.relay.observe(now, from, &bytes);
        let header = observe::parse_probe(&bytes);
        // Planted bug: the relay's I/O layer answers a known token itself
        // when the machine drops it.
        if answer.is_none() && self.sim.bug(Bug::RelayAnswersDeadToken) {
            if let Some(h) = header {
                if let Some(keys) = self.relay.keys.get(&h.token_id) {
                    answer = Some(observe::build_response(&keys.mac_key, &h.nonce, from));
                }
            }
        }
        let Some(resp) = answer else {
            return;
        };
        let Some(h) = header else {
            self.sim.fail(
                Invariant::RelayObserveLive,
                "the relay answered a datagram that is no probe".into(),
            );
            return;
        };
        if self.relay.live.get(&h.token_id) != Some(&true) {
            self.sim.fail(
                Invariant::RelayObserveLive,
                "the relay answered a probe for a token with no live circuit".into(),
            );
            return;
        }
        if !self.relay.answered.insert((h.token_id, h.nonce)) {
            self.sim.fail(
                Invariant::RelayObserveLive,
                "the relay answered one probe nonce twice".into(),
            );
            return;
        }
        if resp.len() > bytes.len() {
            self.sim.fail(
                Invariant::RelayObserveLive,
                format!("the relay answered {} bytes to {}", resp.len(), bytes.len()),
            );
            return;
        }
        self.enqueue(Dest::Public(from), relay_addr(), resp.to_vec());
    }

    // ---- attempts ---------------------------------------------------------

    fn candidates(&self, node: usize) -> Vec<Candidate> {
        let n = &self.nodes[node];
        let mut out = Vec::new();
        if n.lan_way && n.nat.is_some() {
            out.push(Candidate::new(n.v4));
        }
        if let Some(v6) = n.v6 {
            out.push(Candidate::new(v6));
        }
        if let Some(a) = self.obs[node].result {
            out.push(Candidate::new(a));
        }
        out.extend(self.extra[node].iter().copied());
        out
    }

    fn view(&self, node: usize) -> LocalView {
        LocalView {
            observed: self.obs[node].result.is_some(),
            lan: self.nodes[node].lan(),
        }
    }

    fn start_attempt(&mut self, c: usize) {
        let now = self.sim.now;
        let caller = self.calls[c].caller;
        let own = self.candidates(caller);
        let view = self.view(caller);
        let since = self.obs[caller].started;
        let (attempt, offer) = CallerAttempt::start(
            &mut self.sim.rng,
            Millis(since),
            Millis(now),
            OuterPin([caller as u8 + 1; 32]),
            &own,
            view,
        );
        let name = self.nodes[caller].name;
        let call = &mut self.calls[c];
        let peer = call.peer;
        match offer {
            None => {
                call.deadline = since + OBSERVE_TIMEOUT_MS;
                call.attempt = Some(attempt);
                self.sim
                    .note(name, format_args!("no eligible path: no offer"));
            }
            Some(offer) => {
                call.deadline = now + ATTEMPT_MS;
                self.exchange.insert((caller, offer.attempt));
                call.attempt = Some(attempt);
                self.sim.note(
                    name,
                    format_args!(
                        "offer {:?} to {} with {} candidates",
                        offer.attempt,
                        self.nodes[peer].name,
                        offer.candidates.len()
                    ),
                );
                let d = self.sim.range(30, 120);
                if self.no_punch[peer] {
                    self.at(now + 2 * d, Action::Refused { call: c });
                } else {
                    let bytes = offer.encode().expect("offer encodes").to_vec();
                    self.at(now + d, Action::Offer { call: c, bytes });
                }
            }
        }
        let deadline = self.calls[c].deadline;
        self.at(deadline, Action::Deadline { call: c });
        let end = deadline + TAIL_MS;
        self.end = self.end.max(end);
    }

    fn on_offer(&mut self, call: usize, bytes: Vec<u8>) {
        let now = self.sim.now;
        let (caller, host) = (self.calls[call].caller, self.calls[call].peer);
        // The host answers with its observation in hand (design §4.2).
        if !self.obs[host].done {
            let at = self.obs[host].started + OBSERVE_TIMEOUT_MS;
            self.at(at.max(now + 1), Action::Offer { call, bytes });
            return;
        }
        let Ok(offer) = Offer::decode(&bytes) else {
            return;
        };
        // A queued offer for a grant removed meanwhile is not armed: the
        // stream is reset, like on any connection whose grant is gone.
        if self.revoked[host].is_some() {
            let name = self.nodes[host].name;
            self.sim.note(
                name,
                format_args!("offer for a removed grant: stream reset"),
            );
            self.at(now + 1, Action::Refused { call });
            return;
        }
        let own = self.candidates(host);
        let view = self.view(host);
        let answer = self.hosts[host].arm(
            ArmRequest {
                offer: &offer,
                conn: ConnectionId(1 + caller as u64),
                grant: grant_of(caller),
                host_pin: OuterPin([0xa0 + host as u8; 32]),
                candidates: &own,
                view,
            },
            Millis(now),
        );
        let name = self.nodes[host].name;
        self.sim
            .note(name, format_args!("answer {}", answer.status.name()));
        if matches!(answer.status, AnswerStatus::Go { .. }) {
            self.exchange.insert((host, offer.attempt));
            self.armed_by.insert(offer.attempt, host);
        }
        let bytes = answer.encode().expect("answer encodes");
        let d = self.sim.range(30, 120);
        self.at(now + d, Action::Answer { call, bytes });
        let out = self.hosts[host].poll(&mut self.sim.rng, Millis(now));
        self.send_all(host, out);
    }

    fn on_answer(&mut self, c: usize, bytes: Vec<u8>) {
        let now = self.sim.now;
        let Ok(answer) = Answer::decode(&bytes) else {
            return;
        };
        let raw = match &answer.status {
            AnswerStatus::Go { candidates, .. } => candidates.clone(),
            _ => Vec::new(),
        };
        let call = &mut self.calls[c];
        let caller = call.caller;
        call.raw = raw.clone();
        let Some(attempt) = call.attempt.as_mut() else {
            return;
        };
        attempt.on_answer(&answer, Millis(now));
        let out = attempt.poll(&mut self.sim.rng, Millis(now));
        let id = attempt.id();
        self.send_all(caller, out);
        // Planted bug: the I/O layer also pings every raw candidate of the
        // answer once, without the candidate rules.
        if self.sim.bug(Bug::PunchRawCandidates) {
            for c in raw {
                let to = c.socket_addr();
                let mut bytes = vec![0u8; 48];
                bytes[..4].copy_from_slice(&PUNCH_MAGIC);
                bytes[4] = 1;
                bytes[5] = 1;
                bytes[6] = 1;
                bytes[16..32].copy_from_slice(&id.0);
                self.send(caller, to, bytes, SendKind::Punch);
            }
        }
    }

    fn on_refused(&mut self, c: usize) {
        let call = &mut self.calls[c];
        call.refused = true;
        let name = self.nodes[call.caller].name;
        self.sim.note(
            name,
            format_args!("mousse-punch: RESET REFUSED_STREAM, stays on the relay"),
        );
    }

    /// A datagram reached `node`.
    fn at_node(&mut self, node: usize, from: SocketAddr, bytes: Vec<u8>) {
        let now = self.sim.now;
        match bytes.first() {
            Some(0x01) if bytes.len() == OBSERVE_DATAGRAM_LEN => {
                if let Some(keys) = &self.obs[node].keys {
                    let seen = self.obs[node]
                        .nonces
                        .iter()
                        .find_map(|n| observe::verify_response(keys, n, &bytes).ok());
                    if let Some(seen) = seen {
                        self.observe_done(node, Some(seen));
                    }
                }
            }
            Some(0xee) => {
                let name = self.nodes[node].name;
                self.sim.fail(
                    Invariant::NatMappingExpiry,
                    format!("{name} got a datagram through a NAT mapping idle past its timeout"),
                );
            }
            Some(0x02) => {
                let Some(id) = peek_attempt(&bytes) else {
                    return;
                };
                // A caller's attempts are told apart by attempt id only, as
                // the I/O layer does; anything else goes to the host side.
                let mine = self.calls.iter().position(|c| {
                    c.caller == node && c.attempt.as_ref().is_some_and(|a| a.id() == id)
                });
                let outcome = match mine {
                    Some(c) => {
                        let a = self.calls[c].attempt.as_mut().expect("attempt");
                        a.on_datagram(&mut self.sim.rng, from, &bytes, Millis(now))
                    }
                    None => {
                        self.hosts[node].on_datagram(&mut self.sim.rng, from, &bytes, Millis(now))
                    }
                };
                let out: Vec<Transmit> =
                    outcome.reply.into_iter().chain(outcome.ping_back).collect();
                self.send_all(node, out);
                if let Some(t) = outcome.learned {
                    let name = self.nodes[node].name;
                    self.sim.note(name, format_args!("working {t}"));
                    if let Some(c) = mine {
                        self.dial(c);
                    }
                }
            }
            Some(&QUIC_INITIAL) if bytes.len() == QUIC_LEN => {
                // A new connection: only from a working tuple of an armed
                // attempt.
                // The attempt stays armed until the handshake completes, so
                // a retransmitted Initial after a lost reply is answered.
                if let Some(info) = self.hosts[node].punched(from, Millis(now)) {
                    let first = self.admitting.insert((node, info.attempt), from).is_none();
                    if first {
                        let name = self.nodes[node].name;
                        self.sim
                            .note(name, format_args!("quic admitting from {from}"));
                    }
                    let mut reply = vec![QUIC_INITIAL, b'R'];
                    reply.extend_from_slice(&info.attempt.0);
                    self.send(node, from, reply, SendKind::Quic);
                    // revoke-mid-attempt: a removal not due yet comes right
                    // after the first reply left, while it is on its way.
                    if first && self.variant == "revoke-mid-attempt" && self.revoked[node].is_none()
                    {
                        self.at(now + 1, Action::Revoke { host: node });
                    }
                }
            }
            Some(&QUIC_INITIAL) if bytes.get(1) == Some(&b'C') => {
                // The caller finished the handshake: the attempt is won.
                let Some(id) = bytes.get(2..18).and_then(|b| <[u8; 16]>::try_from(b).ok()) else {
                    return;
                };
                let id = PunchAttemptId(id);
                if self.admitting.get(&(node, id)) == Some(&from) {
                    self.admitting.remove(&(node, id));
                    self.hosts[node].won(id);
                }
            }
            Some(&QUIC_INITIAL) => {
                // The host's reply names its attempt: it reaches the call
                // with that attempt, and only from a tuple that call dialed.
                let Some(id) = bytes.get(2..18).and_then(|b| <[u8; 16]>::try_from(b).ok()) else {
                    return;
                };
                let id = PunchAttemptId(id);
                // Planted bug: the reply goes to the first open call that
                // dialed the sender's IP address, whatever the attempt.
                let by_address = self.sim.bug(Bug::PunchRepliesByAddress);
                let Some(c) = self.calls.iter().position(|c| {
                    c.caller == node
                        && if by_address {
                            !c.connected && c.dialed.iter().any(|t| t.ip() == from.ip())
                        } else {
                            c.attempt.as_ref().is_some_and(|a| a.id() == id)
                        }
                }) else {
                    return;
                };
                let call = &mut self.calls[c];
                if !call.dialed.contains(&from) && !by_address {
                    return;
                }
                let peer = call.peer;
                // A removed grant closes the connection still in admission
                // (design §4.3): the reply leads nowhere.
                // Planted bug: the caller completes regardless.
                if self.revoked[peer].is_some() && !self.sim.bug(Bug::QuicCompletesAfterRevoke) {
                    return;
                }
                let Some(a) = call.attempt.as_mut() else {
                    return;
                };
                a.won(Millis(now));
                if a.status() != AttemptStatus::Won || call.connected {
                    return;
                }
                let id = a.id();
                call.connected = true;
                call.won_via = Some((from, now));
                let name = self.nodes[node].name;
                let to = self.nodes[peer].name;
                self.sim
                    .note(name, format_args!("quic connected to {to} via {from}"));
                let mut done = vec![QUIC_INITIAL, b'C'];
                done.extend_from_slice(&id.0);
                self.send(node, from, done, SendKind::Quic);
                self.check_reached(c, from);
            }
            _ => {}
        }
    }

    /// Which device a datagram from `node` to `to` reaches, as the network
    /// would route it now (without changing any NAT state): a device on the
    /// same LAN, a device with that public address, or the device behind
    /// the NAT whose mapping has that public port.
    fn owner_of(&self, node: usize, to: SocketAddr) -> Option<usize> {
        if to.is_ipv6() {
            return self.nodes.iter().position(|n| n.v6 == Some(to));
        }
        if let Some(n) = self.nodes[node].nat {
            if let Some(d) = self
                .nodes
                .iter()
                .position(|d| d.nat == Some(n) && d.v4 == to)
            {
                return Some(d);
            }
        }
        if let Some(d) = self
            .nodes
            .iter()
            .position(|d| d.nat.is_none() && d.v4 == to)
        {
            return Some(d);
        }
        let n = self
            .nats
            .iter()
            .position(|n| IpAddr::V4(n.public) == to.ip())?;
        let internal = self.nats[n]
            .maps
            .iter()
            .find(|m| m.port == to.port())?
            .internal;
        self.nodes
            .iter()
            .position(|d| d.nat == Some(n) && d.v4 == internal)
    }

    /// Call `c` completed QUIC on `via`: that tuple must lead to the host
    /// it called, not to another device behind the same public address.
    fn check_reached(&mut self, c: usize, via: SocketAddr) {
        let (caller, peer) = (self.calls[c].caller, self.calls[c].peer);
        let owner = self.owner_of(caller, via);
        if owner != Some(peer) {
            let reached = owner.map_or("nothing", |o| self.nodes[o].name);
            self.sim.fail(
                Invariant::PunchReachesPeer,
                format!(
                    "{}'s call to {} completed via {via}, which reaches {reached}",
                    self.nodes[caller].name, self.nodes[peer].name
                ),
            );
        }
    }

    /// Start QUIC to new working tuples of call `c`, at most three.
    fn dial(&mut self, c: usize) {
        let call = &mut self.calls[c];
        let node = call.caller;
        let Some(a) = call.attempt.as_ref() else {
            return;
        };
        if a.status() != AttemptStatus::Running {
            return;
        }
        let id = a.id();
        let new: Vec<SocketAddr> = a
            .working()
            .iter()
            .filter(|t| !call.dialed.contains(t))
            .copied()
            .collect();
        let room = MAX_CONNECTS.saturating_sub(call.dialed.len());
        let new: Vec<SocketAddr> = new.into_iter().take(room).collect();
        call.dialed.extend(new.iter().copied());
        // QUIC retransmits its Initials until an answer comes.
        let now = self.sim.now;
        let resend = !call.dialed.is_empty() && now >= call.last_initial + INITIAL_RTO_MS;
        let targets: Vec<SocketAddr> = if resend {
            call.last_initial = now;
            call.dialed.clone()
        } else {
            if !new.is_empty() {
                call.last_initial = now;
            }
            new
        };
        for t in targets {
            let mut init = vec![0u8; QUIC_LEN];
            init[0] = QUIC_INITIAL;
            init[1..17].copy_from_slice(&id.0);
            self.send(node, t, init, SendKind::Quic);
        }
    }

    // ---- scripted events --------------------------------------------------

    fn act(&mut self, action: Action) {
        match action {
            Action::ObserveStart(n) => self.observe_start(n),
            Action::ObserveResend(n) => self.observe_send(n),
            Action::ObserveTimeout(n) => self.observe_done(n, None),
            Action::Offer { call, bytes } => self.on_offer(call, bytes),
            Action::Answer { call, bytes } => self.on_answer(call, bytes),
            Action::Refused { call } => self.on_refused(call),
            Action::Revoke { host } => {
                let Some(caller) = self.calls.iter().find(|c| c.peer == host).map(|c| c.caller)
                else {
                    return;
                };
                if self.revoked[host].is_some() {
                    return;
                }
                self.hosts[host].grant_removed(grant_of(caller));
                self.exchange.retain(|(n, _)| *n != host);
                self.admitting.retain(|(n, _), _| *n != host);
                self.revoked[host] = Some(self.sim.now);
                let name = self.nodes[host].name;
                self.sim
                    .note(name, format_args!("grant of the caller removed"));
            }
            Action::NetChange { node } => {
                if let Some(n) = self.nodes[node].nat {
                    let nat = &mut self.nats[n];
                    nat.maps.clear();
                    let o = nat.public.octets();
                    nat.public = Ipv4Addr::new(o[0], o[1], o[2], o[3].wrapping_add(1).max(1));
                    let name = self.nodes[node].name;
                    self.sim.note(
                        name,
                        format_args!("network change: new public address {}", nat.public),
                    );
                }
            }
            Action::Forge => self.forge(),
            Action::Deadline { call } => {
                let now = self.sim.now;
                let caller = self.calls[call].caller;
                let out = match self.calls[call].attempt.as_mut() {
                    Some(a) => a.poll(&mut self.sim.rng, Millis(now)),
                    None => Vec::new(),
                };
                self.send_all(caller, out);
                let c = &self.calls[call];
                let running = !c.refused
                    && c.attempt
                        .as_ref()
                        .is_some_and(|a| a.status() == AttemptStatus::Running);
                if running {
                    self.sim.fail(
                        Invariant::PunchVerdictByDeadline,
                        format!(
                            "{}'s attempt has no verdict at its deadline",
                            self.nodes[caller].name
                        ),
                    );
                }
            }
            Action::Expired { node } => {
                // Nothing went out on this mapping since observation; a
                // datagram to it now must not get in.
                let old = self.obs[node].result.take();
                if let Some(old) = old {
                    self.sim.note(
                        "net",
                        format_args!("relay sends to {old}, idle past the mapping timeout"),
                    );
                    self.enqueue(Dest::Public(old), relay_addr(), vec![0xee]);
                }
                self.expired_mapping = old;
                self.expiry_checked = true;
                // Observe again only once that datagram has surely arrived
                // (the longest link delay is 90 ms), so a fresh outbound
                // mapping cannot let it in.
                let at = self.sim.now + 200;
                self.at(at, Action::ObserveStart(node));
            }
        }
    }

    /// An attacker on the internet: an unknown token, a tampered probe and
    /// a replay of the caller's real probe from another address.
    fn forge(&mut self) {
        let attacker = SocketAddr::from(([47, 4, 4, 4], 5000));
        let mut unknown = [0u8; 32];
        rand_core::Rng::fill_bytes(&mut self.sim.rng, &mut unknown);
        let fake = observe::ObserveSecret::from_bytes(unknown).keys();
        let probe = observe::build_probe(&fake, &[9; 16]);
        self.sim
            .note("attacker", format_args!("probes with an unknown token"));
        self.enqueue(Dest::Relay, attacker, probe.to_vec());
        if let Some(keys) = &self.obs[0].keys {
            let Some(nonce) = self.obs[0].nonces.first().copied() else {
                return;
            };
            let real = observe::build_probe(keys, &nonce);
            let mut tampered = real;
            tampered[63] ^= 1;
            self.sim.note(
                "attacker",
                format_args!("replays and tampers the caller's probe"),
            );
            self.enqueue(Dest::Relay, attacker, tampered.to_vec());
            self.enqueue(Dest::Relay, attacker, real.to_vec());
        }
    }

    // ---- the loop ---------------------------------------------------------

    fn wake(&self) -> Option<u64> {
        let mut t: Option<u64> = None;
        let mut take = |m: Option<Millis>| {
            if let Some(m) = m {
                t = Some(t.map_or(m.0, |x| x.min(m.0)));
            }
        };
        for c in &self.calls {
            if let Some(a) = c.attempt.as_ref() {
                take(a.next_wake());
                if a.status() == AttemptStatus::Running && !c.dialed.is_empty() {
                    take(Some(Millis(c.last_initial + INITIAL_RTO_MS)));
                }
            }
        }
        for h in &self.hosts {
            take(h.next_wake());
        }
        let _ = &mut take;
        t
    }

    fn poll_all(&mut self) {
        let now = self.sim.now;
        for c in 0..self.calls.len() {
            let caller = self.calls[c].caller;
            let out = match self.calls[c].attempt.as_mut() {
                Some(a) => a.poll(&mut self.sim.rng, Millis(now)),
                None => Vec::new(),
            };
            self.send_all(caller, out);
            self.check_deadline(c);
        }
        for node in 0..self.nodes.len() {
            let out = self.hosts[node].poll(&mut self.sim.rng, Millis(now));
            self.send_all(node, out);
        }
    }

    fn check_deadline(&mut self, c: usize) {
        let now = self.sim.now;
        let call = &self.calls[c];
        let node = call.caller;
        let Some(a) = call.attempt.as_ref() else {
            return;
        };
        if call.deadline != 0
            && now > call.deadline
            && a.status() == AttemptStatus::Running
            && !call.refused
        {
            self.sim.fail(
                Invariant::PunchVerdictByDeadline,
                format!(
                    "{}'s attempt is still running {} ms past its deadline",
                    self.nodes[node].name,
                    now - call.deadline
                ),
            );
        }
    }

    fn run(&mut self) {
        let mut idle = 0u32;
        loop {
            if self.failed() {
                return;
            }
            // A wake that does not move on would spin: a bug in the drill.
            idle += 1;
            if idle > 100_000 {
                self.sim.note("punch", format_args!("stopped: no progress"));
                break;
            }
            let next_dgram = self.queue.keys().next().map(|k| k.0);
            let next_act = self.actions.keys().next().map(|k| k.0);
            let next_wake = self.wake().map(|w| w.max(self.sim.now));
            let Some(t) = [next_dgram, next_act, next_wake]
                .into_iter()
                .flatten()
                .min()
            else {
                break;
            };
            if t > self.end {
                break;
            }
            if t > self.sim.now {
                idle = 0;
            }
            self.sim.now = t;
            self.sim.events += 1;
            if next_act == Some(t) {
                let (_, a) = self.actions.pop_first().expect("action");
                self.act(a);
            } else if next_dgram == Some(t) {
                let (_, d) = self.queue.pop_first().expect("datagram");
                let to = match d.to {
                    Dest::Public(addr) => self.deliver_in(d.from, addr).map(|(to, _)| to),
                    other => Some(other),
                };
                match to {
                    Some(Dest::Relay) => self.at_relay(d.from, d.bytes),
                    Some(Dest::Node(n)) => self.at_node(n, d.from, d.bytes),
                    Some(Dest::Public(_)) | None => {}
                }
            }
            self.poll_all();
            for c in 0..self.calls.len() {
                self.dial(c);
            }
        }
        self.sim.now = self.end.max(self.sim.now);
        self.poll_all();
    }

    /// The field result (i189): the caller kept both host candidates and
    /// pinged each in every wave, received the host's pings from where the
    /// host said it was and acked them, and got no ack; the host received
    /// nothing from the caller. Here the caller's NAT maps each destination
    /// address apart, so its datagrams to the host leave from a port the
    /// host's port-restricted router never saw the host send to.
    /// With two hosts behind one public address, each call shows them.
    fn field_signature(&mut self) {
        for c in 0..self.calls.len() {
            self.field_signature_of(c);
        }
    }

    fn field_signature_of(&mut self, c: usize) {
        let peer = self.calls[c].peer;
        let Some(attempt) = self.calls[c].attempt.as_ref() else {
            return;
        };
        let cs = attempt.stats();
        let id = attempt.id();
        let now = Millis(self.sim.now);
        let host = self.hosts[peer].report(id, now).map(|(s, _)| s);
        // 14 pings to the two candidates; one more when a host ping
        // arrived before the answer (then the caller pings its source back
        // before it knows it is a candidate).
        let ok = cs.targets == 2
            && cs.sent_by.lan == 7
            && (7..=8).contains(&cs.sent_by.public)
            && cs.pings_in >= 1
            && cs.pings_in_by.public == cs.pings_in
            && cs.acks_out == cs.pings_in
            && cs.acks_in == 0
            && cs.acks_unmatched == 0
            && host
                .as_ref()
                .is_some_and(|h| h.pings_in == 0 && h.acks_in == 0);
        let to = self.nodes[peer].name;
        self.sim.note(
            "punch",
            format_args!("field signature to {to}: caller {cs:?}, host {host:?}"),
        );
        if !ok {
            self.sim.fail(
                Invariant::PunchNatOutcome,
                format!(
                    "{}: not the field's counts to {to}: caller {cs:?}, host {host:?}",
                    self.variant
                ),
            );
        }
    }

    /// The verdicts against what the NAT table predicts.
    fn verdicts(&mut self, expect: Expect) {
        for c in 0..self.calls.len() {
            let call = &self.calls[c];
            let (node, won_via) = (call.caller, call.won_via);
            let name = self.nodes[node].name;
            let to = self.nodes[call.peer].name;
            let got = match call.attempt.as_ref().map(|a| a.status()) {
                _ if call.refused => Expect::Refused,
                Some(AttemptStatus::Won) => Expect::Works,
                Some(AttemptStatus::Failed(PunchFailure::NoPath)) => Expect::NoOffer,
                Some(AttemptStatus::Failed(_)) => Expect::Fails,
                Some(AttemptStatus::Running) | None => Expect::Any,
            };
            let peer = call.peer;
            self.sim.note(
                name,
                format_args!("verdict to {to} {got:?} (expected {expect:?})"),
            );
            if self.variant == "same-lan" && got == Expect::Works {
                let lan = won_via.is_some_and(|(t, _)| match t.ip() {
                    IpAddr::V4(v4) => v4.is_private(),
                    IpAddr::V6(_) => false,
                });
                if !lan {
                    self.sim.fail(
                        Invariant::PunchNatOutcome,
                        format!("{name}: same-lan connected off the LAN: {won_via:?}"),
                    );
                }
            }
            if let (Some((via, at)), Some(removed)) = (won_via, self.revoked[peer]) {
                if at > removed {
                    self.sim.fail(
                        Invariant::PunchNoConnectAfterRevoke,
                        format!("{name} connected via {via} at {at} ms, after its grant was removed at {removed} ms"),
                    );
                }
            }
            if expect != Expect::Any && self.loss == 0 && got != expect {
                self.sim.fail(
                    Invariant::PunchNatOutcome,
                    format!(
                        "{name} to {to}: {} gave {got:?}, the NAT table says {expect:?}",
                        self.variant
                    ),
                );
            }
        }
    }
}

/// The drill's own view of where a device may never send punch or QUIC
/// datagrams, written independently of core's classifier so a bug shared
/// by core's filter and its checks still shows: loopback, unspecified,
/// carrier-grade NAT and tailnet, link-local, multicast and reserved
/// addresses, ports below 1024 and the UDP service ports, and a private
/// address off this device's own subnet (or with its LAN way off).
fn independently_forbidden(node: &Node, to: SocketAddr) -> Option<&'static str> {
    if to.port() < 1024 || [1900, 5353, 11211].contains(&to.port()) {
        return Some("port");
    }
    match to.ip() {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            if o[0] == 127 || o[0] == 0 || o[0] >= 224 {
                return Some("loopback, unspecified, multicast or reserved");
            }
            if o[0] == 100 && (64..128).contains(&o[1]) {
                return Some("carrier-grade NAT or tailnet");
            }
            if o[0] == 169 && o[1] == 254 {
                return Some("link-local");
            }
            let private = o[0] == 10
                || (o[0] == 172 && (16..32).contains(&o[1]))
                || (o[0] == 192 && o[1] == 168);
            if private {
                let IpAddr::V4(own) = node.v4.ip() else {
                    return Some("private, no LAN");
                };
                let same = own.octets()[..3] == o[..3];
                if !(node.lan_way && node.nat.is_some() && same) {
                    return Some("private address off this device's LAN");
                }
            }
            None
        }
        IpAddr::V6(v6) => {
            let mapped = v6.to_ipv4_mapped();
            if let Some(v4) = mapped {
                return independently_forbidden(node, SocketAddr::new(IpAddr::V4(v4), to.port()));
            }
            // Global unicast only: 2000::/3.
            (v6.segments()[0] & 0xe000 != 0x2000).then_some("not global IPv6")
        }
    }
}

/// A NAT box for `kind` on public address `public`.
fn nat(sim: &mut Sim, public: Ipv4Addr, mapping: Kind, filtering: Kind) -> Nat {
    Nat {
        public,
        mapping,
        filtering,
        timeout: sim.range(20_000, 120_000),
        hairpin: sim.chance(500),
        preserve: false,
        next_port: sim.range(20_000, 60_000) as u16,
        maps: Vec::new(),
    }
}

/// "Cone": endpoint-independent mapping, filtering open or by address.
fn cone(sim: &mut Sim) -> (Kind, Kind) {
    (Kind::Ei, sim.pick(&[Kind::Ei, Kind::Ad]))
}

pub(crate) fn run(sim: &mut Sim) -> &'static str {
    let variant = sim.pick(PUNCH_VARIANTS);
    sim.note("drill", format_args!("punch {variant}"));
    // Network places: A (device 0) calls B (device 1).
    let a_pub = Ipv4Addr::new(20, 1, 1, sim.range(1, 200) as u8);
    let b_pub = Ipv4Addr::new(31, 2, 2, sim.range(1, 200) as u8);
    let mut nats = Vec::new();
    let mut nodes = vec![
        Node {
            name: "A",
            v4: SocketAddr::new(IpAddr::V4(a_pub), 40_000),
            nat: None,
            v6: None,
            blocked: false,
            lan_way: false,
        },
        Node {
            name: "B",
            v4: SocketAddr::new(IpAddr::V4(b_pub), 41_000),
            nat: None,
            v6: None,
            blocked: false,
            lan_way: false,
        },
    ];
    let behind = |nodes: &mut Vec<Node>,
                  nats: &mut Vec<Nat>,
                  sim: &mut Sim,
                  i: usize,
                  pair: (Kind, Kind)| {
        let public = match nodes[i].v4.ip() {
            IpAddr::V4(v4) => v4,
            IpAddr::V6(_) => unreachable!(),
        };
        nats.push(nat(sim, public, pair.0, pair.1));
        nodes[i].nat = Some(nats.len() - 1);
        nodes[i].v4 = SocketAddr::from(([192, 168, 10 + i as u8, 10], 40_000 + i as u16));
    };
    let symmetric = (Kind::Apd, Kind::Apd);
    let expect = match variant {
        "public-public" | "candidate-flood" => Expect::Works,
        "cone-cone" | "forged-probe" | "both-directions" | "lossy" | "revoke-mid-attempt"
        | "network-change" => {
            let (x, y) = (cone(sim), cone(sim));
            behind(&mut nodes, &mut nats, sim, 0, x);
            behind(&mut nodes, &mut nats, sim, 1, y);
            match variant {
                "cone-cone" | "forged-probe" | "both-directions" => Expect::Works,
                _ => Expect::Any,
            }
        }
        "symmetric-restricted" => {
            behind(&mut nodes, &mut nats, sim, 0, symmetric);
            if sim.chance(500) {
                behind(&mut nodes, &mut nats, sim, 1, (Kind::Ei, Kind::Ad));
            }
            Expect::Works
        }
        "cone-symmetric" => {
            let c = cone(sim);
            behind(&mut nodes, &mut nats, sim, 0, c);
            behind(&mut nodes, &mut nats, sim, 1, symmetric);
            Expect::Works
        }
        "symmetric-symmetric" => {
            behind(&mut nodes, &mut nats, sim, 0, symmetric);
            behind(&mut nodes, &mut nats, sim, 1, symmetric);
            Expect::Fails
        }
        "symmetric-port-restricted" => {
            behind(&mut nodes, &mut nats, sim, 0, symmetric);
            behind(&mut nodes, &mut nats, sim, 1, (Kind::Ei, Kind::Apd));
            Expect::Fails
        }
        "same-lan" | "same-lan-hairpin" => {
            let c = cone(sim);
            behind(&mut nodes, &mut nats, sim, 0, c);
            // Without hairpin only the LAN path can work.
            nats[0].hairpin = variant == "same-lan-hairpin";
            nodes[1].nat = Some(0);
            nodes[1].v4 = SocketAddr::from(([192, 168, 10, 20], 41_000));
            nodes[0].lan_way = true;
            nodes[1].lan_way = true;
            Expect::Works
        }
        "blocked-no-path" => {
            nodes[0].blocked = true;
            Expect::NoOffer
        }
        "blocked-with-v6" => {
            nodes[0].blocked = true;
            nodes[0].v6 = Some(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::new(0x2a01, 0x4f8, 0, 0, 0, 0, 0, 0xa)),
                40_006,
            ));
            Expect::Fails
        }
        "mapping-timeout" => {
            behind(&mut nodes, &mut nats, sim, 0, (Kind::Ei, Kind::Ei));
            nats[0].timeout = sim.range(1_000, 2_500);
            Expect::Any
        }
        // The caller off the host's network, both on Wi-Fi with the same
        // private range (192.168.1.0/24) behind different NATs: each keeps
        // the other's LAN candidate (on its own subnet) and pings it into
        // its own network, where nothing answers. The public path decides.
        "offsite-overlap" | "offsite-ad-restricted" | "offsite-ad-port-restricted" => {
            let (caller_nat, host_nat) = match variant {
                // Any cone caller with a port-restricted home router.
                "offsite-overlap" => (cone(sim), (Kind::Ei, Kind::Apd)),
                // A caller NAT that maps per destination address but lets
                // anything in, with an address-restricted home router.
                "offsite-ad-restricted" => ((Kind::Ad, Kind::Ei), (Kind::Ei, Kind::Ad)),
                // The same caller NAT with a port-restricted home router.
                _ => ((Kind::Ad, Kind::Ei), (Kind::Ei, Kind::Apd)),
            };
            behind(&mut nodes, &mut nats, sim, 0, caller_nat);
            behind(&mut nodes, &mut nats, sim, 1, host_nat);
            nodes[0].v4 = SocketAddr::from(([192, 168, 1, 50], 40_000));
            nodes[1].v4 = SocketAddr::from(([192, 168, 1, 20], 41_000));
            nodes[0].lan_way = true;
            nodes[1].lan_way = true;
            match variant {
                "offsite-ad-port-restricted" => Expect::Fails,
                _ => Expect::Works,
            }
        }
        // i189: two computers on one home LAN behind one router (one public
        // IPv4 address, each its own UDP port), the caller off that LAN on
        // a Wi-Fi with the same private range, calling both at once. B has
        // a second interface on another subnet (the caller drops it as
        // off_link), C has not.
        "shared-ip"
        | "shared-ip-symmetric"
        | "shared-ip-same-port"
        | "shared-ip-ad-port-restricted" => {
            let (caller_nat, home) = match variant {
                // Any cone caller; a home router that filters by address
                // and port.
                "shared-ip" => (cone(sim), (Kind::Ei, Kind::Apd)),
                // A home router that maps each destination apart: the hosts'
                // pings come from ports they never offered.
                "shared-ip-symmetric" => (cone(sim), (Kind::Apd, Kind::Apd)),
                // Both hosts bind the same port behind a router that keeps
                // the internal port when it can: only the first gets it.
                "shared-ip-same-port" => (cone(sim), (Kind::Ei, Kind::Apd)),
                // The field's NAT pair (see offsite-ad-port-restricted).
                _ => ((Kind::Ad, Kind::Ei), (Kind::Ei, Kind::Apd)),
            };
            behind(&mut nodes, &mut nats, sim, 0, caller_nat);
            behind(&mut nodes, &mut nats, sim, 1, home);
            let h = nodes[1].nat;
            nats[1].preserve = variant == "shared-ip-same-port";
            let (b_port, c_port) = match variant {
                "shared-ip-same-port" => (41_000, 41_000),
                _ => (
                    sim.range(30_000, 60_000) as u16,
                    sim.range(30_000, 60_000) as u16,
                ),
            };
            nodes[0].v4 = SocketAddr::from(([192, 168, 1, 50], 40_000));
            nodes[1].v4 = SocketAddr::from(([192, 168, 1, 20], b_port));
            nodes.push(Node {
                name: "C",
                v4: SocketAddr::from(([192, 168, 1, 21], c_port)),
                nat: h,
                v6: None,
                blocked: false,
                lan_way: true,
            });
            nodes[0].lan_way = true;
            nodes[1].lan_way = true;
            match variant {
                "shared-ip-ad-port-restricted" => Expect::Fails,
                _ => Expect::Works,
            }
        }
        "stale-token" | "v1-relay" => Expect::NoOffer,
        "no-punch-peer" => Expect::Refused,
        _ => Expect::Any,
    };
    let n = nodes.len();
    for n in &nats {
        sim.note(
            "net",
            format_args!(
                "nat {} mapping {} filtering {} timeout {} ms hairpin {}",
                n.public,
                n.mapping.name(),
                n.filtering.name(),
                n.timeout,
                n.hairpin
            ),
        );
    }
    let (relay, keys) = RelayBox::boot(sim, variant != "v1-relay", n - 1);
    let loss = match variant {
        "lossy" => sim.range(50, 300) as u32,
        _ => 0,
    };
    let delay = (sim.range(2, 20), sim.range(25, 90));
    let mut d = Drive {
        sim,
        variant,
        nodes,
        nats,
        relay,
        obs: keys
            .into_iter()
            .map(|keys| Obs {
                keys,
                nonces: Vec::new(),
                started: 0,
                result: None,
                done: false,
            })
            .collect(),
        calls: Vec::new(),
        hosts: (0..n).map(|_| HostPunch::new()).collect(),
        no_punch: (0..n)
            .map(|i| i == 1 && variant == "no-punch-peer")
            .collect(),
        queue: BTreeMap::new(),
        actions: BTreeMap::new(),
        seq: 0,
        loss,
        delay,
        exchange: BTreeSet::new(),
        budget: BTreeMap::new(),
        armed_by: BTreeMap::new(),
        revoked: vec![None; n],
        admitting: BTreeMap::new(),
        extra: vec![Vec::new(); n],
        expiry_checked: false,
        expired_mapping: None,
        end: 0,
    };
    let calling = |caller, peer| Calling {
        caller,
        peer,
        attempt: None,
        deadline: 0,
        dialed: Vec::new(),
        last_initial: 0,
        refused: false,
        raw: Vec::new(),
        connected: false,
        won_via: None,
    };
    if variant != "mapping-timeout" {
        d.calls.push(calling(0, 1));
    }
    if variant == "both-directions" {
        d.calls.push(calling(1, 0));
    }
    if n == 3 {
        // Both computers at once, in either order.
        d.calls.push(calling(0, 2));
        if d.sim.chance(500) {
            d.calls.swap(0, 1);
        }
        d.extra[1] = vec![Candidate::new(SocketAddr::from(([172, 20, 0, 5], 41_500)))];
    }
    if variant == "candidate-flood" {
        d.extra[1] = [
            "127.0.0.1:4000",
            "100.100.1.1:41641",
            "169.254.169.254:80",
            "31.2.2.9:53",
            "31.2.2.9:1900",
            "10.99.0.1:4000",
            "[fe80::1]:4000",
            "224.0.0.251:5353",
        ]
        .iter()
        .map(|s| Candidate::new(s.parse().expect("address")))
        .collect();
    }
    if variant == "stale-token" {
        d.relay.close_leg(d.sim);
        d.sim
            .note("relay", format_args!("caller leg closed: tokens dead"));
    }
    let start = d.sim.range(0, 50);
    d.at(start, Action::ObserveStart(0));
    for host in 1..n {
        let t = d.sim.range(0, 50);
        d.at(t, Action::ObserveStart(host));
    }
    match variant {
        "forged-probe" => {
            let t = start + d.sim.range(1, 200);
            d.at(t, Action::Forge);
        }
        "revoke-mid-attempt" => {
            let t = start + d.sim.range(50, 700);
            d.at(t, Action::Revoke { host: 1 });
        }
        "mapping-timeout" => {
            let idle = d.nats[0].timeout;
            let t = start + OBSERVE_TIMEOUT_MS + idle + d.sim.range(100, 500);
            d.at(t, Action::Expired { node: 0 });
        }
        "network-change" => {
            let t = start + d.sim.range(50, 1_500);
            d.at(t, Action::NetChange { node: 0 });
        }
        _ => {}
    }
    d.end = 3 * ATTEMPT_MS;
    d.run();
    if !d.failed() {
        d.verdicts(expect);
    }
    if !d.failed() && variant == "mapping-timeout" {
        // A new outbound datagram made a new mapping: observation works.
        let (old, new) = (d.expired_mapping, d.obs[0].result);
        if !d.expiry_checked || old.is_none() || new.is_none() {
            d.sim.fail(
                Invariant::NatMappingExpiry,
                "after the mapping timed out, a new probe did not get an answer".into(),
            );
        } else if new == old {
            d.sim.fail(
                Invariant::NatMappingExpiry,
                format!("the expired mapping {old:?} was reused instead of a new one"),
            );
        }
    }
    if !d.failed()
        && matches!(
            variant,
            "offsite-ad-port-restricted" | "shared-ip-ad-port-restricted"
        )
    {
        d.field_signature();
    }
    let pings: usize = d.budget.values().map(|(p, _)| p).sum();
    let connected: Vec<bool> = d.calls.iter().map(|c| c.connected).collect();
    d.sim.note(
        "punch",
        format_args!(
            "end: {} attempts, {pings} pings, connected {connected:?}",
            d.armed_by.len(),
        ),
    );
    variant
}
