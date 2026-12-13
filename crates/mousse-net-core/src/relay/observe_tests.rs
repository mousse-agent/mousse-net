//! Relay UDP observation in the machine (`relay.md` 15): version 2
//! negotiation, observe secrets on call circuits only, `Relay::observe`
//! and its rate limits. Each must-fail control of the "Relay" row of
//! `docs/phase7-quic-design.md` §6 that lives in core fails a test here.

#[cfg(target_arch = "wasm32")]
use wasm_bindgen_test::wasm_bindgen_test as test;

use std::collections::BTreeMap;
use std::net::SocketAddr;

use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

use super::machine::{AuthorizedKey, ConnId, IpKey, Now, Output, Relay, RelayConfig};
use super::msg::{Class, InvitationEntry, Mode, RelayMessage, RELAY_VERSION, RELAY_VERSION_2};
use super::observe::{self, ObserveKeys, ObserveSecret};
use super::proof::{invitation_tag, tag_hash, Binding, RelayClientKey, RelayId};
use super::RelayLimits;
use crate::identity::SoftwareKey;
use crate::pairing::{InvitationId, TicketSecret};
use crate::time::{Millis, UnixTime};

const WALL: u64 = 1_790_000_000;
const UDP: u16 = 3478;

fn soft(seed: u8) -> SoftwareKey {
    SoftwareKey::generate(&mut ChaCha20Rng::from_seed([seed; 32]))
}

fn at(ms: u64) -> Now {
    Now {
        mono: Millis(ms),
        wall: UnixTime(WALL + ms / 1_000),
    }
}

fn src(n: u8) -> SocketAddr {
    SocketAddr::from(([198, 51, 100, n], 40_000 + u16::from(n)))
}

struct World {
    relay: Relay,
    id: RelayId,
    rng: ChaCha20Rng,
    bindings: BTreeMap<u64, Binding>,
    versions: BTreeMap<u64, u64>,
    target: RelayClientKey,
    caller: RelayClientKey,
    /// A second host, listed but registered only by [`World::register_second`].
    second: RelayClientKey,
    /// The caller's own key for its pairing with the second host.
    second_caller: RelayClientKey,
}

impl World {
    /// A self-mode relay with observation on, `target` registered on
    /// connection 1 and `caller` on its allow-set.
    fn new() -> Self {
        Self::with(RelayLimits::DEFAULT)
    }

    /// A probe on the UDP port.
    fn obs(&mut self, now: Now, source: SocketAddr, bytes: &[u8]) -> Option<[u8; 64]> {
        self.relay.observe(now, source, bytes)
    }

    fn with(limits: RelayLimits) -> Self {
        let relay_key = soft(1);
        let target = RelayClientKey::new(soft(0x61));
        let caller = RelayClientKey::new(soft(0x71));
        let second = RelayClientKey::new(soft(0x62));
        let second_caller = RelayClientKey::new(soft(0x72));
        let mut relay = Relay::new(
            RelayConfig {
                relay_key: relay_key.public_key(),
                boot_id: [0x22; 16],
                limits,
            },
            &[
                AuthorizedKey::listed(target.fingerprint()),
                AuthorizedKey::listed(second.fingerprint()),
            ],
            &[],
        );
        relay.set_udp_port(Some(UDP));
        let mut w = Self {
            relay,
            id: RelayId::of(&relay_key.public_key()),
            rng: ChaCha20Rng::from_seed([9; 32]),
            bindings: BTreeMap::new(),
            versions: BTreeMap::new(),
            target,
            caller,
            second,
            second_caller,
        };
        w.open(0, 1, RELAY_VERSION);
        let msg = RelayMessage::Register {
            key: w.target.public_key(),
            proof: w.target.register_proof(&w.id, &w.bindings[&1]),
            hosted: None,
        };
        w.send(0, 1, &msg);
        let msg = RelayMessage::AllowSet {
            sequence: 1,
            callers: vec![w.caller.fingerprint()],
            invitations: vec![InvitationEntry {
                tag_hash: tag_hash(&w.tag()),
                expires_at: WALL + 3_600,
            }],
        };
        w.send(0, 1, &msg);
        w
    }

    fn tag(&self) -> [u8; 32] {
        invitation_tag(&InvitationId([0x81; 16]), &TicketSecret([0x82; 16]))
    }

    fn handle(&self) -> [u8; 32] {
        self.target.handle(&self.id)
    }

    fn open(&mut self, t: u64, conn: u64, version: u64) -> RelayMessage {
        let exporter = [conn as u8; 32];
        let outs = self.relay.open_as(
            ConnId(conn),
            IpKey([conn as u8; 16]),
            exporter,
            version,
            at(t),
            &mut self.rng,
        );
        let Some(Output::Send { message, .. }) = outs.first() else {
            panic!("no RELAY_HELLO: {outs:?}");
        };
        let hello = RelayMessage::decode_as(message, version).expect("hello decodes");
        let RelayMessage::Hello { nonce, .. } = hello else {
            panic!("not a hello");
        };
        self.bindings.insert(conn, Binding { nonce, exporter });
        self.versions.insert(conn, version);
        hello
    }

    fn send(&mut self, t: u64, conn: u64, msg: &RelayMessage) -> Vec<Output> {
        self.relay
            .receive(ConnId(conn), &msg.encode(), at(t), &mut self.rng)
    }

    fn sent(&self, outs: &[Output], conn: u64) -> Vec<RelayMessage> {
        outs.iter()
            .filter_map(|o| match o {
                Output::Send { conn: c, message } if c.0 == conn => {
                    Some(RelayMessage::decode_as(message, self.versions[&conn]).expect("decodes"))
                }
                _ => None,
            })
            .collect()
    }

    /// Splice a circuit: `join` picks JOIN over CALL. Returns the observe
    /// secrets each leg got in `SPLICED` (caller leg, accept leg).
    fn splice(
        &mut self,
        t: u64,
        leg: (u64, u64),
        acc: (u64, u64),
        join: bool,
    ) -> (Option<ObserveSecret>, Option<ObserveSecret>) {
        let handle = self.handle();
        self.open(t, leg.0, leg.1);
        let msg = if join {
            RelayMessage::Join {
                handle,
                tag: self.tag(),
            }
        } else {
            RelayMessage::Call {
                handle,
                key: self.caller.public_key(),
                proof: self.caller.call_proof(
                    &self.id,
                    &handle,
                    &self.bindings[&leg.0],
                    Class::Interactive,
                ),
                class: Class::Interactive,
            }
        };
        let outs = self.send(t, leg.0, &msg);
        let circuit = self
            .sent(&outs, 1)
            .into_iter()
            .find_map(|m| match m {
                RelayMessage::Incoming { circuit, .. } => Some(circuit),
                _ => None,
            })
            .expect("INCOMING");
        self.open(t, acc.0, acc.1);
        let msg = RelayMessage::Accept {
            handle,
            circuit,
            proof: self
                .target
                .accept_proof(&self.id, &circuit, &self.bindings[&acc.0]),
        };
        let outs = self.send(t, acc.0, &msg);
        let secret = |conn| {
            self.sent(&outs, conn).into_iter().find_map(|m| match m {
                RelayMessage::Spliced { observe } => Some(observe),
                _ => None,
            })
        };
        (
            secret(leg.0).expect("SPLICED to caller"),
            secret(acc.0).expect("SPLICED to accept leg"),
        )
    }

    /// Register the second host on connection `reg`, with the caller's key
    /// for that pairing on its allow-set.
    fn register_second(&mut self, t: u64, reg: u64) {
        self.open(t, reg, RELAY_VERSION);
        let msg = RelayMessage::Register {
            key: self.second.public_key(),
            proof: self.second.register_proof(&self.id, &self.bindings[&reg]),
            hosted: None,
        };
        self.send(t, reg, &msg);
        let msg = RelayMessage::AllowSet {
            sequence: 1,
            callers: vec![self.second_caller.fingerprint()],
            invitations: vec![],
        };
        self.send(t, reg, &msg);
    }

    /// Splice a call to the second host (registered on `reg`); returns the
    /// observe secret its accept leg got.
    fn splice_second(&mut self, t: u64, reg: u64, leg: u64, acc: u64) -> Option<ObserveSecret> {
        let handle = self.second.handle(&self.id);
        self.open(t, leg, RELAY_VERSION_2);
        let msg = RelayMessage::Call {
            handle,
            key: self.second_caller.public_key(),
            proof: self.second_caller.call_proof(
                &self.id,
                &handle,
                &self.bindings[&leg],
                Class::Interactive,
            ),
            class: Class::Interactive,
        };
        let outs = self.send(t, leg, &msg);
        let circuit = self
            .sent(&outs, reg)
            .into_iter()
            .find_map(|m| match m {
                RelayMessage::Incoming { circuit, .. } => Some(circuit),
                _ => None,
            })
            .expect("INCOMING to the second host");
        self.open(t, acc, RELAY_VERSION_2);
        let msg = RelayMessage::Accept {
            handle,
            circuit,
            proof: self
                .second
                .accept_proof(&self.id, &circuit, &self.bindings[&acc]),
        };
        let outs = self.send(t, acc, &msg);
        self.sent(&outs, acc).into_iter().find_map(|m| match m {
            RelayMessage::Spliced { observe } => observe,
            _ => None,
        })
    }

    fn call_v2(&mut self) -> ObserveKeys {
        let (a, _) = self.splice(10, (2, RELAY_VERSION_2), (3, RELAY_VERSION_2), false);
        a.expect("a v2 call leg gets a secret").keys()
    }
}

fn probe(keys: &ObserveKeys, n: u8) -> [u8; 64] {
    observe::build_probe(keys, &[n; 16])
}

#[test]
fn version_is_negotiated_and_v1_is_unchanged() {
    let mut w = World::new();
    assert_eq!(w.relay.select_version(true), RELAY_VERSION_2);
    assert_eq!(w.relay.select_version(false), RELAY_VERSION);
    let hello = w.open(0, 10, RELAY_VERSION_2);
    assert!(matches!(
        hello,
        RelayMessage::Hello {
            version: 2,
            udp_port: Some(UDP),
            mode: Mode::SelfHosted,
            ..
        }
    ));
    // Fails under relay-v2-to-v1-client: a v1 client gets v1 bytes only.
    let hello = w.open(0, 11, RELAY_VERSION);
    assert!(matches!(
        hello,
        RelayMessage::Hello {
            version: 1,
            udp_port: None,
            ..
        }
    ));
    let mut off = World::new();
    off.relay.set_udp_port(None);
    assert_eq!(off.relay.select_version(true), RELAY_VERSION);
}

#[test]
fn v1_legs_and_mixed_circuits_get_secrets_only_where_v2() {
    let mut w = World::new();
    // Fails under relay-v2-to-v1-client (v1 legs would get a secret).
    let (a, b) = w.splice(10, (2, RELAY_VERSION), (3, RELAY_VERSION), false);
    assert!(a.is_none() && b.is_none());
    let (a, b) = w.splice(20, (4, RELAY_VERSION_2), (5, RELAY_VERSION), false);
    assert!(a.is_some() && b.is_none());
    assert_eq!(w.relay.observe_tokens(), 1);
}

#[test]
fn each_leg_gets_its_own_secret_and_the_relay_reports_the_source() {
    let mut w = World::new();
    let (a, b) = w.splice(10, (2, RELAY_VERSION_2), (3, RELAY_VERSION_2), false);
    let (a, b) = (a.unwrap().keys(), b.unwrap().keys());
    assert_ne!(a.token_id, b.token_id);
    for (keys, n) in [(&a, 1), (&b, 2)] {
        let r = w.obs(at(20), src(n), &probe(keys, n)).unwrap();
        assert_eq!(r.len(), 64);
        assert_eq!(observe::verify_response(keys, &[n; 16], &r), Ok(src(n)));
    }
}

#[test]
fn join_circuits_get_no_secret() {
    let mut w = World::new();
    // Fails under observe-token-for-join.
    let (a, b) = w.splice(10, (2, RELAY_VERSION_2), (3, RELAY_VERSION_2), true);
    assert!(a.is_none() && b.is_none());
    assert_eq!(w.relay.observe_tokens(), 0);
}

#[test]
fn unknown_tokens_and_bad_macs_get_nothing() {
    let mut w = World::new();
    let keys = w.call_v2();
    // Fails under observe-unknown-token.
    let stranger = ObserveSecret::from_bytes([0x33; 32]).keys();
    assert_eq!(w.obs(at(20), src(1), &probe(&stranger, 1)), None);
    let mut bad = probe(&keys, 1);
    bad[63] ^= 1;
    assert_eq!(w.obs(at(20), src(1), &bad), None);
    let mut reserved = probe(&keys, 1);
    reserved[41] = 1;
    assert_eq!(w.obs(at(20), src(1), &reserved), None);
    assert!(w.obs(at(20), src(1), &probe(&keys, 1)).is_some());
}

#[test]
fn never_answers_more_bytes_than_it_got() {
    let mut w = World::new();
    let keys = w.call_v2();
    let p = probe(&keys, 1);
    // Fails under observe-amplifies: a truncated probe is answered.
    for len in [0, 1, 40, 47, 48, 63, 65, 1200] {
        let mut d = vec![0u8; len];
        let n = len.min(64);
        d[..n].copy_from_slice(&p[..n]);
        let r = w.obs(at(20), src(1), &d);
        assert!(r.is_none(), "{len} bytes answered");
    }
    assert!(w.obs(at(20), src(1), &p).is_some());
}

#[test]
fn per_token_rate_is_a_burst_of_three_then_one_per_two_seconds() {
    let mut w = World::new();
    let keys = w.call_v2();
    // Distinct sources so only the token limit applies.
    let ok = |w: &mut World, t: u64, n: u8| w.obs(at(t), src(n), &probe(&keys, n)).is_some();
    assert!(ok(&mut w, 100, 1) && ok(&mut w, 100, 2) && ok(&mut w, 100, 3));
    // Fails under observe-no-rate-limit.
    assert!(!ok(&mut w, 100, 4));
    assert!(!ok(&mut w, 2_099, 5));
    assert!(ok(&mut w, 2_100, 6));
    assert!(!ok(&mut w, 2_100, 7));
    // A long quiet refills to the burst and no more.
    assert!(ok(&mut w, 60_000, 8) && ok(&mut w, 60_000, 9) && ok(&mut w, 60_000, 10));
    assert!(!ok(&mut w, 60_000, 11));
}

/// Two registered hosts behind one router (one public IPv4 address, each
/// its own port) observe at the same moment, each on its own circuit: each
/// is told its own port, and with every resend both fit the per-source rate
/// at the default limits (i189).
#[test]
fn two_hosts_behind_one_address_each_learn_their_own_port() {
    let mut w = World::new();
    w.register_second(10, 9);
    let (_, one) = w.splice(10, (2, RELAY_VERSION_2), (3, RELAY_VERSION_2), false);
    let two = w.splice_second(10, 9, 4, 5);
    let (one, two) = (one.unwrap().keys(), two.unwrap().keys());
    let home = |port| SocketAddr::from(([31, 2, 2, 9], port));
    // A probe and its two resends from each, interleaved.
    for n in 0..3u8 {
        for (keys, port, base) in [(&one, 41_000, 10), (&two, 57_476, 20)] {
            let nonce = base + n;
            let r = w
                .obs(at(20), home(port), &probe(keys, nonce))
                .unwrap_or_else(|| panic!("probe {nonce} from port {port} not answered"));
            assert_eq!(
                observe::verify_response(keys, &[nonce; 16], &r),
                Ok(home(port))
            );
        }
    }
}

fn tight(name: &str, value: u64) -> World {
    World::with(
        RelayLimits::DEFAULT
            .with_overrides(&[(name, value)])
            .unwrap(),
    )
}

#[test]
fn per_source_rate_counts_only_checked_probes() {
    let mut w = tight("RELAY_OBSERVE_PER_SOURCE", 2);
    let keys = w.call_v2();
    let stranger = ObserveSecret::from_bytes([0x33; 32]).keys();
    // Forged probes from the source do not count against it.
    for n in 0..10 {
        assert_eq!(w.obs(at(100), src(1), &probe(&stranger, n)), None);
    }
    assert!(w.obs(at(100), src(1), &probe(&keys, 1)).is_some());
    // Same /32 on another port counts too.
    let same_ip = SocketAddr::from(([198, 51, 100, 1], 9));
    assert!(w.obs(at(100), same_ip, &probe(&keys, 2)).is_some());
    // Fails under observe-no-rate-limit.
    assert_eq!(w.obs(at(100), src(1), &probe(&keys, 3)), None);
}

#[test]
fn forged_probes_never_enter_the_source_table() {
    let mut w = tight("RELAY_OBSERVE_SOURCES", 1);
    let keys = w.call_v2();
    let stranger = ObserveSecret::from_bytes([0x33; 32]).keys();
    for n in 1..20 {
        assert_eq!(w.obs(at(100), src(n), &probe(&stranger, n)), None);
    }
    assert!(w.obs(at(100), src(30), &probe(&keys, 1)).is_some());
}

#[test]
fn a_replayed_nonce_is_dropped_for_ten_seconds() {
    let mut w = World::new();
    let keys = w.call_v2();
    let p = probe(&keys, 1);
    assert!(w.obs(at(100), src(1), &p).is_some());
    // Fails under observe-accepts-replay (from another source too).
    assert_eq!(w.obs(at(2_100), src(2), &p), None);
    assert_eq!(w.obs(at(10_099), src(1), &p), None);
    assert!(w.obs(at(10_100), src(1), &p).is_some());
}

#[test]
fn global_rate_caps_all_sources() {
    let mut w = World::new();
    w.relay = {
        let mut r = Relay::new(
            RelayConfig {
                relay_key: soft(1).public_key(),
                boot_id: [0x22; 16],
                limits: RelayLimits::DEFAULT
                    .with_overrides(&[("RELAY_OBSERVE_GLOBAL", 2)])
                    .unwrap(),
            },
            &[AuthorizedKey::listed(w.target.fingerprint())],
            &[],
        );
        r.set_udp_port(Some(UDP));
        r
    };
    w.bindings.clear();
    w.versions.clear();
    w.open(0, 1, RELAY_VERSION);
    let msg = RelayMessage::Register {
        key: w.target.public_key(),
        proof: w.target.register_proof(&w.id, &w.bindings[&1]),
        hosted: None,
    };
    w.send(0, 1, &msg);
    let msg = RelayMessage::AllowSet {
        sequence: 1,
        callers: vec![w.caller.fingerprint()],
        invitations: vec![],
    };
    w.send(0, 1, &msg);
    let (a, b) = w.splice(10, (2, RELAY_VERSION_2), (3, RELAY_VERSION_2), false);
    let (a, b) = (a.unwrap().keys(), b.unwrap().keys());
    assert!(w.obs(at(100), src(1), &probe(&a, 1)).is_some());
    assert!(w.obs(at(100), src(2), &probe(&b, 2)).is_some());
    // Fails under observe-no-rate-limit.
    assert!(w.obs(at(100), src(3), &probe(&b, 3)).is_none());
}

#[test]
fn tokens_end_with_their_circuit() {
    let mut w = World::new();
    let keys = w.call_v2();
    assert_eq!(w.relay.observe_tokens(), 2);
    // The caller leg closes; the circuit and both tokens go.
    w.relay.closed(ConnId(2), at(200), &mut w.rng);
    // Fails under observe-token-outlives-circuit.
    assert_eq!(w.obs(at(300), src(1), &probe(&keys, 1)), None);
    assert_eq!(w.relay.observe_tokens(), 0);
}

#[test]
fn observation_off_answers_nothing() {
    let mut w = World::new();
    let keys = w.call_v2();
    w.relay.set_udp_port(None);
    assert_eq!(w.obs(at(20), src(1), &probe(&keys, 1)), None);
}

#[test]
fn v2_messages_are_rejected_under_v1() {
    let secret = ObserveSecret::from_bytes([5; 32]);
    let spliced = RelayMessage::Spliced {
        observe: Some(secret.clone()),
    };
    let bytes = spliced.encode();
    assert!(RelayMessage::decode(&bytes).is_err());
    assert_eq!(
        RelayMessage::decode_as(&bytes, RELAY_VERSION_2).as_ref(),
        Ok(&spliced)
    );
    let hello = RelayMessage::Hello {
        version: 2,
        nonce: [1; 32],
        boot_id: [2; 16],
        mode: Mode::SelfHosted,
        udp_port: Some(UDP),
    };
    assert!(RelayMessage::decode(&hello.encode()).is_err());
    assert_eq!(
        RelayMessage::decode_as(&hello.encode(), RELAY_VERSION_2).as_ref(),
        Ok(&hello)
    );
    // v2 HELLO needs its port, and only version 2 under v2.
    let v1_hello = RelayMessage::Hello {
        version: 1,
        nonce: [1; 32],
        boot_id: [2; 16],
        mode: Mode::SelfHosted,
        udp_port: None,
    };
    assert!(RelayMessage::decode_as(&v1_hello.encode(), RELAY_VERSION_2).is_err());
    let v2_no_port = RelayMessage::Hello {
        version: 2,
        nonce: [1; 32],
        boot_id: [2; 16],
        mode: Mode::SelfHosted,
        udp_port: None,
    };
    assert!(RelayMessage::decode_as(&v2_no_port.encode(), RELAY_VERSION_2).is_err());
    assert!(format!("{secret:?}").contains(".."));
}

#[test]
fn a_full_source_table_drops_new_sources() {
    let mut w = tight("RELAY_OBSERVE_SOURCES", 2);
    let keys = w.call_v2();
    assert!(w.obs(at(100), src(1), &probe(&keys, 1)).is_some());
    assert!(w.obs(at(100), src(2), &probe(&keys, 2)).is_some());
    // Fails under observe-no-rate-limit: a third source is dropped even
    // with a valid probe, while a known source still gets through.
    assert_eq!(w.obs(at(200), src(3), &probe(&keys, 3)), None);
    assert!(w.obs(at(2_100), src(1), &probe(&keys, 4)).is_some());
}

#[test]
fn source_entries_expire_ten_seconds_after_last_use() {
    let mut w = tight("RELAY_OBSERVE_SOURCES", 2);
    let keys = w.call_v2();
    assert!(w.obs(at(100), src(1), &probe(&keys, 1)).is_some());
    assert!(w.obs(at(5_000), src(2), &probe(&keys, 2)).is_some());
    // Source 1 last used at 100: still held at 10 099, gone at 10 100.
    assert_eq!(w.obs(at(10_099), src(3), &probe(&keys, 3)), None);
    assert!(w.obs(at(10_100), src(3), &probe(&keys, 4)).is_some());
    // Source 2 is still in the table, so source 4 finds it full.
    assert_eq!(w.obs(at(10_200), src(4), &probe(&keys, 5)), None);
}

#[test]
fn tokens_go_at_close_before_any_probe() {
    let mut w = World::new();
    let _ = w.call_v2();
    assert_eq!(w.relay.observe_tokens(), 2);
    w.relay.closed(ConnId(2), at(200), &mut w.rng);
    // Fails under observe-token-outlives-circuit.
    assert_eq!(w.relay.observe_tokens(), 0);
}

#[test]
fn tokens_go_at_revoke_before_any_probe() {
    let mut w = World::new();
    let _ = w.call_v2();
    assert_eq!(w.relay.observe_tokens(), 2);
    let fp = w.target.fingerprint();
    w.relay.revoke(&fp, at(200), &mut w.rng);
    // Fails under observe-token-outlives-circuit.
    assert_eq!(w.relay.observe_tokens(), 0);
}

#[test]
fn source_entries_are_swept_on_the_timer() {
    let mut w = World::new();
    let keys = w.call_v2();
    assert!(w.obs(at(100), src(1), &probe(&keys, 1)).is_some());
    assert_eq!(w.relay.observe_sources(), 1);
    assert!(w.relay.next_wake().is_some_and(|t| t <= Millis(10_100)));
    w.relay.tick(at(10_099), &mut w.rng);
    assert_eq!(w.relay.observe_sources(), 1);
    w.relay.tick(at(10_100), &mut w.rng);
    assert_eq!(w.relay.observe_sources(), 0);
}

#[test]
fn a_probe_at_the_idle_deadline_finds_the_circuit_gone() {
    let mut w = World::new();
    let keys = w.call_v2();
    // Spliced at 10 ms; no data since.
    let deadline = 10 + RelayLimits::DEFAULT.circuit_idle_ms();
    assert!(w.obs(at(deadline - 1), src(1), &probe(&keys, 1)).is_some());
    // No timer has run: the probe alone sees its circuit is past its
    // deadline. Fails under observe-token-outlives-circuit.
    assert_eq!(w.obs(at(deadline), src(1), &probe(&keys, 2)), None);
    // The tokens go when the I/O layer's timer fires.
    w.relay.tick(at(deadline), &mut w.rng);
    assert_eq!(w.relay.observe_tokens(), 0);
}

#[test]
fn a_forged_flood_costs_valid_probes_nothing() {
    let mut w = World::new();
    let keys = w.call_v2();
    let stranger = ObserveSecret::from_bytes([0x33; 32]).keys();
    for i in 0..2_500u32 {
        let n = (i % 250) as u8;
        let mut p = observe::build_probe(&stranger, &[n; 16]);
        if i % 2 == 1 {
            // Right token id, wrong MAC.
            p = probe(&keys, n);
            p[63] ^= 1;
        }
        assert_eq!(w.obs(at(100), src(n), &p), None);
    }
    assert!(w.obs(at(100), src(1), &probe(&keys, 1)).is_some());
}

#[test]
fn the_spliced_send_hides_its_secret_in_debug() {
    let secret = ObserveSecret::from_bytes([0xab; 32]);
    let wire = RelayMessage::Spliced {
        observe: Some(secret.clone()),
    }
    .encode_wire();
    assert!(wire.is_secret());
    // Byte-exact with the general encoder.
    assert_eq!(
        &*wire,
        &RelayMessage::Spliced {
            observe: Some(secret)
        }
        .encode()[..]
    );
    let out = Output::Send {
        conn: ConnId(1),
        message: wire,
    };
    let shown = format!("{out:?}");
    assert!(shown.contains("secret, 38 bytes"), "{shown}");
    assert!(!shown.contains("171"), "{shown}");
    assert!(!shown.to_lowercase().contains("ab, ab"), "{shown}");
}

#[test]
fn a_v2_connection_is_closed_if_observation_went_off() {
    let mut w = World::new();
    assert_eq!(w.relay.select_version(true), RELAY_VERSION_2);
    w.relay.set_udp_port(None);
    let out = w.relay.open_as(
        ConnId(9),
        IpKey::of(src(9).ip()),
        [0; 32],
        RELAY_VERSION_2,
        at(0),
        &mut w.rng,
    );
    assert_eq!(
        out,
        vec![Output::Close {
            conn: ConnId(9),
            code: 4006
        }]
    );
}
