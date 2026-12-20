//! Relay limits (`docs/limits.md`, "Relay"). `mousse-relay` reads each from
//! `MOUSSE_NET_<NAME>`; every name here starts with `RELAY_`.
//!
//! Defaults marked † in `phase34-design.md` H.1 come from the E-R0
//! measurements recorded in that file.

use crate::limits::LimitError;

crate::define_limits! {
    /// Every limit of the relay.
    pub struct RelayLimits {
        /// Open outer connections (capacity; about 52 KB each, plus queued bytes).
        max_connections = "RELAY_MAX_CONNECTIONS": 1_024, [1, 65_536];
        /// Open connections per IPv4 address or IPv6 /64, except accept legs once their ACCEPT is accepted; at most RELAY_MAX_CONNECTIONS. Raise it for many users behind one NAT.
        connections_per_ip = "RELAY_CONNECTIONS_PER_IP": 256, [1, 65_536];
        /// Open accept legs per handle (tighten only).
        accept_legs_per_handle = "RELAY_ACCEPT_LEGS_PER_HANDLE": 64, [1, 64];
        /// Open circuits per caller fingerprint and handle (tighten only).
        circuits_per_caller = "RELAY_CIRCUITS_PER_CALLER": 8, [2, 8];
        /// Live registrations (capacity).
        max_registrations = "RELAY_MAX_REGISTRATIONS": 1_024, [1, 65_536];
        /// Wait for the first client message after RELAY_HELLO (tighten only).
        hello_wait_ms = "RELAY_HELLO_WAIT_MS": 5_000, [500, 5_000];
        /// Whole TLS and WebSocket upgrade (tighten only).
        upgrade_wait_ms = "RELAY_UPGRADE_WAIT_MS": 5_000, [100, 5_000];
        /// Largest upgrade request (tighten only).
        header_max_bytes = "RELAY_HEADER_MAX_BYTES": 8_192, [1_024, 8_192];
        /// Wait for the target's accept leg after INCOMING.
        accept_wait_ms = "RELAY_ACCEPT_WAIT_MS": 10_000, [1_000, 30_000];
        /// Constant refusal deadline from a CALL or JOIN; below the accept wait.
        refuse_ms = "RELAY_REFUSE_MS": 500, [500, 5_000];
        /// Peer bytes per join circuit and direction before promotion (tighten only).
        preaccept_bytes = "RELAY_PREACCEPT_BYTES": 65_536, [16_384, 65_536];
        /// Join circuits per handle (tighten only).
        preaccept_per_target = "RELAY_PREACCEPT_PER_TARGET": 4, [1, 4];
        /// PING on a registration connection after this long without sending (tighten only).
        keepalive_ms = "RELAY_KEEPALIVE_MS": 15_000, [1_000, 15_000];
        /// Registration closed after this long without receiving (tighten only).
        registration_idle_ms = "RELAY_REGISTRATION_IDLE_MS": 45_000, [30_000, 45_000];
        /// Spliced circuit closed after this long with no bytes either way; above the peer idle timeout.
        circuit_idle_ms = "RELAY_CIRCUIT_IDLE_MS": 60_000, [46_000, 600_000];
        /// Bytes buffered per circuit and direction before the relay stops reading that leg (tighten only).
        queue_bytes = "RELAY_QUEUE_BYTES": 262_144, [16_384, 262_144];
        /// Shared egress ceiling in bytes per second (capacity).
        egress_bps = "RELAY_EGRESS_BPS": 12_500_000, [125_000, 12_500_000_000_u64];
        /// Enrollment code lifetime; single use (tighten only).
        enroll_secs = "RELAY_ENROLL_SECS": 3_600, [60, 3_600];
        /// After a SUCCESSOR, how long the superseded registration key stays authorized (tighten only).
        successor_overlap_secs = "RELAY_SUCCESSOR_OVERLAP_SECS": 604_800, [3_600, 604_800];
        /// Keys one SUCCESSOR chain may hold at once, the current key and those it superseded (tighten only).
        chain_keys_max = "RELAY_CHAIN_KEYS_MAX": 4, [2, 4];
        /// How often the running relay re-reads its authorized list and enrollment codes, so `revoke` and `enroll` take effect (tighten only).
        state_poll_ms = "RELAY_STATE_POLL_MS": 1_000, [100, 1_000];
        /// A write to one connection that makes no progress this long closes that connection (tighten only).
        send_wait_ms = "RELAY_SEND_WAIT_MS": 20_000, [1_000, 20_000];
        /// Control messages (PONG, REFUSED and the like) queued to one connection; more closes it (tighten only).
        control_queue_messages = "RELAY_CONTROL_QUEUE_MESSAGES": 64, [8, 64];
        /// Wait for the close frame and the TCP shutdown when the relay closes a connection (tighten only).
        close_linger_ms = "RELAY_CLOSE_LINGER_MS": 2_000, [100, 2_000];
        /// Version 2: probes one observe token may have answered at once; then one per 2 s (tighten only).
        observe_per_token = "RELAY_OBSERVE_PER_TOKEN": 3, [1, 3];
        /// Version 2: probes per second from one address key, counted before the token lookup (tighten only).
        observe_per_source = "RELAY_OBSERVE_PER_SOURCE": 10, [1, 10];
        /// Version 2: probes per second from all sources (tighten only).
        observe_global = "RELAY_OBSERVE_GLOBAL": 2_000, [1, 2_000];
        /// Version 2: source address keys the per-source table holds; a new source finding it full is dropped (tighten only).
        observe_sources = "RELAY_OBSERVE_SOURCES": 4_096, [1, 4_096];
    }
    agree(l) {
        if l.connections_per_ip > l.max_connections {
            return Err(LimitError::Conflict(format!(
                "RELAY_CONNECTIONS_PER_IP ({}) must not exceed RELAY_MAX_CONNECTIONS ({})",
                l.connections_per_ip, l.max_connections
            )));
        }
        if l.refuse_ms >= l.accept_wait_ms {
            return Err(LimitError::Conflict(format!(
                "RELAY_REFUSE_MS ({}) must be below RELAY_ACCEPT_WAIT_MS ({})",
                l.refuse_ms, l.accept_wait_ms
            )));
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(target_arch = "wasm32")]
    use wasm_bindgen_test::wasm_bindgen_test as test;

    use super::*;

    #[test]
    fn names_carry_the_relay_prefix_and_tighten_only_ranges_end_at_the_default() {
        for spec in RelayLimits::SPECS {
            assert!(spec.name.starts_with("RELAY_"), "{}", spec.name);
        }
        for name in [
            "RELAY_ACCEPT_LEGS_PER_HANDLE",
            "RELAY_CIRCUITS_PER_CALLER",
            "RELAY_HELLO_WAIT_MS",
            "RELAY_UPGRADE_WAIT_MS",
            "RELAY_HEADER_MAX_BYTES",
            "RELAY_KEEPALIVE_MS",
            "RELAY_PREACCEPT_BYTES",
            "RELAY_PREACCEPT_PER_TARGET",
            "RELAY_REGISTRATION_IDLE_MS",
            "RELAY_QUEUE_BYTES",
            "RELAY_ENROLL_SECS",
            "RELAY_SUCCESSOR_OVERLAP_SECS",
            "RELAY_CHAIN_KEYS_MAX",
            "RELAY_STATE_POLL_MS",
            "RELAY_SEND_WAIT_MS",
            "RELAY_CONTROL_QUEUE_MESSAGES",
            "RELAY_CLOSE_LINGER_MS",
            "RELAY_OBSERVE_PER_TOKEN",
            "RELAY_OBSERVE_PER_SOURCE",
            "RELAY_OBSERVE_GLOBAL",
            "RELAY_OBSERVE_SOURCES",
        ] {
            let spec = RelayLimits::SPECS.iter().find(|s| s.name == name).unwrap();
            assert_eq!(spec.max, spec.default, "{name} must only tighten");
            assert!(RelayLimits::DEFAULT
                .with_overrides(&[(name, spec.default + 1)])
                .is_err());
        }
        assert!(RelayLimits::DEFAULT
            .with_overrides(&[("RELAY_REFUSE_MS", 5_000), ("RELAY_ACCEPT_WAIT_MS", 4_000)])
            .is_err());
    }

    #[test]
    fn connections_per_ip_rises_up_to_max_connections() {
        let l = RelayLimits::DEFAULT
            .with_overrides(&[
                ("RELAY_CONNECTIONS_PER_IP", 2_000),
                ("RELAY_MAX_CONNECTIONS", 2_000),
            ])
            .unwrap();
        assert_eq!(l.connections_per_ip(), 2_000);
        assert!(matches!(
            RelayLimits::DEFAULT.with_overrides(&[("RELAY_CONNECTIONS_PER_IP", 2_000)]),
            Err(LimitError::Conflict(_))
        ));
        assert!(matches!(
            RelayLimits::DEFAULT.with_overrides(&[("RELAY_MAX_CONNECTIONS", 100)]),
            Err(LimitError::Conflict(_))
        ));
    }

    #[test]
    fn a_raised_connections_per_ip_admits_that_many_from_one_address() {
        use super::super::machine::{close, ConnId, IpKey, Now, Output, Relay, RelayConfig};
        use crate::identity::SoftwareKey;
        use crate::time::{Millis, UnixTime};
        use rand_chacha::ChaCha20Rng;
        use rand_core::SeedableRng;

        let mut rng = ChaCha20Rng::from_seed([3; 32]);
        let limits = RelayLimits::DEFAULT
            .with_overrides(&[
                ("RELAY_CONNECTIONS_PER_IP", 2_000),
                ("RELAY_MAX_CONNECTIONS", 4_000),
            ])
            .unwrap();
        let config = RelayConfig {
            relay_key: SoftwareKey::generate(&mut rng).public_key(),
            boot_id: [1; 16],
            limits,
        };
        let mut relay = Relay::new(config, &[], &[]);
        let ip = IpKey::of([203, 0, 113, 7].into());
        let now = Now {
            mono: Millis(0),
            wall: UnixTime(1_700_000_000),
        };
        let refused = |outs: &[Output], conn| {
            outs.contains(&Output::Close {
                conn,
                code: close::LIMIT,
            })
        };
        for n in 0..2_000 {
            let outs = relay.open(ConnId(n), ip, [0; 32], now, &mut rng);
            assert!(!refused(&outs, ConnId(n)), "connection {n} was refused");
        }
        let outs = relay.open(ConnId(2_000), ip, [0; 32], now, &mut rng);
        assert!(refused(&outs, ConnId(2_000)));
        let other = IpKey::of([203, 0, 113, 8].into());
        let outs = relay.open(ConnId(2_001), other, [0; 32], now, &mut rng);
        assert!(!refused(&outs, ConnId(2_001)));
    }
}
