//! Version policy tests (`spec/wire.md` §2):
//! - Same major with any minor connects, agreeing on the lower minor.
//! - Different major refuses with `UNSUPPORTED_VERSION` in both directions.
//! - A feature added in minor `N` stays off when the agreed minor is below
//!   `N`, with a single structured reason line.

mod common;

use std::sync::Arc;

use common::*;
use mousse_net_core::control::{AuthorizedState, ControlMessage, VersionSupport};
use mousse_net_core::mux::{Mux, MuxEvent, MuxRole};
use mousse_net_core::ErrorCode;
use mousse_net_io::certs::CertManager;
use mousse_net_io::{tls, Clock, CloseReason, ManualClock, NetError, TlsPolicy};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn same_major_minor_mismatch_connects_at_lower_minor() {
    let local = VersionSupport::LOCAL;
    let host = TestHost::start(new_signer()).await;
    for delta in [-1i64, 1, 3] {
        let peer_minor = (local.minor as i64 + delta).max(0) as u64;
        let expected = local.minor.min(peer_minor);

        // Peer dialing current host: connects at `min(local, peer)`.
        let signer = new_signer();
        host.host
            .add_grant(
                signer.public_key(),
                "caller".into(),
                None,
                mousse_net_core::route_select::WaySet::ALL,
            )
            .unwrap();
        let cert = CertManager::new(signer, host.clock.clone())
            .current()
            .unwrap();
        let (hosts, callers) = tokio::io::duplex(1 << 16);
        let (accepted, connected) = within("same major TLS", async {
            tokio::join!(
                host.host
                    .accept(hosts, mousse_net_core::route_select::Way::Lan),
                tls::connect(
                    callers,
                    &cert,
                    host.identity(),
                    host.clock.clone(),
                    TlsPolicy::default()
                ),
            )
        })
        .await;
        let accepted = accepted.unwrap();
        let (mut pipe, _) = connected.unwrap();
        let mut mux = Mux::new(MuxRole::Caller, host.clock.mono());
        mux.send_control(
            ControlMessage::Hello {
                major_version: local.major,
                minor_version: peer_minor,
            }
            .encode(),
        )
        .unwrap();
        while let Some(frame) = mux.poll_transmit(host.clock.mono()) {
            pipe.write_all(&frame).await.unwrap();
        }
        pipe.flush().await.unwrap();

        let mut messages = Vec::new();
        let mut buf = [0; 4096];
        while messages.len() < 2 {
            let count = within("host hello + auth", pipe.read(&mut buf))
                .await
                .unwrap();
            assert_ne!(count, 0, "delta {delta}: host hung up");
            for event in mux.receive(&buf[..count], host.clock.mono()).unwrap() {
                match event {
                    MuxEvent::Control(bytes) => {
                        messages.push(ControlMessage::decode(&bytes).unwrap());
                    }
                    MuxEvent::GoAway { code } => {
                        panic!("delta {delta}: unexpected GOAWAY({code:?})");
                    }
                    other => panic!("delta {delta}: unexpected frame: {other:?}"),
                }
            }
        }
        assert_eq!(messages[0], ControlMessage::hello());
        assert!(
            matches!(
                messages[1],
                ControlMessage::Authorized {
                    state: AuthorizedState::Live
                } | ControlMessage::AuthorizedRole { .. }
            ),
            "delta {delta}: expected live authorization, got {:?}",
            messages[1]
        );
        assert_eq!(accepted.hello_minor().await, Some(expected));
        assert_eq!(accepted.minor(), Some(expected));

        // Current caller dialing peer host: connects at `min(local, peer)`.
        let clock = Arc::new(ManualClock::new());
        let peer_cert = CertManager::new(new_signer(), clock.clone())
            .current()
            .unwrap();
        let peer_id = *peer_cert.identity();
        let (hosts, callers) = tokio::io::duplex(1 << 16);
        let host_clock = clock.clone();
        let peer_host = tokio::spawn(async move {
            let (mut stream, _) =
                tls::accept(hosts, &peer_cert, host_clock.clone(), TlsPolicy::default())
                    .await
                    .unwrap();
            let mut mux = Mux::new(MuxRole::Host, host_clock.mono());
            mux.send_control(
                ControlMessage::Hello {
                    major_version: local.major,
                    minor_version: peer_minor,
                }
                .encode(),
            )
            .unwrap();
            mux.send_control(
                ControlMessage::Authorized {
                    state: AuthorizedState::Live,
                }
                .encode(),
            )
            .unwrap();
            while let Some(frame) = mux.poll_transmit(host_clock.mono()) {
                stream.write_all(&frame).await.unwrap();
            }
            stream.flush().await.unwrap();
            // Keep stream open until caller finishes checking its agreed minor.
            let mut drain = [0u8; 1024];
            while matches!(stream.read(&mut drain).await, Ok(1..)) {}
        });
        let caller = new_caller_with_clock(new_signer(), clock);
        let dialled = within("dial same major", caller.dial(callers, peer_id))
            .await
            .unwrap_or_else(|e| panic!("delta {delta}: expected connect, got {e}"));
        assert_eq!(dialled.minor(), Some(expected));
        drop(dialled);
        let _ = peer_host.await;
    }
    host.stop().await;
}

#[tokio::test]
async fn different_major_is_refused_in_both_directions() {
    let local = VersionSupport::LOCAL;
    let host = TestHost::start(new_signer()).await;
    for other_major in [0, local.major + 1] {
        // Caller with different major dialing current host.
        let signer = new_signer();
        host.host
            .add_grant(
                signer.public_key(),
                "caller".into(),
                None,
                mousse_net_core::route_select::WaySet::ALL,
            )
            .unwrap();
        let cert = CertManager::new(signer, host.clock.clone())
            .current()
            .unwrap();
        let (hosts, callers) = tokio::io::duplex(1 << 16);
        let (accepted, connected) = within("other major TLS", async {
            tokio::join!(
                host.host
                    .accept(hosts, mousse_net_core::route_select::Way::Lan),
                tls::connect(
                    callers,
                    &cert,
                    host.identity(),
                    host.clock.clone(),
                    TlsPolicy::default()
                ),
            )
        })
        .await;
        let accepted = accepted.unwrap();
        let (mut pipe, _) = connected.unwrap();
        let mut mux = Mux::new(MuxRole::Caller, host.clock.mono());
        mux.send_control(
            ControlMessage::Hello {
                major_version: other_major,
                minor_version: local.minor,
            }
            .encode(),
        )
        .unwrap();
        while let Some(frame) = mux.poll_transmit(host.clock.mono()) {
            pipe.write_all(&frame).await.unwrap();
        }
        pipe.flush().await.unwrap();

        let mut messages = Vec::new();
        let mut buf = [0; 4096];
        let code = 'read: loop {
            let count = within("host major refusal", pipe.read(&mut buf))
                .await
                .unwrap();
            assert_ne!(count, 0);
            for event in mux.receive(&buf[..count], host.clock.mono()).unwrap() {
                match event {
                    MuxEvent::Control(bytes) => {
                        messages.push(ControlMessage::decode(&bytes).unwrap());
                    }
                    MuxEvent::GoAway { code } => break 'read code,
                    other => panic!("unexpected frame: {other:?}"),
                }
            }
        };
        assert_eq!(messages, [ControlMessage::hello()]);
        assert_eq!(code, ErrorCode::UnsupportedVersion);
        assert_eq!(accepted.minor(), None);

        // Current caller dialing host with different major.
        let clock = Arc::new(ManualClock::new());
        let peer_cert = CertManager::new(new_signer(), clock.clone())
            .current()
            .unwrap();
        let peer_id = *peer_cert.identity();
        let (hosts, callers) = tokio::io::duplex(1 << 16);
        let host_clock = clock.clone();
        let peer_host = tokio::spawn(async move {
            let (mut stream, _) =
                tls::accept(hosts, &peer_cert, host_clock.clone(), TlsPolicy::default())
                    .await
                    .unwrap();
            let mut mux = Mux::new(MuxRole::Host, host_clock.mono());
            mux.send_control(
                ControlMessage::Hello {
                    major_version: other_major,
                    minor_version: local.minor,
                }
                .encode(),
            )
            .unwrap();
            mux.send_control(
                ControlMessage::Authorized {
                    state: AuthorizedState::Live,
                }
                .encode(),
            )
            .unwrap();
            while let Some(frame) = mux.poll_transmit(host_clock.mono()) {
                stream.write_all(&frame).await.unwrap();
            }
            stream.flush().await.unwrap();
            let mut seen = Vec::new();
            let mut buf = vec![0u8; 4096];
            while let Ok(n @ 1..) = stream.read(&mut buf).await {
                let Ok(events) = mux.receive(&buf[..n], host_clock.mono()) else {
                    break;
                };
                for event in events {
                    if let MuxEvent::GoAway { code } = event {
                        seen.push(code);
                    }
                }
            }
            seen
        });
        let caller = new_caller_with_clock(new_signer(), clock);
        let dialled = within("dial other major", caller.dial(callers, peer_id)).await;
        match dialled {
            Err(NetError::Version { reason, peer_minor }) => {
                assert_eq!(peer_minor, local.minor);
                assert_eq!(reason, CloseReason::Local(ErrorCode::UnsupportedVersion));
            }
            Err(e) => panic!("expected NetError::Version, got {e}"),
            Ok(_) => panic!("caller connected across major {other_major}"),
        }
        let goaways = within("host saw goaway", peer_host).await.unwrap();
        assert_eq!(goaways, [ErrorCode::UnsupportedVersion]);
    }
    host.stop().await;
}

#[tokio::test]
async fn feature_gated_on_agreed_minor_stays_off_with_structured_reason() {
    let local = VersionSupport::LOCAL;
    let host = TestHost::start(new_signer()).await;

    // Peer one minor older: connects at `local.minor - 1`, feature gated on
    // `local.minor` stays off with a structured reason line.
    let signer = new_signer();
    host.host
        .add_grant(
            signer.public_key(),
            "caller".into(),
            None,
            mousse_net_core::route_select::WaySet::ALL,
        )
        .unwrap();
    let cert = CertManager::new(signer, host.clock.clone())
        .current()
        .unwrap();
    let (hosts, callers) = tokio::io::duplex(1 << 16);
    let (accepted, connected) = within("older peer TLS", async {
        tokio::join!(
            host.host
                .accept(hosts, mousse_net_core::route_select::Way::Lan),
            tls::connect(
                callers,
                &cert,
                host.identity(),
                host.clock.clone(),
                TlsPolicy::default()
            ),
        )
    })
    .await;
    let accepted = accepted.unwrap();
    let (mut pipe, _) = connected.unwrap();
    let mut mux = Mux::new(MuxRole::Caller, host.clock.mono());
    mux.send_control(
        ControlMessage::Hello {
            major_version: local.major,
            minor_version: local.minor - 1,
        }
        .encode(),
    )
    .unwrap();
    while let Some(frame) = mux.poll_transmit(host.clock.mono()) {
        pipe.write_all(&frame).await.unwrap();
    }
    pipe.flush().await.unwrap();

    assert_eq!(accepted.hello_minor().await, Some(local.minor - 1));
    assert!(!accepted.supports_minor(local.minor));
    assert_eq!(
        accepted.minor_gate_reason("example_feature", local.minor),
        Some(format!(
            "feature=example_feature state=off reason=minor_below_required agreed_minor={} required_minor={}",
            local.minor - 1,
            local.minor
        ))
    );
    assert!(accepted.supports_minor(local.minor - 1));
    assert_eq!(
        accepted.minor_gate_reason("example_feature", local.minor - 1),
        None
    );

    // Peer one minor newer: connects at `local.minor`, feature gated on
    // `local.minor + 1` (e.g. a newer handshake step) stays off with reason.
    let signer2 = new_signer();
    host.host
        .add_grant(
            signer2.public_key(),
            "caller2".into(),
            None,
            mousse_net_core::route_select::WaySet::ALL,
        )
        .unwrap();
    let cert2 = CertManager::new(signer2, host.clock.clone())
        .current()
        .unwrap();
    let (hosts2, callers2) = tokio::io::duplex(1 << 16);
    let (accepted2, connected2) = within("newer peer TLS", async {
        tokio::join!(
            host.host
                .accept(hosts2, mousse_net_core::route_select::Way::Lan),
            tls::connect(
                callers2,
                &cert2,
                host.identity(),
                host.clock.clone(),
                TlsPolicy::default()
            ),
        )
    })
    .await;
    let accepted2 = accepted2.unwrap();
    let (mut pipe2, _) = connected2.unwrap();
    let mut mux2 = Mux::new(MuxRole::Caller, host.clock.mono());
    mux2.send_control(
        ControlMessage::Hello {
            major_version: local.major,
            minor_version: local.minor + 1,
        }
        .encode(),
    )
    .unwrap();
    while let Some(frame) = mux2.poll_transmit(host.clock.mono()) {
        pipe2.write_all(&frame).await.unwrap();
    }
    pipe2.flush().await.unwrap();

    assert_eq!(accepted2.hello_minor().await, Some(local.minor));
    assert!(accepted2.supports_minor(local.minor));
    assert_eq!(
        accepted2.minor_gate_reason("example_feature", local.minor),
        None
    );
    assert!(!accepted2.supports_minor(local.minor + 1));
    assert_eq!(
        accepted2.minor_gate_reason("punch_ready", local.minor + 1),
        Some(format!(
            "feature=punch_ready state=off reason=minor_below_required agreed_minor={} required_minor={}",
            local.minor,
            local.minor + 1
        ))
    );

    drop(pipe);
    drop(pipe2);
    host.stop().await;
}

#[tokio::test]
async fn current_dials_expose_the_role_of_the_authenticated_grant() {
    use mousse_net_core::grants::Role;

    let host = TestHost::start(new_signer()).await;
    for (role, can_punch) in [(Role::new("view").unwrap(), false), (Role::owner(), true)] {
        let signer = new_signer();
        host.host
            .add_grant_as(
                signer.public_key(),
                "caller".into(),
                None,
                Some(role.clone()),
                mousse_net_core::route_select::WaySet::ALL,
            )
            .unwrap();
        let (hosts, callers) = tokio::io::duplex(1 << 16);
        let caller = new_caller_with_clock(signer, host.clock.clone());
        let (accepted, dialled) = within("current handshake", async {
            tokio::join!(
                host.host
                    .accept(hosts, mousse_net_core::route_select::Way::Lan),
                caller.dial(callers, host.identity())
            )
        })
        .await;
        let accepted = accepted.unwrap();
        let dialled = dialled.unwrap();
        assert_eq!(accepted.minor(), Some(VersionSupport::LOCAL.minor));
        assert_eq!(accepted.granted_role(), None);
        assert_eq!(dialled.minor(), Some(VersionSupport::LOCAL.minor));
        assert_eq!(dialled.granted_role(), Some(role));
        assert_eq!(dialled.can_punch(), Some(can_punch));
    }
    host.stop().await;
}
