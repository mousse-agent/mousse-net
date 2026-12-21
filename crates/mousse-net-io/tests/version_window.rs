//! A host whose oldest minor is above the caller's newest says `HELLO` and
//! `AUTHORIZED` before it has read the caller's `HELLO` (wire.md 2 and 8).
//! The caller must not go live on that connection: the host refuses it as
//! soon as it reads the caller's `HELLO`. The dial ends with the host's
//! version instead, and the host sees the caller's `HELLO` once, then
//! `GOAWAY(UNSUPPORTED_VERSION)`.
//!
//! On this single-threaded runtime the host's frames are waiting when the
//! caller's driver first runs, so it reads them before its writer takes
//! its own queued `HELLO`: the close must not drop that `HELLO`.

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
async fn a_caller_below_the_hosts_oldest_minor_never_goes_live() {
    let clock = Arc::new(ManualClock::new());
    let cert = CertManager::new(new_signer(), clock.clone())
        .current()
        .unwrap();
    let identity = *cert.identity();
    let (hosts, callers) = tokio::io::duplex(1 << 16);
    // Two minors ahead of the caller: its oldest is above the caller's newest.
    let newer = VersionSupport::LOCAL.minor + 2;
    let host_clock = clock.clone();
    let host = tokio::spawn(async move {
        let (stream, _) = tls::accept(hosts, &cert, host_clock.clone(), TlsPolicy::default())
            .await
            .unwrap();
        let (mut rd, mut wr) = tokio::io::split(stream);
        let mut mux = Mux::new(MuxRole::Host, host_clock.mono());
        let hello = ControlMessage::Hello {
            major_version: VersionSupport::LOCAL.major,
            minor_version: newer,
        };
        mux.send_control(hello.encode()).unwrap();
        let authorized = ControlMessage::Authorized {
            state: AuthorizedState::Live,
        };
        mux.send_control(authorized.encode()).unwrap();
        while let Some(frame) = mux.poll_transmit(host_clock.mono()) {
            wr.write_all(&frame).await.unwrap();
        }
        wr.flush().await.unwrap();
        // Never answers: only records what the caller sends until it
        // hangs up.
        let mut seen = Vec::new();
        let mut buf = vec![0u8; 16 * 1024];
        while let Ok(n @ 1..) = rd.read(&mut buf).await {
            let Ok(events) = mux.receive(&buf[..n], host_clock.mono()) else {
                break;
            };
            for event in events {
                match event {
                    MuxEvent::Control(bytes) => seen.push(match ControlMessage::decode(&bytes) {
                        Ok(ControlMessage::Hello { minor_version, .. }) => {
                            format!("hello {minor_version}")
                        }
                        Ok(_) => "another control message".to_string(),
                        Err(_) => "undecodable control".to_string(),
                    }),
                    MuxEvent::GoAway { code } => seen.push(format!("goaway {}", code.name())),
                    _ => {}
                }
            }
        }
        seen
    });

    let caller = new_caller_with_clock(new_signer(), clock);
    let dialled = within("the dial", caller.dial(callers, identity)).await;
    match dialled {
        Err(NetError::Version { reason, peer_minor }) => {
            assert_eq!(peer_minor, newer);
            assert_eq!(
                reason,
                CloseReason::Local(ErrorCode::UnsupportedVersion),
                "{reason}"
            );
        }
        Err(e) => panic!("expected a refusal for version, got {e}"),
        Ok(_) => panic!("the caller went live on a connection the host refuses"),
    }
    let seen = within("the host's record", host).await.unwrap();
    assert_eq!(
        seen,
        [
            format!("hello {}", VersionSupport::LOCAL.minor),
            "goaway unsupported_version".to_string(),
        ]
    );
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

#[tokio::test]
async fn a_minor_5_caller_is_refused_before_authorization() {
    let host = TestHost::start(new_signer()).await;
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
    let (accepted, connected) = within("minor 5 TLS", async {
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
            major_version: VersionSupport::LOCAL.major,
            minor_version: 5,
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
        let count = within("host version refusal", pipe.read(&mut buf))
            .await
            .unwrap();
        assert_ne!(count, 0);
        for event in mux.receive(&buf[..count], host.clock.mono()).unwrap() {
            match event {
                MuxEvent::Control(bytes) => messages.push(ControlMessage::decode(&bytes).unwrap()),
                MuxEvent::GoAway { code } => break 'read code,
                other => panic!("unexpected frame: {other:?}"),
            }
        }
    };
    assert_eq!(messages, [ControlMessage::hello()]);
    assert_eq!(code, ErrorCode::UnsupportedVersion);
    assert_eq!(accepted.minor(), None);
    host.stop().await;
}

/// Holds at any `PROTOCOL_MINOR_VERSION`: a one-minor mismatch in either
/// direction ends with the typed `UNSUPPORTED_VERSION` refusal before going
/// live, rather than hanging.
#[tokio::test]
async fn a_one_minor_mismatch_is_refused_with_unsupported_version() {
    let local = VersionSupport::LOCAL;
    assert!(local.minor > 0);
    let older = local.minor - 1;
    let newer = local.minor + 1;

    // Older caller dialing current host: refused locally with GOAWAY(UNSUPPORTED_VERSION).
    let host = TestHost::start(new_signer()).await;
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
    let (accepted, connected) = within("older minor TLS", async {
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
            minor_version: older,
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
        let count = within("host minor refusal", pipe.read(&mut buf))
            .await
            .unwrap();
        assert_ne!(count, 0);
        for event in mux.receive(&buf[..count], host.clock.mono()).unwrap() {
            match event {
                MuxEvent::Control(bytes) => messages.push(ControlMessage::decode(&bytes).unwrap()),
                MuxEvent::GoAway { code } => break 'read code,
                other => panic!("unexpected frame: {other:?}"),
            }
        }
    };
    assert_eq!(messages, [ControlMessage::hello()]);
    assert_eq!(code, ErrorCode::UnsupportedVersion);
    assert_eq!(accepted.minor(), None);
    host.stop().await;

    // Current caller dialing a host one minor newer that enforces the same rule:
    // the caller surfaces typed NetError::Version instead of hanging.
    let clock = Arc::new(ManualClock::new());
    let cert = CertManager::new(new_signer(), clock.clone())
        .current()
        .unwrap();
    let identity = *cert.identity();
    let (hosts, callers) = tokio::io::duplex(1 << 16);
    let host_clock = clock.clone();
    let newer_host = tokio::spawn(async move {
        let (mut stream, _) = tls::accept(hosts, &cert, host_clock.clone(), TlsPolicy::default())
            .await
            .unwrap();
        let mut mux = Mux::new(MuxRole::Host, host_clock.mono());
        mux.send_control(
            ControlMessage::Hello {
                major_version: local.major,
                minor_version: newer,
            }
            .encode(),
        )
        .unwrap();
        while let Some(frame) = mux.poll_transmit(host_clock.mono()) {
            stream.write_all(&frame).await.unwrap();
        }
        mux.close(ErrorCode::UnsupportedVersion);
        while let Some(frame) = mux.poll_transmit(host_clock.mono()) {
            stream.write_all(&frame).await.unwrap();
        }
        stream.flush().await.unwrap();
    });
    let caller = new_caller_with_clock(new_signer(), clock);
    let dialled = within("dial newer minor", caller.dial(callers, identity)).await;
    match dialled {
        Err(NetError::Version { reason, peer_minor }) => {
            assert_eq!(peer_minor, newer);
            assert_eq!(reason, CloseReason::Peer(ErrorCode::UnsupportedVersion));
        }
        Err(e) => panic!("expected NetError::Version, got {e}"),
        Ok(_) => panic!("caller connected across a minor mismatch"),
    }
    newer_host.await.unwrap();
}
