//! Version policy tests (`spec/wire.md` §2):
//! - Same major and a minor from the oldest one spoken (6) on connects,
//!   agreeing on the lower minor.
//! - A minor before the oldest one (5, 4) is refused at `HELLO` with
//!   `UNSUPPORTED_VERSION`, before any live authorization, both ways.
//! - A different major is refused with `UNSUPPORTED_VERSION` both ways,
//!   whether it shows in `HELLO` or already in the TLS ALPN.
//! - A feature added in minor `N` stays off when the agreed minor is below
//!   `N`, with a single structured reason line.
//!
//! The other side is the test itself, speaking the wire with core's mux,
//! so it can name any version. The ALPN of another major comes from the
//! debug-only `TlsPolicy::with_alpn`, so these run in debug builds only.
#![cfg(debug_assertions)]

mod common;

use std::sync::Arc;

use common::*;
use mousse_net_core::control::{AuthorizedState, ControlMessage, VersionSupport};
use mousse_net_core::mux::{Mux, MuxEvent, MuxRole};
use mousse_net_core::route_select::{Way, WaySet};
use mousse_net_core::{ErrorCode, OLDEST_MINOR_VERSION};
use mousse_net_io::certs::CertManager;
use mousse_net_io::conn::Connection;
use mousse_net_io::{tls, Clock, CloseReason, ManualClock, NetError, SharedSigner, TlsPolicy};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::task::JoinHandle;
use tokio_rustls::TlsStream;

/// The ALPN a build of the next major version offers.
const NEXT_MAJOR_ALPN: &[u8] = b"mousse/2";

/// What the host's first messages were, up to its `GOAWAY` code if it
/// sent one before `count` control messages arrived.
struct HostAnswer {
    messages: Vec<ControlMessage>,
    goaway: Option<ErrorCode>,
}

/// A caller the test plays: TLS to the real `host`, then a `HELLO` naming
/// `major` and `minor`. Returns the host's connection and the caller's
/// end. The host holds a grant for the caller.
async fn raw_caller(
    host: &TestHost,
    major: u64,
    minor: u64,
) -> (Connection, TlsStream<DuplexStream>, Mux) {
    raw_caller_on(host, major, minor, WaySet::ALL).await
}

/// [`raw_caller`] whose grant allows only `ways`; it comes in on the LAN.
async fn raw_caller_on(
    host: &TestHost,
    major: u64,
    minor: u64,
    ways: WaySet,
) -> (Connection, TlsStream<DuplexStream>, Mux) {
    let signer = new_signer();
    host.host
        .add_grant(signer.public_key(), "caller".into(), None, ways)
        .unwrap();
    raw_caller_as(host, signer, major, minor).await
}

/// [`raw_caller`] as `signer`, with whatever grant the host holds for it.
async fn raw_caller_as(
    host: &TestHost,
    signer: SharedSigner,
    major: u64,
    minor: u64,
) -> (Connection, TlsStream<DuplexStream>, Mux) {
    let cert = CertManager::new(signer, host.clock.clone())
        .current()
        .unwrap();
    let (hosts, callers) = tokio::io::duplex(1 << 16);
    let (accepted, connected) = within("raw caller TLS", async {
        tokio::join!(
            host.host.accept(hosts, Way::Lan),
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
            major_version: major,
            minor_version: minor,
        }
        .encode(),
    )
    .unwrap();
    while let Some(frame) = mux.poll_transmit(host.clock.mono()) {
        pipe.write_all(&frame).await.unwrap();
    }
    pipe.flush().await.unwrap();
    (accepted, pipe, mux)
}

/// Read the host's control messages until `count` arrived or it sent
/// `GOAWAY`.
async fn host_answer(
    host: &TestHost,
    pipe: &mut TlsStream<DuplexStream>,
    mux: &mut Mux,
    count: usize,
) -> HostAnswer {
    let mut messages = Vec::new();
    let mut buf = [0; 4096];
    while messages.len() < count {
        let n = within("host answer", pipe.read(&mut buf)).await.unwrap();
        assert_ne!(n, 0, "the host hung up without a GOAWAY");
        for event in mux.receive(&buf[..n], host.clock.mono()).unwrap() {
            match event {
                MuxEvent::Control(bytes) => {
                    messages.push(ControlMessage::decode(&bytes).unwrap());
                }
                MuxEvent::GoAway { code } => {
                    return HostAnswer {
                        messages,
                        goaway: Some(code),
                    }
                }
                other => panic!("unexpected frame: {other:?}"),
            }
        }
    }
    HostAnswer {
        messages,
        goaway: None,
    }
}

/// A host the test plays, for a real caller to dial: TLS (with `alpn`
/// when set), then `HELLO {major, minor}` and `AUTHORIZED {live}`. The
/// task returns the `GOAWAY` codes the caller sent. Returns the task, the
/// host's identity, the caller's end of the pipe and the clock.
fn raw_host(
    major: u64,
    minor: u64,
    alpn: Option<&'static [u8]>,
) -> (
    JoinHandle<Vec<ErrorCode>>,
    mousse_net_core::identity::IdentityPublicKey,
    DuplexStream,
    Arc<ManualClock>,
) {
    let clock = Arc::new(ManualClock::new());
    let cert = CertManager::new(new_signer(), clock.clone())
        .current()
        .unwrap();
    let id = *cert.identity();
    let (hosts, callers) = tokio::io::duplex(1 << 16);
    let host_clock = clock.clone();
    let task = tokio::spawn(async move {
        let policy = match alpn {
            Some(alpn) => TlsPolicy::default().with_alpn(alpn),
            None => TlsPolicy::default(),
        };
        let Ok((mut stream, _)) = tls::accept(hosts, &cert, host_clock.clone(), policy).await
        else {
            return Vec::new();
        };
        let mut mux = Mux::new(MuxRole::Host, host_clock.mono());
        for message in [
            ControlMessage::Hello {
                major_version: major,
                minor_version: minor,
            },
            ControlMessage::Authorized {
                state: AuthorizedState::Live,
            },
        ] {
            mux.send_control(message.encode()).unwrap();
        }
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
    (task, id, callers, clock)
}

/// Minor 6 (the oldest) and minor 7 connect at 6 whichever side is
/// which, and so does any newer minor: the agreed minor is the lower one.
/// This build is the other side, at its own minor.
#[tokio::test]
async fn the_oldest_minor_and_newer_ones_connect_at_the_lower_minor() {
    let local = VersionSupport::LOCAL;
    assert_eq!(OLDEST_MINOR_VERSION, 6);
    let host = TestHost::start(new_signer()).await;
    for peer_minor in [OLDEST_MINOR_VERSION, 7, local.minor + 1, local.minor + 3] {
        let expected = local.minor.min(peer_minor);

        // The peer dials this build's host.
        let (accepted, mut pipe, mut mux) = raw_caller(&host, local.major, peer_minor).await;
        let answer = host_answer(&host, &mut pipe, &mut mux, 2).await;
        assert_eq!(answer.goaway, None, "minor {peer_minor}");
        assert_eq!(answer.messages[0], ControlMessage::hello());
        assert!(
            matches!(
                answer.messages[1],
                ControlMessage::Authorized {
                    state: AuthorizedState::Live
                } | ControlMessage::AuthorizedRole { .. }
            ),
            "minor {peer_minor}: expected live authorization, got {:?}",
            answer.messages[1]
        );
        assert_eq!(
            within("agreed", accepted.hello_minor()).await,
            Some(expected)
        );
        assert_eq!(accepted.minor(), Some(expected));

        // This build dials the peer's host.
        let (peer_host, peer_id, callers, clock) = raw_host(local.major, peer_minor, None);
        let caller = new_caller_with_clock(new_signer(), clock);
        let dialled = within("dial same major", caller.dial(callers, peer_id))
            .await
            .unwrap_or_else(|e| panic!("minor {peer_minor}: expected connect, got {e}"));
        assert_eq!(dialled.minor(), Some(expected));
        drop(dialled);
        drop(caller);
        let _ = peer_host.await;
    }
    host.stop().await;
}

/// Minors 5 and 4 carried another wire format: this build refuses them at
/// their `HELLO` with `UNSUPPORTED_VERSION`, as an update required, before
/// any live authorization goes out (never mid-session), whichever side
/// dials.
#[tokio::test]
async fn minors_before_the_oldest_are_refused_at_connect_both_ways() {
    let local = VersionSupport::LOCAL;
    let host = TestHost::start(new_signer()).await;
    for old in [5, 4] {
        assert!(old < OLDEST_MINOR_VERSION);

        // The old peer dials this build's host: its HELLO, then the
        // refusal, and no AUTHORIZED in between.
        let (accepted, mut pipe, mut mux) = raw_caller(&host, local.major, old).await;
        let answer = host_answer(&host, &mut pipe, &mut mux, 2).await;
        assert_eq!(answer.messages, [ControlMessage::hello()], "minor {old}");
        assert_eq!(answer.goaway, Some(ErrorCode::UnsupportedVersion));
        assert_eq!(within("refused", accepted.hello_minor()).await, None);
        assert_eq!(accepted.minor(), None);

        // This build dials the old peer's host: refused at the host's
        // HELLO, though the host authorized it.
        let (peer_host, peer_id, callers, clock) = raw_host(local.major, old, None);
        let caller = new_caller_with_clock(new_signer(), clock);
        match within("dial old minor", caller.dial(callers, peer_id)).await {
            Err(NetError::Version { reason, peer_minor }) => {
                assert_eq!(peer_minor, Some(old));
                assert_eq!(reason, CloseReason::Local(ErrorCode::UnsupportedVersion));
            }
            Err(e) => panic!("minor {old}: expected NetError::Version, got {e}"),
            Ok(_) => panic!("minor {old}: the caller connected"),
        }
        drop(caller);
        let goaways = within("old host saw goaway", peer_host).await.unwrap();
        assert_eq!(goaways, [ErrorCode::UnsupportedVersion], "minor {old}");
    }
    host.stop().await;
}

/// A different major version in `HELLO` is refused with
/// `UNSUPPORTED_VERSION`, whichever side dials.
#[tokio::test]
async fn a_different_major_in_hello_is_refused_both_ways() {
    let local = VersionSupport::LOCAL;
    let host = TestHost::start(new_signer()).await;
    for other_major in [0, local.major + 1] {
        let (accepted, mut pipe, mut mux) = raw_caller(&host, other_major, local.minor).await;
        let answer = host_answer(&host, &mut pipe, &mut mux, 2).await;
        assert_eq!(answer.messages, [ControlMessage::hello()]);
        assert_eq!(answer.goaway, Some(ErrorCode::UnsupportedVersion));
        assert_eq!(accepted.minor(), None);

        let (peer_host, peer_id, callers, clock) = raw_host(other_major, local.minor, None);
        let caller = new_caller_with_clock(new_signer(), clock);
        match within("dial other major", caller.dial(callers, peer_id)).await {
            Err(NetError::Version { reason, peer_minor }) => {
                assert_eq!(peer_minor, Some(local.minor));
                assert_eq!(reason, CloseReason::Local(ErrorCode::UnsupportedVersion));
            }
            Err(e) => panic!("expected NetError::Version, got {e}"),
            Ok(_) => panic!("caller connected across major {other_major}"),
        }
        drop(caller);
        let goaways = within("host saw goaway", peer_host).await.unwrap();
        assert_eq!(goaways, [ErrorCode::UnsupportedVersion]);
    }
    host.stop().await;
}

/// A build of another major version offers another ALPN, so the TLS
/// handshake fails before any `HELLO`. Both sides report it as the same
/// version refusal (update required, no peer minor known), not as a TLS
/// failure, whichever side dials.
#[tokio::test]
async fn a_different_major_in_the_alpn_is_refused_both_ways() {
    let host = TestHost::start(new_signer()).await;

    // A next-major caller dials this build's host.
    let signer = new_signer();
    let cert = CertManager::new(signer, host.clock.clone())
        .current()
        .unwrap();
    let (hosts, callers) = tokio::io::duplex(1 << 16);
    let (accepted, connected) = within("next-major caller TLS", async {
        tokio::join!(
            host.host.accept(hosts, Way::Lan),
            tls::connect(
                callers,
                &cert,
                host.identity(),
                host.clock.clone(),
                TlsPolicy::default().with_alpn(NEXT_MAJOR_ALPN)
            ),
        )
    })
    .await;
    match accepted {
        Err(NetError::Version { reason, peer_minor }) => {
            assert_eq!(peer_minor, None);
            assert_eq!(reason, CloseReason::Local(ErrorCode::UnsupportedVersion));
        }
        Err(e) => panic!("host: expected NetError::Version, got {e}"),
        Ok(_) => panic!("host: accepted a next-major caller"),
    }
    match connected {
        Err(NetError::Version { reason, peer_minor }) => {
            assert_eq!(peer_minor, None);
            assert_eq!(reason, CloseReason::Peer(ErrorCode::UnsupportedVersion));
        }
        Err(e) => panic!("caller: expected NetError::Version, got {e}"),
        Ok(_) => panic!("caller: connected to this build"),
    }

    // This build dials a next-major host.
    let local = VersionSupport::LOCAL;
    let (peer_host, peer_id, callers, clock) =
        raw_host(local.major + 1, local.minor, Some(NEXT_MAJOR_ALPN));
    let caller = new_caller_with_clock(new_signer(), clock);
    match within("dial next-major host", caller.dial(callers, peer_id)).await {
        Err(e @ NetError::Version { .. }) => {
            assert!(e.is_step1(), "another address may still pass: {e}");
            let NetError::Version { reason, peer_minor } = e else {
                unreachable!()
            };
            assert_eq!(peer_minor, None);
            assert_eq!(reason, CloseReason::Peer(ErrorCode::UnsupportedVersion));
        }
        Err(e) => panic!("expected NetError::Version, got {e}"),
        Ok(_) => panic!("caller connected across the ALPN"),
    }
    drop(caller);
    assert_eq!(within("next-major host", peer_host).await.unwrap(), []);
    host.stop().await;
}

/// Nothing about the peer is looked at before its `HELLO` agreed a
/// version: a minor-5 caller whose grant allows only the tunnel, coming in
/// on the LAN, meets the version refusal after the host's `HELLO`, never
/// the route check. At this build's minor the same caller meets the route
/// check, also after the host's `HELLO`.
#[tokio::test]
async fn the_route_check_waits_for_the_version() {
    let local = VersionSupport::LOCAL;
    let host = TestHost::start(new_signer()).await;
    for (minor, code) in [
        (5, ErrorCode::UnsupportedVersion),
        (local.minor, ErrorCode::RouteNotAllowed),
    ] {
        let tunnel_only = WaySet::of(&[Way::Tunnel]);
        let (_accepted, mut pipe, mut mux) =
            raw_caller_on(&host, local.major, minor, tunnel_only).await;
        let answer = host_answer(&host, &mut pipe, &mut mux, 2).await;
        assert_eq!(answer.messages, [ControlMessage::hello()], "minor {minor}");
        assert_eq!(answer.goaway, Some(code), "minor {minor}");
    }
    host.stop().await;
}

/// A computer of the host's account dialing with no grant asks the owner
/// (an approval request), but only once its `HELLO` agreed a version: a
/// minor-5 one is refused for version and asks nothing.
#[tokio::test]
async fn an_account_approval_request_waits_for_the_version() {
    use mousse_net_core::account::{
        AccountId, AccountKind, EndpointId, ListMember, Me, MemberStatement, Order, SignedMember,
        VerifiedList,
    };
    use mousse_net_core::identity::SoftwareKey;
    use mousse_net_core::time::UnixTime;
    use mousse_net_io::rng::os_rng;

    let local = VersionSupport::LOCAL;
    for (minor, asks) in [(5, 0), (local.minor, 1)] {
        let host_key = Arc::new(SoftwareKey::generate(&mut os_rng()));
        let other = Arc::new(SoftwareKey::generate(&mut os_rng()));
        let host = TestHost::start(host_key.clone()).await;
        let member = |k: &SoftwareKey, e: u8| {
            let statement = MemberStatement {
                account: AccountId([5; 16]),
                endpoint: EndpointId([e; 16]),
                plus_key: k.public_key(),
                identity: k.public_key(),
                agreement: k.public_key(),
                kind: AccountKind::Computer,
                issued_at: host.clock.now(),
            };
            SignedMember::sign(statement, k).unwrap()
        };
        let me_member = member(&host_key, 1);
        let s = me_member.statement();
        let me = Me {
            account: s.account,
            endpoint: s.endpoint,
            identity: s.identity,
            agreement: s.agreement,
            kind: s.kind,
        };
        let not_after = UnixTime(host.clock.now().0 + 3_600);
        let list = VerifiedList {
            order: Order {
                epoch: 1,
                sequence: 1,
            },
            issued_at: host.clock.now(),
            not_after,
            list_not_after: not_after,
            members: [me_member, member(&other, 2)]
                .into_iter()
                .map(|member| ListMember {
                    member,
                    platform: "Linux".into(),
                })
                .collect(),
            members_digest: [0; 32],
        };
        host.host.sync_account(&list, &me, None).2.unwrap();
        assert!(host.host.account_pending().is_empty());

        let (accepted, mut pipe, mut mux) =
            raw_caller_as(&host, other.clone(), local.major, minor).await;
        if minor < OLDEST_MINOR_VERSION {
            let answer = host_answer(&host, &mut pipe, &mut mux, 2).await;
            assert_eq!(answer.goaway, Some(ErrorCode::UnsupportedVersion));
            within("closed", accepted.closed()).await;
        } else {
            assert_eq!(
                within("agreed", accepted.hello_minor()).await,
                Some(local.minor)
            );
            // Registered right after the agreement, on the driver's task.
            within("the approval request", async {
                while host.host.account_pending().is_empty() {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
            })
            .await;
        }
        assert_eq!(
            host.host.account_pending().len(),
            asks,
            "minor {minor}: approval requests"
        );
        drop(pipe);
        host.stop().await;
    }
}

/// A feature added in minor `N` runs only when the agreed minor is at
/// least `N`: before any `HELLO` it is off for want of an agreed minor, and
/// with a peer one minor newer the connection agrees this build's minor, so
/// a feature of the next minor stays off with one structured reason line
/// while one of this minor runs.
#[tokio::test]
async fn a_feature_of_a_later_minor_stays_off_with_a_structured_reason() {
    let local = VersionSupport::LOCAL;
    let host = TestHost::start(new_signer()).await;

    let signer = new_signer();
    host.host
        .add_grant(signer.public_key(), "caller".into(), None, WaySet::ALL)
        .unwrap();
    let cert = CertManager::new(signer, host.clock.clone())
        .current()
        .unwrap();
    let (hosts, callers) = tokio::io::duplex(1 << 16);
    let (accepted, connected) = within("newer peer TLS", async {
        tokio::join!(
            host.host.accept(hosts, Way::Lan),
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

    // No HELLO yet: nothing is agreed, so nothing past the oldest minor runs.
    assert!(!accepted.supports_minor(OLDEST_MINOR_VERSION));
    assert_eq!(
        accepted.minor_gate_reason("example_feature", OLDEST_MINOR_VERSION),
        Some(format!(
            "feature=example_feature state=off reason=minor_not_agreed required_minor={OLDEST_MINOR_VERSION}"
        ))
    );

    let mut mux = Mux::new(MuxRole::Caller, host.clock.mono());
    mux.send_control(
        ControlMessage::Hello {
            major_version: local.major,
            minor_version: local.minor + 1,
        }
        .encode(),
    )
    .unwrap();
    while let Some(frame) = mux.poll_transmit(host.clock.mono()) {
        pipe.write_all(&frame).await.unwrap();
    }
    pipe.flush().await.unwrap();

    assert_eq!(
        within("agreed", accepted.hello_minor()).await,
        Some(local.minor)
    );
    assert!(accepted.supports_minor(local.minor));
    assert_eq!(
        accepted.minor_gate_reason("example_feature", local.minor),
        None
    );
    assert!(!accepted.supports_minor(local.minor + 1));
    assert_eq!(
        accepted.minor_gate_reason("punch_ready", local.minor + 1),
        Some(format!(
            "feature=punch_ready state=off reason=minor_below_required agreed_minor={} required_minor={}",
            local.minor,
            local.minor + 1
        ))
    );

    drop(pipe);
    host.stop().await;
}

#[tokio::test]
async fn current_dials_expose_the_role_of_the_authenticated_grant() {
    use mousse_net_core::grants::Role;

    let host = TestHost::start(new_signer()).await;
    for role in [
        Role::new("view").unwrap(),
        Role::new("work").unwrap(),
        Role::owner(),
    ] {
        let signer = new_signer();
        host.host
            .add_grant_as(
                signer.public_key(),
                "caller".into(),
                None,
                Some(role.clone()),
                WaySet::ALL,
            )
            .unwrap();
        let (hosts, callers) = tokio::io::duplex(1 << 16);
        let caller = new_caller_with_clock(signer, host.clock.clone());
        let (accepted, dialled) = within("current handshake", async {
            tokio::join!(
                host.host.accept(hosts, Way::Lan),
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
        // Any role may ask for Direct QUIC: the host decides by the ways.
        assert_eq!(dialled.can_punch(), Some(true));
    }
    host.stop().await;
}
