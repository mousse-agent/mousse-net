//! Direct QUIC punch on loopback (Phase 7 §5.2): a caller with a live
//! connection to its host punches, and the QUIC path carries the inner
//! session. Loopback stands in for a LAN address (debug builds only).
#![cfg(feature = "quic")]

mod common;

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::AtomicUsize;
use std::sync::Arc;

use common::*;
use mousse_net_core::punch::{Candidate, LanScope, PUNCH_LABEL};
use mousse_net_io::punch::{PunchError, Puncher, ViewFn};
use mousse_net_io::quic::{Socket, SocketConfig};
use mousse_net_io::{Caller, Connection, Host};
use tokio::net::TcpListener;

fn loopback_view() -> ViewFn {
    Arc::new(|port| {
        (
            vec![Candidate::new(SocketAddr::from((
                Ipv4Addr::LOCALHOST,
                port,
            )))],
            LanScope {
                lan_way: true,
                interfaces: vec![],
                loopback: true,
            },
        )
    })
}

fn puncher(clock: Arc<dyn mousse_net_io::Clock>) -> Arc<Puncher> {
    let (socket, inbound) = Socket::new(SocketConfig {
        v4: (Ipv4Addr::LOCALHOST, 0).into(),
        ..SocketConfig::default()
    });
    Puncher::start(socket, inbound.punch, clock, loopback_view())
}

/// Serve `conn` on the host: `mousse-punch` goes to the puncher, the rest
/// is echoed.
fn serve(host: Host, puncher: Arc<Puncher>, conn: Connection) {
    let conn = Arc::new(conn);
    tokio::spawn(async move {
        while let Some(stream) = conn.accept_stream().await {
            if stream.label() == PUNCH_LABEL {
                let (host, puncher, conn) = (host.clone(), puncher.clone(), conn.clone());
                tokio::spawn(async move { puncher.serve_punch(&host, &conn, stream).await });
                continue;
            }
            tokio::spawn(async move {
                let (mut rd, wr) = stream.split();
                while let Ok(Some(bytes)) = rd.read().await {
                    if wr.write(&bytes).await.is_err() {
                        return;
                    }
                }
                wr.finish();
            });
        }
    });
}

struct Setup {
    host: TestHost,
    caller: Arc<Caller>,
    relayed: Connection,
    host_punch: Arc<Puncher>,
    caller_punch: Arc<Puncher>,
}

async fn setup() -> Setup {
    let mut host = TestHost::start(new_signer()).await;
    let caller = Arc::new(new_caller(new_signer()));
    drop(pair(&caller, &mut host, "laptop").await);

    let host_punch = puncher(host.clock.clone());
    host_punch.serve_host(
        host.host.clone(),
        Arc::new(|conn| {
            tokio::spawn(serve_echo(conn, Arc::new(AtomicUsize::new(0))));
        }),
    );
    // The "relayed" connection: any live connection to the host.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    {
        let (h, p) = (host.host.clone(), host_punch.clone());
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                if let Ok(conn) = h.accept(tcp).await {
                    serve(h.clone(), p.clone(), conn);
                }
            }
        });
    }
    let pipe = tokio::net::TcpStream::connect(addr).await.unwrap();
    let relayed = within("relayed dial", caller.dial(pipe, host.identity()))
        .await
        .unwrap();
    relayed.hello_minor().await;
    let caller_punch = puncher(Arc::new(mousse_net_io::ManualClock::new()));
    Setup {
        host,
        caller,
        relayed,
        host_punch,
        caller_punch,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_punch_gives_a_quic_path_that_carries_the_session() {
    let s = setup().await;
    let (conn, reached) = within(
        "punch",
        s.caller_punch
            .punch(&s.caller, &s.relayed, s.host.identity()),
    )
    .await
    .unwrap();
    assert_eq!(reached.addr.ip(), Ipv4Addr::LOCALHOST);
    assert!(s.caller.is_reopening(&conn));
    s.caller.reopened(&conn).unwrap();
    let mut stream = open_echo(&conn).await;
    assert_echo(&mut stream, &vec![0x42; 100_000]).await;
    s.host.stop().await;
}

/// With the host's switch off the stream is refused. Fails under
/// `punch-ignores-kill-switch`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_host_with_punch_off_refuses_the_stream() {
    let s = setup().await;
    s.host_punch.set_enabled(false);
    let err = within(
        "punch",
        s.caller_punch
            .punch(&s.caller, &s.relayed, s.host.identity()),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, PunchError::HostDisabled), "{err}");
    s.host.stop().await;
}

/// Removing the grant disarms the attempt and refuses the inner accept.
/// Fails under `punch-survives-removal` (the armed attempt stays) and
/// `quic-trusts-outer` (the inner accept does not recheck).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removed_grant_gets_no_quic_path() {
    let s = setup().await;
    let grant = s.host.host.grants()[0].id;
    // Remove the grant the moment the attempt is armed.
    let host = s.host.host.clone();
    let mut changes = s.host.host.grants_changed();
    let punch = s
        .caller_punch
        .punch(&s.caller, &s.relayed, s.host.identity());
    let remove = async {
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        host.remove_grant(grant).unwrap();
        let _ = changes.changed().await;
    };
    let (result, ()) = tokio::join!(within("punch", punch), remove);
    assert!(result.is_err(), "a removed grant got a QUIC path");
    s.host.stop().await;
}

/// An armed attempt is disarmed when its grant is removed. Fails under
/// `punch-survives-removal`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn removing_the_grant_disarms_its_attempt() {
    use mousse_net_core::mux::PriorityClass;
    use mousse_net_core::punch::{AttemptSecret, Offer, OuterPin, PunchAttemptId};
    let s = setup().await;
    // A bare offer: the host arms it and answers go.
    let offer = Offer {
        attempt: PunchAttemptId([7; 16]),
        secret: AttemptSecret::from_bytes([9; 32]),
        caller_pin: OuterPin([1; 32]),
        candidates: vec![Candidate::new((Ipv4Addr::LOCALHOST, 40_000).into())],
    };
    let stream = s
        .relayed
        .open_stream(PriorityClass::Interactive, PUNCH_LABEL)
        .await
        .unwrap();
    let (mut rd, wr) = stream.split();
    let bytes = offer.encode().unwrap();
    let mut framed = (bytes.len() as u32).to_be_bytes().to_vec();
    framed.extend_from_slice(&bytes);
    wr.write(&framed).await.unwrap();
    wr.finish();
    within("answer", rd.read()).await.unwrap();
    assert_eq!(s.host_punch.armed(), 1);

    let grant = s.host.host.grants()[0].id;
    s.host_punch.disarm_removed(&s.host.host);
    assert_eq!(s.host_punch.armed(), 1, "a live grant was disarmed");
    s.host.host.remove_grant(grant).unwrap();
    s.host_punch.disarm_removed(&s.host.host);
    assert_eq!(s.host_punch.armed(), 0);
    s.host.stop().await;
}

/// Only a connection bound to a live grant may arm. Fails under
/// `punch-on-join-only`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ungranted_connection_cannot_arm() {
    let s = setup().await;
    assert!(Puncher::grant_for(&s.host.host, mousse_net_core::ConnectionId(u64::MAX)).is_none());
    s.host.stop().await;
}

/// The inner accept of a QUIC path checks the attempt's peer and live
/// grant itself. Fails under `quic-trusts-outer`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_inner_accept_checks_the_attempts_peer() {
    let s = setup().await;
    let grant = s.host.host.grants()[0].id;
    let stranger = new_caller(new_signer());
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let host = s.host.host.clone();
    let caller_identity = s.host.host.grants()[0].identity;
    let accept = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let slot = host.admit(mousse_net_io::ListenerKind::Quic, None).unwrap();
        host.accept_quic(tcp, slot, caller_identity, grant)
            .await
            .map(|_| ())
    });
    // The right attempt, the wrong peer.
    let pipe = tokio::net::TcpStream::connect(addr).await.unwrap();
    let _ = stranger.connect(pipe, s.host.identity()).await;
    let result = within("accept", accept).await.unwrap();
    assert!(
        result.is_err(),
        "a QUIC path from another peer was registered"
    );
    s.host.stop().await;
}
