//! Direct QUIC punch on loopback (Phase 7 §5.2): a caller with a live
//! connection to its host punches, and the QUIC path carries the inner
//! session. Loopback stands in for a LAN address (debug builds only).
// The tests drive debug-only hooks, and loopback counts as a LAN address
// only in debug builds.
#![cfg(all(feature = "quic", debug_assertions))]

mod common;

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::AtomicUsize;
use std::sync::Arc;

use common::*;
use mousse_net_core::punch::{Candidate, LanScope, PUNCH_LABEL};
use mousse_net_io::punch::{Denied, Leg, Ports, PunchError, PunchReport, Puncher, ViewFn};
use mousse_net_io::quic::{Socket, SocketConfig};
use mousse_net_io::{Caller, Connection, Host};
use tokio::net::TcpListener;

fn loopback_view() -> ViewFn {
    Arc::new(|ports: Ports| {
        (
            ports
                .v4
                .map(|port| Candidate::new(SocketAddr::from((Ipv4Addr::LOCALHOST, port))))
                .into_iter()
                .collect(),
            LanScope {
                lan_way: true,
                interfaces: vec![],
                loopback: true,
            },
        )
    })
}

fn puncher(clock: Arc<dyn mousse_net_io::Clock>) -> Arc<Puncher> {
    puncher_on(
        clock,
        SocketConfig {
            v4: (Ipv4Addr::LOCALHOST, 0).into(),
            ..SocketConfig::default()
        },
        loopback_view(),
    )
}

fn puncher_on(
    clock: Arc<dyn mousse_net_io::Clock>,
    config: SocketConfig,
    view: ViewFn,
) -> Arc<Puncher> {
    let (socket, inbound) = Socket::new(config);
    Puncher::start(socket, inbound.punch, clock, view)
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
    addr: SocketAddr,
}

impl Setup {
    /// A new "relayed" connection to the host.
    async fn redial(&self) -> Connection {
        let pipe = tokio::net::TcpStream::connect(self.addr).await.unwrap();
        let conn = within("relayed dial", self.caller.dial(pipe, self.host.identity()))
            .await
            .unwrap();
        conn.hello_minor().await;
        conn
    }
}

async fn setup() -> Setup {
    setup_with(puncher).await
}

async fn setup_with(make: impl Fn(Arc<dyn mousse_net_io::Clock>) -> Arc<Puncher>) -> Setup {
    let mut host = TestHost::start(new_signer()).await;
    let caller = Arc::new(new_caller(new_signer()));
    drop(pair(&caller, &mut host, "laptop").await);
    // Paired over the LAN; the relay leg and the punched QUIC path need
    // their ways too.
    allow_every_way(&host.host);

    let host_punch = make(host.clock.clone());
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
                if let Ok(conn) = h.accept_relay(tcp).await {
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
    let caller_punch = make(Arc::new(mousse_net_io::ManualClock::new()));
    Setup {
        host,
        caller,
        relayed,
        host_punch,
        caller_punch,
        addr,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_punch_gives_a_quic_path_that_carries_the_session() {
    let s = setup().await;
    let (conn, reached) = within(
        "punch",
        s.caller_punch
            .punch(&s.caller, &s.relayed, s.host.identity(), || Ok(())),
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_quic_initial_echoes_the_host_challenge_without_udp_acks() {
    initial_without_udp_acks(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lost_quic_initial_is_retransmitted_without_udp_acks() {
    initial_without_udp_acks(true).await;
}

async fn initial_without_udp_acks(drop_initial: bool) {
    let s = setup().await;
    if drop_initial {
        s.host_punch.test_drop_acks();
        s.caller_punch.socket().test_drop_initial();
    } else {
        // The host has to prove the tuple from the Initial alone.
        s.caller_punch
            .socket()
            .test_refuse(Some(std::io::ErrorKind::PermissionDenied));
    }
    let (conn, reached) = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        s.caller_punch
            .punch(&s.caller, &s.relayed, s.host.identity(), || Ok(())),
    )
    .await
    .expect("the Initial path should complete within normal QUIC recovery time")
    .unwrap();
    assert_eq!(reached.timing.dials, 1);
    s.caller.reopened(&conn).unwrap();
    let mut stream = open_echo(&conn).await;
    assert_echo(&mut stream, b"authenticated Initial").await;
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
            .punch(&s.caller, &s.relayed, s.host.identity(), || Ok(())),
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
        .punch(&s.caller, &s.relayed, s.host.identity(), || Ok(()));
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
    let ready = within("ready", rd.read()).await.unwrap();
    assert_eq!(ready.as_deref(), Some(framed_ready().as_slice()));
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
    let mut s = setup().await;
    // A live join-only connection: a new device waiting for approval.
    let joiner = Arc::new(new_caller(new_signer()));
    let ticket = s.host.invite();
    let pipe = mousse_net_io::pipe::connect_tcp(&s.host.route())
        .await
        .unwrap();
    let join = tokio::spawn(async move {
        joiner
            .join(
                pipe,
                &ticket,
                mousse_net_core::pairing::Arrival::InAppScan,
                "new",
            )
            .await
            .map(|_| ())
    });
    let request = loop {
        match within("approval request", s.host.events.recv()).await {
            Some(mousse_net_io::HostEvent::ApprovalRequested(r)) => break r,
            Some(_) => continue,
            None => panic!("host events ended"),
        }
    };
    assert!(
        Puncher::grant_for(&s.host.host, request.conn).is_none(),
        "a join-only connection got a grant to punch under"
    );
    join.abort();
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
        host.accept_quic(tcp, slot, caller_identity, grant, || true, None, || ())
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

/// A non-owner (`client`) grant whose allowed ways include `quic` may
/// punch and reach a direct QUIC path.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_non_owner_grant_with_quic_way_punches() {
    use mousse_net_core::route_select::WaySet;
    let s = setup().await;
    let grant = s.host.host.grants()[0].clone();
    let role = mousse_net_core::grants::Role::new(mousse_net_core::grants::Role::CLIENT).unwrap();
    s.host
        .host
        .set_role(grant.id, grant.revision, role)
        .await
        .unwrap();
    let grant = s.host.host.grants()[0].clone();
    s.host
        .host
        .set_ways(grant.id, grant.revision, WaySet::ALL)
        .unwrap();
    let relayed = s.redial().await;
    let (conn, _reached) = within(
        "punch",
        s.caller_punch
            .punch(&s.caller, &relayed, s.host.identity(), || Ok(())),
    )
    .await
    .unwrap();
    drop(conn);
    s.host.stop().await;
}

/// A non-owner (`client`) grant whose allowed ways leave out `quic` gets
/// no punch AND never receives the caller's offer bytes / LAN candidates.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_non_owner_grant_without_quic_way_gets_no_punch_or_candidates() {
    use mousse_net_core::route_select::{Way, WaySet};
    use std::sync::atomic::{AtomicUsize, Ordering};
    let s = setup().await;
    let grant = s.host.host.grants()[0].clone();
    let role = mousse_net_core::grants::Role::new(mousse_net_core::grants::Role::CLIENT).unwrap();
    s.host
        .host
        .set_role(grant.id, grant.revision, role)
        .await
        .unwrap();
    let grant = s.host.host.grants()[0].clone();
    s.host
        .host
        .set_ways(grant.id, grant.revision, WaySet::ALL.without(Way::Quic))
        .unwrap();
    // Intercept the host's inbound relayed connection so we count every
    // byte the caller transmits on `mousse-punch` when refused.
    let received = Arc::new(AtomicUsize::new(0));
    let received_host = received.clone();
    let host_obj = s.host.host.clone();
    let host_punch = s.host_punch.clone();
    let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel();
    let accepted_tx = Arc::new(std::sync::Mutex::new(Some(accepted_tx)));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let conn = host_obj.accept_relay(tcp).await.unwrap();
        if let Some(tx) = accepted_tx.lock().unwrap().take() {
            let _ = tx.send(());
        }
        let conn = Arc::new(conn);
        while let Some(stream) = conn.accept_stream().await {
            if stream.label() == PUNCH_LABEL {
                let (mut rd, wr) = stream.split();
                // Refuse just as `serve_punch` does when `grant_for` returns None.
                let host_id = conn.id();
                assert!(Puncher::grant_for(&host_obj, host_id).is_none());
                assert!(!host_punch.is_peer_blocked(conn.peer()));
                wr.reset(mousse_net_core::ErrorCode::RefusedStream);
                let cnt = received_host.clone();
                tokio::spawn(async move {
                    while let Ok(Some(bytes)) = rd.read().await {
                        cnt.fetch_add(bytes.len(), Ordering::SeqCst);
                    }
                });
            }
        }
    });
    let pipe = tokio::net::TcpStream::connect(addr).await.unwrap();
    let relayed = s.caller.dial(pipe, s.host.identity()).await.unwrap();
    relayed.hello_minor().await;
    let _ = within("accept", accepted_rx).await;
    let err = within(
        "punch",
        s.caller_punch
            .punch(&s.caller, &relayed, s.host.identity(), || Ok(())),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, PunchError::HostDisabled), "{err}");
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert_eq!(
        received.load(Ordering::SeqCst),
        0,
        "caller sent offer/candidate bytes before host allowed QUIC"
    );
    assert_eq!(s.host_punch.armed(), 0);
    s.host.stop().await;
}

/// Blocking a peer (after removing `quic://direct`) disarms its armed
/// attempt and refuses subsequent offers without receiving candidates.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blocking_a_peer_disarms_and_refuses_without_candidates() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let s = setup().await;
    let caller_id = s.caller.identity();
    let received = Arc::new(AtomicUsize::new(0));
    let received_host = received.clone();
    let host_obj = s.host.host.clone();
    let host_punch = s.host_punch.clone();
    host_punch.set_peer_blocked(caller_id, true);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let conn = host_obj.accept_relay(tcp).await.unwrap();
        while let Some(stream) = conn.accept_stream().await {
            if stream.label() == PUNCH_LABEL {
                assert!(host_punch.is_peer_blocked(conn.peer()));
                let (mut rd, wr) = stream.split();
                wr.reset(mousse_net_core::ErrorCode::RefusedStream);
                let cnt = received_host.clone();
                tokio::spawn(async move {
                    while let Ok(Some(bytes)) = rd.read().await {
                        cnt.fetch_add(bytes.len(), Ordering::SeqCst);
                    }
                });
            }
        }
    });
    let pipe = tokio::net::TcpStream::connect(addr).await.unwrap();
    let relayed = s.caller.dial(pipe, s.host.identity()).await.unwrap();
    relayed.hello_minor().await;
    let err = within(
        "punch",
        s.caller_punch
            .punch(&s.caller, &relayed, s.host.identity(), || Ok(())),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, PunchError::HostDisabled), "{err}");
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert_eq!(
        received.load(Ordering::SeqCst),
        0,
        "caller sent offer/candidate bytes to a blocked host"
    );
    // Also verify blocking disarms an already-armed attempt from this peer.
    let s2 = setup().await;
    bare_offer(&s2.relayed, 42).await;
    assert_eq!(s2.host_punch.armed(), 1);
    s2.host_punch.set_peer_blocked(s2.caller.identity(), true);
    assert_eq!(s2.host_punch.armed(), 0);
    s2.host.stop().await;
    s.host.stop().await;
}

/// A framed offer with id `id` and one loopback candidate.
fn framed_offer(id: u8) -> Vec<u8> {
    use mousse_net_core::punch::{AttemptSecret, Offer, OuterPin, PunchAttemptId};
    let offer = Offer {
        attempt: PunchAttemptId([id; 16]),
        secret: AttemptSecret::from_bytes([7; 32]),
        caller_pin: OuterPin([1; 32]),
        candidates: vec![Candidate::new((Ipv4Addr::LOCALHOST, 40_000).into())],
    };
    let bytes = offer.encode().unwrap();
    let mut framed = (bytes.len() as u32).to_be_bytes().to_vec();
    framed.extend_from_slice(&bytes);
    framed
}

/// The reasons the host gave for its refusals, and how many offers it read.
struct HostSeen {
    refusals: Arc<std::sync::Mutex<Vec<&'static str>>>,
    reads: Arc<AtomicUsize>,
}

impl HostSeen {
    fn watch(host_punch: &Puncher) -> Self {
        let refusals = Arc::new(std::sync::Mutex::new(Vec::new()));
        let reads = Arc::new(AtomicUsize::new(0));
        let (r, n) = (refusals.clone(), reads.clone());
        host_punch.set_refusal_sink(Some(Arc::new(move |refusal| {
            r.lock().unwrap().push(refusal.why);
        })));
        host_punch.set_offer_read_hook(move || {
            n.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        });
        Self { refusals, reads }
    }

    fn refusals(&self) -> Vec<&'static str> {
        self.refusals.lock().unwrap().clone()
    }

    fn reads(&self) -> usize {
        self.reads.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// Open `mousse-punch` on `relayed` and read the host's ready message.
async fn open_ready(
    relayed: &Connection,
) -> (
    mousse_net_io::conn::StreamReader,
    mousse_net_io::conn::StreamWriter,
) {
    use mousse_net_core::mux::PriorityClass;
    let stream = relayed
        .open_stream(PriorityClass::Interactive, PUNCH_LABEL)
        .await
        .unwrap();
    let (mut rd, wr) = stream.split();
    let ready = within("ready", rd.read()).await.unwrap();
    assert_eq!(ready.as_deref(), Some(framed_ready().as_slice()));
    (rd, wr)
}

/// Permission taken away while the offer is half there: the host waits for
/// the whole offer without taking any of it, checks again, and refuses it
/// with not a byte read or decoded. Fails if the host starts reading at the
/// first bytes (and so checks only after the read).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revoke_while_the_offer_arrives_reads_none_of_it() {
    use mousse_net_core::route_select::{Way, WaySet};
    for revoke_by_block in [false, true] {
        let s = setup().await;
        let seen = HostSeen::watch(&s.host_punch);
        let (rd, wr) = open_ready(&s.relayed).await;
        let framed = framed_offer(9);
        let (first, rest) = framed.split_at(framed.len() / 2);
        wr.write(first).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        if revoke_by_block {
            s.host_punch.set_peer_blocked(s.caller.identity(), true);
        } else {
            let grant = s.host.host.grants()[0].clone();
            s.host
                .host
                .set_ways(grant.id, grant.revision, WaySet::ALL.without(Way::Quic))
                .unwrap();
        }
        let _ = wr.write(rest).await;
        let reset = within("reset", rd.reset_by_peer()).await;
        assert_eq!(reset, mousse_net_core::ErrorCode::RefusedStream);
        assert_eq!(seen.reads(), 0, "revoke_by_block={revoke_by_block}");
        let why = if revoke_by_block {
            "route_removed"
        } else {
            "way_off"
        };
        assert_eq!(seen.refusals(), [why]);
        assert_eq!(s.host_punch.armed(), 0);
        s.host.stop().await;
    }
}

/// A permission taken away at any moment up to taking the offer off the
/// stream stops the host reading it: the last check and the take are one
/// step. A hook between them starts a route removal and gives it time to
/// land; it may only land after the take. Fails if the check and the take
/// are not done under the locks a removal takes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revoke_never_lands_between_the_last_check_and_the_take() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let s = setup().await;
    let revoked = Arc::new(AtomicBool::new(false));
    let read_after_revoke = Arc::new(AtomicBool::new(false));
    {
        let revoked_outer = revoked.clone();
        let (revoked, puncher, peer) = (
            revoked.clone(),
            Arc::downgrade(&s.host_punch),
            s.caller.identity(),
        );
        s.host_punch.set_before_take_hook(move || {
            let (revoked, puncher) = (revoked.clone(), puncher.clone());
            std::thread::spawn(move || {
                if let Some(puncher) = puncher.upgrade() {
                    puncher.set_peer_blocked(peer, true);
                    revoked.store(true, Ordering::SeqCst);
                }
            });
            std::thread::sleep(std::time::Duration::from_millis(300));
        });
        let (revoked, read_after_revoke) = (revoked_outer, read_after_revoke.clone());
        s.host_punch.set_offer_read_hook(move || {
            read_after_revoke.store(revoked.load(Ordering::SeqCst), Ordering::SeqCst);
        });
    }
    let (rd, wr) = open_ready(&s.relayed).await;
    wr.write(&framed_offer(9)).await.unwrap();
    // Taken under the policy as it was; the removal lands after and the
    // arm refuses.
    let reset = within("reset", rd.reset_by_peer()).await;
    assert_eq!(reset, mousse_net_core::ErrorCode::RefusedStream);
    assert!(revoked.load(Ordering::SeqCst));
    assert!(
        !read_after_revoke.load(Ordering::SeqCst),
        "the host read the offer after the removal landed"
    );
    assert_eq!(s.host_punch.armed(), 0);
    s.host.stop().await;
}

/// The library does not punch toward a peer this device removed
/// `quic://direct` for, whatever policy its caller passes: no stream opens.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_library_caller_cannot_punch_a_removed_peer() {
    let s = setup().await;
    let seen = HostSeen::watch(&s.host_punch);
    s.caller_punch.set_peer_blocked(s.host.identity(), true);
    let err = within(
        "punch",
        s.caller_punch
            .punch(&s.caller, &s.relayed, s.host.identity(), || Ok(())),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(&err, PunchError::Denied(d) if d.why == "route_removed"),
        "{err}"
    );
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert!(seen.refusals().is_empty(), "{:?}", seen.refusals());
    assert_eq!(seen.reads(), 0);
    s.host.stop().await;
}

/// A caller that sends part of its offer and stops holds the stream for one
/// deadline (4 s from the ready message), not one per wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_partial_offer_is_refused_within_one_deadline() {
    let s = setup().await;
    let seen = HostSeen::watch(&s.host_punch);
    let (rd, wr) = open_ready(&s.relayed).await;
    let ready_at = std::time::Instant::now();
    tokio::time::sleep(std::time::Duration::from_millis(2_500)).await;
    let framed = framed_offer(9);
    wr.write(&framed[..framed.len() / 2]).await.unwrap();
    let reset = within("reset", rd.reset_by_peer()).await;
    let took = ready_at.elapsed();
    assert_eq!(reset, mousse_net_core::ErrorCode::ProtocolError);
    assert!(
        took < std::time::Duration::from_millis(5_000),
        "a partial offer held the stream for {took:?}"
    );
    assert_eq!(seen.reads(), 0);
    assert_eq!(seen.refusals(), ["no_offer"]);
    s.host.stop().await;
}

/// A malformed offer is refused with its reason in the log.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_malformed_offer_is_refused_with_its_reason() {
    let s = setup().await;
    let seen = HostSeen::watch(&s.host_punch);
    let (rd, wr) = open_ready(&s.relayed).await;
    let mut framed = 3u32.to_be_bytes().to_vec();
    framed.extend_from_slice(&[0xa1, 0x09, 0x09]);
    wr.write(&framed).await.unwrap();
    let reset = within("reset", rd.reset_by_peer()).await;
    assert_eq!(reset, mousse_net_core::ErrorCode::ProtocolError);
    assert_eq!(seen.refusals(), ["bad_offer"]);
    s.host.stop().await;
}

/// The arm's own check under the host lock (here, `quic://direct` removed
/// at that moment) refuses with its reason in the log too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refusal_at_the_arm_says_why() {
    let s = setup().await;
    let seen = HostSeen::watch(&s.host_punch);
    let (puncher, peer) = (Arc::downgrade(&s.host_punch), s.caller.identity());
    s.host_punch.set_in_arm_hook(move || {
        if let Some(puncher) = puncher.upgrade() {
            puncher.set_peer_blocked(peer, true);
        }
    });
    let (rd, wr) = open_ready(&s.relayed).await;
    wr.write(&framed_offer(9)).await.unwrap();
    let reset = within("reset", rd.reset_by_peer()).await;
    assert_eq!(reset, mousse_net_core::ErrorCode::RefusedStream);
    assert_eq!(seen.reads(), 1);
    assert_eq!(seen.refusals(), ["route_removed"]);
    assert_eq!(s.host_punch.armed(), 0);
    s.host.stop().await;
}

/// Revoking `quic` from the host grant or blocking the peer after the host
/// sent `PUNCH_READY` refuses the offer before the host reads a byte of it:
/// no candidates are read, gathered or armed. Fails if the host reads the
/// offer before it checks again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_revoking_quic_after_ready_refuses_offer_without_arming() {
    use mousse_net_core::mux::PriorityClass;
    use mousse_net_core::punch::{AttemptSecret, Offer, OuterPin, PunchAttemptId};
    use mousse_net_core::route_select::{Way, WaySet};

    use std::sync::atomic::{AtomicUsize, Ordering};

    for revoke_by_block in [false, true] {
        let s = setup().await;
        let read = Arc::new(AtomicUsize::new(0));
        let counted = read.clone();
        s.host_punch.set_offer_read_hook(move || {
            counted.fetch_add(1, Ordering::SeqCst);
        });
        let stream = s
            .relayed
            .open_stream(PriorityClass::Interactive, PUNCH_LABEL)
            .await
            .unwrap();
        let (mut rd, wr) = stream.split();
        let ready = within("ready", rd.read()).await.unwrap();
        assert_eq!(ready.as_deref(), Some(framed_ready().as_slice()));

        if revoke_by_block {
            s.host_punch.set_peer_blocked(s.caller.identity(), true);
        } else {
            let grant = s.host.host.grants()[0].clone();
            s.host
                .host
                .set_ways(grant.id, grant.revision, WaySet::ALL.without(Way::Quic))
                .unwrap();
        }

        let offer = Offer {
            attempt: PunchAttemptId([9; 16]),
            secret: AttemptSecret::from_bytes([7; 32]),
            caller_pin: OuterPin([1; 32]),
            candidates: vec![Candidate::new((Ipv4Addr::LOCALHOST, 40_000).into())],
        };
        let bytes = offer.encode().unwrap();
        let mut framed = (bytes.len() as u32).to_be_bytes().to_vec();
        framed.extend_from_slice(&bytes);
        let _ = wr.write(&framed).await;
        wr.finish();
        let reset = within("reset", rd.reset_by_peer()).await;
        assert_eq!(
            reset,
            mousse_net_core::ErrorCode::RefusedStream,
            "revoke_by_block={revoke_by_block}"
        );
        assert_eq!(
            read.load(Ordering::SeqCst),
            0,
            "the host read the offer after its permission was revoked (revoke_by_block={revoke_by_block})"
        );
        assert_eq!(s.host_punch.armed(), 0);
        s.host.stop().await;
    }
}

/// If the caller opts out after the host sent `PUNCH_READY`, the caller
/// sends zero offer/candidate bytes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn caller_opt_out_after_ready_sends_no_candidates() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    let s = setup().await;
    let allowed = Arc::new(AtomicBool::new(true));
    let allowed_host = allowed.clone();
    let received = Arc::new(AtomicUsize::new(0));
    let received_host = received.clone();
    let host_obj = s.host.host.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let conn = host_obj.accept_relay(tcp).await.unwrap();
        while let Some(stream) = conn.accept_stream().await {
            if stream.label() == PUNCH_LABEL {
                let (mut rd, wr) = stream.split();
                // Flip the caller's opt-out right as PUNCH_READY goes out.
                allowed_host.store(false, Ordering::SeqCst);
                wr.write(&framed_ready()).await.unwrap();
                let cnt = received_host.clone();
                tokio::spawn(async move {
                    while let Ok(Some(bytes)) = rd.read().await {
                        cnt.fetch_add(bytes.len(), Ordering::SeqCst);
                    }
                });
            }
        }
    });
    let pipe = tokio::net::TcpStream::connect(addr).await.unwrap();
    let relayed = s.caller.dial(pipe, s.host.identity()).await.unwrap();
    relayed.hello_minor().await;
    let err = within(
        "punch",
        s.caller_punch
            .punch(&s.caller, &relayed, s.host.identity(), || {
                if allowed.load(Ordering::SeqCst) {
                    Ok(())
                } else {
                    Err(Denied::new("route_removed", "removed here"))
                }
            }),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(&err, PunchError::Denied(d) if d.why == "route_removed"),
        "{err}"
    );
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert_eq!(
        received.load(Ordering::SeqCst),
        0,
        "caller sent candidates after opting out during preflight"
    );
    s.host.stop().await;
}

/// A slow `PUNCH_READY` preflight must not eat into the post-offer UDP
/// admission window: total wall time exceeds `PUNCH_MESSAGE_WAIT` (4 s),
/// while each phase stays under 4 s, and the punch still succeeds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slow_ready_preflight_keeps_full_post_offer_udp_window() {
    let mut host = TestHost::start(new_signer()).await;
    let caller = Arc::new(new_caller(new_signer()));
    drop(pair(&caller, &mut host, "laptop").await);
    allow_every_way(&host.host);
    let host_punch = puncher(host.clock.clone());
    host_punch.set_in_arm_hook(|| {
        std::thread::sleep(std::time::Duration::from_millis(1_100));
    });
    host_punch.serve_host(
        host.host.clone(),
        Arc::new(|conn| {
            tokio::spawn(serve_echo(conn, Arc::new(AtomicUsize::new(0))));
        }),
    );
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    {
        let (h, p) = (host.host.clone(), host_punch.clone());
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let conn = Arc::new(h.accept_relay(tcp).await.unwrap());
            while let Some(stream) = conn.accept_stream().await {
                if stream.label() == PUNCH_LABEL {
                    let (h, p, c) = (h.clone(), p.clone(), conn.clone());
                    tokio::spawn(async move {
                        tokio::time::sleep(std::time::Duration::from_millis(3_300)).await;
                        p.serve_punch(&h, &c, stream).await;
                    });
                }
            }
        });
    }
    let pipe = tokio::net::TcpStream::connect(addr).await.unwrap();
    let relayed = caller.dial(pipe, host.identity()).await.unwrap();
    relayed.hello_minor().await;
    let caller_punch = puncher(Arc::new(mousse_net_io::ManualClock::new()));
    let (conn, _reached) = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        caller_punch.punch(&caller, &relayed, host.identity(), || Ok(())),
    )
    .await
    .expect("punch timed out")
    .unwrap();
    drop(conn);
    host.stop().await;
}

/// A grant whose ways leave out `quic` gets no punch: the offer is
/// refused and nothing is armed, while the relayed connection the grant
/// does allow stays up and carries the session.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_grant_without_the_quic_way_gets_no_punch_and_keeps_its_relay() {
    // Control `punch-ignores-ways` arms it anyway.
    use mousse_net_core::route_select::{Way, WaySet};
    let s = setup().await;
    let grant = s.host.host.grants()[0].clone();
    s.host
        .host
        .set_ways(grant.id, grant.revision, WaySet::ALL.without(Way::Quic))
        .unwrap();
    // The relayed connection is still live under the grant.
    assert!(!s.relayed.is_closing());
    let err = within(
        "punch",
        s.caller_punch
            .punch(&s.caller, &s.relayed, s.host.identity(), || Ok(())),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, PunchError::HostDisabled), "{err}");
    assert_eq!(s.host_punch.armed(), 0);
    assert!(!s.relayed.is_closing());
    open_echo(&s.relayed).await;
    s.host.stop().await;
}

/// A won attempt leaves nothing armed: its sources leave QUIC admission
/// and the socket's allow-list.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_won_attempt_disarms_its_sources() {
    let s = setup().await;
    let (conn, _) = within(
        "punch",
        s.caller_punch
            .punch(&s.caller, &s.relayed, s.host.identity(), || Ok(())),
    )
    .await
    .unwrap();
    for _ in 0..100 {
        if s.host_punch.armed() == 0 && s.host_punch.armed_sources() == 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_eq!(s.host_punch.armed(), 0);
    assert_eq!(s.host_punch.armed_sources(), 0);
    drop(conn);
    s.host.stop().await;
}

/// After a network change the host still accepts direct QUIC: the
/// rebound endpoint gets its listener config back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_host_accepts_after_a_network_change() {
    let s = setup().await;
    s.host_punch.socket().local_addr(false).unwrap();
    s.host_punch.network_changed();
    let (conn, _) = within(
        "punch",
        s.caller_punch
            .punch(&s.caller, &s.relayed, s.host.identity(), || Ok(())),
    )
    .await
    .unwrap();
    s.caller.reopened(&conn).unwrap();
    let mut stream = open_echo(&conn).await;
    assert_echo(&mut stream, b"after a network change").await;
    s.host.stop().await;
}

/// Switching punch off closes the socket; on again, it binds again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn switching_off_closes_the_socket() {
    let s = setup().await;
    s.caller_punch.socket().local_addr(false).unwrap();
    s.caller_punch.set_enabled(false);
    assert!(!s.caller_punch.socket().is_bound(false));
    let err = s
        .caller_punch
        .punch(&s.caller, &s.relayed, s.host.identity(), || Ok(()))
        .await
        .unwrap_err();
    assert!(matches!(err, PunchError::Disabled), "{err}");
    s.caller_punch.set_enabled(true);
    within("punch", async {
        loop {
            if let Ok(r) = s
                .caller_punch
                .punch(&s.caller, &s.relayed, s.host.identity(), || Ok(()))
                .await
            {
                break r;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    })
    .await;
    s.host.stop().await;
}

/// A quick on-then-off leaves the socket closed: the resume the "on"
/// queued does not reopen it after the "off".
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_queued_resume_does_not_outlive_the_switch() {
    let s = setup().await;
    s.caller_punch.socket().local_addr(false).unwrap();
    for _ in 0..20 {
        s.caller_punch.set_enabled(false);
        s.caller_punch.set_enabled(true);
        s.caller_punch.set_enabled(false);
    }
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(
        s.caller_punch.socket().endpoint(false).is_err(),
        "a queued resume reopened the socket after the switch went off"
    );
    s.host.stop().await;
}

/// No ticket pairing on a direct QUIC path, not even a re-pair from live.
/// Fails under `quic-repair-allowed`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_quic_path_refuses_ticket_pairing() {
    let mut s = setup().await;
    let grant = s.host.host.grants()[0].clone();
    let ticket = s.host.invite();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let host = s.host.host.clone();
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let slot = host.admit(mousse_net_io::ListenerKind::Quic, None).unwrap();
        // Held open; the stand-in for a QUIC pipe.
        let conn = host
            .accept_quic(tcp, slot, grant.identity, grant.id, || true, None, || ())
            .await
            .unwrap();
        conn.closed().await;
    });
    let pipe = tokio::net::TcpStream::connect(addr).await.unwrap();
    let caller = s.caller.clone();
    let join = tokio::spawn(async move {
        caller
            .join(
                pipe,
                &ticket,
                mousse_net_core::pairing::Arrival::InAppScan,
                "again",
            )
            .await
            .map(|_| ())
    });
    // Nothing asks the owner to approve: the proof was dropped.
    let asked = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        s.host.approve_next_request(),
    )
    .await;
    assert!(asked.is_err(), "a re-pair ran on a QUIC path");
    join.abort();
    s.host.stop().await;
}

/// Framed `PUNCH_READY` message sent by the host before the offer.
fn framed_ready() -> Vec<u8> {
    let mut framed = (mousse_net_io::punch::PUNCH_READY.len() as u32)
        .to_be_bytes()
        .to_vec();
    framed.extend_from_slice(mousse_net_io::punch::PUNCH_READY);
    framed
}

/// Send a bare offer on `relayed` and read the host's answer.
async fn bare_offer(relayed: &Connection, id: u8) {
    use mousse_net_core::mux::PriorityClass;
    use mousse_net_core::punch::{AttemptSecret, Offer, OuterPin, PunchAttemptId};
    let offer = Offer {
        attempt: PunchAttemptId([id; 16]),
        secret: AttemptSecret::from_bytes([9; 32]),
        caller_pin: OuterPin([1; 32]),
        candidates: vec![Candidate::new((Ipv4Addr::LOCALHOST, 40_000).into())],
    };
    let stream = relayed
        .open_stream(PriorityClass::Interactive, PUNCH_LABEL)
        .await
        .unwrap();
    let (mut rd, wr) = stream.split();
    let _ = within("ready", rd.read()).await;
    let bytes = offer.encode().unwrap();
    let mut framed = (bytes.len() as u32).to_be_bytes().to_vec();
    framed.extend_from_slice(&bytes);
    wr.write(&framed).await.unwrap();
    wr.finish();
    let _ = within("answer", rd.read()).await;
}

/// The grant check and the arm are one critical section under the lock
/// removals take: a removal started inside it waits, and once it returns
/// nothing is armed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removal_waits_for_the_arm_and_disarms_it() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex;
    let s = setup().await;
    let grant = s.host.host.grants()[0].id;
    let blocked = Arc::new(AtomicBool::new(false));
    let removal: Arc<Mutex<Option<std::thread::JoinHandle<()>>>> = Arc::new(Mutex::new(None));
    {
        let (host, blocked, removal) = (s.host.host.clone(), blocked.clone(), removal.clone());
        s.host_punch.set_in_arm_hook(move || {
            let mut slot = removal.lock().unwrap();
            if slot.is_some() {
                return;
            }
            let h = host.clone();
            let t = std::thread::spawn(move || {
                let _ = h.remove_grant(grant);
            });
            std::thread::sleep(std::time::Duration::from_millis(150));
            blocked.store(!t.is_finished(), Ordering::SeqCst);
            *slot = Some(t);
        });
    }
    bare_offer(&s.relayed, 11).await;
    let t = removal.lock().unwrap().take().expect("the arm section ran");
    t.join().unwrap();
    assert!(
        blocked.load(Ordering::SeqCst),
        "a removal ran inside the grant check and arm"
    );
    assert_eq!(
        s.host_punch.armed(),
        0,
        "an attempt stayed armed after the removal returned"
    );
    s.host.stop().await;
}

/// Cancelling every attempt clears their live flags, so a handshake
/// already admitted cannot register.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_all_clears_the_live_flags() {
    use std::sync::atomic::Ordering;
    let s = setup().await;
    bare_offer(&s.relayed, 12).await;
    let flags = s.host_punch.live_flags_for_tests();
    assert_eq!(flags.len(), 1);
    assert!(flags[0].load(Ordering::SeqCst));
    s.host_punch.cancel_all();
    assert!(
        flags.iter().all(|f| !f.load(Ordering::SeqCst)),
        "a cancelled attempt is still live"
    );
    s.host.stop().await;
}

/// A repeated "on" is a no-op: the resume the first one queued still runs.
#[tokio::test(flavor = "current_thread")]
async fn a_repeated_enable_keeps_the_pending_resume() {
    let s = setup().await;
    s.caller_punch.socket().local_addr(false).unwrap();
    s.caller_punch.set_enabled(false);
    assert!(!s.caller_punch.socket().is_bound(false));
    s.caller_punch.set_enabled(true);
    s.caller_punch.set_enabled(true);
    let mut bound = false;
    for _ in 0..100 {
        // Port 0 binds lazily: usable again means not left suspended.
        if s.caller_punch.socket().endpoint(false).is_ok() {
            bound = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(bound, "a repeated enable left the socket closed");
    s.host.stop().await;
}

/// An authorization that becomes ready after the attempt's deadline is
/// refused, whatever the timer said, and reported as a QUIC connection
/// that timed out: the host did answer over UDP.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_authorization_is_refused() {
    let s = setup().await;
    let clock = Arc::new(mousse_net_io::ManualClock::new());
    let p = puncher(clock.clone());
    p.set_after_authorize_hook(move || clock.advance_mono(5_000));
    let err = within(
        "punch",
        p.punch(&s.caller, &s.relayed, s.host.identity(), || Ok(())),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, PunchError::TimedOut), "{err}");
    assert_eq!(err.to_string(), "the direct QUIC connection timed out");
    s.host.stop().await;
}

/// A QUIC path refused at registration leaves no grant binding behind.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_quic_path_leaves_no_binding() {
    let s = setup().await;
    let grant = s.host.host.grants()[0].id;
    let before = s.host.host.bindings_for_tests(grant);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let host = s.host.host.clone();
    let identity = s.host.host.grants()[0].identity;
    let accept = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let slot = host.admit(mousse_net_io::ListenerKind::Quic, None).unwrap();
        // The attempt ended (expired or cancelled) before registration.
        host.accept_quic(tcp, slot, identity, grant, || false, None, || ())
            .await
            .map(|_| ())
    });
    let pipe = tokio::net::TcpStream::connect(addr).await.unwrap();
    let _ = s.caller.connect(pipe, s.host.identity()).await;
    assert!(within("accept", accept).await.unwrap().is_err());
    assert_eq!(
        s.host.host.bindings_for_tests(grant),
        before,
        "a refused QUIC path left its grant binding"
    );
    s.host.stop().await;
}

/// A handshake that is ready only after the attempt's deadline (on the
/// clock, checked under the host lock) is not registered, whatever the
/// timer did.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_path_ready_after_the_deadline_is_not_registered() {
    let s = setup().await;
    let clock = s.host.clock.clone();
    let fired = Arc::new(AtomicUsize::new(0));
    let f = fired.clone();
    s.host_punch.set_before_register_hook(move || {
        f.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        clock.advance_mono(5_001);
    });
    let result = within(
        "punch",
        s.caller_punch
            .punch(&s.caller, &s.relayed, s.host.identity(), || Ok(())),
    )
    .await;
    assert!(
        fired.load(std::sync::atomic::Ordering::SeqCst) > 0,
        "no registration was tried"
    );
    if let Ok((conn, _)) = result {
        // The host refused it: nothing on the path answers.
        let echoed = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            let stream = conn
                .open_stream(mousse_net_core::mux::PriorityClass::Interactive, "echo")
                .await
                .ok()?;
            let (mut rd, wr) = stream.split();
            wr.write(b"ping").await.ok()?;
            rd.read().await.ok()?
        })
        .await;
        assert!(
            !matches!(echoed, Ok(Some(_))),
            "a path registered after its attempt's deadline"
        );
    }
    s.host.stop().await;
}

/// A connection whose `HELLO` arrives while another handshake from its
/// tuple holds the tuple's place registers nothing and claims nothing: it
/// fails closed, and with no other connection the attempt is not won.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_registration_without_the_tuples_place_fails_closed() {
    let s = setup().await;
    let held: Arc<std::sync::Mutex<Vec<mousse_net_io::quic::SourceHold>>> = Arc::default();
    let tried = Arc::new(AtomicUsize::new(0));
    let (p, h, t) = (Arc::downgrade(&s.host_punch), held.clone(), tried.clone());
    s.host_punch.set_before_register_hook(move || {
        t.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        // Another handshake from the tuple came in meanwhile.
        if let Some(punch) = p.upgrade() {
            h.lock()
                .unwrap()
                .extend(punch.occupy_armed_tuples_for_tests());
        }
    });
    let result = within(
        "punch",
        s.caller_punch
            .punch(&s.caller, &s.relayed, s.host.identity(), || Ok(())),
    )
    .await;
    assert!(
        tried.load(std::sync::atomic::Ordering::SeqCst) > 0,
        "no registration was tried"
    );
    assert!(
        result.is_err(),
        "a path registered while another handshake held its tuple"
    );
    s.host.stop().await;
}

/// The won tuple keeps its admission place until its attempt retired, so
/// no second handshake from it can be admitted in between.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_source_stays_reserved_until_the_attempt_retires() {
    let s = setup().await;
    let seen = Arc::new(AtomicUsize::new(usize::MAX));
    let (p, k) = (Arc::downgrade(&s.host_punch), seen.clone());
    s.host_punch.set_before_retire_hook(move || {
        if let Some(p) = p.upgrade() {
            k.store(
                p.admission_busy_for_tests(),
                std::sync::atomic::Ordering::SeqCst,
            );
        }
    });
    within(
        "punch",
        s.caller_punch
            .punch(&s.caller, &s.relayed, s.host.identity(), || Ok(())),
    )
    .await
    .unwrap();
    for _ in 0..100 {
        if seen.load(std::sync::atomic::Ordering::SeqCst) != usize::MAX {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let busy = seen.load(std::sync::atomic::Ordering::SeqCst);
    assert_ne!(busy, usize::MAX, "the won path never retired");
    assert!(
        busy >= 1,
        "the source was released before its attempt retired"
    );
    s.host.stop().await;
}

/// An "off" that lands after the resume task saw "on" but before it
/// reopened the socket still wins.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_off_during_a_resume_wins() {
    let s = setup().await;
    let p = s.caller_punch.clone();
    p.socket().local_addr(false).unwrap();
    p.set_enabled(false);
    let weak = Arc::downgrade(&p);
    let fired = Arc::new(AtomicUsize::new(0));
    let f = fired.clone();
    p.set_before_resume_hook(move || {
        f.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if let Some(p) = weak.upgrade() {
            p.set_enabled(false);
        }
    });
    p.set_enabled(true);
    for _ in 0..100 {
        if fired.load(std::sync::atomic::Ordering::SeqCst) > 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(
        fired.load(std::sync::atomic::Ordering::SeqCst) > 0,
        "no resume ran"
    );
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert!(!p.enabled());
    assert!(
        p.socket().endpoint(false).is_err(),
        "an older resume reopened the socket after an off"
    );
    s.host.stop().await;
}

/// The host took another tuple of the attempt and refuses this one: the
/// caller sees a lost race and ends cleanly, not with the refusal.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_tuple_is_a_lost_race() {
    let s = setup().await;
    let p = Arc::downgrade(&s.host_punch);
    s.host_punch.set_before_register_hook(move || {
        // Another tuple won meanwhile.
        if let Some(p) = p.upgrade() {
            for f in p.live_flags_for_tests() {
                f.store(false, std::sync::atomic::Ordering::SeqCst);
            }
        }
    });
    let result = within(
        "punch",
        s.caller_punch
            .punch(&s.caller, &s.relayed, s.host.identity(), || Ok(())),
    )
    .await;
    match result {
        Err(PunchError::Failed(_) | PunchError::TimedOut | PunchError::Unanswered) => {}
        Err(e) => panic!("a lost race ended the punch with {e}"),
        Ok(_) => panic!("a refused tuple became a path"),
    }
    s.host.stop().await;
}

/// Offers come only over a relay leg: one on a direct TCP connection is
/// refused and arms nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_offer_off_a_relay_leg_is_refused() {
    let s = setup().await;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    {
        let (h, p) = (s.host.host.clone(), s.host_punch.clone());
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                if let Ok(conn) = h.accept(tcp, mousse_net_core::route_select::Way::Lan).await {
                    serve(h.clone(), p.clone(), conn);
                }
            }
        });
    }
    let pipe = tokio::net::TcpStream::connect(addr).await.unwrap();
    let tcp = within("tcp dial", s.caller.dial(pipe, s.host.identity()))
        .await
        .unwrap();
    tcp.hello_minor().await;
    let err = within(
        "punch",
        s.caller_punch
            .punch(&s.caller, &tcp, s.host.identity(), || Ok(())),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, PunchError::HostDisabled), "{err}");
    assert_eq!(s.host_punch.armed(), 0);
    s.host.stop().await;
}

/// An "off" that lands while an offer is on its way to arm wins: nothing
/// stays armed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_off_before_the_arm_wins() {
    let s = setup().await;
    let p = Arc::downgrade(&s.host_punch);
    s.host_punch.set_in_arm_hook(move || {
        // The arm holds the host lock: the "off" lands from another thread
        // (its switch is set at once, its cancel waits for the lock).
        if let Some(p) = p.upgrade() {
            let off = p.clone();
            std::thread::spawn(move || off.set_enabled(false));
            for _ in 0..100 {
                if !p.enabled() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        }
    });
    let _ = within(
        "punch",
        s.caller_punch
            .punch(&s.caller, &s.relayed, s.host.identity(), || Ok(())),
    )
    .await;
    assert_eq!(s.host_punch.armed(), 0, "an attempt armed after the off");
    s.host.stop().await;
}

/// The explicit wake-up resume obeys the switch too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_explicit_resume_keeps_an_off_socket_closed() {
    let s = setup().await;
    let p = s.caller_punch.clone();
    p.socket().local_addr(false).unwrap();
    p.set_enabled(false);
    let _ = p.resume().await;
    assert!(
        p.socket().endpoint(false).is_err(),
        "resume reopened a switched-off socket"
    );
    s.host.stop().await;
}

/// Two connects race on one tuple; the first past step 1 stalls in
/// authorization (the host refused it at its `HELLO`), the second is the
/// host's. The
/// stalled one gets only its own short wait, so the second still wins
/// within the deadline.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stalled_loser_does_not_block_the_winner() {
    let s = setup().await;
    let first = Arc::new(AtomicUsize::new(0));
    let host_first = Arc::new(AtomicUsize::new(0));
    s.caller_punch.set_race_hooks(
        |_| {
            vec![
                std::time::Duration::ZERO,
                std::time::Duration::from_millis(300),
            ]
        },
        move || {
            (first.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0)
                .then_some(std::time::Duration::from_secs(3600))
        },
        || false,
    );
    s.host_punch.set_race_hooks(
        |_| vec![std::time::Duration::ZERO],
        || None,
        move || host_first.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0,
    );
    let r = within(
        "punch",
        s.caller_punch
            .punch(&s.caller, &s.relayed, s.host.identity(), || Ok(())),
    )
    .await;
    let (conn, _) = r.unwrap();
    s.caller.reopened(&conn).unwrap();
    let mut stream = open_echo(&conn).await;
    assert_echo(&mut stream, b"after a stalled loser").await;
    s.host.stop().await;
}

/// A connection that passed its handshakes on a tuple but never sends its
/// `HELLO` holds the tuple only through the handshakes: the next
/// connection on the same tuple gets in, registers and wins, and the
/// tuple is free again once the attempt retired.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hello_that_never_comes_leaves_the_tuple_to_the_next_connection() {
    let s = setup().await;
    let first = Arc::new(AtomicUsize::new(0));
    s.caller_punch.set_race_hooks(
        |_| {
            vec![
                std::time::Duration::ZERO,
                std::time::Duration::from_millis(300),
            ]
        },
        || None,
        || false,
    );
    s.caller_punch.set_hello_hold_hook(move || {
        (first.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0)
            .then_some(std::time::Duration::from_secs(3600))
    });
    let (conn, _) = within(
        "punch",
        s.caller_punch
            .punch(&s.caller, &s.relayed, s.host.identity(), || Ok(())),
    )
    .await
    .unwrap();
    s.caller.reopened(&conn).unwrap();
    let mut stream = open_echo(&conn).await;
    assert_echo(&mut stream, b"past a silent first connection").await;
    // The silent connection holds no place: once the attempt retired, the
    // tuple is free.
    within("the tuple freed", async {
        while s.host_punch.admission_busy_for_tests() != 0 {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await;
    s.host.stop().await;
}

/// One tuple whose authorization takes over the 1 s per-tuple share (but
/// under the 4 s deadline) still wins: with no other tuple waiting it
/// keeps the whole deadline (the host has claimed it already).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lone_slow_authorization_still_wins() {
    let s = setup().await;
    let once = Arc::new(AtomicUsize::new(0));
    s.caller_punch.set_race_hooks(
        |_| vec![std::time::Duration::ZERO],
        move || {
            (once.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0)
                .then_some(std::time::Duration::from_millis(1_500))
        },
        || false,
    );
    let (conn, _) = within(
        "punch",
        s.caller_punch
            .punch(&s.caller, &s.relayed, s.host.identity(), || Ok(())),
    )
    .await
    .unwrap();
    s.caller.reopened(&conn).unwrap();
    let mut stream = open_echo(&conn).await;
    assert_echo(&mut stream, b"slow but alone").await;
    s.host.stop().await;
}

/// A cancel never lands between a tuple's claim and its gate going in:
/// it waits for the host lock the registration holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancel_waits_for_a_claimed_registration() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let s = setup().await;
    let in_window = Arc::new(AtomicBool::new(false));
    let p = Arc::downgrade(&s.host_punch);
    let w = in_window.clone();
    s.host_punch.set_after_claim_hook(move || {
        let Some(p) = p.upgrade() else { return };
        let cancel = p.clone();
        std::thread::spawn(move || cancel.cancel_all());
        // Give the cancel time to run if nothing holds it back: it clears
        // every armed attempt.
        std::thread::sleep(std::time::Duration::from_millis(200));
        w.store(p.armed() == 0, Ordering::SeqCst);
    });
    let _ = within(
        "punch",
        s.caller_punch
            .punch(&s.caller, &s.relayed, s.host.identity(), || Ok(())),
    )
    .await;
    assert!(
        !in_window.load(Ordering::SeqCst),
        "a cancel ran between the claim and the gate"
    );
    s.host.stop().await;
}

/// A QUIC path whose UDP goes into a black hole mid-transfer closes as
/// unresponsive within about `QUIC_DEAD_PATH_MS` (3 s), well inside the
/// 5 s fallback target, though the mux's own liveness would take longer.
/// Unauthenticated packets sprayed at the caller meanwhile (QUIC short
/// headers that quinn drops) do not hold the close back: the watchdog
/// counts only acknowledgements that decrypted. Fails under
/// `quic-no-dead-path`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_quic_path_cut_mid_transfer_closes_in_about_three_seconds() {
    let s = setup().await;
    let (conn, _reached) = within(
        "punch",
        s.caller_punch
            .punch(&s.caller, &s.relayed, s.host.identity(), || Ok(())),
    )
    .await
    .unwrap();
    s.caller.reopened(&conn).unwrap();
    let stream = open_echo(&conn).await;
    let (mut rd, wr) = stream.split();
    tokio::spawn(async move { while let Ok(Some(_)) = rd.read().await {} });
    let sending = tokio::spawn(async move {
        loop {
            if wr.write(&[0x55; 4096]).await.is_err() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    });
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;

    // Spoofed traffic toward the caller's socket, from another socket:
    // random short headers (quinn finds no connection for them) and
    // replays of the host's own earlier packets (they reach the
    // connection, but are duplicates and acknowledge nothing new).
    let target = s.caller_punch.socket().local_addr(false).unwrap();
    let replays = s.host_punch.socket().test_sent();
    assert!(!replays.is_empty());
    let spoof = tokio::spawn(async move {
        let sock = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let mut packet = vec![0u8; 1200];
        for i in 0usize.. {
            for b in packet.iter_mut() {
                *b = rand_byte();
            }
            packet[0] = 0x40 | (packet[0] & 0x3f);
            let _ = sock.send_to(&packet, target).await;
            let _ = sock.send_to(&replays[i % replays.len()], target).await;
            tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        }
    });

    let cut_at = std::time::Instant::now();
    s.host_punch.socket().test_cut(true);
    let reason = tokio::time::timeout(std::time::Duration::from_secs(8), conn.closed())
        .await
        .expect("the cut path stayed open");
    let took = cut_at.elapsed();
    spoof.abort();
    sending.abort();
    eprintln!("dead path detected after {took:?} ({reason:?})");
    assert_eq!(reason, mousse_net_io::CloseReason::Unresponsive);
    assert!(
        took < std::time::Duration::from_millis(3_800),
        "closed after {took:?}"
    );
    s.host.stop().await;
}

fn rand_byte() -> u8 {
    use std::sync::atomic::{AtomicU32, Ordering};
    static STATE: AtomicU32 = AtomicU32::new(0x9e37_79b9);
    let mut x = STATE.load(Ordering::Relaxed);
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    STATE.store(x, Ordering::Relaxed);
    (x >> 24) as u8
}

/// A healthy QUIC path that goes idle after a one-way exchange (a PING
/// answered by a PONG, and a stream finished with no reply) stays open:
/// the watchdog must not close it for the silence after its last send.
/// The host reads `oneway` and never answers, so only QUIC ACKs come back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_idle_path_after_a_one_way_send_stays_open() {
    let s = setup().await;
    let (conn, _reached) = within(
        "punch",
        s.caller_punch
            .punch(&s.caller, &s.relayed, s.host.identity(), || Ok(())),
    )
    .await
    .unwrap();
    s.caller.reopened(&conn).unwrap();
    assert!(conn.ping(std::time::Duration::from_secs(2)).await);
    let stream = conn
        .open_stream(mousse_net_core::mux::PriorityClass::Bulk, "oneway")
        .await
        .unwrap();
    stream.writer.write(b"one way").await.unwrap();
    stream.writer.finish();
    tokio::time::sleep(std::time::Duration::from_millis(4_500)).await;
    assert!(
        !matches!(conn.status(), mousse_net_io::ConnStatus::Closed(_)),
        "{:?}",
        conn.status()
    );
    s.host.stop().await;
}

/// One request and its final response, then nothing: our quinn ACKs the
/// response with an ACK-only packet the peer never acknowledges. That
/// packet is not an unanswered send, so the settled path stays open past
/// the dead-path time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_settled_request_and_response_stays_open() {
    let s = setup().await;
    let (conn, _reached) = within(
        "punch",
        s.caller_punch
            .punch(&s.caller, &s.relayed, s.host.identity(), || Ok(())),
    )
    .await
    .unwrap();
    s.caller.reopened(&conn).unwrap();
    // Let the switch settle, then one exchange.
    tokio::time::sleep(std::time::Duration::from_millis(4_000)).await;
    let mut stream = open_echo(&conn).await;
    assert_echo(&mut stream, b"request").await;
    tokio::time::sleep(std::time::Duration::from_millis(4_500)).await;
    assert!(
        !matches!(conn.status(), mousse_net_io::ConnStatus::Closed(_)),
        "{:?}",
        conn.status()
    );
    s.host.stop().await;
}

/// Both families on loopback; the view offers only `[::1]` on the IPv6
/// port, so the punch must go over the IPv6 socket.
fn v6_puncher(clock: Arc<dyn mousse_net_io::Clock>) -> Arc<Puncher> {
    puncher_on(
        clock,
        SocketConfig {
            v4: (Ipv4Addr::LOCALHOST, 0).into(),
            v6: (Ipv6Addr::LOCALHOST, 0).into(),
        },
        Arc::new(|ports: Ports| {
            (
                ports
                    .v6
                    .map(|port| Candidate::new(SocketAddr::from((Ipv6Addr::LOCALHOST, port))))
                    .into_iter()
                    .collect(),
                LanScope {
                    lan_way: true,
                    interfaces: vec![],
                    loopback: true,
                },
            )
        }),
    )
}

/// An IPv6 punch on `::1`: the host accepts QUIC on its IPv6 socket and
/// the path carries the session. Skipped where `::1` cannot be bound.
/// Fails under `punch-no-ipv6-accept`, or without IPv6 candidates.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ipv6_punch_on_loopback_carries_the_session() {
    if std::net::UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).is_err() {
        eprintln!("skipped: no IPv6 loopback here");
        return;
    }
    let s = setup_with(v6_puncher).await;
    let (conn, reached) = within(
        "punch",
        s.caller_punch
            .punch(&s.caller, &s.relayed, s.host.identity(), || Ok(())),
    )
    .await
    .unwrap();
    assert_eq!(reached.addr.ip(), Ipv6Addr::LOCALHOST);
    s.caller.reopened(&conn).unwrap();
    let mut stream = open_echo(&conn).await;
    assert_echo(&mut stream, &vec![0x42; 10_000]).await;
    s.host.stop().await;
}

/// An IPv6 socket that cannot bind (an address this machine does not
/// have) leaves IPv4 alone: the view sees no IPv6 port and the punch
/// goes over IPv4.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ipv6_bind_failure_leaves_ipv4_punching() {
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let make = {
        let seen = seen.clone();
        move |clock| {
            let seen = seen.clone();
            puncher_on(
                clock,
                SocketConfig {
                    v4: (Ipv4Addr::LOCALHOST, 0).into(),
                    // Documentation range: never local, so the bind fails.
                    v6: ("2001:db8::7".parse::<Ipv6Addr>().unwrap(), 0).into(),
                },
                Arc::new(move |ports: Ports| {
                    seen.lock().unwrap().push(ports);
                    loopback_view()(ports)
                }),
            )
        }
    };
    let s = setup_with(make).await;
    let (conn, reached) = within(
        "punch",
        s.caller_punch
            .punch(&s.caller, &s.relayed, s.host.identity(), || Ok(())),
    )
    .await
    .unwrap();
    assert_eq!(reached.addr.ip(), Ipv4Addr::LOCALHOST);
    s.caller.reopened(&conn).unwrap();
    let seen = seen.lock().unwrap().clone();
    assert!(!seen.is_empty());
    assert!(
        seen.iter().all(|p| p.v4.is_some() && p.v6.is_none()),
        "{seen:?}"
    );
    s.host.stop().await;
}

/// An IPv6-only host (its IPv4 address is not this machine's): both
/// accept loops serve on `[::1]` only.
fn v6_only_host(clock: Arc<dyn mousse_net_io::Clock>) -> Arc<Puncher> {
    puncher_on(
        clock,
        SocketConfig {
            v4: ("192.0.2.1".parse::<Ipv4Addr>().unwrap(), 0).into(),
            v6: (Ipv6Addr::LOCALHOST, 0).into(),
        },
        loopback_view(),
    )
}

fn has_v6_loopback() -> bool {
    std::net::UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).is_ok()
}

/// A host whose IPv4 socket cannot bind does no periodic accept-loop work
/// while idle. Fails under `punch-accept-polls`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_idle_host_does_no_periodic_accept_work() {
    if !has_v6_loopback() {
        eprintln!("skipped: no IPv6 loopback here");
        return;
    }
    let host = TestHost::start(new_signer()).await;
    let p = v6_only_host(host.clock.clone());
    p.serve_host(host.host.clone(), Arc::new(|_| {}));
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let settled = p.accept_turns_for_tests();
    tokio::time::sleep(std::time::Duration::from_millis(2_500)).await;
    assert_eq!(
        p.accept_turns_for_tests(),
        settled,
        "the accept loops kept polling"
    );
    host.stop().await;
}

/// After suspend and resume the accept loops come back at once, even with
/// no attempt to bind a family for them. Fails under `resume-no-signal`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn accept_resumes_right_after_a_resume() {
    if !has_v6_loopback() {
        eprintln!("skipped: no IPv6 loopback here");
        return;
    }
    let host = TestHost::start(new_signer()).await;
    let p = v6_only_host(host.clock.clone());
    p.serve_host(host.host.clone(), Arc::new(|_| {}));
    within("first bind", async {
        while !p.socket().is_bound(true) {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await;
    p.suspend();
    // Past the accept loops' old 200 ms pause after a closed endpoint.
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    assert!(!p.socket().is_bound(true));
    p.socket().resume().await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(
        p.socket().is_bound(true),
        "the IPv6 accept loop stayed parked"
    );
    host.stop().await;
}

/// Relay observation is IPv4 only: a token for an IPv6 relay address is
/// never probed. Fails under `observe-over-ipv6`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ipv6_relay_address_is_not_probed() {
    if !has_v6_loopback() {
        eprintln!("skipped: no IPv6 loopback here");
        return;
    }
    let relay = tokio::net::UdpSocket::bind((Ipv6Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let s = setup_with(|clock| {
        let (socket, inbound) = Socket::new(SocketConfig {
            v4: (Ipv4Addr::LOCALHOST, 0).into(),
            v6: (Ipv6Addr::LOCALHOST, 0).into(),
        });
        let p = Puncher::start(socket, inbound.punch, clock, loopback_view());
        p.attach_observe(inbound.observe);
        p
    })
    .await;
    let token = mousse_net_io::relay::ObserveToken::new(
        mousse_net_core::relay::ObserveSecret::from_bytes([7; 32]),
        relay.local_addr().unwrap(),
    );
    s.caller_punch
        .set_token(mousse_net_io::punch::Leg::Caller, s.relayed.id(), token);
    let _ = within(
        "punch",
        s.caller_punch
            .punch(&s.caller, &s.relayed, s.host.identity(), || Ok(())),
    )
    .await;
    let mut buf = [0u8; 256];
    let got = tokio::time::timeout(
        std::time::Duration::from_millis(300),
        relay.recv_from(&mut buf),
    )
    .await;
    assert!(got.is_err(), "an observation probe went to an IPv6 relay");
    s.host.stop().await;
}

/// No candidate of the host is one this caller may ping (all off-link):
/// no ping leaves, so the deadline proves nothing about UDP. It is the
/// neutral timeout, never "no UDP reply".
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deadline_with_no_ping_sent_is_not_no_reply() {
    let s = setup().await;
    let clock = Arc::new(mousse_net_io::ManualClock::new());
    // This caller's only LAN is 10.9.9.0/24, loopback not on-link: the
    // host's loopback candidate is off-link and never pinged.
    let off_link: ViewFn = Arc::new(|ports: Ports| {
        (
            // Its own LAN candidate, so it offers (no NoPath).
            ports
                .v4
                .map(|port| Candidate::new(SocketAddr::from(([10, 9, 9, 1], port))))
                .into_iter()
                .collect(),
            LanScope {
                lan_way: true,
                interfaces: vec![mousse_net_core::punch::LanInterface {
                    addr: "10.9.9.1".parse().unwrap(),
                    prefix: 24,
                }],
                loopback: false,
            },
        )
    });
    let p = puncher_on(
        clock.clone(),
        SocketConfig {
            v4: (Ipv4Addr::LOCALHOST, 0).into(),
            ..SocketConfig::default()
        },
        off_link,
    );
    let ticking = clock.clone();
    let ticker = tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            ticking.advance_mono(100);
        }
    });
    let err = within(
        "punch",
        p.punch(&s.caller, &s.relayed, s.host.identity(), || Ok(())),
    )
    .await
    .unwrap_err();
    ticker.abort();
    assert!(
        !matches!(
            err,
            PunchError::Failed(mousse_net_core::punch::PunchFailure::Deadline)
        ),
        "no ping was sent, yet: {err}"
    );
    assert!(matches!(err, PunchError::TimedOut), "{err}");
    s.host.stop().await;
}

/// The host's answer arrives at the attempt's deadline: the attempt ends
/// before any ping goes out, so it is the neutral timeout, not "no reply".
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_at_the_deadline_is_not_no_reply() {
    let s = setup().await;
    let clock = Arc::new(mousse_net_io::ManualClock::new());
    let p = puncher(clock.clone());
    // While the host arms (before it answers), the caller's clock reaches
    // the deadline.
    s.host_punch
        .set_in_arm_hook(move || clock.advance_mono(5_000));
    let err = within(
        "punch",
        p.punch(&s.caller, &s.relayed, s.host.identity(), || Ok(())),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, PunchError::TimedOut), "{err}");
    s.host.stop().await;
}

/// The host keeps the punch stream open and never answers in time: no
/// ping went out, so the attempt is the neutral timeout, not an engine
/// error and not "no reply".
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_host_that_never_answers_is_a_neutral_timeout() {
    let s = setup().await;
    let p = puncher(Arc::new(mousse_net_io::ManualClock::new()));
    // The host stalls while it arms, past the caller's answer wait.
    let stall = mousse_net_io::punch::PUNCH_MESSAGE_WAIT + std::time::Duration::from_millis(500);
    s.host_punch
        .set_in_arm_hook(move || std::thread::sleep(stall));
    let err = tokio::time::timeout(
        stall * 2,
        p.punch(&s.caller, &s.relayed, s.host.identity(), || Ok(())),
    )
    .await
    .expect("the punch ends")
    .unwrap_err();
    assert!(matches!(err, PunchError::TimedOut), "{err}");
    s.host.stop().await;
}

// ---- One phone, two computers reconnecting at once: observation ----

/// A relay's UDP observation for one leg's token, answering each valid
/// probe after `delay` (its round trip), with the probe's source as seen
/// here. Returns the token the leg would get.
async fn observing_relay(
    secret: [u8; 32],
    delay: std::time::Duration,
) -> mousse_net_io::relay::ObserveToken {
    let ms = u64::try_from(delay.as_millis()).unwrap();
    observing_relay_with(secret, Arc::new(std::sync::atomic::AtomicU64::new(ms))).await
}

/// [`observing_relay`], its answer delay in ms read at each probe.
async fn observing_relay_with(
    secret: [u8; 32],
    delay_ms: Arc<std::sync::atomic::AtomicU64>,
) -> mousse_net_io::relay::ObserveToken {
    use mousse_net_core::relay::observe::{build_response, parse_probe, probe_mac_ok};
    let secret = mousse_net_core::relay::ObserveSecret::from_bytes(secret);
    let keys = secret.keys();
    let socket = Arc::new(
        tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap(),
    );
    let at = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 128];
        while let Ok((n, from)) = socket.recv_from(&mut buf).await {
            let Some(probe) = parse_probe(&buf[..n]) else {
                continue;
            };
            let Ok(bytes) = <[u8; 64]>::try_from(&buf[..n]) else {
                continue;
            };
            if probe.token_id != keys.token_id || !probe_mac_ok(&keys.mac_key, &bytes) {
                continue;
            }
            let response = build_response(&keys.mac_key, &probe.nonce, from);
            let socket = socket.clone();
            let delay = std::time::Duration::from_millis(
                delay_ms.load(std::sync::atomic::Ordering::SeqCst),
            );
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                let _ = socket.send_to(&response, from).await;
            });
        }
    });
    mousse_net_io::relay::ObserveToken::new(secret, at)
}

/// A phone that offers no address of its own: only what a relay observed.
/// Loopback stands in for the networks between them (debug builds), so a
/// punch goes through exactly when this phone was observed, and ends at
/// once with `NoPath` when it was not.
fn observed_only_view() -> ViewFn {
    Arc::new(|_| {
        (
            Vec::new(),
            LanScope {
                lan_way: true,
                interfaces: vec![],
                loopback: true,
            },
        )
    })
}

/// A computer that offers nothing of its own either and was not observed:
/// it reaches the phone only at the phone's observed address.
fn quiet_host_view() -> ViewFn {
    observed_only_view()
}

/// The phone's puncher: it observes through relays, as the app's does.
fn phone_puncher(view: ViewFn) -> Arc<Puncher> {
    let (socket, inbound) = Socket::new(SocketConfig {
        v4: (Ipv4Addr::LOCALHOST, 0).into(),
        ..SocketConfig::default()
    });
    let p = Puncher::start(
        socket,
        inbound.punch,
        Arc::new(mousse_net_io::SystemClock::new()),
        view,
    );
    p.attach_observe(inbound.observe);
    p
}

/// A paired computer with punch on, and the phone's relayed connection to it.
async fn relayed_computer(caller: &Caller, view: ViewFn) -> (TestHost, Connection) {
    let mut host = TestHost::start(new_signer()).await;
    drop(pair(caller, &mut host, "phone").await);
    allow_every_way(&host.host);
    let punch = puncher_on(
        host.clock.clone(),
        SocketConfig {
            v4: (Ipv4Addr::LOCALHOST, 0).into(),
            ..SocketConfig::default()
        },
        view,
    );
    punch.serve_host(
        host.host.clone(),
        Arc::new(|conn| {
            tokio::spawn(serve_echo(conn, Arc::new(AtomicUsize::new(0))));
        }),
    );
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    {
        let (h, p) = (host.host.clone(), punch.clone());
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                if let Ok(conn) = h.accept_relay(tcp).await {
                    serve(h.clone(), p.clone(), conn);
                }
            }
        });
    }
    let pipe = tokio::net::TcpStream::connect(addr).await.unwrap();
    let relayed = within("relayed dial", caller.dial(pipe, host.host.identity()))
        .await
        .unwrap();
    relayed.hello_minor().await;
    (host, relayed)
}

/// After a network change on the phone only, two computers come back
/// through their relays at once, each leg with an observe token, and the
/// phone punches to both right away, as the app does. Every relay answers,
/// in 300 ms. The tokens' own observations (started when each token came)
/// are still running when the punches ask: a punch must use that
/// observation, not queue a second one for the same token behind every
/// other on the shared socket, where the last in line ran out of its 1 s
/// and that computer's attempt went out with no address for the phone.
/// In either order, both computers are punched to.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_computers_back_at_once_each_get_the_phones_observed_address() {
    for swapped in [false, true] {
        let caller = Arc::new(new_caller(new_signer()));
        let (pc, to_pc) = relayed_computer(&caller, quiet_host_view()).await;
        let (mac, to_mac) = relayed_computer(&caller, quiet_host_view()).await;
        let phone = phone_puncher(observed_only_view());
        let rtt = std::time::Duration::from_millis(300);
        let mut legs = vec![
            (&pc, &to_pc, observing_relay([1; 32], rtt).await),
            (&mac, &to_mac, observing_relay([2; 32], rtt).await),
        ];
        if swapped {
            legs.reverse();
        }
        for (_, relayed, token) in &legs {
            phone.set_token(
                mousse_net_io::punch::Leg::Caller,
                relayed.id(),
                token.clone(),
            );
        }
        // The tokens' observations start; the punches come a moment later.
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let (first, second) = tokio::join!(
            within(
                "first punch",
                phone.punch(&caller, legs[0].1, legs[0].0.identity(), || Ok(()))
            ),
            within(
                "second punch",
                phone.punch(&caller, legs[1].1, legs[1].0.identity(), || Ok(()))
            ),
        );
        for (n, result) in [first, second].into_iter().enumerate() {
            let (conn, _) = result.unwrap_or_else(|e| {
                panic!("punch {n} (swapped {swapped}) had no observed address: {e:?}")
            });
            caller.reopened(&conn).unwrap();
        }
        pc.stop().await;
        mac.stop().await;
    }
}

/// Both computers on the phone's own network: no observation is needed,
/// and two punches at once, in either order, both go through.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_computers_on_the_same_network_are_both_punched_to_at_once() {
    for swapped in [false, true] {
        let caller = Arc::new(new_caller(new_signer()));
        let (pc, to_pc) = relayed_computer(&caller, loopback_view()).await;
        let (mac, to_mac) = relayed_computer(&caller, loopback_view()).await;
        let phone = phone_puncher(loopback_view());
        let mut legs = [(&pc, &to_pc), (&mac, &to_mac)];
        if swapped {
            legs.reverse();
        }
        let (first, second) = tokio::join!(
            within(
                "first punch",
                phone.punch(&caller, legs[0].1, legs[0].0.identity(), || Ok(()))
            ),
            within(
                "second punch",
                phone.punch(&caller, legs[1].1, legs[1].0.identity(), || Ok(()))
            ),
        );
        for result in [first, second] {
            let (conn, _) = result.expect("a LAN punch");
            caller.reopened(&conn).unwrap();
        }
        pc.stop().await;
        mac.stop().await;
    }
}

/// One relay slow to answer (900 ms) holds the shared socket's
/// observation turn, so the other computer's observation, queued behind
/// it within the same 1 s, may miss this attempt. Nothing is offered then
/// (no grant cooldown starts), and the next attempt observes on its own
/// and goes through: a token always leads to an address or a retry.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn behind_a_slow_relay_the_other_computer_gets_its_address_on_the_next_try() {
    let caller = Arc::new(new_caller(new_signer()));
    let (pc, to_pc) = relayed_computer(&caller, quiet_host_view()).await;
    let (mac, to_mac) = relayed_computer(&caller, quiet_host_view()).await;
    let phone = phone_puncher(observed_only_view());
    let slow = observing_relay([3; 32], std::time::Duration::from_millis(900)).await;
    let fast = observing_relay([4; 32], std::time::Duration::from_millis(50)).await;
    phone.set_token(mousse_net_io::punch::Leg::Caller, to_pc.id(), slow);
    phone.set_token(mousse_net_io::punch::Leg::Caller, to_mac.id(), fast);
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    let (pc_won, mac_first) = tokio::join!(
        within(
            "PC punch",
            phone.punch(&caller, &to_pc, pc.identity(), || Ok(()))
        ),
        within(
            "Mac punch",
            phone.punch(&caller, &to_mac, mac.identity(), || Ok(()))
        ),
    );
    let (conn, _) = pc_won.expect("the slow relay still answered within 1 s");
    caller.reopened(&conn).unwrap();
    let conn = match mac_first {
        Ok((conn, _)) => conn,
        Err(PunchError::Failed(mousse_net_core::punch::PunchFailure::NoPath)) => {
            within(
                "Mac punch again",
                phone.punch(&caller, &to_mac, mac.identity(), || Ok(())),
            )
            .await
            .expect("observed on the retry")
            .0
        }
        Err(e) => panic!("{e:?}"),
    };
    caller.reopened(&conn).unwrap();
    pc.stop().await;
    mac.stop().await;
}

/// The phone's network changes while a token's observation runs: that
/// observation was for the old socket and is not reused. The punch
/// observes again on the new one and goes through.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_observation_from_before_a_network_change_is_not_reused() {
    let caller = Arc::new(new_caller(new_signer()));
    let (mac, to_mac) = relayed_computer(&caller, quiet_host_view()).await;
    let phone = phone_puncher(observed_only_view());
    let token = observing_relay([5; 32], std::time::Duration::from_millis(200)).await;
    phone.socket().local_addr(false).unwrap();
    phone.set_token(mousse_net_io::punch::Leg::Caller, to_mac.id(), token);
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    let before = phone.socket().local_addr(false).unwrap();
    phone.network_changed();
    let after = phone.socket().local_addr(false).unwrap();
    assert_ne!(before, after, "rebound");
    let (conn, _) = within(
        "punch",
        phone.punch(&caller, &to_mac, mac.identity(), || Ok(())),
    )
    .await
    .expect("observed again on the new socket");
    caller.reopened(&conn).unwrap();
    mac.stop().await;
}

// ---- Paired runs with two hosts at once, and what each attempt reports ----

/// One host of a paired run: its puncher, the reports it gave, and the
/// listener its "relayed" connections come in on.
struct PairedHost {
    host: TestHost,
    punch: Arc<Puncher>,
    reports: Arc<std::sync::Mutex<Vec<PunchReport>>>,
    addr: SocketAddr,
}

/// Collects every report a puncher gives.
fn collect(punch: &Puncher) -> Arc<std::sync::Mutex<Vec<PunchReport>>> {
    let reports = Arc::new(std::sync::Mutex::new(Vec::new()));
    let sink = reports.clone();
    punch.set_report_sink(Some(Arc::new(move |r: PunchReport| {
        sink.lock().unwrap().push(r);
    })));
    reports
}

/// The loopback view while `has_address` holds; before that, none: no
/// candidate and no LAN interface, as a computer that started before its
/// network came up.
fn view_once_up(has_address: Arc<std::sync::atomic::AtomicBool>) -> ViewFn {
    let up = loopback_view();
    Arc::new(move |ports: Ports| {
        if has_address.load(std::sync::atomic::Ordering::SeqCst) {
            up(ports)
        } else {
            (
                Vec::new(),
                LanScope {
                    lan_way: true,
                    interfaces: vec![],
                    loopback: false,
                },
            )
        }
    })
}

async fn paired_host(caller: &Caller, name: &str, view: ViewFn) -> PairedHost {
    let mut host = TestHost::start(new_signer()).await;
    drop(pair(caller, &mut host, name).await);
    allow_every_way(&host.host);
    let punch = puncher_on(
        host.clock.clone(),
        SocketConfig {
            v4: (Ipv4Addr::LOCALHOST, 0).into(),
            ..SocketConfig::default()
        },
        view,
    );
    let reports = collect(&punch);
    punch.serve_host(
        host.host.clone(),
        Arc::new(|conn| {
            tokio::spawn(serve_echo(conn, Arc::new(AtomicUsize::new(0))));
        }),
    );
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    {
        let (h, p) = (host.host.clone(), punch.clone());
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                if let Ok(conn) = h.accept_relay(tcp).await {
                    serve(h.clone(), p.clone(), conn);
                }
            }
        });
    }
    PairedHost {
        host,
        punch,
        reports,
        addr,
    }
}

/// A new "relayed" connection from `caller` to `host` (a reconnect).
async fn relayed_to(caller: &Caller, host: &PairedHost) -> Connection {
    let pipe = tokio::net::TcpStream::connect(host.addr).await.unwrap();
    let conn = within("relayed dial", caller.dial(pipe, host.host.identity()))
        .await
        .unwrap();
    conn.hello_minor().await;
    conn
}

/// The one report `reports` has from `leg` about `peer`, once it came.
async fn report_of(
    reports: &std::sync::Mutex<Vec<PunchReport>>,
    leg: Leg,
    peer: mousse_net_core::identity::IdentityPublicKey,
    nth: usize,
) -> PunchReport {
    within("the report", async {
        loop {
            let found = reports
                .lock()
                .unwrap()
                .iter()
                .filter(|r| r.leg == leg && r.peer == peer)
                .nth(nth)
                .cloned();
            if let Some(r) = found {
                return r;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await
}

/// The incident, rebuilt: one phone punches to two computers at once. The
/// "PC" goes direct; the "Mac" answers and pings, but its OS refuses every
/// punch send ("no route to host", what macOS gives a program without
/// local network permission), so the phone's attempt ends at its
/// deadline, unanswered. Before these reports neither side said anything beyond
/// "Deadline". Now the phone's report shows its pings went out and nothing
/// came back, and the Mac's shows it heard the phone but every send of its
/// own was refused, and why. Lifted, a reconnect punches through.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_hosts_at_once_the_refused_one_says_why_and_recovers() {
    let caller = Arc::new(new_caller(new_signer()));
    let up = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let pc = paired_host(&caller, "phone", view_once_up(up.clone())).await;
    let mac = paired_host(&caller, "phone", view_once_up(up)).await;
    let phone = puncher_on(
        Arc::new(mousse_net_io::SystemClock::new()),
        SocketConfig {
            v4: (Ipv4Addr::LOCALHOST, 0).into(),
            ..SocketConfig::default()
        },
        loopback_view(),
    );
    let phone_reports = collect(&phone);
    let to_pc = relayed_to(&caller, &pc).await;
    let to_mac = relayed_to(&caller, &mac).await;
    mac.punch
        .socket()
        .test_refuse(Some(std::io::ErrorKind::HostUnreachable));

    let (pc_won, mac_failed) = tokio::join!(
        within(
            "PC punch",
            phone.punch(&caller, &to_pc, pc.host.identity(), || Ok(()))
        ),
        within(
            "Mac punch",
            phone.punch(&caller, &to_mac, mac.host.identity(), || Ok(()))
        ),
    );
    let (pc_conn, _) = pc_won.expect("the PC goes direct");
    caller.reopened(&pc_conn).unwrap();
    assert!(
        matches!(mac_failed, Err(PunchError::Unanswered)),
        "{mac_failed:?}"
    );

    let won = report_of(&phone_reports, Leg::Caller, pc.host.identity(), 0).await;
    assert_eq!(won.outcome, "won", "{won}");
    let missed = report_of(&phone_reports, Leg::Caller, mac.host.identity(), 0).await;
    assert_eq!(missed.outcome, "unanswered", "{missed}");
    assert!(missed.answered && missed.stats.targets >= 1, "{missed}");
    assert!(missed.stats.pings_sent >= 1, "{missed}");
    assert_eq!(missed.stats.pings_in, 0, "{missed}");
    assert_eq!(missed.stats.acks_in, 0, "{missed}");
    assert!(missed.send_errors.is_empty(), "{missed}");
    // No relay observed anything here: there was no token.
    assert_eq!(
        missed.observed,
        Err(mousse_net_io::punch::ObserveMiss::NoToken)
    );

    // The Mac's side, once its armed lifetime is over.
    let phone_id = caller.identity();
    let mac_side = report_of(&mac.reports, Leg::Host, phone_id, 0).await;
    assert_eq!(mac_side.outcome, "expired", "{mac_side}");
    assert!(
        mac_side.stats.pings_in >= 1,
        "it heard the phone: {mac_side}"
    );
    let refused: usize = mac_side
        .send_errors
        .iter()
        .filter(|(kind, _)| *kind == "host_unreachable")
        .map(|(_, n)| n)
        .sum();
    assert!(refused >= 1, "{mac_side}");
    assert!(
        mac_side.to_string().contains("refused (")
            && mac_side.to_string().contains("host_unreachable"),
        "{mac_side}"
    );
    let pc_side = report_of(&pc.reports, Leg::Host, phone_id, 0).await;
    assert_eq!(pc_side.outcome, "won", "{pc_side}");

    // Lifted (the permission given), past the grant's cooldown, and on a
    // new relayed connection: the next attempt goes through.
    mac.punch.socket().test_refuse(None);
    mac.host
        .clock
        .advance_mono(mousse_net_core::punch::attempt::GRANT_COOLDOWN_MS);
    // The reconnect: the old relayed connection ends, a new one comes up.
    to_mac.close(mousse_net_core::ErrorCode::NoError);
    within("the old relayed path closes", to_mac.closed()).await;
    let again = relayed_to(&caller, &mac).await;
    let result = within(
        "Mac punch again",
        phone.punch(&caller, &again, mac.host.identity(), || Ok(())),
    )
    .await;
    if result.is_err() {
        let p = report_of(&phone_reports, Leg::Caller, mac.host.identity(), 1).await;
        let m = report_of(&mac.reports, Leg::Host, phone_id, 1).await;
        panic!("{result:?}\nphone: {p}\nmac: {m}");
    }
    let (conn, _) = result.unwrap();
    caller.reopened(&conn).unwrap();
    let mut stream = open_echo(&conn).await;
    assert_echo(&mut stream, b"direct at last").await;
    let won = report_of(&phone_reports, Leg::Caller, mac.host.identity(), 1).await;
    assert_eq!(won.outcome, "won", "{won}");
    // The retry is counted as such and carries nothing of the first
    // attempt: its own pings and acks, no refused send.
    assert_eq!((missed.try_no, won.try_no), (1, 2), "{missed} / {won}");
    assert!(won.stats.acks_in >= 1 && won.stats.working >= 1, "{won}");
    assert!(won.send_errors.is_empty(), "{won}");
    let mac_again = report_of(&mac.reports, Leg::Host, phone_id, 1).await;
    assert_eq!((mac_side.try_no, mac_again.try_no), (1, 2));
    assert_eq!(mac_again.outcome, "won", "{mac_again}");
    assert!(mac_again.send_errors.is_empty(), "{mac_again}");
    // Each side labels its peers by a number of its own, not an identity.
    assert_ne!(
        won.peer_label,
        report_of(&phone_reports, Leg::Caller, pc.host.identity(), 0)
            .await
            .peer_label
    );
    let all: Vec<PunchReport> = phone_reports
        .lock()
        .unwrap()
        .iter()
        .chain(mac.reports.lock().unwrap().iter())
        .chain(pc.reports.lock().unwrap().iter())
        .cloned()
        .collect();
    for r in &all {
        let text = r.to_string();
        assert!(!text.contains("127.0.0.1"), "an address in {text}");
        assert!(
            !text.contains(&mousse_net_io::store::short_id(&r.peer)),
            "an id in {text}"
        );
    }
    pc.host.stop().await;
    mac.host.stop().await;
}

/// A host that started with no usable interface offers nothing and has no
/// LAN scope: with no observation either, it answers `no_udp` and both
/// reports say so. Once its address appears, the next attempt (no
/// cooldown: nothing was armed) goes through.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_host_with_no_usable_interface_is_reached_once_an_address_appears() {
    let caller = Arc::new(new_caller(new_signer()));
    let up = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mac = paired_host(&caller, "phone", view_once_up(up.clone())).await;
    let phone = puncher_on(
        Arc::new(mousse_net_io::SystemClock::new()),
        SocketConfig {
            v4: (Ipv4Addr::LOCALHOST, 0).into(),
            ..SocketConfig::default()
        },
        loopback_view(),
    );
    let phone_reports = collect(&phone);
    let relayed = relayed_to(&caller, &mac).await;
    let missed = within(
        "punch",
        phone.punch(&caller, &relayed, mac.host.identity(), || Ok(())),
    )
    .await;
    assert!(
        matches!(
            missed,
            Err(PunchError::Failed(
                mousse_net_core::punch::PunchFailure::Refused(_)
            ))
        ),
        "{missed:?}"
    );
    let host_side = report_of(&mac.reports, Leg::Host, caller.identity(), 0).await;
    assert_eq!(host_side.outcome, "no_udp", "{host_side}");
    assert_eq!(host_side.own.lan, 0, "{host_side}");
    assert_eq!(host_side.lan_interfaces, 0, "{host_side}");
    assert_eq!(host_side.peer_offered, 1, "{host_side}");
    // The refusal still says why the caller's candidate was not kept.
    let dropped: usize = host_side.stats.dropped.iter().map(|(_, n)| n).sum();
    assert_eq!(dropped, 1, "{host_side}");
    let caller_side = report_of(&phone_reports, Leg::Caller, mac.host.identity(), 0).await;
    assert_eq!(caller_side.outcome, "refused", "{caller_side}");

    up.store(true, std::sync::atomic::Ordering::SeqCst);
    let (conn, _) = within(
        "punch once up",
        phone.punch(&caller, &relayed, mac.host.identity(), || Ok(())),
    )
    .await
    .expect("the address appeared");
    caller.reopened(&conn).unwrap();
    mac.host.stop().await;
}

/// Off any local network (the phone on mobile data) with no observation,
/// the caller has no path to offer: no offer goes out and its report says
/// why (nothing of its own, nothing observed).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn off_the_local_network_with_no_observation_the_report_names_no_path() {
    let caller = Arc::new(new_caller(new_signer()));
    let mac = paired_host(
        &caller,
        "phone",
        view_once_up(Arc::new(std::sync::atomic::AtomicBool::new(true))),
    )
    .await;
    let off_lan: ViewFn = Arc::new(|_| (Vec::new(), LanScope::default()));
    let phone = puncher_on(
        Arc::new(mousse_net_io::SystemClock::new()),
        SocketConfig {
            v4: (Ipv4Addr::LOCALHOST, 0).into(),
            ..SocketConfig::default()
        },
        off_lan,
    );
    let phone_reports = collect(&phone);
    let relayed = relayed_to(&caller, &mac).await;
    let missed = within(
        "punch",
        phone.punch(&caller, &relayed, mac.host.identity(), || Ok(())),
    )
    .await;
    assert!(
        matches!(
            missed,
            Err(PunchError::Failed(
                mousse_net_core::punch::PunchFailure::NoPath
            ))
        ),
        "{missed:?}"
    );
    let r = report_of(&phone_reports, Leg::Caller, mac.host.identity(), 0).await;
    assert_eq!(r.outcome, "no_path", "{r}");
    assert!(!r.answered && !r.lan_way && r.own.lan == 0, "{r}");
    let text = r.to_string();
    let (head, tail) = text.split_once(" ms; ").expect("the wait in ms");
    assert!(
        head.starts_with("try 1; observed no (no_token) after "),
        "{text}"
    );
    assert_eq!(
        tail,
        "own 0 lan, 0 public, 0 ipv6; lan way off, 0 lan interface(s); no answer"
    );
    assert!(
        mac.reports.lock().unwrap().is_empty(),
        "no offer reached it"
    );
    mac.host.stop().await;
}

/// A relayed connection's token is replaced while its first observation
/// is still waiting for a slow relay: the punch observes with the new
/// token, and the old run's late end changes nothing (its answer is not
/// kept for the new token).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_token_replaced_mid_observation_is_observed_anew() {
    let caller = Arc::new(new_caller(new_signer()));
    let (mac, to_mac) = relayed_computer(&caller, quiet_host_view()).await;
    let phone = phone_puncher(observed_only_view());
    let reports = collect(&phone);
    let old = observing_relay([6; 32], std::time::Duration::from_millis(5_000)).await;
    let new = observing_relay([7; 32], std::time::Duration::from_millis(50)).await;
    phone.set_token(mousse_net_io::punch::Leg::Caller, to_mac.id(), old);
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    phone.set_token(mousse_net_io::punch::Leg::Caller, to_mac.id(), new);
    let (conn, _) = within(
        "punch",
        phone.punch(&caller, &to_mac, mac.identity(), || Ok(())),
    )
    .await
    .expect("observed with the new token");
    caller.reopened(&conn).unwrap();
    let r = report_of(&reports, Leg::Caller, mac.identity(), 0).await;
    assert_eq!(r.observed, Ok(()), "{r}");
    mac.stop().await;
}

/// The phone's network switches while its punch waits for the token's
/// observation: the app drops that punch, the socket is rebound, and the
/// observation still running belongs to the old socket. The next punch
/// does not join or reuse it; it observes on the new socket and goes
/// through, counted as the first try on the new network. The old run ends
/// at the change instead of holding the socket's observation turn for the
/// rest of its 1 s (which made the new one miss its own).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_network_switch_drops_the_waiting_punch_and_the_next_observes_anew() {
    let caller = Arc::new(new_caller(new_signer()));
    let (mac, to_mac) = relayed_computer(&caller, quiet_host_view()).await;
    let to_mac = Arc::new(to_mac);
    let phone = phone_puncher(observed_only_view());
    let reports = collect(&phone);
    let token = observing_relay([8; 32], std::time::Duration::from_millis(800)).await;
    phone.socket().local_addr(false).unwrap();
    phone.set_token(mousse_net_io::punch::Leg::Caller, to_mac.id(), token);
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    // The waiting punch, dropped part way as the worker does on a change.
    let waiting = {
        let (phone, caller, pin) = (phone.clone(), caller.clone(), mac.identity());
        let relayed = to_mac.clone();
        tokio::spawn(async move { phone.punch(&caller, &relayed, pin, || Ok(())).await.is_ok() })
    };
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    waiting.abort();
    phone.network_changed();
    let (conn, _) = within(
        "punch",
        phone.punch(&caller, &to_mac, mac.identity(), || Ok(())),
    )
    .await
    .expect("observed again on the new socket");
    caller.reopened(&conn).unwrap();
    let r = report_of(&reports, Leg::Caller, mac.identity(), 0).await;
    assert_eq!(r.observed, Ok(()), "{r}");
    assert_eq!(r.try_no, 1, "the first try on the new network: {r}");
    // The relay takes 800 ms: had it waited for the old run's turn, its
    // 1 s would have run out.
    assert!(r.observe_ms >= 800, "{r}");
    // The old run ends later, on the old socket; nothing of it is kept.
    tokio::time::sleep(std::time::Duration::from_millis(1_200)).await;
    assert_eq!(
        reports.lock().unwrap().len(),
        1,
        "the dropped punch reported"
    );
    mac.stop().await;
}

/// Two callers need the same token's address (a punch and another use of
/// the same relayed connection); the first starts the observation, the
/// second waits for it. The first is cancelled part way: the second does
/// not take that as "no address" but observes itself, within its own 1 s.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cancelled_first_observer_leaves_the_waiting_one_to_observe() {
    let caller = Arc::new(new_caller(new_signer()));
    let (mac, to_mac) = relayed_computer(&caller, quiet_host_view()).await;
    let to_mac = Arc::new(to_mac);
    let phone = phone_puncher(observed_only_view());
    let reports = collect(&phone);
    // The relay answers nothing at first: the token's own observation
    // ends with no address and leaves nothing cached.
    let delay = Arc::new(std::sync::atomic::AtomicU64::new(60_000));
    let token = observing_relay_with([9; 32], delay.clone()).await;
    phone.set_token(mousse_net_io::punch::Leg::Caller, to_mac.id(), token);
    tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;
    delay.store(400, std::sync::atomic::Ordering::SeqCst);
    let first = {
        let (phone, caller, pin, relayed) = (
            phone.clone(),
            caller.clone(),
            mac.identity(),
            to_mac.clone(),
        );
        tokio::spawn(async move { phone.punch(&caller, &relayed, pin, || Ok(())).await.is_ok() })
    };
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let second = {
        let (phone, caller, pin, relayed) = (
            phone.clone(),
            caller.clone(),
            mac.identity(),
            to_mac.clone(),
        );
        tokio::spawn(async move { phone.punch(&caller, &relayed, pin, || Ok(())).await })
    };
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    first.abort();
    let (conn, _) = within("second punch", second)
        .await
        .unwrap()
        .expect("the waiting caller observed itself");
    caller.reopened(&conn).unwrap();
    let r = report_of(&reports, Leg::Caller, mac.identity(), 0).await;
    assert_eq!(r.observed, Ok(()), "{r}");
    mac.stop().await;
}

/// A punch that joined the token's own observation, which then ends with
/// no address when its caller's 1 s runs out, does not take that as its
/// own answer: it observes again in what is left of its 1 s, and a relay
/// that answers by then gives it its address.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_shared_observation_that_ran_out_leaves_the_joined_punch_to_observe() {
    let caller = Arc::new(new_caller(new_signer()));
    let (mac, to_mac) = relayed_computer(&caller, quiet_host_view()).await;
    let to_mac = Arc::new(to_mac);
    let phone = phone_puncher(observed_only_view());
    // Nothing answers the token's own observation within its 1 s.
    let delay = Arc::new(std::sync::atomic::AtomicU64::new(60_000));
    let token = observing_relay_with([10; 32], delay.clone()).await;
    phone.set_token(mousse_net_io::punch::Leg::Caller, to_mac.id(), token);
    tokio::time::sleep(std::time::Duration::from_millis(600)).await;
    // The punch joins that run with 1 s of its own; the relay answers in
    // 200 ms from before the run ends, so only a fresh probe is answered.
    let punch = {
        let (phone, caller, pin) = (phone.clone(), caller.clone(), mac.identity());
        let relayed = to_mac.clone();
        tokio::spawn(async move { phone.punch(&caller, &relayed, pin, || Ok(())).await })
    };
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    delay.store(200, std::sync::atomic::Ordering::SeqCst);
    let (conn, _) = within("punch", punch)
        .await
        .unwrap()
        .expect("observed again after the shared run ran out");
    caller.reopened(&conn).unwrap();
    mac.stop().await;
}

/// A network change on the host after an attempt won, while its report
/// still waits on the relay leg, does not turn that report into
/// "cancelled": the attempt keeps what it saw.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_network_change_after_a_win_keeps_the_hosts_won_report() {
    let caller = Arc::new(new_caller(new_signer()));
    let up = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let pc = paired_host(&caller, "phone", view_once_up(up)).await;
    let phone = puncher_on(
        Arc::new(mousse_net_io::SystemClock::new()),
        SocketConfig {
            v4: (Ipv4Addr::LOCALHOST, 0).into(),
            ..SocketConfig::default()
        },
        loopback_view(),
    );
    let relayed = relayed_to(&caller, &pc).await;
    let (conn, _) = within(
        "punch",
        phone.punch(&caller, &relayed, pc.host.identity(), || Ok(())),
    )
    .await
    .expect("the PC goes direct");
    caller.reopened(&conn).unwrap();
    // The host has recorded the win (the attempt is no longer armed)
    // before the network changes.
    within("the host records the win", async {
        while pc.punch.armed() > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await;
    pc.punch.network_changed();
    let host_side = report_of(&pc.reports, Leg::Host, caller.identity(), 0).await;
    assert_eq!(host_side.outcome, "won", "{host_side}");
    assert!(host_side.stats.acks_in >= 1, "{host_side}");
    pc.host.stop().await;
}

// ---- RC1 field result: the Mac's pings arrive, the phone's never answered ----

/// A loopback-only phone puncher on the system clock, with its reports.
fn reporting_phone() -> (Arc<Puncher>, Arc<std::sync::Mutex<Vec<PunchReport>>>) {
    let phone = puncher_on(
        Arc::new(mousse_net_io::SystemClock::new()),
        SocketConfig {
            v4: (Ipv4Addr::LOCALHOST, 0).into(),
            ..SocketConfig::default()
        },
        loopback_view(),
    );
    let reports = collect(&phone);
    (phone, reports)
}

/// The field counters, rebuilt: one phone punches to a PC and a Mac at
/// once. The phone's route to the Mac leaves from another of its
/// interfaces (here another socket, on another port, standing in for it),
/// so its pings and acks reach the Mac from a source the Mac never pinged,
/// and the Mac's answers go back there, where nothing listens. The PC
/// goes direct; the Mac attempt ends unanswered with the phone having
/// received the Mac's pings and no ack, as in the field. The reports now
/// tell this apart: the phone sent pings and acks, nothing came back
/// unmatched to it; the Mac received the phone's pings and acks, but from
/// an address it did not ping (`unmatched`). Pings over the phone's own
/// interface again, the next attempt goes through.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_route_from_another_interface_gives_pings_without_acks() {
    let caller = Arc::new(new_caller(new_signer()));
    let up = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let pc = paired_host(&caller, "phone", view_once_up(up.clone())).await;
    let mac = paired_host(&caller, "phone", view_once_up(up)).await;
    let (phone, phone_reports) = reporting_phone();
    let to_pc = relayed_to(&caller, &pc).await;
    let to_mac = relayed_to(&caller, &mac).await;
    let mac_at = mac.punch.socket().local_addr(false).unwrap();
    let other = Arc::new(
        tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap(),
    );
    phone.socket().test_send_via(Some((mac_at, other)));

    let (pc_won, mac_failed) = tokio::join!(
        within(
            "PC punch",
            phone.punch(&caller, &to_pc, pc.host.identity(), || Ok(()))
        ),
        within(
            "Mac punch",
            phone.punch(&caller, &to_mac, mac.host.identity(), || Ok(()))
        ),
    );
    let (conn, _) = pc_won.expect("the PC goes direct");
    caller.reopened(&conn).unwrap();
    assert!(
        matches!(mac_failed, Err(PunchError::Unanswered)),
        "{mac_failed:?}"
    );
    let phone_side = report_of(&phone_reports, Leg::Caller, mac.host.identity(), 0).await;
    let st = &phone_side.stats;
    assert_eq!(st.targets, 1, "{phone_side}");
    // Every wave went to the Mac's candidate. A ping ahead of the relay
    // answer can also elicit one ping-back to that same address.
    assert!((7..=8).contains(&st.pings_sent), "{phone_side}");
    assert!(
        st.pings_in >= 1 && st.pings_in_by.lan == st.pings_in,
        "{phone_side}"
    );
    assert_eq!(
        st.acks_out, st.pings_in,
        "every ping answered: {phone_side}"
    );
    assert_eq!(
        (st.acks_in, st.acks_unmatched, st.working),
        (0, 0, 0),
        "{phone_side}"
    );
    // The Mac's side: the phone's pings arrived, but from an address it
    // never pinged, so it pinged that back (unheard) and the phone's acks
    // did not count.
    let mac_side = report_of(&mac.reports, Leg::Host, caller.identity(), 0).await;
    let ms = &mac_side.stats;
    assert!(ms.pings_in >= 1, "{mac_side}");
    assert_eq!(ms.acks_in, 0, "{mac_side}");
    assert!(ms.acks_unmatched >= 1, "{mac_side}");
    assert!(
        ms.pings_sent > 7,
        "it pinged the other address back: {mac_side}"
    );
    assert!(mac_side.to_string().contains(" unmatched"), "{mac_side}");

    // Over the phone's own interface again: the next attempt wins.
    phone.socket().test_send_via(None);
    mac.host
        .clock
        .advance_mono(mousse_net_core::punch::attempt::GRANT_COOLDOWN_MS);
    to_mac.close(mousse_net_core::ErrorCode::NoError);
    within("the old relayed path closes", to_mac.closed()).await;
    let again = relayed_to(&caller, &mac).await;
    let (conn, _) = within(
        "Mac punch again",
        phone.punch(&caller, &again, mac.host.identity(), || Ok(())),
    )
    .await
    .expect("direct over the phone's own interface");
    caller.reopened(&conn).unwrap();
    pc.host.stop().await;
    mac.host.stop().await;
}

/// The Mac log's sequence: a QUIC path to the Mac comes up, then the
/// phone goes away (to the background: its socket and QUIC paths close),
/// comes back and reconnects through the relay, to both computers at
/// once. The punches after that go through again, each counted as the
/// first try on the phone's new socket, with nothing left over from the
/// earlier session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_a_direct_session_ends_both_computers_are_punched_to_again() {
    let caller = Arc::new(new_caller(new_signer()));
    let up = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let pc = paired_host(&caller, "phone", view_once_up(up.clone())).await;
    let mac = paired_host(&caller, "phone", view_once_up(up)).await;
    let (phone, phone_reports) = reporting_phone();
    let to_mac = relayed_to(&caller, &mac).await;
    let (quic, _) = within(
        "first punch",
        phone.punch(&caller, &to_mac, mac.host.identity(), || Ok(())),
    )
    .await
    .expect("the first session");
    caller.reopened(&quic).unwrap();
    within("the relayed path is replaced", to_mac.closed()).await;
    // The phone goes away and comes back.
    phone.suspend();
    within("the QUIC path closes", quic.closed()).await;
    phone.resume().await.unwrap();
    for host in [&pc, &mac] {
        host.host
            .clock
            .advance_mono(mousse_net_core::punch::attempt::GRANT_COOLDOWN_MS);
    }
    let (to_pc, to_mac) = tokio::join!(relayed_to(&caller, &pc), relayed_to(&caller, &mac));
    let (pc_won, mac_won) = tokio::join!(
        within(
            "PC punch",
            phone.punch(&caller, &to_pc, pc.host.identity(), || Ok(()))
        ),
        within(
            "Mac punch",
            phone.punch(&caller, &to_mac, mac.host.identity(), || Ok(()))
        ),
    );
    for won in [pc_won, mac_won] {
        let (conn, _) = won.expect("direct again");
        caller.reopened(&conn).unwrap();
    }
    let again = report_of(&phone_reports, Leg::Caller, mac.host.identity(), 1).await;
    assert_eq!(again.outcome, "won", "{again}");
    assert_eq!(again.try_no, 1, "the first try on the new socket: {again}");
    assert_eq!(again.stats.acks_unmatched, 0, "{again}");
    assert!(again.send_errors.is_empty(), "{again}");
    pc.host.stop().await;
    mac.host.stop().await;
}

/// The route check: a private target whose route leaves from an address
/// that is not on its subnet counts as "another interface"; one whose
/// source is an interface on its subnet counts as "its subnet". Nothing
/// is sent.
#[test]
fn the_route_check_compares_the_source_the_os_picks() {
    use mousse_net_core::punch::LanInterface;
    let target: SocketAddr = "192.168.77.31:5000".parse().unwrap();
    // Whatever source this computer picks for it.
    let Ok(source) = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).and_then(|s| {
        s.connect(target)?;
        s.local_addr()
    }) else {
        return; // no route at all on this computer
    };
    let scope = |addr, prefix| LanScope {
        lan_way: true,
        interfaces: vec![LanInterface { addr, prefix }],
        loopback: false,
    };
    let any = std::net::IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    // An interface on the target's subnet that is not the source.
    let elsewhere = mousse_net_io::punch::lan_routes(
        &[target],
        &scope("192.168.77.20".parse().unwrap(), 24),
        any,
    );
    if source.ip() != "192.168.77.20".parse::<std::net::IpAddr>().unwrap() {
        assert_eq!(
            (elsewhere.matching, elsewhere.other),
            (0, 1),
            "{elsewhere:?}"
        );
    }
    // The source itself, covering the target.
    let matching = mousse_net_io::punch::lan_routes(&[target], &scope(source.ip(), 0), any);
    assert_eq!((matching.matching, matching.other), (1, 0), "{matching:?}");
    // The same, with the punch socket bound to that address.
    let bound = mousse_net_io::punch::lan_routes(&[target], &scope(source.ip(), 0), source.ip());
    assert_eq!((bound.matching, bound.other), (1, 0), "{bound:?}");
    // An interface address given as IPv4-mapped IPv6 still matches.
    if let std::net::IpAddr::V4(v4) = source.ip() {
        let mapped = scope(std::net::IpAddr::V6(v4.to_ipv6_mapped()), 96);
        let r = mousse_net_io::punch::lan_routes(&[target], &mapped, any);
        assert_eq!((r.matching, r.other), (1, 0), "{r:?}");
    }
    // Loopback and public targets are not checked.
    let none = mousse_net_io::punch::lan_routes(
        &[
            "127.0.0.1:5000".parse().unwrap(),
            "8.8.8.8:5000".parse().unwrap(),
        ],
        &scope(source.ip(), 0),
        any,
    );
    assert_eq!(none, mousse_net_io::punch::LanRoutes::default());
}

/// Run by hand inside a network namespace whose policy routing sends
/// everything through another interface first (as a phone's VPN or
/// mobile data as its default network), see the i189 notes:
/// `unshare -rn sh -c '<setup>; punch-test --ignored --exact
/// the_route_check_sees_a_default_network_that_is_not_the_lan'`.
#[test]
#[ignore]
fn the_route_check_sees_a_default_network_that_is_not_the_lan() {
    use mousse_net_core::punch::LanInterface;
    let wifi = LanScope {
        lan_way: true,
        interfaces: vec![
            LanInterface {
                addr: "192.168.77.20".parse().unwrap(),
                prefix: 24,
            },
            LanInterface {
                addr: "10.8.0.2".parse().unwrap(),
                prefix: 24,
            },
        ],
        loopback: false,
    };
    let r = mousse_net_io::punch::lan_routes(
        &["192.168.77.31:5000".parse().unwrap()],
        &wifi,
        Ipv4Addr::UNSPECIFIED.into(),
    );
    let expect = std::env::var("EXPECT").unwrap_or_default();
    match expect.as_str() {
        "other" => assert_eq!((r.matching, r.other), (0, 1), "{r:?}"),
        _ => assert_eq!((r.matching, r.other), (1, 0), "{r:?}"),
    }
}
