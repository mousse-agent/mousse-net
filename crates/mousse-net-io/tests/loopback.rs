//! One host and its callers over real TLS on loopback TCP.

mod common;

use std::future::Future;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use mousse_net_core::control::ControlMessage;
use mousse_net_core::grants::Role;
use mousse_net_core::mux::{Mux, MuxEvent, MuxRole, PriorityClass};
use mousse_net_core::pairing::{
    Arrival, BindingTranscript, CodeExchange, CodeExchangeFactory, CpaceExchangeFactory,
    ExchangeError, ExchangeRole, ExchangeStep, InvitationKind, InvitationStatus, JoinerError,
    Ticket, SID_LEN,
};
use mousse_net_core::{
    ErrorCode, Limits as CoreLimits, Millis, UnixTime, PROTOCOL_MINOR_VERSION, PROTOCOL_VERSION,
};
use mousse_net_io::certs::CertManager;
use mousse_net_io::keystore::KeyStorage;
use mousse_net_io::pipe::{connect_tcp, route_from_addr};
use mousse_net_io::store::GrantStore;
use mousse_net_io::{
    tls, Caller, Clock, CodeEntry, Endpoint, JoinOutcome, Limits, ManualClock, NetError, NoCode,
    PathEvent, PortChoice, TlsPolicy,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

async fn wait_until(what: &str, cond: impl Fn() -> bool) {
    within(what, async {
        while !cond() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
}

async fn join_with(
    caller: &Caller,
    host: &TestHost,
    ticket: &Ticket,
) -> Result<(mousse_net_io::Connection, JoinOutcome), NetError> {
    let pipe = connect_tcp(&host.route()).await?;
    within(
        "join",
        caller.join(pipe, ticket, Arrival::InAppScan, "laptop"),
    )
    .await
}

/// Connect with `pin` and let the host's join-proof wait run out. The
/// result is what an ungranted identity gets.
async fn dial_refused(caller: &Caller, host: &TestHost) -> NetError {
    let before = host.accepted.load(Ordering::SeqCst);
    let pipe = connect_tcp(&host.route()).await.unwrap();
    let conn = within("connect", caller.connect(pipe, host.identity()))
        .await
        .unwrap();
    wait_until("host accepted", || {
        host.accepted.load(Ordering::SeqCst) > before
    })
    .await;
    host.skip_join_wait();
    match within("refusal", conn.settled(false)).await {
        mousse_net_io::ConnStatus::Closed(reason) => NetError::Closed(reason),
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pair_in_person_open_a_terminal_then_removal_closes_it_at_once() {
    let mut host = TestHost::start(new_signer()).await;
    let caller = new_caller(new_signer());
    let conn = pair(&caller, &mut host, "laptop").await;
    assert_eq!(conn.kx_group(), "X25519MLKEM768");
    let mut stream = open_echo(&conn).await;
    assert_eq!(stream.class(), PriorityClass::Interactive);
    assert_echo(&mut stream, b"uname -a\n").await;

    let grant = host.grant_of(&caller.identity()).unwrap();
    assert_eq!(host.host.connections_for(grant), 1);
    let started = Instant::now();
    assert!(matches!(host.host.remove_grant(grant), Ok(true)));
    assert_eq!(close_code(&conn).await, Some(ErrorCode::GrantRevoked));
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "{:?}",
        started.elapsed()
    );
    assert!(within("read", stream.reader.read()).await.is_err());
    assert!(within("write", stream.writer.write(b"more")).await.is_err());
    assert_eq!(host.host.connections_for(grant), 0);

    // The device is no longer known: a new connection is refused.
    let refused = dial_refused(&caller, &host).await;
    assert!(
        closed_with(&refused, ErrorCode::NotAuthorized),
        "{refused:?}"
    );
    host.stop().await;
}

/// Once this side's `close` returns, an already open stream carries
/// nothing more: bytes the peer sent that wait unread are not handed out,
/// and nothing this side writes leaves. Fails if closing only refuses new
/// streams while the driver still delivers what it has.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_closed_connections_open_stream_delivers_nothing_more() {
    let mut host = TestHost::start(new_signer()).await;
    let caller = new_caller(new_signer());
    let conn = pair(&caller, &mut host, "laptop").await;
    let mut stream = open_echo(&conn).await;
    assert_echo(&mut stream, b"before").await;
    // The echo of this waits, unread, on this side.
    stream.writer.write(b"after").await.unwrap();
    let queued = within(
        "the echo queued",
        stream.reader.wait_queued(64, |b| !b.is_empty()),
    )
    .await;
    assert!(queued);
    conn.close(ErrorCode::RouteNotAllowed);
    let read = within("read", stream.reader.read()).await;
    assert!(
        matches!(read, Err(NetError::Closed(_))),
        "a closed connection's stream gave {read:?}"
    );
    assert!(within("write", stream.writer.write(b"more")).await.is_err());
    host.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wrong_host_identity_on_reconnect_fails_before_any_data() {
    let mut real = TestHost::start(new_signer()).await;
    let caller = new_caller(new_signer());
    drop(pair(&caller, &mut real, "laptop").await);

    // Another host answers at the address the caller dials.
    let impostor = TestHost::start(new_signer()).await;
    let err = dial(&caller, &impostor.route(), real.identity())
        .await
        .unwrap_err();
    assert!(is_pin_mismatch(&err), "{err:?}");
    wait_until("impostor saw the abort", || {
        !impostor.rejected.lock().unwrap().is_empty()
    })
    .await;
    assert_eq!(impostor.accepted.load(Ordering::SeqCst), 0);
    assert_eq!(impostor.streams.load(Ordering::SeqCst), 0);

    // The real host still works with the same pin.
    let conn = dial(&caller, &real.route(), real.identity()).await.unwrap();
    open_echo(&conn).await;
    impostor.stop().await;
    real.stop().await;
}

/// A peer that skips the client-side checks and writes mux frames itself:
/// HELLO, then a terminal stream with `id\n` on it.
async fn raw_peer_opening_a_stream(
    host: &TestHost,
) -> (tokio_rustls::TlsStream<tokio::net::TcpStream>, Mux) {
    let clock = Arc::new(ManualClock::new());
    let certs = CertManager::new(new_signer(), clock.clone());
    let own = certs.current().unwrap();
    let pipe = connect_tcp(&host.route()).await.unwrap();
    let (mut tls, _) = tls::connect(pipe, &own, host.identity(), clock, TlsPolicy::default())
        .await
        .unwrap();
    let mut mux = Mux::new(MuxRole::Caller, Millis(0));
    mux.send_control(
        ControlMessage::Hello {
            major_version: PROTOCOL_VERSION,
            minor_version: PROTOCOL_MINOR_VERSION,
        }
        .encode(),
    )
    .unwrap();
    let stream = mux
        .open_stream(PriorityClass::Interactive, "terminal")
        .unwrap();
    mux.send(stream, b"id\n").unwrap();
    while let Some(bytes) = mux.poll_transmit(Millis(0)) {
        tls.write_all(&bytes).await.unwrap();
    }
    tls.flush().await.unwrap();
    (tls, mux)
}

/// Everything the host sends until it closes, and how the read ended.
async fn read_to_end(
    tls: &mut tokio_rustls::TlsStream<tokio::net::TcpStream>,
    mux: &mut Mux,
) -> (Vec<MuxEvent>, String) {
    let mut events = Vec::new();
    let mut buf = [0u8; 4096];
    let end = loop {
        match within("host reply", tls.read(&mut buf)).await {
            Ok(0) => break "end of stream".to_string(),
            Err(e) => break format!("{e:?}"),
            Ok(n) => events.extend(mux.receive(&buf[..n], Millis(1)).unwrap()),
        }
    };
    (events, end)
}

fn refused_as_not_authorized(events: &[MuxEvent]) -> bool {
    events.iter().any(|e| {
        matches!(
            e,
            MuxEvent::GoAway {
                code: ErrorCode::NotAuthorized
            }
        )
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ungranted_identity_cannot_open_streams() {
    let host = TestHost::start(new_signer()).await;
    let (mut tls, mut mux) = raw_peer_opening_a_stream(&host).await;
    let (events, end) = read_to_end(&mut tls, &mut mux).await;
    assert!(refused_as_not_authorized(&events), "{events:?}, then {end}");
    // Nothing but the host's HELLO came back: no AUTHORIZED, no stream.
    for event in &events {
        match event {
            MuxEvent::Control(bytes) => assert!(
                matches!(
                    ControlMessage::decode(bytes),
                    Ok(ControlMessage::Hello { .. })
                ),
                "{event:?}"
            ),
            MuxEvent::GoAway { .. } => {}
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!(host.streams.load(Ordering::SeqCst), 0);
    host.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_peer_that_keeps_sending_still_reads_why() {
    let host = TestHost::start(new_signer()).await;
    let (mut tls, mut mux) = raw_peer_opening_a_stream(&host).await;
    // The host has refused and closed its side by now. More data arrives
    // after that, and the peer reads late. A host that closed its socket
    // with that data unread would reset the connection, which can destroy
    // the GOAWAY before the peer reads it.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let _ = tls.write_all(&[0u8; 512]).await;
    let _ = tls.flush().await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (events, end) = read_to_end(&mut tls, &mut mux).await;
    assert!(refused_as_not_authorized(&events), "{events:?}, then {end}");
    host.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ticket_replayed_after_use_is_refused() {
    let mut host = TestHost::start(new_signer()).await;
    let ticket = host.invite();
    let first = new_caller(new_signer());
    let pipe = connect_tcp(&host.route()).await.unwrap();
    let (joined, ()) = tokio::join!(
        within(
            "join",
            first.join(pipe, &ticket, Arrival::InAppScan, "laptop")
        ),
        host.approve_next_request()
    );
    assert!(matches!(joined.unwrap().1, JoinOutcome::Paired(_)));

    let second = new_caller(new_signer());
    let err = join_with(&second, &host, &ticket).await.unwrap_err();
    assert!(closed_with(&err, ErrorCode::InvitationInvalid), "{err:?}");
    assert!(host.grant_of(&second.identity()).is_none());
    assert_eq!(host.host.grants().len(), 1);
    host.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_expired_ticket_is_refused_by_the_host_and_by_the_joiner() {
    let host = TestHost::start(new_signer()).await;
    // Made five minutes "ago" on the host clock, so the host can pass its
    // expiry without its own certificate looking far ahead of the joiner.
    host.clock.advance(-300);
    let ticket = host.invite();

    // The joiner's clock is past the ticket's expiry plus the allowed skew:
    // it refuses the ticket without dialling.
    let late_clock = Arc::new(ManualClock::new());
    late_clock.advance(901);
    let late = new_caller_with_clock(new_signer(), late_clock);
    let pipe = connect_tcp(&host.route()).await.unwrap();
    let err = late
        .join(pipe, &ticket, Arrival::InAppScan, "laptop")
        .await
        .unwrap_err();
    assert!(
        matches!(err, NetError::Join(JoinerError::Expired)),
        "{err:?}"
    );
    assert_eq!(
        JoinerError::Expired.code(),
        Some(ErrorCode::InvitationInvalid)
    );

    // The host's clock is past the expiry: it refuses the join proof.
    host.clock.advance(601);
    tokio::time::sleep(Duration::from_millis(1_200)).await;
    let caller = new_caller(new_signer());
    let err = join_with(&caller, &host, &ticket).await.unwrap_err();
    assert!(closed_with(&err, ErrorCode::InvitationInvalid), "{err:?}");
    assert!(host.host.grants().is_empty());
    host.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn traffic_runs_through_the_deadline_second_and_stops_right_after_it() {
    let mut host = TestHost::start(new_signer()).await;
    let clock = Arc::new(ManualClock::new());
    let caller = new_caller_with_clock(new_signer(), clock.clone());
    let conn = pair(&caller, &mut host, "laptop").await;
    let deadline = conn.deadline();
    let mut stream = open_echo(&conn).await;

    // At the deadline second itself, everything still works.
    host.clock.freeze_at(deadline);
    clock.freeze_at(deadline);
    assert_echo(&mut stream, b"last second").await;
    let opened = host.streams.load(Ordering::SeqCst);

    // One second later the caller refuses to open or send, before its
    // timer fires, and nothing reaches the host.
    clock.freeze_at(UnixTime(deadline.0 + 1));
    let refused = conn
        .open_stream(PriorityClass::Interactive, "terminal")
        .await;
    assert!(
        matches!(&refused, Err(e) if closed_with(e, ErrorCode::CertExpired)),
        "{:?}",
        refused.err()
    );
    assert!(within("write", stream.writer.write(b"too late"))
        .await
        .is_err());
    assert_eq!(close_code(&conn).await, Some(ErrorCode::CertExpired));
    assert_eq!(host.streams.load(Ordering::SeqCst), opened);

    // The receiving side checks too: a host one second past the deadline
    // drops what a caller still at the deadline sends.
    clock.thaw();
    host.clock.thaw();
    let conn = dial(&caller, &host.route(), host.identity()).await.unwrap();
    assert_eq!(conn.deadline(), deadline);
    clock.freeze_at(deadline);
    host.clock.freeze_at(deadline);
    let mut stream = open_echo(&conn).await;
    host.clock.freeze_at(UnixTime(deadline.0 + 1));
    let _ = stream.writer.write(b"after the deadline").await;
    let echoed = within("the stream to end", stream.reader.read()).await;
    assert!(
        !matches!(echoed, Ok(Some(_))),
        "the host accepted data after the deadline"
    );
    assert_eq!(close_code(&conn).await, Some(ErrorCode::CertExpired));
    host.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_path_is_renewed_before_its_deadline_and_replaced_only_after_reopening() {
    let mut host = TestHost::start(new_signer()).await;
    let clock = Arc::new(ManualClock::new());
    let caller = Arc::new(new_caller_with_clock(new_signer(), clock.clone()));
    let mut path_events = caller.start_renewals();
    let old = pair(&caller, &mut host, "laptop").await;
    caller.remember_routes(host.identity(), vec![host.route()]);
    let mut old_stream = open_echo(&old).await;

    // Both devices reach the renewal time: the earlier not_after minus the
    // renewal lead (the deadline adds the clock skew to not_after).
    let renew_at = old.deadline().0
        - CoreLimits::DEFAULT.clock_skew_secs()
        - CoreLimits::DEFAULT.renew_lead_secs();
    let skip = renew_at as i64 - clock.now().0 as i64;
    clock.advance(skip);
    host.clock.advance(skip);
    let (from, new) = match within("the renewal", path_events.recv()).await {
        Some(PathEvent::Reopen {
            pin, from, conn, ..
        }) => {
            assert_eq!(pin, host.identity());
            (from, conn)
        }
        other => panic!("expected a renewed path, got {other:?}"),
    };
    assert_eq!(from, old.id());
    assert_ne!(new.id(), old.id());
    assert!(
        new.deadline() > old.deadline(),
        "the new path did not renew"
    );

    // Not current yet: the old path keeps working while channels reopen.
    assert_echo(&mut old_stream, b"still current").await;
    let mut new_stream = open_echo(&new).await;
    assert!(old.status().is_live());
    caller.reopened(&new).unwrap();
    assert_eq!(close_code(&old).await, Some(ErrorCode::PathReplaced));
    assert_echo(&mut new_stream, b"on the new path").await;
    host.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_renewed_path_is_closed_when_nobody_takes_paths_any_more() {
    let mut host = TestHost::start(new_signer()).await;
    let clock = Arc::new(ManualClock::new());
    let caller = Arc::new(new_caller_with_clock(new_signer(), clock.clone()));
    let path_events = caller.start_renewals();
    let old = pair(&caller, &mut host, "laptop").await;
    let mut old_stream = open_echo(&old).await;
    let grant = host.grant_of(&caller.identity()).unwrap();

    // The renewal dials through a relay that holds the connection until
    // told to go on.
    let relay = tokio::net::TcpListener::bind((LOOPBACK, 0)).await.unwrap();
    let relay_route = route_from_addr(relay.local_addr().unwrap());
    caller.remember_routes(host.identity(), vec![relay_route]);
    let (dialing_tx, dialing) = tokio::sync::oneshot::channel();
    let (go_tx, go) = tokio::sync::oneshot::channel::<()>();
    let target = host.addr;
    let relayed = tokio::spawn(async move {
        let (mut inbound, _) = relay.accept().await.unwrap();
        let _ = dialing_tx.send(());
        let _ = go.await;
        let mut outbound = tokio::net::TcpStream::connect(target).await.unwrap();
        let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
    });

    let renew_at = old.deadline().0
        - CoreLimits::DEFAULT.clock_skew_secs()
        - CoreLimits::DEFAULT.renew_lead_secs();
    let skip = renew_at as i64 - clock.now().0 as i64;
    clock.advance(skip);
    host.clock.advance(skip);
    within("the renewal dial", dialing).await.unwrap();
    // The app stops taking paths while that dial is under way.
    drop(path_events);
    let before = host.accepted.load(Ordering::SeqCst);
    go_tx.send(()).unwrap();

    // The new path comes up, finds no one to take it, and is closed; the
    // current path is untouched.
    wait_until("the new path reached the host", || {
        host.accepted.load(Ordering::SeqCst) > before
    })
    .await;
    within("the new path to close", relayed).await.unwrap();
    assert!(old.status().is_live());
    assert_echo(&mut old_stream, b"still current").await;
    assert_eq!(host.host.connections_for(grant), 1);
    host.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removal_that_cannot_be_saved_reports_it_and_still_ends_access_at_once() {
    let dir = temp_dir("unsaved");
    let (mut endpoint, key) = Endpoint::create(&dir, None, KeyStorage::InsecureFile).unwrap();
    let store = GrantStore::in_dir(&endpoint.grants_dir());
    let mut host = TestHost::start_endpoint(&mut endpoint, Arc::new(key), "desk").await;
    let caller = new_caller(new_signer());
    let conn = pair(&caller, &mut host, "laptop").await;
    let mut stream = open_echo(&conn).await;
    let grant = host.grant_of(&caller.identity()).unwrap();
    assert_eq!(store.load().unwrap().grants().count(), 1);

    // A folder where grants.json goes: the save cannot replace it.
    std::fs::remove_file(store.path()).unwrap();
    std::fs::create_dir(store.path()).unwrap();
    let removed = host.host.remove_grant(grant);
    assert!(
        matches!(removed, Err(NetError::Store(_))),
        "the failed save was not reported: {removed:?}"
    );
    // Access still ends at once.
    assert_eq!(close_code(&conn).await, Some(ErrorCode::GrantRevoked));
    assert!(stream.reader.read().await.is_err());
    assert!(host.grant_of(&caller.identity()).is_none());
    assert!(host.host.has_unsaved_changes());

    // Once the file can be written again, the host saves on its own.
    std::fs::remove_dir(store.path()).unwrap();
    within("the retried save", async {
        while host.host.has_unsaved_changes() {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await;
    assert_eq!(store.load().unwrap().grants().count(), 0);
    host.stop().await;
    drop(endpoint);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A pause closes every connection, and also one whose handshake began
/// before the pause and ends after it: the pause and the registration of
/// connections take the same lock. After a resume the host serves again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pause_also_closes_a_connection_whose_handshake_ends_after_it() {
    let mut host = TestHost::start(new_signer()).await;
    let caller = new_caller(new_signer());
    let conn = pair(&caller, &mut host, "laptop").await;
    // Connected before the pause; the host waits for its TLS handshake.
    let pipe = connect_tcp(&host.route()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    host.host.pause(ErrorCode::InternalError);
    assert_eq!(close_code(&conn).await, Some(ErrorCode::InternalError));

    match within("the late handshake", caller.dial(pipe, host.identity())).await {
        Ok(late) => assert_eq!(close_code(&late).await, Some(ErrorCode::InternalError)),
        Err(e) => assert!(closed_with(&e, ErrorCode::InternalError), "{e:?}"),
    }

    host.host.resume();
    let again = dial(&caller, &host.route(), host.identity()).await.unwrap();
    open_echo(&again).await;
    host.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_enrollment_that_cannot_be_saved_fails_the_pairing() {
    let dir = temp_dir("unsaved-enroll");
    let (mut endpoint, key) = Endpoint::create(&dir, None, KeyStorage::InsecureFile).unwrap();
    let store = GrantStore::in_dir(&endpoint.grants_dir());
    let mut host = TestHost::start_endpoint(&mut endpoint, Arc::new(key), "desk").await;
    // A folder where grants.json goes: no save can replace it.
    std::fs::create_dir_all(store.path()).unwrap();

    // In person, approved by the owner.
    let caller = new_caller(new_signer());
    let ticket = host.invite();
    let pipe = connect_tcp(&host.route()).await.unwrap();
    let (joined, ()) = tokio::join!(
        within(
            "join",
            caller.join(pipe, &ticket, Arrival::InAppScan, "laptop")
        ),
        host.approve_next_request()
    );
    let err = joined.map(|(_, outcome)| outcome).unwrap_err();
    assert!(closed_with(&err, ErrorCode::InternalError), "{err:?}");
    assert_eq!(host.invitation_ended().await, ErrorCode::InternalError);
    assert!(host.host.grants().is_empty());

    // A send link, settled by the code exchange. The close after its
    // confirmation looks like a lost PAIRED to the joiner, so it reconnects
    // to ask, and the host has no grant for it.
    let phone = new_caller(new_signer());
    let ticket = host.invite_kind(InvitationKind::SendLink);
    let (type_tx, typed) = mpsc::unbounded_channel();
    let (asks_tx, mut asks) = mpsc::unbounded_channel();
    let mut codes = TypedCodes {
        asks: asks_tx,
        typed,
    };
    let route = host.route();
    let pipe = connect_tcp(&route).await.unwrap();
    let join = phone.join_with_redial(
        pipe,
        &ticket,
        Arrival::Link,
        "phone",
        &mut codes,
        false,
        || connect_tcp(&route),
    );
    let typing = async {
        let code = host.next_code().await;
        assert_eq!(within("ask", asks.recv()).await, Some(None));
        type_tx.send(code).unwrap();
    };
    let (joined, ()) = tokio::join!(within("join", join), typing);
    let err = joined.map(|(_, outcome)| outcome).unwrap_err();
    assert!(closed_with(&err, ErrorCode::InvitationInvalid), "{err:?}");
    assert_eq!(host.invitation_ended().await, ErrorCode::InternalError);
    assert!(host.host.grants().is_empty());

    // Nothing was saved, and nothing waits to be.
    std::fs::remove_dir(store.path()).unwrap();
    within("the retried save", async {
        while host.host.has_unsaved_changes() {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await;
    assert_eq!(store.load().unwrap().grants().count(), 0);
    host.stop().await;
    drop(endpoint);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_paired_caller_reconnects_after_a_host_restart_on_the_kept_port() {
    let dir = temp_dir("restart");
    let (mut endpoint, key) = Endpoint::create(&dir, None, KeyStorage::InsecureFile).unwrap();
    let mut host = TestHost::start_endpoint(&mut endpoint, Arc::new(key), "desk").await;
    let caller = new_caller(new_signer());
    let conn = pair(&caller, &mut host, "laptop").await;
    let (pin, route) = (host.identity(), host.route());
    host.stop().await;
    within("closed on quit", conn.closed()).await;
    drop(endpoint);

    let mut endpoint = Endpoint::open(&dir).unwrap();
    let signer = endpoint_signer(&endpoint);
    let host = TestHost::start_endpoint(&mut endpoint, signer, "desk").await;
    assert_eq!(host.route(), route);
    let conn = dial(&caller, &route, pin).await.unwrap();
    open_echo(&conn).await;
    drop(conn);
    host.stop().await;
    drop(endpoint);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_paired_caller_finds_the_host_after_a_port_change() {
    let dir = temp_dir("portchange");
    let (mut endpoint, key) = Endpoint::create(&dir, None, KeyStorage::InsecureFile).unwrap();
    let mut host = TestHost::start_endpoint(&mut endpoint, Arc::new(key), "desk").await;
    let caller = new_caller(new_signer());
    drop(pair(&caller, &mut host, "laptop").await);
    let (pin, old) = (host.identity(), host.route());
    host.stop().await;
    drop(endpoint);

    let mut endpoint = Endpoint::open(&dir).unwrap();
    let signer = endpoint_signer(&endpoint);
    let host = TestHost::start_endpoint_on(&mut endpoint, signer, "desk", PortChoice::Auto).await;
    let new = host.route();
    assert_ne!(new, old);
    // The old address no longer answers; the manually entered new one does.
    let (conn, used) = within("dial", caller.dial_candidates(&[old, new.clone()], pin))
        .await
        .unwrap();
    assert_eq!(used, new);
    open_echo(&conn).await;
    drop(conn);
    host.stop().await;
    drop(endpoint);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Start a send-link join in the background. Returns the code channel, the
/// asks the joiner makes, and the join result.
type JoinTask = tokio::task::JoinHandle<Result<(mousse_net_io::Connection, JoinOutcome), NetError>>;

fn start_link_join(
    caller: Arc<Caller>,
    host: &TestHost,
    ticket: Ticket,
) -> (
    mpsc::UnboundedSender<String>,
    mpsc::UnboundedReceiver<Option<u8>>,
    JoinTask,
) {
    let (type_tx, typed) = mpsc::unbounded_channel();
    let (asks, asks_rx) = mpsc::unbounded_channel();
    let route = host.route();
    let join = tokio::spawn(async move {
        let pipe = connect_tcp(&route).await?;
        let mut codes = TypedCodes { asks, typed };
        caller
            .join_with_code(pipe, &ticket, Arrival::Link, "phone", &mut codes)
            .await
    });
    (type_tx, asks_rx, join)
}

/// The real code exchange, flagging when this side sent its final
/// confirmation (the joiner's `msg_c`).
#[derive(Clone)]
struct FlagConfirm(Arc<AtomicU8>);

struct FlaggedExchange {
    inner: <CpaceExchangeFactory as CodeExchangeFactory>::Exchange,
    flag: Arc<AtomicU8>,
}

impl CodeExchange for FlaggedExchange {
    fn step(&mut self, incoming: Option<&[u8]>) -> Result<ExchangeStep, ExchangeError> {
        let step = self.inner.step(incoming)?;
        if step.peer_confirmed && step.send.is_some() {
            self.flag.store(CONFIRMED, Ordering::SeqCst);
        }
        Ok(step)
    }
}

impl CodeExchangeFactory for FlagConfirm {
    type Exchange = FlaggedExchange;

    fn start<R: rand_core::CryptoRng + ?Sized>(
        &self,
        role: ExchangeRole,
        password: &[u8],
        binding: &BindingTranscript,
        sid: &[u8; SID_LEN],
        rng: &mut R,
    ) -> FlaggedExchange {
        FlaggedExchange {
            inner: CpaceExchangeFactory.start(role, password, binding, sid, rng),
            flag: self.0.clone(),
        }
    }
}

const CONFIRMED: u8 = 1;
const CUT: u8 = 2;

/// A TCP pipe that, once armed and the confirmation is out, lets that one
/// write through and then reads nothing more: the host gets `msg_c`, the
/// joiner never sees `PAIRED`.
struct LosePaired {
    tcp: tokio::net::TcpStream,
    flag: Option<Arc<AtomicU8>>,
}

impl tokio::io::AsyncRead for LosePaired {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self
            .flag
            .as_ref()
            .is_some_and(|f| f.load(Ordering::SeqCst) == CUT)
        {
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.tcp).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for LosePaired {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        data: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let written = std::pin::Pin::new(&mut self.tcp).poll_write(cx, data);
        if let (Some(flag), std::task::Poll::Ready(Ok(n))) = (&self.flag, &written) {
            if *n > 0 && flag.load(Ordering::SeqCst) == CONFIRMED {
                flag.store(CUT, Ordering::SeqCst);
            }
        }
        written
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.tcp).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.tcp).poll_shutdown(cx)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lost_paired_is_settled_by_reconnecting_with_the_same_join() {
    let mut host = TestHost::start(new_signer()).await;
    let flag = Arc::new(AtomicU8::new(0));
    let caller = Arc::new(Caller::with_factory(
        new_signer(),
        Arc::new(ManualClock::new()),
        Limits::DEFAULT,
        FlagConfirm(flag.clone()),
    ));
    let ticket = host.invite_kind(InvitationKind::SendLink);
    let (type_tx, typed) = mpsc::unbounded_channel();
    let (asks, mut asks_rx) = mpsc::unbounded_channel();
    let route = host.route();
    let redials = Arc::new(AtomicUsize::new(0));
    let join = {
        let (caller, ticket, route, redials) = (
            caller.clone(),
            ticket.clone(),
            route.clone(),
            redials.clone(),
        );
        tokio::spawn(async move {
            let first = LosePaired {
                tcp: connect_tcp(&route).await?,
                flag: Some(flag),
            };
            let mut codes = TypedCodes { asks, typed };
            let redial = || {
                redials.fetch_add(1, Ordering::SeqCst);
                let route = route.clone();
                async move {
                    Ok(LosePaired {
                        tcp: connect_tcp(&route).await?,
                        flag: None,
                    })
                }
            };
            caller
                .join_with_redial(
                    first,
                    &ticket,
                    Arrival::Link,
                    "phone",
                    &mut codes,
                    false,
                    redial,
                )
                .await
        })
    };
    let code = host.next_code().await;
    assert_eq!(within("ask", asks_rx.recv()).await, Some(None));
    type_tx.send(code).unwrap();
    let (conn, outcome) = within("join", join).await.unwrap().unwrap();
    // The first connection lost PAIRED; the same join reconnected once and
    // the host, whose grant this invitation made, answered the proof with
    // PAIRED again.
    assert!(
        matches!(&outcome, JoinOutcome::Paired(h) if h.role == Role::owner()),
        "{outcome:?}"
    );
    assert_eq!(redials.load(Ordering::SeqCst), 1);
    assert!(host.grant_of(&caller.identity()).is_some());
    assert_echo(&mut open_echo(&conn).await, b"after the lost PAIRED").await;
    host.stop().await;
}

/// The PAIRED is lost and every reconnect reaches another device: the join
/// reports the step 1 failure (the pin mismatch), not a generic refusal,
/// so the app can try the host's other addresses.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reconnects_that_meet_another_device_report_the_step_one_failure() {
    let mut host = TestHost::start(new_signer()).await;
    let stranger = TestHost::start(new_signer()).await;
    let flag = Arc::new(AtomicU8::new(0));
    let caller = Arc::new(Caller::with_factory(
        new_signer(),
        Arc::new(ManualClock::new()),
        Limits::DEFAULT,
        FlagConfirm(flag.clone()),
    ));
    let ticket = host.invite_kind(InvitationKind::SendLink);
    let (type_tx, typed) = mpsc::unbounded_channel();
    let (asks, mut asks_rx) = mpsc::unbounded_channel();
    let join = {
        let (caller, ticket, route, elsewhere) = (
            caller.clone(),
            ticket.clone(),
            host.route(),
            stranger.route(),
        );
        tokio::spawn(async move {
            let first = LosePaired {
                tcp: connect_tcp(&route).await?,
                flag: Some(flag),
            };
            let mut codes = TypedCodes { asks, typed };
            let redial = || {
                let elsewhere = elsewhere.clone();
                async move {
                    Ok(LosePaired {
                        tcp: connect_tcp(&elsewhere).await?,
                        flag: None,
                    })
                }
            };
            caller
                .join_with_redial(
                    first,
                    &ticket,
                    Arrival::Link,
                    "phone",
                    &mut codes,
                    false,
                    redial,
                )
                .await
        })
    };
    let code = host.next_code().await;
    assert_eq!(within("ask", asks_rx.recv()).await, Some(None));
    type_tx.send(code).unwrap();
    // Every retry wait runs: allow for them on top of the usual wait.
    let retries: Duration = Limits::DEFAULT.outcome_retry_waits().iter().sum();
    let err = tokio::time::timeout(retries + WAIT, join)
        .await
        .expect("the join ended")
        .unwrap()
        .map(|(_, outcome)| outcome)
        .unwrap_err();
    assert!(is_pin_mismatch(&err), "{err:?}");
    host.stop().await;
    stranger.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_granted_device_pairs_again_by_link_and_already_paired_needs_a_pin() {
    let mut host = TestHost::start(new_signer()).await;
    let caller = Arc::new(new_caller(new_signer()));
    drop(pair(&caller, &mut host, "laptop").await);
    let old = host.grant_of(&caller.identity()).unwrap();

    // The device has a grant but no pin: an open send link starts a normal
    // code exchange on the live connection, and enrollment replaces the
    // grant.
    let ticket = host.invite_kind(InvitationKind::SendLink);
    let (type_tx, typed) = mpsc::unbounded_channel();
    let (asks, mut asks_rx) = mpsc::unbounded_channel();
    let join = {
        let (caller, ticket, route) = (caller.clone(), ticket.clone(), host.route());
        tokio::spawn(async move {
            let pipe = connect_tcp(&route).await?;
            let mut codes = TypedCodes { asks, typed };
            caller
                .join_with_code(pipe, &ticket, Arrival::Link, "laptop", &mut codes)
                .await
        })
    };
    let code = host.next_code().await;
    assert_eq!(within("ask", asks_rx.recv()).await, Some(None));
    type_tx.send(code).unwrap();
    let (conn, outcome) = within("join", join).await.unwrap().unwrap();
    assert!(matches!(outcome, JoinOutcome::Paired(_)), "{outcome:?}");
    let new = host.grant_of(&caller.identity()).unwrap();
    assert_ne!(new, old);
    open_echo(&conn).await;
    drop(conn);
    // The app stores the pin, which clears the outcome-pending mark. The
    // pin is then lost.
    caller.pin_stored(&ticket).unwrap();

    // The invitation is consumed now, so a proof opens nothing; the host
    // answers with PAIRED from the grant's receipt. Without a pin from
    // before, a send link must not end paired on the host's word alone.
    let pipe = connect_tcp(&host.route()).await.unwrap();
    let err = within(
        "join",
        caller.join_with_code(pipe, &ticket, Arrival::Link, "laptop", &mut NoCode),
    )
    .await
    .unwrap_err();
    assert!(closed_with(&err, ErrorCode::PairingFailed), "{err}");

    // With its earlier pin, the host's answer is believed.
    let pipe = connect_tcp(&host.route()).await.unwrap();
    let no_redial = || async { Err::<tokio::net::TcpStream, _>(NetError::Refused("none".into())) };
    let (conn, outcome) = within(
        "join",
        caller.join_with_redial(
            pipe,
            &ticket,
            Arrival::Link,
            "laptop",
            &mut NoCode,
            true,
            no_redial,
        ),
    )
    .await
    .unwrap();
    assert!(matches!(outcome, JoinOutcome::Paired(_)), "{outcome:?}");
    open_echo(&conn).await;
    host.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn send_link_pairs_with_the_right_code_and_three_wrong_codes_end_it() {
    let mut host = TestHost::start(new_signer()).await;

    // The right code pairs, and the connection is live at once.
    let caller = Arc::new(new_caller(new_signer()));
    let ticket = host.invite_kind(InvitationKind::SendLink);
    let (type_code, mut asks, join) = start_link_join(caller.clone(), &host, ticket.clone());
    let code = host.next_code().await;
    assert_eq!(within("ask", asks.recv()).await, Some(None));
    type_code.send(code).unwrap();
    let (conn, outcome) = within("join", join).await.unwrap().unwrap();
    assert!(matches!(outcome, JoinOutcome::Paired(_)), "{outcome:?}");
    assert!(host.grant_of(&caller.identity()).is_some());
    assert_echo(&mut open_echo(&conn).await, b"after the code").await;
    assert_eq!(
        host.host.invitation_status(&ticket.invitation),
        Some(InvitationStatus::Consumed {
            grant: host.grant_of(&caller.identity()).unwrap()
        })
    );

    // Three wrong codes: the joiner is asked again after each of the first
    // two, then the host ends the invitation and enrolls no one.
    let stranger = Arc::new(new_caller(new_signer()));
    let ticket = host.invite_kind(InvitationKind::SendLink);
    let (type_code, mut asks, join) = start_link_join(stranger.clone(), &host, ticket.clone());
    let mut retries = Vec::new();
    for _ in 0..3 {
        let shown = host.next_code().await;
        retries.push(within("ask", asks.recv()).await.unwrap());
        type_code.send(wrong_code(&shown)).unwrap();
    }
    assert_eq!(retries, vec![None, Some(2), Some(1)]);
    let err = within("join", join).await.unwrap().unwrap_err();
    assert!(closed_with(&err, ErrorCode::AttemptsExhausted), "{err}");
    assert_eq!(host.invitation_ended().await, ErrorCode::AttemptsExhausted);
    assert_eq!(
        host.host.invitation_status(&ticket.invitation),
        Some(InvitationStatus::Ended(ErrorCode::AttemptsExhausted))
    );
    assert_eq!(host.grant_of(&stranger.identity()), None);

    // Opening the link again resets nothing: the joiner kept its count and
    // refuses before dialling.
    let (_type_code, _asks, join) = start_link_join(stranger.clone(), &host, ticket.clone());
    let err = within("join", join).await.unwrap().unwrap_err();
    assert!(
        matches!(err, NetError::Join(JoinerError::AttemptsExhausted)),
        "{err}"
    );

    // The ended invitation does not admit another device either.
    let other = Arc::new(new_caller(new_signer()));
    let (_type_code, _asks, join) = start_link_join(other, &host, ticket);
    let err = within("join", join).await.unwrap().unwrap_err();
    assert!(closed_with(&err, ErrorCode::InvitationInvalid), "{err}");
    host.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refusal_after_a_lost_paired_is_reported_as_the_answer() {
    let mut host = TestHost::start(new_signer()).await;
    let flag = Arc::new(AtomicU8::new(0));
    let caller = Arc::new(Caller::with_factory(
        new_signer(),
        Arc::new(ManualClock::new()),
        Limits::DEFAULT,
        FlagConfirm(flag.clone()),
    ));
    let ticket = host.invite_kind(InvitationKind::SendLink);
    let (type_tx, typed) = mpsc::unbounded_channel();
    let (asks, mut asks_rx) = mpsc::unbounded_channel();
    let route = host.route();
    let redials = Arc::new(AtomicUsize::new(0));
    let join = {
        let (caller, ticket, route, redials) = (
            caller.clone(),
            ticket.clone(),
            route.clone(),
            redials.clone(),
        );
        let (on_host, me) = (host.host.clone(), caller.identity());
        tokio::spawn(async move {
            let first = LosePaired {
                tcp: connect_tcp(&route).await?,
                flag: Some(flag),
            };
            let mut codes = TypedCodes { asks, typed };
            let redial = || {
                // The host enrolled the device, but its owner denies it
                // before the reconnect: the host refuses it outright.
                if redials.fetch_add(1, Ordering::SeqCst) == 0 {
                    on_host.deny(me).unwrap();
                }
                let route = route.clone();
                async move {
                    Ok(LosePaired {
                        tcp: connect_tcp(&route).await?,
                        flag: None,
                    })
                }
            };
            caller
                .join_with_redial(
                    first,
                    &ticket,
                    Arrival::Link,
                    "phone",
                    &mut codes,
                    false,
                    redial,
                )
                .await
        })
    };
    let code = host.next_code().await;
    assert_eq!(within("ask", asks_rx.recv()).await, Some(None));
    type_tx.send(code).unwrap();
    let err = within("join", join).await.unwrap().unwrap_err();
    // The refusal is the answer: no more reconnects, and not reported as
    // "could not tell".
    assert!(closed_with(&err, ErrorCode::NotAuthorized), "{err}");
    assert_eq!(redials.load(Ordering::SeqCst), 1);
    host.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dial_while_a_path_is_current_switches_only_after_reopening() {
    let mut host = TestHost::start(new_signer()).await;
    let caller = new_caller(new_signer());
    let (route, pin) = (host.route(), host.identity());
    let first = pair(&caller, &mut host, "laptop").await;
    let mut first_stream = open_echo(&first).await;
    // The first path is current at once: it is not waiting to be reopened.
    assert!(caller.reopened(&first).is_err());

    // An ordinary dial while `first` is current: live, but only a candidate.
    let second = dial(&caller, &route, pin).await.unwrap();
    open_echo(&second).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(first.status().is_live());
    assert_echo(&mut first_stream, b"still current").await;

    // Another dial replaces the candidate, not the current path.
    let third = dial(&caller, &route, pin).await.unwrap();
    assert_eq!(close_code(&second).await, Some(ErrorCode::PathReplaced));
    assert!(first.status().is_live());
    assert_echo(&mut first_stream, b"still current").await;

    // Once the app reopened its channels on it, it becomes current and the
    // old path closes.
    let mut third_stream = open_echo(&third).await;
    caller.reopened(&third).unwrap();
    assert_eq!(close_code(&first).await, Some(ErrorCode::PathReplaced));
    assert_echo(&mut third_stream, b"now current").await;

    // With no path current, the next dial is current at once again.
    third.close(ErrorCode::NoError);
    within("closed", third.closed()).await;
    let fourth = dial(&caller, &route, pin).await.unwrap();
    assert!(caller.reopened(&fourth).is_err());
    let fifth = dial(&caller, &route, pin).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(fourth.status().is_live());
    assert!(fifth.status().is_live());
    host.stop().await;
}

/// Code entry that records the attempts left on every ask.
struct CountedCodes {
    asks: mpsc::UnboundedSender<u8>,
    typed: mpsc::UnboundedReceiver<String>,
}

impl CodeEntry for CountedCodes {
    async fn code(&mut self, _retry: Option<u8>) -> Option<String> {
        self.typed.recv().await
    }

    async fn ask(&mut self, attempts_left: u8, _retry: bool) -> Option<String> {
        let _ = self.asks.send(attempts_left);
        self.typed.recv().await
    }
}

fn start_counted_join(
    caller: Arc<Caller>,
    host: &TestHost,
    ticket: Ticket,
) -> (
    mpsc::UnboundedSender<String>,
    mpsc::UnboundedReceiver<u8>,
    JoinTask,
) {
    let (type_tx, typed) = mpsc::unbounded_channel();
    let (asks, asks_rx) = mpsc::unbounded_channel();
    let route = host.route();
    let join = tokio::spawn(async move {
        let pipe = connect_tcp(&route).await?;
        let mut codes = CountedCodes { asks, typed };
        caller
            .join_with_code(pipe, &ticket, Arrival::Link, "phone", &mut codes)
            .await
    });
    (type_tx, asks_rx, join)
}

/// A join cancelled with its code already queued for the connection does
/// nothing more: the old connection spends no attempt, writes no record and
/// sends no code exchange, and a new join of the same link starts afresh
/// and pairs. The test polls the join itself, so the order is exact: one
/// poll queues the code, then the join is dropped before the old
/// connection's driver can take it.
#[tokio::test(flavor = "current_thread")]
async fn a_cancelled_join_with_a_queued_code_does_nothing_more() {
    let mut host = TestHost::start(new_signer()).await;
    let caller = Arc::new(new_caller(new_signer()));
    let ticket = host.invite_kind(InvitationKind::SendLink);

    let (type_code, typed) = mpsc::unbounded_channel();
    let (asks_tx, mut asks) = mpsc::unbounded_channel();
    let pipe = connect_tcp(&host.route()).await.unwrap();
    let mut codes = CountedCodes {
        asks: asks_tx,
        typed,
    };
    let join = caller.join_with_code(pipe, &ticket, Arrival::Link, "phone", &mut codes);
    let mut join = Box::pin(join);
    let code = tokio::select! {
        r = &mut join => panic!("the join ended before asking: {:?}", r.err()),
        got = async {
            let code = host.next_code().await;
            assert_eq!(within("ask", asks.recv()).await, Some(3));
            code
        } => got,
    };
    type_code.send(code).unwrap();
    // One poll: the join takes the code, queues it, and waits.
    std::future::poll_fn(|cx| {
        assert!(join.as_mut().poll(cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    drop(join);
    drop(codes);

    let (type_code, mut asks, join) = start_counted_join(caller.clone(), &host, ticket.clone());
    let code = host.next_code().await;
    // No attempt was spent and no record written by the cancelled join.
    assert_eq!(within("ask", asks.recv()).await, Some(3));
    type_code.send(code).unwrap();
    let (_conn, outcome) = within("join", join).await.unwrap().unwrap();
    assert!(matches!(outcome, JoinOutcome::Paired(_)), "{outcome:?}");
    assert!(host.grant_of(&caller.identity()).is_some());
    host.stop().await;
}

/// A host whose Plus account lists `phone` as a client app the owner has
/// not allowed yet (account trust §15).
async fn host_with_pending_phone(phone_key: &mousse_net_core::identity::SoftwareKey) -> TestHost {
    use mousse_net_core::account::{
        AccountId, AccountKind, EndpointId, ListMember, Me, MemberStatement, Order, SignedMember,
        VerifiedList,
    };
    use mousse_net_core::identity::SoftwareKey;
    let host_key = SoftwareKey::generate(&mut mousse_net_io::rng::os_rng());
    let host = TestHost::start(Arc::new(host_key.clone())).await;
    let now = host.clock.now();
    let member = |k: &SoftwareKey, e: u8, kind| {
        let st = MemberStatement {
            account: AccountId([5; 16]),
            endpoint: EndpointId([e; 16]),
            plus_key: k.public_key(),
            identity: k.public_key(),
            agreement: k.public_key(),
            kind,
            issued_at: now,
        };
        SignedMember::sign(st, k).unwrap()
    };
    let me_m = member(&host_key, 1, AccountKind::Computer);
    let s = me_m.statement();
    let me = Me {
        account: s.account,
        endpoint: s.endpoint,
        identity: s.identity,
        agreement: s.agreement,
        kind: s.kind,
    };
    let not_after = mousse_net_core::UnixTime(now.0 + 3_600);
    let list = VerifiedList {
        order: Order {
            epoch: 1,
            sequence: 1,
        },
        issued_at: now,
        not_after,
        list_not_after: not_after,
        members: [me_m, member(phone_key, 2, AccountKind::ClientApp)]
            .into_iter()
            .map(|member| ListMember {
                member,
                platform: "Android".into(),
            })
            .collect(),
        members_digest: [0; 32],
    };
    let (accepted, joined, saved) = host.host.sync_account(&list, &me, None);
    assert!(accepted && joined.is_empty());
    saved.unwrap();
    let pending = host.host.account_pending();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].identity, phone_key.public_key());
    host
}

/// Account trust §15: a client app on the host's Plus account that the
/// owner has not allowed is refused with `AWAITING_APPROVAL`, and connects
/// with the chosen role once allowed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_account_phone_waits_for_allow_then_connects() {
    let phone_key =
        mousse_net_core::identity::SoftwareKey::generate(&mut mousse_net_io::rng::os_rng());
    let host = host_with_pending_phone(&phone_key).await;
    let caller = new_caller(Arc::new(phone_key.clone()));

    let refused = dial_refused(&caller, &host).await;
    assert!(
        closed_with(&refused, ErrorCode::AwaitingApproval),
        "{refused:?}"
    );

    host.host
        .allow_account(
            &caller.identity(),
            &mousse_net_core::account::EndpointId([2; 16]),
            Role::new("client").unwrap(),
        )
        .unwrap();
    assert!(host.host.account_pending().is_empty());
    let conn = dial(&caller, &host.route(), host.identity()).await.unwrap();
    let mut stream = open_echo(&conn).await;
    assert_echo(&mut stream, b"allowed\n").await;
    let grant = host.grant_of(&caller.identity()).unwrap();
    assert_eq!(
        host.host
            .grants()
            .into_iter()
            .find(|g| g.id == grant)
            .unwrap()
            .role,
        Role::new("client").unwrap()
    );
    host.stop().await;
}

/// A device allowed on the account and then paired holds both grants. The
/// pairing never takes the account's for its own, a connection the pairing's
/// ways refuse is served under the account's, and each ends alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pairing_and_an_account_grant_serve_side_by_side() {
    let phone_key =
        mousse_net_core::identity::SoftwareKey::generate(&mut mousse_net_io::rng::os_rng());
    let host = host_with_pending_phone(&phone_key).await;
    let caller = new_caller(Arc::new(phone_key.clone()));
    let id = caller.identity();
    host.host
        .allow_account(
            &id,
            &mousse_net_core::account::EndpointId([2; 16]),
            Role::new("client").unwrap(),
        )
        .unwrap();
    let account = host.host.live_account(&id).unwrap();
    assert!(host.host.live_local(&id).is_none());

    let tunnel =
        mousse_net_core::route_select::WaySet::only(mousse_net_core::route_select::Way::Tunnel);
    let (paired, already) = host
        .host
        .add_grant(id, "phone".into(), None, tunnel)
        .unwrap();
    assert!(!already, "an account grant is not a pairing");
    assert_ne!(paired.id, account.id);
    assert_eq!(host.host.live_local(&id).unwrap().id, paired.id);
    assert_eq!(host.host.live_account(&id).unwrap().id, account.id);
    assert_eq!(host.host.live_grant(&id).unwrap().id, paired.id);
    let (same, already) = host
        .host
        .add_grant(id, "phone".into(), None, tunnel)
        .unwrap();
    assert!(already && same.id == paired.id);

    // In on the LAN, which only the account's grant allows.
    let conn = dial(&caller, &host.route(), host.identity()).await.unwrap();
    let mut stream = open_echo(&conn).await;
    assert_echo(&mut stream, b"account\n").await;
    assert_eq!(host.grant_of(&id), Some(account.id));

    host.host.end_account_binding().unwrap();
    let reason = within("the account's connection ends", conn.closed()).await;
    assert!(
        matches!(
            &reason,
            mousse_net_io::CloseReason::Peer(ErrorCode::GrantRevoked)
        ),
        "{reason:?}"
    );
    assert!(host.host.served_grant(account.id).is_none());
    assert_eq!(host.host.served_grant(paired.id).unwrap().id, paired.id);
    let refused = dial_refused(&caller, &host).await;
    assert!(
        closed_with(&refused, ErrorCode::RouteNotAllowed),
        "{refused:?}"
    );
    host.stop().await;
}

/// A pending account phone may still pair with an invitation: its join
/// proof goes through, and the pairing ends its wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pending_account_phone_can_still_pair() {
    let phone_key =
        mousse_net_core::identity::SoftwareKey::generate(&mut mousse_net_io::rng::os_rng());
    let mut host = host_with_pending_phone(&phone_key).await;
    let caller = new_caller(Arc::new(phone_key.clone()));
    let conn = pair(&caller, &mut host, "phone").await;
    let mut stream = open_echo(&conn).await;
    assert_echo(&mut stream, b"paired\n").await;
    assert!(host.host.account_pending().is_empty());
    let grant = host.grant_of(&caller.identity()).unwrap();
    assert_eq!(
        host.host
            .grants()
            .into_iter()
            .find(|g| g.id == grant)
            .unwrap()
            .source,
        mousse_net_core::grants::GrantSource::Local
    );
    host.stop().await;
}

/// Resetting a stream locally while its own reader is awaiting `read()`
/// must end the reader with `StreamReset` instead of leaving it parked
/// forever (even after the connection closes), so the stream's admission
/// slot is freed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_reset_ends_reader_and_releases_bot_slot_on_close() {
    let mut host = TestHost::start(new_signer()).await;
    let admission = mousse_net_io::StreamAdmission::new(&Limits::DEFAULT);
    let mut caller = new_caller(new_signer());
    caller.use_stream_admission(admission.clone());
    let conn = pair(&caller, &mut host, "laptop").await;

    let stream = conn
        .open_stream(PriorityClass::Interactive, "mousse.botsub")
        .await
        .unwrap();
    let (mut reader, writer) = stream.split();
    assert_eq!(admission.bot_streams(), 1);

    let read_task = tokio::spawn(async move { reader.read().await });
    // Let the reader park inside read().
    tokio::time::sleep(Duration::from_millis(20)).await;

    writer.reset(ErrorCode::Cancelled);
    drop(conn);

    let res = tokio::time::timeout(Duration::from_secs(2), read_task)
        .await
        .expect("reader.read() hung after local writer.reset() and connection close")
        .unwrap();
    assert!(
        matches!(
            res,
            Err(NetError::StreamReset(ErrorCode::Cancelled)) | Err(NetError::Closed(_))
        ),
        "unexpected read result: {res:?}"
    );
    assert_eq!(admission.bot_streams(), 0);
    host.stop().await;
}
