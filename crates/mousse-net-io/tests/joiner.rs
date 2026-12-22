//! The joiner's side of pairing over loopback TCP: how the ticket arrived,
//! the stored flow record, and step 1 failures on candidate addresses (the
//! wait for the proof's answer is in `proof_wait.rs`).

mod common;

use std::sync::Arc;

use common::*;
use mousse_net_core::pairing::{Arrival, InvitationKind, JoinerError, JoinerRecord, Ticket};
use mousse_net_core::session_cert::CertError;
use mousse_net_core::ErrorCode;
use mousse_net_io::pipe::{connect_tcp, parse_route};
use mousse_net_io::store::{FlowHold, FlowRecordStore, FlowRecords};
use mousse_net_io::{Caller, JoinOutcome, NetError, NoCode};
use tokio::sync::mpsc;

/// A caller whose flow records live in `dir`.
fn caller_with_records(signer: mousse_net_io::SharedSigner, dir: &std::path::Path) -> Caller {
    let mut caller = new_caller(signer);
    caller.use_flow_records(Arc::new(FlowRecordStore::in_dir(dir)));
    caller
}

/// Join with a send link, typing the codes `type_code` decides from the code
/// the host shows (`None` gives up). Returns the asks the joiner made and
/// the result. `shown` is the host's current code, kept across joins: a new
/// one is shown only after a failed attempt.
async fn link_join(
    caller: &Caller,
    host: &mut TestHost,
    ticket: &Ticket,
    shown: &mut Option<String>,
    mut type_code: impl FnMut(&str) -> Option<String>,
) -> (
    Vec<Option<u8>>,
    Result<(mousse_net_io::Connection, JoinOutcome), NetError>,
) {
    let (type_tx, typed) = mpsc::unbounded_channel();
    let mut type_tx = Some(type_tx);
    let (asks_tx, mut asks) = mpsc::unbounded_channel();
    let mut codes = TypedCodes {
        asks: asks_tx,
        typed,
    };
    let pipe = connect_tcp(&host.route()).await.unwrap();
    let join = caller.join_with_code(pipe, ticket, Arrival::Link, "laptop", &mut codes);
    tokio::pin!(join);
    let mut seen = Vec::new();
    loop {
        tokio::select! {
            result = &mut join => return (seen, result),
            ask = asks.recv() => {
                let Some(ask) = ask else { continue };
                seen.push(ask);
                if ask.is_some() || shown.is_none() {
                    *shown = Some(host.next_code().await);
                }
                let current = shown.clone().unwrap_or_default();
                match (type_code(&current), &type_tx) {
                    (Some(code), Some(tx)) => tx.send(code).unwrap(),
                    _ => type_tx = None,
                }
            }
            () = tokio::time::sleep(WAIT) => panic!("join stalled after asks {seen:?}"),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_in_person_ticket_that_came_as_a_link_is_refused_before_dialling() {
    let host = TestHost::start(new_signer()).await;
    let ticket = host.invite();
    let caller = new_caller(new_signer());
    let pipe = connect_tcp(&host.route()).await.unwrap();
    let err = within("join", caller.join(pipe, &ticket, Arrival::Link, "laptop"))
        .await
        .unwrap_err();
    assert!(
        matches!(err, NetError::Join(JoinerError::InPersonFromLink)),
        "{err:?}"
    );
    assert_eq!(
        JoinerError::InPersonFromLink.code(),
        Some(ErrorCode::PairingFailed)
    );
    assert!(host.host.grants().is_empty());
    host.stop().await;
}

/// The count of code attempts survives the app being closed and the link
/// opened again: a new caller on the same endpoint state goes on from it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_joiners_attempt_count_survives_a_restart() {
    let dir = temp_dir("flow-records");
    let signer = new_signer();
    let mut host = TestHost::start(new_signer()).await;
    let ticket = host.invite_kind(InvitationKind::SendLink);
    let store = FlowRecordStore::in_dir(&dir);
    let mut shown = None;

    // One wrong code, then the owner gives up.
    let first = caller_with_records(signer.clone(), &dir);
    let mut typed = 0;
    let (asks, result) = link_join(&first, &mut host, &ticket, &mut shown, |shown| {
        typed += 1;
        (typed == 1).then(|| wrong_code(shown))
    })
    .await;
    assert_eq!(asks, vec![None, Some(2)]);
    assert!(result.is_err());
    assert_eq!(
        store.load(&ticket.hash()).unwrap(),
        Some(JoinerRecord {
            ticket_hash: ticket.hash(),
            attempts_left: 2,
            outcome_pending: false,
        })
    );
    drop(first);

    // The app starts again and the link is opened again: two attempts left,
    // not three.
    let second = caller_with_records(signer, &dir);
    let (asks, result) = link_join(&second, &mut host, &ticket, &mut shown, |shown| {
        Some(wrong_code(shown))
    })
    .await;
    assert_eq!(asks, vec![None, Some(1)]);
    assert!(result.is_err());
    assert_eq!(
        store.load(&ticket.hash()).unwrap().unwrap().attempts_left,
        0
    );
    host.stop().await;
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A flow record store that never saves.
struct BrokenRecords;

impl FlowRecords for BrokenRecords {
    fn load(&self, _: &[u8; 32]) -> Result<Option<JoinerRecord>, NetError> {
        Ok(None)
    }

    fn swap(&self, _: Option<&JoinerRecord>, _: &JoinerRecord) -> Result<(), NetError> {
        Err(NetError::Store("disk full".into()))
    }

    fn hold(&self, _: &[u8; 32]) -> Result<FlowHold, NetError> {
        Ok(FlowHold::new(()))
    }
}

/// Flow records on disk, in an app that is killed the moment the
/// outcome-pending mark lands: that write is durable, and nothing after it
/// happens.
struct KilledAfterPendingMark(FlowRecordStore);

impl FlowRecords for KilledAfterPendingMark {
    fn load(&self, ticket_hash: &[u8; 32]) -> Result<Option<JoinerRecord>, NetError> {
        self.0.load(ticket_hash)
    }

    fn swap(&self, expected: Option<&JoinerRecord>, record: &JoinerRecord) -> Result<(), NetError> {
        self.0.swap(expected, record)?;
        if record.outcome_pending && !expected.is_some_and(|e| e.outcome_pending) {
            return Err(NetError::Store("the app was killed".into()));
        }
        Ok(())
    }

    fn hold(&self, ticket_hash: &[u8; 32]) -> Result<FlowHold, NetError> {
        self.0.hold(ticket_hash)
    }
}

/// While one join of a link waits for its code, a second join of the same
/// link on the same endpoint state is refused before it reads the flow
/// record: it could otherwise clear a pending mark the first still needs.
/// Once the first join ends, the link can be opened again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_join_of_a_link_in_progress_is_refused() {
    let dir = temp_dir("one-join");
    let signer = new_signer();
    let mut host = TestHost::start(new_signer()).await;
    let ticket = host.invite_kind(InvitationKind::SendLink);
    let first = caller_with_records(signer.clone(), &dir);
    let second = caller_with_records(signer, &dir);

    let (type_tx, typed) = mpsc::unbounded_channel::<String>();
    let (asks_tx, mut asks) = mpsc::unbounded_channel();
    let mut codes = TypedCodes {
        asks: asks_tx,
        typed,
    };
    let pipe = connect_tcp(&host.route()).await.unwrap();
    let join = first.join_with_code(pipe, &ticket, Arrival::Link, "laptop", &mut codes);
    tokio::pin!(join);
    tokio::select! {
        ask = asks.recv() => assert_eq!(ask, Some(None)),
        result = &mut join => panic!("the first join ended early: {result:?}"),
    }

    let pipe = connect_tcp(&host.route()).await.unwrap();
    let mut no_code = NoCode;
    let err = within(
        "second join",
        second.join_with_code(pipe, &ticket, Arrival::Link, "laptop", &mut no_code),
    )
    .await
    .unwrap_err();
    assert!(
        err.to_string().contains("another pairing with this link"),
        "{err}"
    );

    // The owner gives up on the first; then the link opens again.
    drop(type_tx);
    assert!(within("first join", join).await.is_err());
    let mut shown = None;
    let (asks, result) = link_join(&second, &mut host, &ticket, &mut shown, |shown| {
        Some(shown.into())
    })
    .await;
    assert_eq!(asks, vec![None]);
    assert!(matches!(result.unwrap().1, JoinOutcome::Paired(_)));
    second.pin_stored(&ticket).unwrap();
    host.stop().await;
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Once the pin is stored the link is free again, also while the join's
/// connection stays open: opening it again asks the host, whose answer is
/// its receipt for this device.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_settled_link_opens_again_while_its_connection_stays_open() {
    let dir = temp_dir("settled");
    let mut host = TestHost::start(new_signer()).await;
    let ticket = host.invite_kind(InvitationKind::SendLink);
    let caller = caller_with_records(new_signer(), &dir);
    let mut shown = None;
    let (_, result) = link_join(&caller, &mut host, &ticket, &mut shown, |shown| {
        Some(shown.into())
    })
    .await;
    let (first, outcome) = result.unwrap();
    assert!(matches!(outcome, JoinOutcome::Paired(_)), "{outcome:?}");
    caller.pin_stored(&ticket).unwrap();
    let _echo = open_echo(&first).await;

    let route = host.route();
    let pipe = connect_tcp(&route).await.unwrap();
    let mut no_code = NoCode;
    let (_again, outcome) = within(
        "join again",
        caller.join_with_redial(
            pipe,
            &ticket,
            Arrival::Link,
            "laptop",
            &mut no_code,
            true,
            || connect_tcp(&route),
        ),
    )
    .await
    .unwrap();
    assert!(matches!(outcome, JoinOutcome::Paired(_)), "{outcome:?}");
    // The first connection was open all along.
    let mut echo = open_echo(&first).await;
    assert_echo(&mut echo, b"still").await;
    host.stop().await;
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The outcome-pending mark is stored before this side's confirmation goes
/// out. If the app dies right after it lands, the confirmation never
/// leaves and the host enrolls nothing; opening the link again with the
/// stored record reconnects, learns that it is not enrolled, and pairs with
/// the current code. The mark is cleared only once the pin is stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_crash_between_the_pending_mark_and_the_confirmation_still_recovers() {
    let dir = temp_dir("pending-crash");
    let signer = new_signer();
    let mut host = TestHost::start(new_signer()).await;
    let ticket = host.invite_kind(InvitationKind::SendLink);
    let store = FlowRecordStore::in_dir(&dir);
    let mut shown = None;

    let mut first = new_caller(signer.clone());
    first.use_flow_records(Arc::new(KilledAfterPendingMark(FlowRecordStore::in_dir(
        &dir,
    ))));
    let (asks, result) = link_join(&first, &mut host, &ticket, &mut shown, |shown| {
        Some(shown.into())
    })
    .await;
    assert_eq!(asks, vec![None]);
    let err = result.map(|(_, outcome)| outcome).unwrap_err();
    assert!(matches!(err, NetError::Store(_)), "{err:?}");
    assert_eq!(
        store.load(&ticket.hash()).unwrap(),
        Some(JoinerRecord {
            ticket_hash: ticket.hash(),
            attempts_left: 2,
            outcome_pending: true,
        })
    );
    // The confirmation never went out.
    assert!(host.host.grants().is_empty());
    drop(first);
    // The attempt drew the next code when it started.
    shown = Some(host.next_code().await);

    let second = caller_with_records(signer, &dir);
    let (asks, result) = link_join(&second, &mut host, &ticket, &mut shown, |shown| {
        Some(shown.into())
    })
    .await;
    assert_eq!(asks, vec![None]);
    let (_conn, outcome) = result.unwrap();
    assert!(matches!(outcome, JoinOutcome::Paired(_)), "{outcome:?}");
    assert!(!host.host.grants().is_empty());
    assert!(store.load(&ticket.hash()).unwrap().unwrap().outcome_pending);
    second.pin_stored(&ticket).unwrap();
    assert_eq!(
        store.load(&ticket.hash()).unwrap(),
        Some(JoinerRecord {
            ticket_hash: ticket.hash(),
            attempts_left: 1,
            outcome_pending: false,
        })
    );
    host.stop().await;
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The debit is saved before the attempt's first message goes out: when
/// the save fails, nothing is sent, even with the right code.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_attempt_whose_debit_cannot_be_saved_sends_nothing() {
    let mut host = TestHost::start(new_signer()).await;
    let ticket = host.invite_kind(InvitationKind::SendLink);
    let mut caller = new_caller(new_signer());
    caller.use_flow_records(Arc::new(BrokenRecords));
    let mut shown = None;
    let (_, result) = link_join(&caller, &mut host, &ticket, &mut shown, |shown| {
        Some(shown.into())
    })
    .await;
    let err = result.map(|(_, outcome)| outcome).unwrap_err();
    assert!(matches!(err, NetError::Store(_)), "{err:?}");
    assert!(host.host.grants().is_empty());

    // The host saw no attempt: another device still has all three.
    let other = new_caller(new_signer());
    let (asks, result) = link_join(&other, &mut host, &ticket, &mut shown, |shown| {
        Some(wrong_code(shown))
    })
    .await;
    assert_eq!(asks, vec![None, Some(2), Some(1)]);
    assert!(result.is_err());
    host.stop().await;
}

/// Any step 1 failure on a candidate address means "try the next one". A
/// failure is reported only when no candidate passed, the most telling one
/// (`NetError::telling`): the clock window over an address that did not
/// answer, and another device's key over both, in whatever order they came.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_step_one_failure_on_a_candidate_tries_the_next_and_the_clock_message_waits() {
    let signer = new_signer();
    let mut good = TestHost::start(signer.clone()).await;
    let caller = new_caller(new_signer());
    drop(pair(&caller, &mut good, "laptop").await);

    // The same identity on another address, with a clock two days behind:
    // its certificate is outside the caller's window.
    let skewed = TestHost::start(signer).await;
    skewed.clock.advance(-2 * 86_400);
    let stranger = TestHost::start(new_signer()).await;
    let nobody = {
        let listener = tokio::net::TcpListener::bind((LOOPBACK, 0)).await.unwrap();
        let route = parse_route(&format!("tcp://{}", listener.local_addr().unwrap())).unwrap();
        drop(listener);
        route
    };
    let pin = good.identity();

    let (conn, used) = within(
        "dial",
        caller.dial_candidates(&[stranger.route(), skewed.route(), good.route()], pin),
    )
    .await
    .unwrap();
    assert_eq!(used, good.route());
    drop(conn);

    let err = within(
        "dial",
        caller.dial_candidates(&[skewed.route(), nobody.clone()], pin),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, NetError::PeerCertificate(CertError::OutsideWindow)),
        "{err:?}"
    );

    // Another device's key is an identity failure: reported over the clock
    // window and an address that did not answer, before or after them.
    for candidates in [
        vec![skewed.route(), nobody.clone(), stranger.route()],
        vec![stranger.route(), skewed.route(), nobody.clone()],
        vec![stranger.route()],
    ] {
        let err = within("dial", caller.dial_candidates(&candidates, pin))
            .await
            .unwrap_err();
        assert!(
            matches!(err, NetError::PeerCertificate(CertError::PinMismatch)),
            "{err:?}"
        );
    }
    for host in [good, skewed, stranger] {
        host.stop().await;
    }
}

/// A loopback route where a build of the next major version answers: its
/// TLS offers and accepts only `mousse/2`, so every handshake with this
/// build fails at the ALPN.
#[cfg(debug_assertions)]
async fn next_major_route() -> (mousse_net_io::pipe::Route, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind((LOOPBACK, 0)).await.unwrap();
    let route = parse_route(&format!("tcp://{}", listener.local_addr().unwrap())).unwrap();
    let clock = Arc::new(mousse_net_io::ManualClock::new());
    let cert = mousse_net_io::certs::CertManager::new(new_signer(), clock.clone())
        .current()
        .unwrap();
    let task = tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let policy = mousse_net_io::TlsPolicy::default().with_alpn(b"mousse/2");
            let _ = mousse_net_io::tls::accept(sock, &cert, clock.clone(), policy).await;
        }
    });
    (route, task)
}

/// A name that resolves to several addresses reports the most telling of
/// their failures: another device's key at its first address, not the
/// later address that did not answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_names_addresses_report_their_most_telling_failure() {
    struct Fixed(Vec<std::net::SocketAddr>);
    impl mousse_net_io::pipe::Resolver for Fixed {
        fn resolve<'a>(&'a self, _: &'a str, _: u16) -> mousse_net_io::pipe::ResolveFuture<'a> {
            let answer = self.0.clone();
            Box::pin(async move { Ok(answer) })
        }
    }
    let stranger = TestHost::start(new_signer()).await;
    let closed = {
        let listener = tokio::net::TcpListener::bind((LOOPBACK, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        addr
    };
    let mut caller = new_caller(new_signer());
    caller.use_resolver(Arc::new(Fixed(vec![stranger.addr, closed])));
    let name = parse_route(&format!("tcp://desk.test:{}", stranger.addr.port())).unwrap();
    let pin = new_signer().public_key();
    let err = within("dial", caller.dial_candidates(&[name], pin))
        .await
        .unwrap_err();
    assert!(
        matches!(err, NetError::PeerCertificate(CertError::PinMismatch)),
        "{err:?}"
    );
    stranger.stop().await;
}

/// The same with a silent second address: the try runs out of its time
/// there, and the wrong key its first address showed is still what it
/// reports, not the timeout.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_names_wrong_key_outlasts_a_silent_address_timing_out() {
    struct Fixed(Vec<std::net::SocketAddr>);
    impl mousse_net_io::pipe::Resolver for Fixed {
        fn resolve<'a>(&'a self, _: &'a str, _: u16) -> mousse_net_io::pipe::ResolveFuture<'a> {
            let answer = self.0.clone();
            Box::pin(async move { Ok(answer) })
        }
    }
    let stranger = TestHost::start(new_signer()).await;
    // Takes the connection and never answers.
    let silent = tokio::net::TcpListener::bind((LOOPBACK, 0)).await.unwrap();
    let silent_addr = silent.local_addr().unwrap();
    let held = tokio::spawn(async move {
        let mut socks = Vec::new();
        while let Ok((sock, _)) = silent.accept().await {
            socks.push(sock);
        }
    });
    let limits = mousse_net_io::Limits::DEFAULT
        .with_overrides(&[("DIAL_TIMEOUT_MS", 1_000)])
        .unwrap();
    let mut caller = Caller::new(
        new_signer(),
        Arc::new(mousse_net_io::ManualClock::new()),
        limits,
    );
    caller.use_resolver(Arc::new(Fixed(vec![stranger.addr, silent_addr])));
    let name = parse_route(&format!("tcp://desk.test:{}", stranger.addr.port())).unwrap();
    let pin = new_signer().public_key();
    let err = within("dial", caller.dial_candidates(&[name], pin))
        .await
        .unwrap_err();
    assert!(
        matches!(err, NetError::PeerCertificate(CertError::PinMismatch)),
        "{err:?}"
    );
    held.abort();
    stranger.stop().await;
}

/// A way the host refused (`ROUTE_NOT_ALLOWED`) and then another major
/// version's ALPN on the next way: the version refusal is reported, not the
/// earlier refused way.
#[cfg(debug_assertions)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_version_refusal_after_a_refused_way_is_reported() {
    use mousse_net_core::route_select::{Way, WaySet};
    use mousse_net_io::caller::Search;
    use mousse_net_io::pipe::{AddrPolicy, LocalRoute};
    let mut host = TestHost::start(new_signer()).await;
    let mut caller = new_caller(new_signer());
    drop(pair(&caller, &mut host, "laptop").await);
    let g = host.host.grants()[0].clone();
    host.host
        .set_peer_ways(&g.identity, Some(WaySet::only(Way::Tailscale)));
    let (next, task) = next_major_route().await;
    let next = LocalRoute::from_route(next).unwrap();
    let next_port = next.uri().rsplit(':').next().unwrap().to_owned();
    caller.use_addr_policy(
        AddrPolicy::debug()
            .with_class_map(&format!("{next_port}=tailnet"))
            .unwrap(),
    );
    let lan = LocalRoute::from_route(host.route()).unwrap();
    let err = within(
        "search",
        caller.search(Search::of(vec![lan, next]), host.identity()),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            err,
            NetError::Version {
                peer_minor: None,
                ..
            }
        ),
        "{err:?}"
    );
    task.abort();
    host.stop().await;
}

/// A search that runs out of time still reports the most telling failure
/// its tries found: another major version's ALPN at one address, over the
/// deadline an address that never answers runs it into.
#[cfg(debug_assertions)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_search_past_its_deadline_reports_another_majors_alpn() {
    let limits = mousse_net_io::Limits::DEFAULT
        .with_overrides(&[
            ("DIAL_SEARCH_MS", 5_000),
            ("DIAL_TIMEOUT_MS", 60_000),
            ("HANDSHAKE_TIMEOUT_MS", 60_000),
        ])
        .unwrap();
    let caller = Caller::new(
        new_signer(),
        Arc::new(mousse_net_io::ManualClock::new()),
        limits,
    );
    let (next, task) = next_major_route().await;
    // Takes the connection and never answers: its TLS handshake outlasts
    // the search.
    let silent = tokio::net::TcpListener::bind((LOOPBACK, 0)).await.unwrap();
    let hang = parse_route(&format!("tcp://{}", silent.local_addr().unwrap())).unwrap();
    let held = tokio::spawn(async move {
        let mut socks = Vec::new();
        while let Ok((sock, _)) = silent.accept().await {
            socks.push(sock);
        }
    });
    let pin = new_signer().public_key();
    // Longer than `within`'s wait: the search runs to its 5 s deadline.
    let err = tokio::time::timeout(
        std::time::Duration::from_secs(20),
        caller.dial_candidates(&[next, hang], pin),
    )
    .await
    .expect("the search ends at its deadline")
    .unwrap_err();
    assert!(
        matches!(
            err,
            NetError::Version {
                peer_minor: None,
                ..
            }
        ),
        "{err:?}"
    );
    task.abort();
    held.abort();
}

/// Another major version's ALPN at one address is that address's answer
/// only: the search goes on to the pinned host elsewhere. When nothing
/// connects it is what the search reports (an update is required), over a
/// certificate failure at another address.
#[cfg(debug_assertions)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_majors_alpn_is_one_addresss_answer_and_reported_when_nothing_connects() {
    let signer = new_signer();
    let mut good = TestHost::start(signer.clone()).await;
    let caller = new_caller(new_signer());
    drop(pair(&caller, &mut good, "laptop").await);
    let skewed = TestHost::start(signer).await;
    skewed.clock.advance(-2 * 86_400);
    let (next, task) = next_major_route().await;
    let pin = good.identity();

    let (conn, used) = within(
        "dial",
        caller.dial_candidates(&[next.clone(), good.route()], pin),
    )
    .await
    .unwrap();
    assert_eq!(used, good.route());
    drop(conn);

    let err = within(
        "dial",
        caller.dial_candidates(&[skewed.route(), next.clone()], pin),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            err,
            NetError::Version {
                peer_minor: None,
                ..
            }
        ),
        "{err:?}"
    );
    task.abort();
    for host in [good, skewed] {
        host.stop().await;
    }
}

/// A join the app consented to and recorded first (Phase 1a §5.1) may have
/// lost its `PAIRED` in a crash. Repeated after the ticket's joiner-side
/// expiry, it still reconnects with the same ticket: the host's answer says
/// whether this invitation enrolled the device. An ordinary join refuses
/// the expired ticket before dialling.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_consented_join_learns_its_outcome_after_the_ticket_expired() {
    let dir = temp_dir("consented");
    let mut host = TestHost::start(new_signer()).await;
    let mut caller = new_caller_with_clock(new_signer(), host.clock.clone());
    caller.use_flow_records(Arc::new(FlowRecordStore::in_dir(&dir)));
    let ticket = host.invite();
    let route = host.route();

    let pipe = connect_tcp(&route).await.unwrap();
    let mut no_code = NoCode;
    let join = caller.join_pinned_with_redial(
        pipe,
        &ticket,
        Arrival::InAppScan,
        "laptop",
        &mut no_code,
        || connect_tcp(&route),
    );
    let (result, ()) = tokio::join!(within("join", join), host.approve_next_request());
    let (first, outcome) = result.unwrap();
    assert!(matches!(outcome, JoinOutcome::Paired(_)), "{outcome:?}");
    caller.pin_stored(&ticket).unwrap();
    first.close(ErrorCode::NoError);

    // Past the ticket's expiry, clock skew included.
    let core = mousse_net_core::Limits::DEFAULT;
    host.clock
        .advance((core.ticket_lifetime_secs() + core.clock_skew_secs() + 1) as i64);
    let pipe = connect_tcp(&route).await.unwrap();
    let plain = caller
        .join(pipe, &ticket, Arrival::InAppScan, "laptop")
        .await;
    assert!(
        matches!(plain, Err(NetError::Join(JoinerError::Expired))),
        "{:?}",
        plain.map(|(_, o)| o)
    );

    // The consented join reconnects and learns this invitation enrolled it.
    let pipe = connect_tcp(&route).await.unwrap();
    let (_again, outcome) = within(
        "consented join after expiry",
        caller.join_pinned_with_redial(
            pipe,
            &ticket,
            Arrival::InAppScan,
            "laptop",
            &mut no_code,
            || connect_tcp(&route),
        ),
    )
    .await
    .unwrap();
    match outcome {
        JoinOutcome::Paired(paired) => assert_eq!(paired.role.as_str(), "owner"),
        other => panic!("{other:?}"),
    }
    caller.pin_stored(&ticket).unwrap();

    // With the grant gone, the host has nothing for it: not enrolled.
    let grant = host.grant_of(&caller.identity()).unwrap();
    assert!(host.host.remove_grant(grant).unwrap());
    let pipe = connect_tcp(&route).await.unwrap();
    let gone = within(
        "consented join with no grant",
        caller.join_pinned_with_redial(
            pipe,
            &ticket,
            Arrival::InAppScan,
            "laptop",
            &mut no_code,
            || connect_tcp(&route),
        ),
    )
    .await;
    match gone {
        Err(e) => assert!(closed_with(&e, ErrorCode::InvitationInvalid), "{e:?}"),
        Ok((_, outcome)) => panic!("{outcome:?}"),
    }
    host.stop().await;
    std::fs::remove_dir_all(&dir).unwrap();
}

/// `search_tried` tells a search with nothing to dial (`Some(0)` tried) from
/// one whose candidates were dialled and failed: the app words them apart.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_search_with_nothing_to_dial_says_it_tried_nothing() {
    let mut good = TestHost::start(new_signer()).await;
    let caller = new_caller(new_signer());
    drop(pair(&caller, &mut good, "laptop").await);
    let pin = good.identity();
    let (_, tried) = within(
        "search",
        caller.search_tried(mousse_net_io::caller::Search::default(), pin),
    )
    .await
    .unwrap_err();
    assert_eq!(tried, Some(0));

    let nobody = {
        let listener = tokio::net::TcpListener::bind((LOOPBACK, 0)).await.unwrap();
        let route = parse_route(&format!("tcp://{}", listener.local_addr().unwrap())).unwrap();
        drop(listener);
        route
    };
    let candidates = vec![mousse_net_io::pipe::LocalRoute::from_route(nobody).unwrap()];
    let (_, tried) = within(
        "search",
        caller.search_tried(mousse_net_io::caller::Search::of(candidates), pin),
    )
    .await
    .unwrap_err();
    assert_eq!(tried, Some(1));
    good.stop().await;
}

/// A search that fails before it can take a candidate (here: this device
/// cannot issue its certificate) is not "nothing to try": it says so with
/// `None`, and the app reports the error, not a neutral miss.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_search_that_cannot_start_is_not_nothing_to_try() {
    let clock = Arc::new(mousse_net_io::ManualClock::new());
    // Past any time a certificate can carry: issuing one fails.
    clock.freeze_at(mousse_net_core::time::UnixTime(u64::MAX / 2));
    let caller = new_caller_with_clock(new_signer(), clock);
    let pin = new_signer().public_key();
    let route = parse_route("tcp://127.0.0.1:9").unwrap();
    let candidates = vec![mousse_net_io::pipe::LocalRoute::from_route(route).unwrap()];
    let (err, tried) = within(
        "search",
        caller.search_tried(mousse_net_io::caller::Search::of(candidates), pin),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, NetError::Signer(_)), "{err}");
    assert_eq!(tried, None);
}

/// A host that refuses one route with `ROUTE_NOT_ALLOWED` (the device's
/// grant does not allow that way) is not refusing the device: the search
/// skips that route's way and gets in on the next.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_route_the_grant_does_not_allow_is_skipped_not_the_host() {
    // Control `route-refusal-ends-search` ends the search at the refusal.
    use mousse_net_core::route_select::{Way, WaySet};
    use mousse_net_io::caller::{route_refused, Search};
    use mousse_net_io::pipe::{AddrPolicy, LocalRoute};
    let mut host = TestHost::start(new_signer()).await;
    let mut caller = new_caller(new_signer());
    drop(pair(&caller, &mut host, "laptop").await);
    let g = host.host.grants()[0].clone();
    host.host
        .set_peer_ways(&g.identity, Some(WaySet::only(Way::Tailscale)));
    // A second listener of the same host, whose connections come in on the
    // tailnet.
    let tail = tokio::net::TcpListener::bind((LOOPBACK, 0)).await.unwrap();
    let tail_addr = tail.local_addr().unwrap();
    let accepting = host.host.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = tail.accept().await {
            let accepting = accepting.clone();
            tokio::spawn(async move {
                if let Ok(conn) = accepting.accept(tcp, Way::Tailscale).await {
                    serve_echo(conn, Arc::new(std::sync::atomic::AtomicUsize::new(0))).await;
                }
            });
        }
    });
    caller.use_addr_policy(
        AddrPolicy::debug()
            .with_class_map(&format!("{}=tailnet", tail_addr.port()))
            .unwrap(),
    );
    let lan = LocalRoute::from_route(host.route()).unwrap();
    let tailnet =
        LocalRoute::from_route(parse_route(&format!("tcp://{tail_addr}")).unwrap()).unwrap();
    // The LAN alone: refused, and only that route.
    let err = within(
        "search",
        caller.search(Search::of(vec![lan.clone()]), host.identity()),
    )
    .await
    .unwrap_err();
    assert!(route_refused(&err), "{err}");
    // The LAN first (its head start), then the tailnet, which gets in.
    let (conn, reached) = within(
        "search",
        caller.search(Search::of(vec![lan, tailnet.clone()]), host.identity()),
    )
    .await
    .unwrap();
    assert_eq!(reached.route, tailnet);
    open_echo(&conn).await;
    host.stop().await;
}

/// A route refused with `ROUTE_NOT_ALLOWED` before the search's browse
/// answered: the search goes on with the browse, and gets in on the route
/// it finds.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_route_keeps_the_browse_still_running() {
    use mousse_net_core::route_select::{Way, WaySet};
    use mousse_net_io::caller::Search;
    use mousse_net_io::pipe::{AddrPolicy, LocalRoute};
    let mut host = TestHost::start(new_signer()).await;
    let mut caller = new_caller(new_signer());
    drop(pair(&caller, &mut host, "laptop").await);
    let g = host.host.grants()[0].clone();
    host.host
        .set_peer_ways(&g.identity, Some(WaySet::only(Way::Lan)));
    // A second listener of the same host, on the tailnet: refused.
    let tail = tokio::net::TcpListener::bind((LOOPBACK, 0)).await.unwrap();
    let tail_addr = tail.local_addr().unwrap();
    let accepting = host.host.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = tail.accept().await {
            let accepting = accepting.clone();
            tokio::spawn(async move {
                if let Ok(conn) = accepting.accept(tcp, Way::Tailscale).await {
                    conn.closed().await;
                }
            });
        }
    });
    caller.use_addr_policy(
        AddrPolicy::debug()
            .with_class_map(&format!("{}=tailnet", tail_addr.port()))
            .unwrap(),
    );
    let lan = LocalRoute::from_route(host.route()).unwrap();
    let tailnet =
        LocalRoute::from_route(parse_route(&format!("tcp://{tail_addr}")).unwrap()).unwrap();
    // The tailnet route is all that is known at the start; the browse
    // finds the LAN address later, well after the tailnet's refusal, so
    // the LAN never wins the first round even on a slow machine.
    let browse = lan.clone();
    let search = Search {
        candidates: vec![tailnet],
        later: Some(Box::pin(async move {
            tokio::time::sleep(std::time::Duration::from_millis(1_500)).await;
            vec![browse]
        })),
        ..Search::default()
    };
    let (conn, reached) = within("search", caller.search(search, host.identity()))
        .await
        .unwrap();
    assert_eq!(reached.route, lan);
    open_echo(&conn).await;
    host.stop().await;
}

/// A way refused in one round stays refused: a route of that way the
/// browse yields later is never dialled, and the search gets in on the
/// other way it yields.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_way_refused_earlier_is_not_dialled_from_the_browse() {
    use mousse_net_core::route_select::{Way, WaySet};
    use mousse_net_io::caller::Search;
    use mousse_net_io::pipe::{AddrPolicy, LocalRoute};
    use std::sync::atomic::{AtomicUsize, Ordering};
    let mut host = TestHost::start(new_signer()).await;
    let mut caller = new_caller(new_signer());
    drop(pair(&caller, &mut host, "laptop").await);
    let g = host.host.grants()[0].clone();
    host.host
        .set_peer_ways(&g.identity, Some(WaySet::only(Way::Lan)));
    // Two tailnet listeners of the same host; the second counts its dials.
    let tailnet_listener = || async {
        let listener = tokio::net::TcpListener::bind((LOOPBACK, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let dials = Arc::new(AtomicUsize::new(0));
        let (accepting, counted) = (host.host.clone(), dials.clone());
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                counted.fetch_add(1, Ordering::SeqCst);
                let accepting = accepting.clone();
                tokio::spawn(async move {
                    if let Ok(conn) = accepting.accept(tcp, Way::Tailscale).await {
                        conn.closed().await;
                    }
                });
            }
        });
        (addr, dials)
    };
    let (first, _) = tailnet_listener().await;
    let (second, second_dials) = tailnet_listener().await;
    caller.use_addr_policy(
        AddrPolicy::debug()
            .with_class_map(&format!(
                "{}=tailnet,{}=tailnet",
                first.port(),
                second.port()
            ))
            .unwrap(),
    );
    let route = |addr: std::net::SocketAddr| {
        LocalRoute::from_route(parse_route(&format!("tcp://{addr}")).unwrap()).unwrap()
    };
    let lan = LocalRoute::from_route(host.route()).unwrap();
    // The first tailnet route is refused before the browse answers with
    // the second and the LAN address.
    let found = vec![route(second), lan.clone()];
    let search = Search {
        candidates: vec![route(first)],
        later: Some(Box::pin(async move {
            tokio::time::sleep(std::time::Duration::from_millis(1_500)).await;
            found
        })),
        ..Search::default()
    };
    let (conn, reached) = within("search", caller.search(search, host.identity()))
        .await
        .unwrap();
    assert_eq!(reached.route, lan);
    assert_eq!(
        second_dials.load(Ordering::SeqCst),
        0,
        "a refused way was dialled again"
    );
    open_echo(&conn).await;
    host.stop().await;
}

/// The device's ways count for the dials to it as well: a route of a way
/// that is off is never dialled, a name that leads only to one neither,
/// and with every way off nothing is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_way_that_is_off_is_never_dialled() {
    use mousse_net_core::route_select::{Way, WaySet};
    use mousse_net_io::caller::Search;
    use mousse_net_io::pipe::{AddrPolicy, LocalRoute};
    struct Fixed(std::net::SocketAddr);
    impl mousse_net_io::pipe::Resolver for Fixed {
        fn resolve<'a>(&'a self, _: &'a str, _: u16) -> mousse_net_io::pipe::ResolveFuture<'a> {
            let addr = self.0;
            Box::pin(async move { Ok(vec![addr]) })
        }
    }
    let mut host = TestHost::start(new_signer()).await;
    let mut caller = new_caller(new_signer());
    drop(pair(&caller, &mut host, "laptop").await);
    // A listener on the tailnet that counts its dials.
    let tail = std::net::TcpListener::bind((LOOPBACK, 0)).unwrap();
    tail.set_nonblocking(true).unwrap();
    let tail_addr = tail.local_addr().unwrap();
    caller.use_addr_policy(
        AddrPolicy::debug()
            .with_class_map(&format!("{}=tailnet", tail_addr.port()))
            .unwrap(),
    );
    caller.use_resolver(Arc::new(Fixed(tail_addr)));
    let lan = LocalRoute::from_route(host.route()).unwrap();
    let route = |text: String| LocalRoute::parse(&text).unwrap();
    let off = vec![
        route(format!("tcp://{tail_addr}")),
        route(format!("tcp://mac.example:{}", tail_addr.port())),
    ];
    let search = |candidates: Vec<LocalRoute>, ways: WaySet| Search {
        candidates,
        ways: Some(ways),
        ..Search::default()
    };
    let lan_only = WaySet::only(Way::Lan);
    let mut all = off.clone();
    all.push(lan.clone());
    let refused = within(
        "search",
        caller.search(search(off, lan_only), host.identity()),
    )
    .await;
    assert!(refused.is_err());
    let none = search(all.clone(), WaySet::EMPTY);
    let refused = within("search", caller.search(none, host.identity())).await;
    assert!(refused.is_err());
    let (conn, reached) = within(
        "search",
        caller.search(search(all, lan_only), host.identity()),
    )
    .await
    .unwrap();
    assert_eq!(reached.route, lan);
    assert!(tail.accept().is_err(), "a way that is off was dialled");
    open_echo(&conn).await;
    host.stop().await;
}
