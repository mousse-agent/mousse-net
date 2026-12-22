//! Direct QUIC needs agreed minor 7, the minor of the ready step: below it
//! neither side punches. Both ends here speak minor 6
//! (`MOUSSE_NET_TEST_HELLO_MINOR=6`, as a minor-6 peer makes every session
//! it is on): the caller opens no `mousse-punch` stream at all, and a
//! minor-6 caller's offer, sent at once as minor 6 does, is refused without
//! a byte of it read.
//!
//! The variable is process wide, so this binary holds these tests only.
#![cfg(all(feature = "quic", debug_assertions))]

mod common;

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use common::*;
use mousse_net_core::mux::PriorityClass;
use mousse_net_core::punch::{
    AttemptSecret, Candidate, LanScope, Offer, OuterPin, PunchAttemptId, PUNCH_LABEL,
};
use mousse_net_core::ErrorCode;
use mousse_net_io::conn::TEST_HELLO_MINOR_VAR;
use mousse_net_io::punch::{Ports, PunchError, Puncher};
use mousse_net_io::quic::{Socket, SocketConfig};
use mousse_net_io::{Caller, Connection};
use tokio::net::TcpListener;

fn puncher(clock: Arc<dyn mousse_net_io::Clock>) -> Arc<Puncher> {
    let (socket, inbound) = Socket::new(SocketConfig {
        v4: (Ipv4Addr::LOCALHOST, 0).into(),
        ..SocketConfig::default()
    });
    let view = Arc::new(|ports: Ports| {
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
    });
    Puncher::start(socket, inbound.punch, clock, view)
}

struct Setup {
    host: TestHost,
    caller: Arc<Caller>,
    relayed: Connection,
    host_punch: Arc<Puncher>,
    /// `mousse-punch` streams the host was asked for.
    opened: Arc<AtomicUsize>,
    /// The host's refusal reasons.
    refusals: Arc<Mutex<Vec<&'static str>>>,
    /// Offers the host read off a stream.
    reads: Arc<AtomicUsize>,
}

/// A paired caller on a relay leg to its host, both speaking minor 6.
async fn setup() -> Setup {
    std::env::set_var(TEST_HELLO_MINOR_VAR, "6");
    let mut host = TestHost::start(new_signer()).await;
    let caller = Arc::new(new_caller(new_signer()));
    drop(pair(&caller, &mut host, "laptop").await);
    allow_every_way(&host.host);
    let host_punch = puncher(host.clock.clone());
    host_punch.serve_host(host.host.clone(), Arc::new(|_conn| {}));
    let refusals = Arc::new(Mutex::new(Vec::new()));
    let reads = Arc::new(AtomicUsize::new(0));
    {
        let (r, n) = (refusals.clone(), reads.clone());
        host_punch.set_refusal_sink(Some(Arc::new(move |refusal| {
            r.lock().unwrap().push(refusal.why);
        })));
        host_punch.set_offer_read_hook(move || {
            n.fetch_add(1, Ordering::SeqCst);
        });
    }
    let opened = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    {
        let (h, p, opened) = (host.host.clone(), host_punch.clone(), opened.clone());
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let conn = Arc::new(h.accept_relay(tcp).await.unwrap());
            while let Some(stream) = conn.accept_stream().await {
                if stream.label() == PUNCH_LABEL {
                    opened.fetch_add(1, Ordering::SeqCst);
                    let (h, p, c) = (h.clone(), p.clone(), conn.clone());
                    tokio::spawn(async move { p.serve_punch(&h, &c, stream).await });
                }
            }
        });
    }
    let pipe = tokio::net::TcpStream::connect(addr).await.unwrap();
    let relayed = within("relayed dial", caller.dial(pipe, host.identity()))
        .await
        .unwrap();
    assert_eq!(relayed.hello_minor().await, Some(6));
    Setup {
        host,
        caller,
        relayed,
        host_punch,
        opened,
        refusals,
        reads,
    }
}

/// A caller on a minor-6 session does not punch: no `mousse-punch` stream,
/// so no candidate leaves it. Fails if punching is allowed at minor 6.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_caller_on_a_minor_6_session_opens_no_punch_stream() {
    let s = setup().await;
    let caller_punch = puncher(Arc::new(mousse_net_io::ManualClock::new()));
    let err = within(
        "punch",
        caller_punch.punch(&s.caller, &s.relayed, s.host.identity(), || Ok(())),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, PunchError::Unsupported), "{err}");
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(s.opened.load(Ordering::SeqCst), 0);
    assert_eq!(s.host_punch.armed(), 0);
    s.host.stop().await;
}

/// A minor-6 caller sends its offer at once, before any ready message: the
/// host refuses the stream as `peer_minor_too_old` without reading a byte
/// of it. Fails if the host punches at minor 6.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_minor_6_callers_offer_is_refused_unread() {
    let s = setup().await;
    let stream = s
        .relayed
        .open_stream(PriorityClass::Interactive, PUNCH_LABEL)
        .await
        .unwrap();
    let (rd, wr) = stream.split();
    let offer = Offer {
        attempt: PunchAttemptId([5; 16]),
        secret: AttemptSecret::from_bytes([7; 32]),
        caller_pin: OuterPin([1; 32]),
        candidates: vec![Candidate::new((Ipv4Addr::LOCALHOST, 40_000).into())],
    };
    let bytes = offer.encode().unwrap();
    let mut framed = (bytes.len() as u32).to_be_bytes().to_vec();
    framed.extend_from_slice(&bytes);
    let _ = wr.write(&framed).await;
    let reset = within("reset", rd.reset_by_peer()).await;
    assert_eq!(reset, ErrorCode::RefusedStream);
    assert_eq!(s.reads.load(Ordering::SeqCst), 0);
    assert_eq!(*s.refusals.lock().unwrap(), ["peer_minor_too_old"]);
    assert_eq!(s.host_punch.armed(), 0);
    s.host.stop().await;
}
