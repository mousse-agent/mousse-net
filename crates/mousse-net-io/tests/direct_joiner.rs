//! Pair with IP, the joiner's I/O (wire.md 10.9 "Joiner"), over loopback
//! TCP and TLS against the core's host machine, `DirectHostPairing`, run
//! here behind its gate (8.1) by a small host. Both sides speak minor 4,
//! this build's. The test host sends its own `HELLO`, so it can speak
//! minor 3 where a test needs an older host.
#![cfg(debug_assertions)]

mod common;

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{new_signer, temp_dir, within};
use mousse_net_core::authz::{ConnectionGate, Traffic, Verdict};
use mousse_net_core::control::{AuthorizedState, ControlMessage, VersionSupport};
use mousse_net_core::grants::{GrantEvent, GrantTable, OwnerRef, Role};
use mousse_net_core::identity::IdentityPublicKey;
use mousse_net_core::mux::{Mux, MuxEvent, MuxRole, PriorityClass};
use mousse_net_core::pairing::{
    AttemptId, CpaceExchangeFactory, DirectAddress, DirectEnd, DirectHostAction, DirectHostPairing,
    DirectInvitationParams, DirectLookup, DirectPaired, DirectPending, DirectRequestId,
    InvitationId, DIRECT_CODE_ALPHABET,
};
use mousse_net_core::{ConnectionId, ErrorCode, UnixTime};
use mousse_net_io::certs::CertManager;
use mousse_net_io::pipe::{ResolveFuture, Resolver};
use mousse_net_io::tls::DeniedCheck;
use mousse_net_io::{
    tls, Caller, Clock, DirectDialPause, DirectJoin, DirectJoinEvent, DirectPins,
    DirectRecordStore, DirectRecords, DirectSetup, Limits, MemoryDirectRecords, NetError,
    SharedSigner, SystemClock, TlsPolicy,
};
use rand_core::{TryCryptoRng, TryRng};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

const HOST_NAME: &str = "Desk";

/// Draws for `create`: the invitation id, then the code `forced` (12
/// characters of the code alphabet), when one is given.
struct Draws {
    forced: Option<Vec<u8>>,
}

impl TryRng for Draws {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        Ok(rand_core::Rng::next_u32(&mut mousse_net_io::rng::os_rng()))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        Ok(rand_core::Rng::next_u64(&mut mousse_net_io::rng::os_rng()))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        match (&self.forced, dst.len()) {
            (Some(code), 12) => dst.copy_from_slice(code),
            _ => rand_core::Rng::fill_bytes(&mut mousse_net_io::rng::os_rng(), dst),
        }
        Ok(())
    }
}

impl TryCryptoRng for Draws {}

fn draw_for(code: &str) -> Vec<u8> {
    code.bytes()
        .filter(|c| *c != b'-')
        .map(|c| DIRECT_CODE_ALPHABET.iter().position(|a| *a == c).unwrap() as u8)
        .collect()
}

enum HostCmd {
    Send(ControlMessage),
    Close(ErrorCode),
    /// The connection breaks: no GOAWAY.
    Break,
}

struct HostConn {
    gate: ConnectionGate,
    tx: mpsc::UnboundedSender<HostCmd>,
}

struct HostState {
    machine: DirectHostPairing<CpaceExchangeFactory>,
    grants: GrantTable,
    conns: HashMap<u64, HostConn>,
    next_conn: u64,
    /// The newest minor this host speaks.
    minor: u64,
    /// The next `PAIRED` is lost: its connection breaks instead.
    lose_paired: bool,
    /// `JOIN_DIRECT` is never answered.
    silent: bool,
    /// What the host did, in order, for the tests to read.
    log: Vec<String>,
    /// TLS handshakes the host completed (it saw a client certificate).
    handshakes: usize,
    /// TLS handshakes that failed at the host.
    refused_handshakes: usize,
}

/// A host running the core's Pair with IP machine behind its gate.
struct TestHost {
    addr: SocketAddr,
    identity: IdentityPublicKey,
    state: Arc<Mutex<HostState>>,
    invitation: InvitationId,
    code: String,
    clock: Arc<dyn Clock>,
    accept: tokio::task::JoinHandle<()>,
}

fn now(clock: &Arc<dyn Clock>) -> UnixTime {
    clock.now()
}

impl TestHost {
    async fn start(signer: SharedSigner, code: Option<&str>, minor: u64) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        Self::start_on(listener, signer, code, minor).await
    }

    /// A host listening at `addr`, the address of a host that stopped
    /// (its listener may take a moment to go).
    async fn start_at(addr: SocketAddr, signer: SharedSigner) -> Self {
        let listener = within("the old address", async {
            loop {
                match TcpListener::bind(addr).await {
                    Ok(listener) => return listener,
                    Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
                }
            }
        })
        .await;
        Self::start_on(
            listener,
            signer,
            None,
            mousse_net_core::PROTOCOL_MINOR_VERSION,
        )
        .await
    }

    async fn start_on(
        listener: TcpListener,
        signer: SharedSigner,
        code: Option<&str>,
        minor: u64,
    ) -> Self {
        let clock: Arc<dyn Clock> = Arc::new(SystemClock::new());
        let certs = Arc::new(CertManager::new(signer, clock.clone()));
        let identity = *certs.current().unwrap().identity();
        let mut machine = DirectHostPairing::new(identity, HOST_NAME.into(), CpaceExchangeFactory);
        let created = machine
            .create(
                DirectInvitationParams {
                    role: Role::owner(),
                    authorizing_owner: OwnerRef::from_bytes([0x51; 16]),
                    way: mousse_net_core::route_select::Way::Lan,
                    grant_expires_at: None,
                },
                now(&clock),
                &mut Draws {
                    forced: code.map(draw_for),
                },
            )
            .unwrap();
        let state = Arc::new(Mutex::new(HostState {
            machine,
            grants: GrantTable::new(),
            conns: HashMap::new(),
            next_conn: 1,
            minor,
            lose_paired: false,
            silent: false,
            log: Vec::new(),
            handshakes: 0,
            refused_handshakes: 0,
        }));
        let addr = listener.local_addr().unwrap();
        let (st, ck) = (state.clone(), clock.clone());
        let accept = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(serve(tcp, certs.clone(), st.clone(), ck.clone()));
            }
        });
        Self {
            addr,
            identity,
            state,
            invitation: created.invitation,
            code: created.code.to_display().to_string(),
            clock,
            accept,
        }
    }

    fn address(&self) -> String {
        self.addr.to_string()
    }

    fn log(&self) -> Vec<String> {
        self.state.lock().unwrap().log.clone()
    }

    fn logged(&self, what: &str) -> bool {
        self.log().iter().any(|l| l.starts_with(what))
    }

    /// The owner allows `joiner`'s request, once the host has it (its
    /// confirmation may still be on its way when the joiner reports that
    /// the code passed).
    async fn allow(&self, joiner: IdentityPublicKey) {
        wait_for("the request", || self.logged("approval:")).await;
        let mut st = self.state.lock().unwrap();
        let request = DirectRequestId {
            invitation: self.invitation,
            identity: joiner,
        };
        let st = &mut *st;
        let actions = st
            .machine
            .allow(&request, None, &mut st.grants, now(&self.clock))
            .expect("allow");
        apply(st, actions);
    }

    /// Break every connection the host has (no GOAWAY).
    fn break_all(&self) {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        for c in st.conns.values() {
            let _ = c.tx.send(HostCmd::Break);
        }
    }

    fn grants(&self) -> (usize, usize) {
        let st = self.state.lock().unwrap();
        (
            st.grants.grants().count(),
            st.grants.provisional_grants().count(),
        )
    }
}

impl Drop for TestHost {
    fn drop(&mut self) {
        self.accept.abort();
        self.break_all();
    }
}

/// Apply the host machine's actions to the gates and connections.
fn apply(st: &mut HostState, actions: Vec<DirectHostAction>) {
    for a in actions {
        match a {
            DirectHostAction::Send { conn, message } => {
                if let Some(c) = st.conns.get(&conn.0) {
                    if st.lose_paired && matches!(message, ControlMessage::Paired { .. }) {
                        st.lose_paired = false;
                        st.log.push("paired_lost".into());
                        let _ = c.tx.send(HostCmd::Break);
                    } else {
                        if matches!(message, ControlMessage::Paired { .. }) {
                            st.log.push("paired".into());
                        }
                        let _ = c.tx.send(HostCmd::Send(message));
                    }
                }
            }
            DirectHostAction::Close { conn, code } => {
                st.log.push(format!("close:{}", code.name()));
                if let Some(c) = st.conns.get_mut(&conn.0) {
                    c.gate.close(code);
                    let _ = c.tx.send(HostCmd::Close(code));
                }
            }
            DirectHostAction::MissHold { conn, hold_ms } => {
                st.log.push("miss_hold".into());
                if let Some(c) = st.conns.get_mut(&conn.0) {
                    c.gate.hold();
                    let tx = c.tx.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(hold_ms)).await;
                        let _ = tx.send(HostCmd::Close(ErrorCode::InvitationInvalid));
                    });
                }
            }
            DirectHostAction::AdmittedJoinOnly { conn, invitation } => {
                st.log.push("admitted".into());
                if let Some(c) = st.conns.get_mut(&conn.0) {
                    c.gate.admit_join_only(invitation);
                }
            }
            DirectHostAction::Enrolled {
                conn,
                grant,
                attempt,
                ..
            } => {
                st.log.push("enrolled".into());
                if let Some(c) = st.conns.get_mut(&conn.0) {
                    c.gate.bind_direct(grant, true, attempt);
                }
            }
            DirectHostAction::Bound {
                conn,
                grant,
                provisional,
            } => {
                st.log.push("bound".into());
                if let Some(c) = st.conns.get_mut(&conn.0) {
                    c.gate.bind_direct(grant, provisional, None);
                }
            }
            DirectHostAction::Committed { bound, .. } => {
                st.log.push("committed".into());
                for b in bound {
                    if let Some(c) = st.conns.get_mut(&b.0) {
                        c.gate.committed();
                    }
                }
            }
            DirectHostAction::Grant(GrantEvent::CloseChannels { channels, code, .. }) => {
                for ch in channels {
                    if let Some(c) = st.conns.get_mut(&ch.0) {
                        c.gate.close(code);
                        let _ = c.tx.send(HostCmd::Close(code));
                    }
                }
            }
            DirectHostAction::Approval(a) => {
                st.log.push(format!("approval:{:?}", a.presence));
            }
            DirectHostAction::ApprovalEnded { reason, .. } => {
                st.log.push(format!("approval_ended:{reason:?}"));
            }
            DirectHostAction::EnrollmentUndone { .. } => st.log.push("undone".into()),
            DirectHostAction::InvitationEnded { reason, .. } => {
                st.log.push(format!("ended:{}", reason.name()));
            }
            DirectHostAction::AttemptsLeft { attempts_left, .. } => {
                st.log.push(format!("attempts_left:{attempts_left}"));
            }
        }
    }
}

/// One connection of the test host: TLS, the host's `HELLO`, step 2 with
/// its gate, then every message through the gate to the machine.
async fn serve(
    tcp: tokio::net::TcpStream,
    certs: Arc<CertManager>,
    state: Arc<Mutex<HostState>>,
    clock: Arc<dyn Clock>,
) {
    let own = certs.current().unwrap();
    let Ok((stream, handshake)) = tls::accept(tcp, &own, clock.clone(), TlsPolicy::default()).await
    else {
        state.lock().unwrap().refused_handshakes += 1;
        return;
    };
    let peer = handshake.peer.identity;
    let exporter = handshake.exporters.pair;
    let (tx, mut rx) = mpsc::unbounded_channel();
    let mut mux = Mux::new(MuxRole::Host, clock.mono());
    let (conn, minor) = {
        let mut st = state.lock().unwrap();
        st.handshakes += 1;
        let conn = st.next_conn;
        st.next_conn += 1;
        let t = now(&clock);
        let gate = ConnectionGate::open(
            ConnectionId(conn),
            peer,
            mousse_net_core::authz::Arrival::on(mousse_net_core::route_select::Way::Lan),
            &mut st.grants,
            t,
            clock.mono(),
        );
        let live = matches!(gate.state(), mousse_net_core::authz::GateState::Live { .. });
        st.conns.insert(
            conn,
            HostConn {
                gate,
                tx: tx.clone(),
            },
        );
        if live {
            let _ = tx.send(HostCmd::Send(ControlMessage::Authorized {
                state: AuthorizedState::Live,
            }));
        }
        (conn, st.minor)
    };
    let hello = ControlMessage::Hello {
        major_version: VersionSupport::LOCAL.major,
        minor_version: minor,
    };
    mux.send_control(hello.encode()).unwrap();
    let (mut rd, mut wr) = tokio::io::split(stream);
    let mut buf = vec![0u8; 32 * 1024];
    let mut peer_closed: Option<Option<ErrorCode>> = None;
    'run: loop {
        while let Some(frame) = mux.poll_transmit(clock.mono()) {
            if wr.write_all(&frame).await.is_err() {
                peer_closed = Some(None);
                break 'run;
            }
        }
        let _ = wr.flush().await;
        if mux.is_closed() {
            break;
        }
        tokio::select! {
            cmd = rx.recv() => match cmd {
                Some(HostCmd::Send(m)) => { let _ = mux.send_control(m.encode()); }
                Some(HostCmd::Close(code)) => mux.close(code),
                Some(HostCmd::Break) | None => break 'run,
            },
            n = rd.read(&mut buf) => {
                let n = match n { Ok(0) | Err(_) => { peer_closed = Some(None); break 'run; } Ok(n) => n };
                let Ok(events) = mux.receive(&buf[..n], clock.mono()) else {
                    peer_closed = Some(None);
                    break 'run;
                };
                for event in events {
                    match event {
                        MuxEvent::Control(bytes) => {
                            let Ok(m) = ControlMessage::decode(&bytes) else { continue };
                            if matches!(m, ControlMessage::Hello { .. }) {
                                continue;
                            }
                            if let ControlMessage::CodeAbort { code, .. } = &m {
                                state.lock().unwrap().log.push(format!("abort:{conn}:{}", code.name()));
                            }
                            on_message(&state, &clock, conn, peer, &exporter, m);
                        }
                        MuxEvent::StreamOpened { .. } => on_stream(&state, &clock, conn),
                        MuxEvent::GoAway { code } => {
                            state.lock().unwrap().log.push(format!("goaway:{conn}:{}", code.name()));
                            peer_closed = Some(Some(code));
                            break 'run;
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    let mut st = state.lock().unwrap();
    st.conns.remove(&conn);
    let st = &mut *st;
    st.grants.unbind(ConnectionId(conn));
    let code = peer_closed.flatten();
    let actions =
        st.machine
            .on_connection_closed(ConnectionId(conn), code, &mut st.grants, now(&clock));
    apply(st, actions);
}

fn on_message(
    state: &Arc<Mutex<HostState>>,
    clock: &Arc<dyn Clock>,
    conn: u64,
    peer: IdentityPublicKey,
    exporter: &[u8; 32],
    m: ControlMessage,
) {
    let mut st = state.lock().unwrap();
    let st = &mut *st;
    let Some(c) = st.conns.get_mut(&conn) else {
        return;
    };
    match c.gate.check_message(&m) {
        Verdict::Allow => {}
        Verdict::Close(code) => {
            let _ = c.tx.send(HostCmd::Close(code));
            return;
        }
        _ => return,
    }
    let t = now(clock);
    let id = ConnectionId(conn);
    if st.silent && matches!(m, ControlMessage::JoinDirect { .. }) {
        st.log.push("unanswered".into());
        return;
    }
    let actions = match m {
        ControlMessage::JoinDirect {
            lookup,
            name,
            recovery,
        } => st.machine.on_join_direct(
            id,
            &peer,
            exporter,
            &lookup,
            &name,
            recovery,
            mousse_net_core::route_select::Way::Lan,
            &mut st.grants,
            t,
        ),
        ControlMessage::CodeExchange { attempt, payload } => {
            st.machine
                .on_code_exchange(id, attempt, &payload, t, &mut mousse_net_io::rng::os_rng())
        }
        ControlMessage::CodeAbort { attempt, code } => {
            st.machine
                .on_code_abort(id, attempt, code, &mut st.grants, t)
        }
        _ => vec![DirectHostAction::Close {
            conn: id,
            code: ErrorCode::ProtocolError,
        }],
    };
    apply(st, actions);
}

fn on_stream(state: &Arc<Mutex<HostState>>, clock: &Arc<dyn Clock>, conn: u64) {
    let mut st = state.lock().unwrap();
    let st = &mut *st;
    let Some(c) = st.conns.get_mut(&conn) else {
        return;
    };
    match c.gate.check(Traffic::Stream) {
        Verdict::Commit(grant) => {
            let actions =
                st.machine
                    .on_first_stream(ConnectionId(conn), grant, &mut st.grants, now(clock));
            apply(st, actions);
            st.log.push("stream".into());
        }
        Verdict::Allow => st.log.push("stream".into()),
        _ => st.log.push("stream_refused".into()),
    }
}

/// The joiner's pins: stored in memory, or refused while `fail` is set.
#[derive(Default)]
struct Pins {
    stored: Mutex<Vec<DirectPaired>>,
    fail: AtomicBool,
}

impl DirectPins for Pins {
    fn store(&self, paired: &DirectPaired) -> Result<(), NetError> {
        if self.fail.swap(false, Ordering::SeqCst) {
            return Err(NetError::Store("the pin could not be stored".into()));
        }
        self.stored.lock().unwrap().push(paired.clone());
        Ok(())
    }
}

struct Joiner {
    signer: SharedSigner,
    caller: Arc<Caller>,
    setup: DirectSetup,
    pins: Arc<Pins>,
}

fn limits() -> Limits {
    Limits::DEFAULT
        .with_overrides(&[
            ("DIRECT_RETRY_FIRST_MS", 100),
            ("DIRECT_RETRY_MAX_MS", 1_000),
            ("PROOF_ANSWER_WAIT_MS", 3_000),
        ])
        .unwrap()
}

impl Joiner {
    fn new(records: Arc<dyn DirectRecords>) -> Self {
        Self::with_signer(new_signer(), records)
    }

    fn with_signer(signer: SharedSigner, records: Arc<dyn DirectRecords>) -> Self {
        Self::with_parts(signer, records, None)
    }

    /// A joiner whose names `resolver` resolves.
    fn resolving(records: Arc<dyn DirectRecords>, resolver: Arc<StubResolver>) -> Self {
        Self::with_parts(new_signer(), records, Some(resolver))
    }

    fn with_parts(
        signer: SharedSigner,
        records: Arc<dyn DirectRecords>,
        resolver: Option<Arc<StubResolver>>,
    ) -> Self {
        Self::with_limits(signer, records, resolver, limits())
    }

    fn with_limits(
        signer: SharedSigner,
        records: Arc<dyn DirectRecords>,
        resolver: Option<Arc<StubResolver>>,
        limits: Limits,
    ) -> Self {
        Self::built(signer, records, resolver, limits, None)
    }

    /// A joiner resolving names with `resolver` whose drivers stop at
    /// `pause` each time they are about to dial.
    fn pausing(
        records: Arc<dyn DirectRecords>,
        resolver: Arc<StubResolver>,
        pause: Arc<DirectDialPause>,
    ) -> Self {
        Self::built(new_signer(), records, Some(resolver), limits(), Some(pause))
    }

    fn built(
        signer: SharedSigner,
        records: Arc<dyn DirectRecords>,
        resolver: Option<Arc<StubResolver>>,
        limits: Limits,
        pause: Option<Arc<DirectDialPause>>,
    ) -> Self {
        let clock: Arc<dyn Clock> = Arc::new(SystemClock::new());
        let mut caller = Caller::new(signer.clone(), clock, limits);
        if let Some(resolver) = resolver {
            caller.use_resolver(resolver);
        }
        if let Some(pause) = pause {
            caller.pause_direct_dials(pause);
        }
        let caller = Arc::new(caller);
        let pins = Arc::new(Pins::default());
        let nobody: DeniedCheck = Arc::new(|_| false);
        Self {
            signer,
            caller,
            setup: DirectSetup {
                records,
                pins: pins.clone(),
                denied: nobody,
                may_contact: None,
            },
            pins,
        }
    }

    /// The same device after a restart, resolving names with `resolver`.
    fn restarted_with(&self, resolver: Arc<StubResolver>) -> Self {
        let mut again = Self::with_parts(
            self.signer.clone(),
            self.setup.records.clone(),
            Some(resolver),
        );
        again.pins = self.pins.clone();
        again.setup.pins = self.pins.clone();
        again
    }

    /// The same device after a restart: a new caller over the same store.
    fn restarted(&self) -> Self {
        let mut again = Self::with_signer(self.signer.clone(), self.setup.records.clone());
        again.pins = self.pins.clone();
        again.setup.pins = self.pins.clone();
        again
    }

    fn identity(&self) -> IdentityPublicKey {
        self.caller.identity()
    }

    fn join(&self, host: &TestHost, code: &str) -> DirectJoin {
        self.caller
            .join_direct(&self.setup, &host.address(), code, "laptop")
            .unwrap()
    }
}

async fn next(join: &mut DirectJoin) -> DirectJoinEvent {
    within("joiner event", join.event())
        .await
        .expect("the flow ended without this event")
}

/// Wait for an event matching `want`, skipping others.
async fn until(join: &mut DirectJoin, want: impl Fn(&DirectJoinEvent) -> bool) -> DirectJoinEvent {
    loop {
        let e = next(join).await;
        if want(&e) {
            return e;
        }
    }
}

/// Every event until the stream ends.
async fn drain(join: &mut DirectJoin) -> Vec<DirectJoinEvent> {
    within("the end of the events", async {
        let mut out = Vec::new();
        while let Some(e) = join.event().await {
            out.push(e);
        }
        out
    })
    .await
}

async fn wait_for(what: &str, mut f: impl FnMut() -> bool) {
    within(what, async {
        while !f() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
}

fn wrong_secret(code: &str) -> String {
    let lookup = &code[..4];
    let wrong = if &code[5..] == "0000-0000" {
        "0000-0001"
    } else {
        "0000-0000"
    };
    format!("{lookup}-{wrong}")
}

fn ledger(records: &dyn DirectRecords, code: &str) -> Option<u8> {
    let lookup = DirectLookup::from_canonical(&code[..4]).unwrap();
    let anywhere = DirectAddress::parse("127.0.0.1:1").unwrap();
    records
        .load(&lookup, &anywhere)
        .unwrap()
        .0
        .map(|l| l.attempts_left)
}

fn pending_count(records: &dyn DirectRecords, code: &str) -> usize {
    let lookup = DirectLookup::from_canonical(&code[..4]).unwrap();
    let found = records.pending_slots().unwrap();
    assert!(found.unreadable.is_empty(), "{:?}", found.unreadable);
    found.slots.iter().filter(|s| s.lookup == lookup).count()
}

/// The pending record kept at `host`'s address.
fn pending_at(records: &dyn DirectRecords, host: &TestHost) -> Option<DirectPending> {
    let lookup = DirectLookup::from_canonical(&host.code[..4]).unwrap();
    let address = DirectAddress::parse(&host.address()).unwrap();
    records.load(&lookup, &address).unwrap().1
}

fn disk(tag: &str) -> (Arc<dyn DirectRecords>, PathBuf) {
    let dir = temp_dir(tag);
    (Arc::new(DirectRecordStore::in_dir(&dir)), dir)
}

/// The whole pairing: the code passes, the owner allows, the pin is stored
/// only then, the connection is live, and its first stream commits the
/// host's provisional grant.
#[tokio::test]
async fn a_connect_pairs_and_its_first_stream_commits() {
    let host = TestHost::start(new_signer(), None, mousse_net_core::PROTOCOL_MINOR_VERSION).await;
    let (records, dir) = disk("direct-ok");
    let joiner = Joiner::new(records.clone());
    let mut join = joiner.join(&host, &host.code);
    assert_eq!(next(&mut join).await, DirectJoinEvent::CodePassed);
    // Nothing is pinned before PAIRED.
    assert!(joiner.pins.stored.lock().unwrap().is_empty());
    assert_eq!(pending_count(&*records, &host.code), 1);
    host.allow(joiner.identity()).await;
    let paired = until(&mut join, |e| matches!(e, DirectJoinEvent::Paired(_))).await;
    let DirectJoinEvent::Paired(p) = paired else {
        unreachable!()
    };
    assert_eq!(p.identity, host.identity);
    assert_eq!(p.name, HOST_NAME);
    assert_eq!(p.invitation, host.invitation);
    assert_eq!(
        next(&mut join).await,
        DirectJoinEvent::Ended(DirectEnd::Paired)
    );
    let joined = within("join end", join.finish()).await.unwrap();
    assert_eq!(joined.end, DirectEnd::Paired);
    let conn = joined.connection.expect("a live connection");
    assert!(conn.status().is_live());
    assert_eq!(joiner.pins.stored.lock().unwrap().len(), 1);
    // The pending record went after the pin; the ledger kept the debit.
    assert_eq!(pending_count(&*records, &host.code), 0);
    assert_eq!(ledger(&*records, &host.code), Some(4));
    assert_eq!(host.grants(), (0, 1));
    let _stream = within(
        "first stream",
        conn.open_stream(PriorityClass::Interactive, "app"),
    )
    .await
    .unwrap();
    wait_for("the commit", || host.logged("committed")).await;
    assert_eq!(host.grants(), (1, 0));
    std::fs::remove_dir_all(dir).ok();
}

/// A wrong secret spends one attempt and ends the Connect; the next try is
/// a new Connect. A wrong lookup finds nothing and spends nothing.
#[tokio::test]
async fn a_wrong_secret_spends_an_attempt_and_a_wrong_lookup_none() {
    let host = TestHost::start(new_signer(), None, mousse_net_core::PROTOCOL_MINOR_VERSION).await;
    let records: Arc<dyn DirectRecords> = Arc::new(MemoryDirectRecords::default());
    let joiner = Joiner::new(records.clone());
    let mut join = joiner.join(&host, &wrong_secret(&host.code));
    // The events end once the flow has.
    assert_eq!(
        drain(&mut join).await.last(),
        Some(&DirectJoinEvent::Ended(DirectEnd::CodeFailed {
            attempts_left: 4
        }))
    );
    let joined = within("wrong secret", join.finish()).await.unwrap();
    assert_eq!(joined.end, DirectEnd::CodeFailed { attempts_left: 4 });
    assert_eq!(ledger(&*records, &host.code), Some(4));
    assert!(host.logged("attempts_left:4"));

    let other = if host.code.starts_with("0000") {
        "0001"
    } else {
        "0000"
    };
    let code = format!("{other}{}", &host.code[4..]);
    let join = joiner.join(&host, &code);
    let joined = within("wrong lookup", join.finish()).await.unwrap();
    assert_eq!(
        joined.end,
        DirectEnd::Closed(Some(ErrorCode::InvitationInvalid))
    );
    assert!(host.logged("miss_hold"));
    assert_eq!(ledger(&*records, &code), None);
    assert!(joiner.pins.stored.lock().unwrap().is_empty());
}

/// Two far ends with the typed lookup and new keys each time draw from the
/// same ledger: the count is per typed lookup, not per key.
#[tokio::test]
async fn far_ends_that_change_keys_share_one_ledger() {
    let code = "K7QM-2XPA-9RTE";
    let a = TestHost::start(
        new_signer(),
        Some(code),
        mousse_net_core::PROTOCOL_MINOR_VERSION,
    )
    .await;
    let b = TestHost::start(
        new_signer(),
        Some(code),
        mousse_net_core::PROTOCOL_MINOR_VERSION,
    )
    .await;
    assert_ne!(a.identity, b.identity);
    let records: Arc<dyn DirectRecords> = Arc::new(MemoryDirectRecords::default());
    let joiner = Joiner::new(records.clone());
    let wrong = wrong_secret(code);
    let first = within("try a", joiner.join(&a, &wrong).finish())
        .await
        .unwrap();
    assert_eq!(first.end, DirectEnd::CodeFailed { attempts_left: 4 });
    let second = within("try b", joiner.join(&b, &wrong).finish())
        .await
        .unwrap();
    assert_eq!(second.end, DirectEnd::CodeFailed { attempts_left: 3 });
    assert_eq!(ledger(&*records, code), Some(3));
}

/// A far end showing this device's own key ends the flow before this
/// device's certificate goes out.
#[tokio::test]
async fn its_own_device_is_refused_before_its_certificate_goes_out() {
    let signer = new_signer();
    let host = TestHost::start(
        signer.clone(),
        None,
        mousse_net_core::PROTOCOL_MINOR_VERSION,
    )
    .await;
    let joiner = Joiner::with_signer(signer, Arc::new(MemoryDirectRecords::default()));
    let joined = within("own device", joiner.join(&host, &host.code).finish())
        .await
        .unwrap();
    assert_eq!(joined.end, DirectEnd::OwnDevice);
}

/// A host older than the oldest minor this build speaks cannot pair this
/// way: the joiner needs the host updated, and nothing is debited.
#[tokio::test]
async fn an_older_host_needs_an_update() {
    let host = TestHost::start(
        new_signer(),
        None,
        mousse_net_core::OLDEST_MINOR_VERSION - 1,
    )
    .await;
    let records: Arc<dyn DirectRecords> = Arc::new(MemoryDirectRecords::default());
    let joiner = Joiner::new(records.clone());
    let joined = within("older host", joiner.join(&host, &host.code).finish())
        .await
        .unwrap();
    assert_eq!(joined.end, DirectEnd::NeedsUpdate);
    assert_eq!(ledger(&*records, &host.code), None);
}

/// `PAIRED` is lost and the app quits; after a restart the kept pending
/// record is recovered with no code, and the host's answer pairs it.
#[tokio::test]
async fn a_lost_paired_is_learned_by_recovery_after_a_restart() {
    let host = TestHost::start(new_signer(), None, mousse_net_core::PROTOCOL_MINOR_VERSION).await;
    let (records, dir) = disk("direct-lost");
    let joiner = Joiner::new(records.clone());
    let mut join = joiner.join(&host, &host.code);
    assert_eq!(next(&mut join).await, DirectJoinEvent::CodePassed);
    host.state.lock().unwrap().lose_paired = true;
    host.allow(joiner.identity()).await;
    assert_eq!(next(&mut join).await, DirectJoinEvent::Away);
    // The app quits while away: what it stored stays.
    join.stop();
    assert_eq!(pending_count(&*records, &host.code), 1);
    assert!(joiner.pins.stored.lock().unwrap().is_empty());

    let again = joiner.restarted();
    let mut joins = again
        .caller
        .resume_direct(&again.setup, "laptop")
        .unwrap()
        .joins;
    assert_eq!(joins.len(), 1);
    let mut join = joins.remove(0);
    let paired = until(&mut join, |e| matches!(e, DirectJoinEvent::Paired(_))).await;
    assert!(matches!(paired, DirectJoinEvent::Paired(p) if p.identity == host.identity));
    let joined = within("recovery", join.finish()).await.unwrap();
    assert_eq!(joined.end, DirectEnd::Paired);
    assert_eq!(pending_count(&*records, &host.code), 0);
    let conn = joined.connection.unwrap();
    let _stream = within(
        "first stream",
        conn.open_stream(PriorityClass::Interactive, "app"),
    )
    .await
    .unwrap();
    wait_for("the commit", || host.logged("committed")).await;
    std::fs::remove_dir_all(dir).ok();
}

/// The connection breaks while the request waits; the owner allows while
/// the device is away, and its recovery is enrolled.
#[tokio::test]
async fn an_allow_while_away_is_claimed_by_the_recovery() {
    let host = TestHost::start(new_signer(), None, mousse_net_core::PROTOCOL_MINOR_VERSION).await;
    let records: Arc<dyn DirectRecords> = Arc::new(MemoryDirectRecords::default());
    let joiner = Joiner::new(records.clone());
    let mut join = joiner.join(&host, &host.code);
    assert_eq!(next(&mut join).await, DirectJoinEvent::CodePassed);
    wait_for("the request", || host.logged("approval:")).await;
    host.break_all();
    assert_eq!(next(&mut join).await, DirectJoinEvent::Away);
    wait_for("the request away", || host.logged("approval:Away")).await;
    host.allow(joiner.identity()).await;
    let joined = within("claim", join.finish()).await.unwrap();
    assert_eq!(joined.end, DirectEnd::Paired);
    assert_eq!(joiner.pins.stored.lock().unwrap().len(), 1);
    assert!(host.logged("enrolled"));
}

/// A cancel while connected: the abort and the close reach the host, which
/// ends the request; the record stays until a recovery hears the answer.
#[tokio::test]
async fn a_cancel_while_connected_ends_the_request() {
    let host = TestHost::start(new_signer(), None, mousse_net_core::PROTOCOL_MINOR_VERSION).await;
    let records: Arc<dyn DirectRecords> = Arc::new(MemoryDirectRecords::default());
    let joiner = Joiner::new(records.clone());
    let mut join = joiner.join(&host, &host.code);
    assert_eq!(next(&mut join).await, DirectJoinEvent::CodePassed);
    join.cancel().unwrap();
    assert_eq!(next(&mut join).await, DirectJoinEvent::Away);
    // The abort, then the close, on the connection the code passed on.
    let cancelled = ErrorCode::Cancelled.name();
    let goaway_end = format!(":{cancelled}");
    wait_for("the cancel's GOAWAY", || {
        host.log()
            .iter()
            .any(|l| l.starts_with("goaway:") && l.ends_with(&goaway_end))
    })
    .await;
    let log = host.log();
    let goaway = log
        .iter()
        .position(|l| l.starts_with("goaway:") && l.ends_with(&goaway_end))
        .unwrap();
    let conn = log[goaway]
        .strip_prefix("goaway:")
        .and_then(|l| l.strip_suffix(&goaway_end))
        .unwrap();
    let abort = log
        .iter()
        .position(|l| *l == format!("abort:{conn}:{cancelled}"));
    assert!(abort.is_some_and(|a| a < goaway), "{log:?}");
    assert!(host.logged("approval_ended:Cancelled"), "{log:?}");
    let joined = within("cancel", join.finish()).await.unwrap();
    assert_eq!(joined.end, DirectEnd::Closed(Some(ErrorCode::Cancelled)));
    assert_eq!(pending_count(&*records, &host.code), 0);
    assert!(joiner.pins.stored.lock().unwrap().is_empty());
}

/// A cancel while away is stored first, then delivered by the recovery.
#[tokio::test]
async fn a_cancel_while_away_reaches_the_host_with_the_recovery() {
    let host = TestHost::start(new_signer(), None, mousse_net_core::PROTOCOL_MINOR_VERSION).await;
    let records: Arc<dyn DirectRecords> = Arc::new(MemoryDirectRecords::default());
    let joiner = Joiner::new(records.clone());
    let mut join = joiner.join(&host, &host.code);
    assert_eq!(next(&mut join).await, DirectJoinEvent::CodePassed);
    wait_for("the request", || host.logged("approval:")).await;
    host.break_all();
    assert_eq!(next(&mut join).await, DirectJoinEvent::Away);
    join.cancel().unwrap();
    assert!(pending_at(&*records, &host).unwrap().cancelled);
    let joined = within("cancel away", join.finish()).await.unwrap();
    assert_eq!(joined.end, DirectEnd::Closed(Some(ErrorCode::Cancelled)));
    assert!(host.logged("approval_ended:Cancelled"));
    assert_eq!(pending_count(&*records, &host.code), 0);
}

/// One flow per typed lookup: a second Connect while the first holds it is
/// busy, and dials nothing.
#[tokio::test]
async fn the_hold_refuses_a_second_flow() {
    let host = TestHost::start(new_signer(), None, mousse_net_core::PROTOCOL_MINOR_VERSION).await;
    let records: Arc<dyn DirectRecords> = Arc::new(MemoryDirectRecords::default());
    let joiner = Joiner::new(records.clone());
    let mut first = joiner.join(&host, &host.code);
    assert_eq!(next(&mut first).await, DirectJoinEvent::CodePassed);
    let handshakes = host.state.lock().unwrap().handshakes;
    let second = within("second", joiner.join(&host, &host.code).finish())
        .await
        .unwrap();
    assert_eq!(second.end, DirectEnd::Busy);
    assert_eq!(host.state.lock().unwrap().handshakes, handshakes);
    first.stop();
}

/// Where a crash can stop the joiner: a record store whose `n`th write
/// lands and then reports a failure, as a process that stopped right after
/// the write would leave it; nothing that waited for it goes out.
struct CrashAfter {
    inner: Arc<dyn DirectRecords>,
    writes_left: Mutex<usize>,
}

impl CrashAfter {
    fn landed(&self) -> Result<(), NetError> {
        let mut left = self.writes_left.lock().unwrap();
        if *left == 0 {
            return Ok(());
        }
        *left -= 1;
        if *left == 0 {
            return Err(NetError::Store("stopped after the write".into()));
        }
        Ok(())
    }
}

impl DirectRecords for CrashAfter {
    fn hold(
        &self,
        lookup: &DirectLookup,
    ) -> Result<Option<mousse_net_io::store::FlowHold>, NetError> {
        self.inner.hold(lookup)
    }

    fn load(
        &self,
        lookup: &DirectLookup,
        address: &DirectAddress,
    ) -> Result<
        (
            Option<mousse_net_core::pairing::DirectLedger>,
            Option<DirectPending>,
        ),
        NetError,
    > {
        self.inner.load(lookup, address)
    }

    fn swap_ledger(
        &self,
        expected: Option<&mousse_net_core::pairing::DirectLedger>,
        record: &mousse_net_core::pairing::DirectLedger,
    ) -> Result<(), NetError> {
        self.inner.swap_ledger(expected, record)?;
        self.landed()
    }

    fn swap_pending(
        &self,
        lookup: &DirectLookup,
        address: &mousse_net_core::pairing::DirectAddress,
        expected: Option<&mousse_net_core::pairing::DirectPending>,
        record: Option<&mousse_net_core::pairing::DirectPending>,
    ) -> Result<(), NetError> {
        self.inner.swap_pending(lookup, address, expected, record)?;
        self.landed()
    }

    fn pending_slots(&self) -> Result<mousse_net_io::PendingSlots, NetError> {
        self.inner.pending_slots()
    }
}

/// Crash points, each followed by a restart over the same store:
/// - after the debit, before `msg_a`: the debit stays, nothing is pending;
/// - after the pending record, before `msg_c`: the recovery learns that the
///   host never had the confirmation (`not_received`);
/// - after `PAIRED`, when the pin cannot be stored: the record stays, and
///   the recovery pairs again from the host's grant.
#[tokio::test]
async fn crash_points_leave_what_a_restart_needs() {
    // After the debit.
    let host = TestHost::start(new_signer(), None, mousse_net_core::PROTOCOL_MINOR_VERSION).await;
    let (store, dir) = disk("direct-crash-1");
    let crash: Arc<dyn DirectRecords> = Arc::new(CrashAfter {
        inner: store.clone(),
        writes_left: Mutex::new(1),
    });
    let joiner = Joiner::new(crash);
    let joined = within("crash 1", joiner.join(&host, &host.code).finish())
        .await
        .unwrap();
    assert_eq!(
        joined.end,
        DirectEnd::Closed(Some(ErrorCode::InternalError))
    );
    assert_eq!(ledger(&*store, &host.code), Some(4));
    assert_eq!(pending_count(&*store, &host.code), 0);
    assert!(
        !host.logged("attempts_left"),
        "msg_a went out: {:?}",
        host.log()
    );
    std::fs::remove_dir_all(dir).ok();

    // After the pending record.
    let host = TestHost::start(new_signer(), None, mousse_net_core::PROTOCOL_MINOR_VERSION).await;
    let (store, dir) = disk("direct-crash-2");
    let crash: Arc<dyn DirectRecords> = Arc::new(CrashAfter {
        inner: store.clone(),
        writes_left: Mutex::new(2),
    });
    let joiner = Joiner::new(crash);
    let joined = within("crash 2", joiner.join(&host, &host.code).finish())
        .await
        .unwrap();
    assert_eq!(
        joined.end,
        DirectEnd::Closed(Some(ErrorCode::InternalError))
    );
    assert_eq!(pending_count(&*store, &host.code), 1);
    assert!(!host.logged("approval"), "msg_c went out: {:?}", host.log());
    let again = Joiner::with_signer(joiner.signer.clone(), store.clone());
    let mut joins = again
        .caller
        .resume_direct(&again.setup, "laptop")
        .unwrap()
        .joins;
    let joined = within("recovery 2", joins.remove(0).finish())
        .await
        .unwrap();
    assert_eq!(joined.end, DirectEnd::NotReceived { attempts_left: 4 });
    assert_eq!(pending_count(&*store, &host.code), 0);
    std::fs::remove_dir_all(dir).ok();

    // The pin cannot be stored.
    let host = TestHost::start(new_signer(), None, mousse_net_core::PROTOCOL_MINOR_VERSION).await;
    let (store, dir) = disk("direct-crash-3");
    let joiner = Joiner::new(store.clone());
    joiner.pins.fail.store(true, Ordering::SeqCst);
    let mut join = joiner.join(&host, &host.code);
    assert_eq!(next(&mut join).await, DirectJoinEvent::CodePassed);
    host.allow(joiner.identity()).await;
    let joined = within("pin fails", join.finish()).await.unwrap();
    assert_eq!(
        joined.end,
        DirectEnd::Closed(Some(ErrorCode::InternalError))
    );
    assert_eq!(pending_count(&*store, &host.code), 1);
    assert!(joiner.pins.stored.lock().unwrap().is_empty());
    let again = joiner.restarted();
    let mut joins = again
        .caller
        .resume_direct(&again.setup, "laptop")
        .unwrap()
        .joins;
    let joined = within("recovery 3", joins.remove(0).finish())
        .await
        .unwrap();
    assert_eq!(joined.end, DirectEnd::Paired);
    assert_eq!(joiner.pins.stored.lock().unwrap().len(), 1);
    assert_eq!(pending_count(&*store, &host.code), 0);
    std::fs::remove_dir_all(dir).ok();
}

/// A host that never answers `JOIN_DIRECT`: after the answer wait (8.2,
/// 3 s here) the joiner closes with `NOT_AUTHORIZED`, and nothing is
/// debited.
#[tokio::test]
async fn an_unanswered_join_direct_times_out() {
    let host = TestHost::start(new_signer(), None, mousse_net_core::PROTOCOL_MINOR_VERSION).await;
    host.state.lock().unwrap().silent = true;
    let records: Arc<dyn DirectRecords> = Arc::new(MemoryDirectRecords::default());
    let joiner = Joiner::new(records.clone());
    let joined = within("answer wait", joiner.join(&host, &host.code).finish())
        .await
        .unwrap();
    assert_eq!(
        joined.end,
        DirectEnd::Closed(Some(ErrorCode::NotAuthorized))
    );
    assert!(host.logged("unanswered"));
    assert_eq!(ledger(&*records, &host.code), None);
}

/// Two kept pending records under one typed lookup (two addresses): at
/// startup both are recovered. One flow holds the lookup at a time; the
/// other tries again with backoff, and both pair.
#[tokio::test]
async fn startup_recovers_every_kept_record_one_flow_at_a_time() {
    let code = "K7QM-2XPA-9RTE";
    let a = TestHost::start(
        new_signer(),
        Some(code),
        mousse_net_core::PROTOCOL_MINOR_VERSION,
    )
    .await;
    let b = TestHost::start(
        new_signer(),
        Some(code),
        mousse_net_core::PROTOCOL_MINOR_VERSION,
    )
    .await;
    let (records, dir) = disk("direct-two");
    let joiner = Joiner::new(records.clone());
    for host in [&a, &b] {
        let mut join = joiner.join(host, code);
        assert_eq!(next(&mut join).await, DirectJoinEvent::CodePassed);
        wait_for("the request", || host.logged("approval:")).await;
        host.break_all();
        assert_eq!(next(&mut join).await, DirectJoinEvent::Away);
        join.stop();
        wait_for("the request away", || host.logged("approval:Away")).await;
        host.allow(joiner.identity()).await;
    }
    assert_eq!(pending_count(&*records, code), 2);
    let again = joiner.restarted();
    let joins = again
        .caller
        .resume_direct(&again.setup, "laptop")
        .unwrap()
        .joins;
    assert_eq!(joins.len(), 2);
    for join in joins {
        let joined = within("recovery", join.finish()).await.unwrap();
        assert_eq!(joined.end, DirectEnd::Paired);
    }
    assert_eq!(pending_count(&*records, code), 0);
    assert_eq!(joiner.pins.stored.lock().unwrap().len(), 2);
    std::fs::remove_dir_all(dir).ok();
}

/// At startup a damaged record stops only its own flow: that flow fails and
/// its events end, and a healthy record under the same lookup is still
/// recovered and pairs. A file kept as a pending record whose name does
/// not read is reported.
#[tokio::test]
async fn a_damaged_record_stops_only_its_own_recovery() {
    let host = TestHost::start(new_signer(), None, mousse_net_core::PROTOCOL_MINOR_VERSION).await;
    let (records, dir) = disk("direct-damaged");
    let joiner = Joiner::new(records.clone());
    let mut join = joiner.join(&host, &host.code);
    assert_eq!(next(&mut join).await, DirectJoinEvent::CodePassed);
    wait_for("the request", || host.logged("approval:")).await;
    host.break_all();
    assert_eq!(next(&mut join).await, DirectJoinEvent::Away);
    join.stop();
    wait_for("the request away", || host.logged("approval:Away")).await;
    host.allow(joiner.identity()).await;
    // A record under the same lookup, at another address, that does not
    // read; and a file whose name does not read.
    let lookup = DirectLookup::from_canonical(&host.code[..4]).unwrap();
    let store = DirectRecordStore::in_dir(&dir);
    let damaged = store.pending_path(
        &lookup,
        &DirectAddress::parse("192.168.1.20:47100").unwrap(),
    );
    std::fs::write(&damaged, b"junk").unwrap();
    let misnamed = damaged.with_file_name(format!("{}-zz.pending", lookup.as_str()));
    std::fs::write(&misnamed, b"junk").unwrap();

    let again = joiner.restarted();
    let resumed = again.caller.resume_direct(&again.setup, "laptop").unwrap();
    assert_eq!(resumed.unreadable.len(), 1);
    let joins = resumed.joins;
    assert_eq!(joins.len(), 2);
    let (mut failed, mut paired) = (0, 0);
    for mut join in joins {
        let events = drain(&mut join).await;
        match within("recovery", join.finish()).await {
            Err(_) => {
                assert_eq!(events, Vec::new());
                failed += 1;
            }
            Ok(joined) => {
                assert_eq!(joined.end, DirectEnd::Paired);
                assert_eq!(
                    events.last(),
                    Some(&DirectJoinEvent::Ended(DirectEnd::Paired))
                );
                paired += 1;
            }
        }
    }
    assert_eq!((failed, paired), (1, 1));
    assert_eq!(pending_at(&*records, &host), None);
    // The damaged record and the misnamed file are left as they are.
    assert!(damaged.exists() && misnamed.exists());
    std::fs::remove_dir_all(dir).ok();
}

/// A recovery is pinned to the stored host key: when another device now
/// answers at the stored address, this device's certificate never reaches
/// it, and the pending record stays.
#[tokio::test]
async fn a_recovery_never_shows_its_certificate_to_another_key_at_the_address() {
    let host = TestHost::start(new_signer(), None, mousse_net_core::PROTOCOL_MINOR_VERSION).await;
    let (records, dir) = disk("direct-moved");
    let joiner = Joiner::new(records.clone());
    let mut join = joiner.join(&host, &host.code);
    assert_eq!(next(&mut join).await, DirectJoinEvent::CodePassed);
    wait_for("the request", || host.logged("approval:")).await;
    join.stop();
    let (addr, code) = (host.addr, host.code.clone());
    drop(host);
    let other = TestHost::start_at(addr, new_signer()).await;

    let again = joiner.restarted();
    let mut joins = again
        .caller
        .resume_direct(&again.setup, "laptop")
        .unwrap()
        .joins;
    assert_eq!(joins.len(), 1);
    let mut join = joins.remove(0);
    assert_eq!(next(&mut join).await, DirectJoinEvent::Away);
    wait_for("the refused handshake", || {
        other.state.lock().unwrap().refused_handshakes > 0
    })
    .await;
    assert_eq!(other.state.lock().unwrap().handshakes, 0);
    assert_eq!(pending_count(&*records, &code), 1);
    join.stop();
    std::fs::remove_dir_all(dir).ok();
}

/// A first contact joins the host's session only once it pairs: a Connect
/// that fails leaves a path this device already has to that host alone.
#[tokio::test]
async fn a_first_contact_displaces_no_path_unless_it_pairs() {
    let host = TestHost::start(new_signer(), None, mousse_net_core::PROTOCOL_MINOR_VERSION).await;
    let joiner = Joiner::new(Arc::new(MemoryDirectRecords::default()));
    let pipe = tokio::net::TcpStream::connect(host.addr).await.unwrap();
    let path = within(
        "the existing path",
        joiner.caller.connect(pipe, host.identity),
    )
    .await
    .unwrap();
    let joined = within(
        "wrong secret",
        joiner.join(&host, &wrong_secret(&host.code)).finish(),
    )
    .await
    .unwrap();
    assert_eq!(joined.end, DirectEnd::CodeFailed { attempts_left: 4 });
    // The existing path's own close is the next thing the host hears from
    // it; a path the Connect displaced would have closed with
    // PATH_REPLACED before.
    path.close(ErrorCode::NoError);
    let no_error = format!(":{}", ErrorCode::NoError.name());
    wait_for("the path's own close", || {
        host.log()
            .iter()
            .any(|l| l.starts_with("goaway:") && l.ends_with(&no_error))
    })
    .await;
    let replaced = format!(":{}", ErrorCode::PathReplaced.name());
    assert!(
        !host.log().iter().any(|l| l.ends_with(&replaced)),
        "{:?}",
        host.log()
    );
}

/// A cancel made right after startup, before the recovery has loaded
/// anything, is taken: once the records are loaded the recovery marks its
/// record cancelled.
#[tokio::test(flavor = "current_thread")]
async fn a_cancel_right_after_startup_is_taken() {
    let records: Arc<dyn DirectRecords> = Arc::new(MemoryDirectRecords::default());
    let lookup = DirectLookup::from_canonical("K7QM").unwrap();
    // Nobody listens here: the recovery's dial fails, and it stays away.
    let free = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = DirectAddress::parse(&free.local_addr().unwrap().to_string()).unwrap();
    drop(free);
    let kept = DirectPending {
        lookup: lookup.clone(),
        host: *CertManager::new(new_signer(), Arc::new(SystemClock::new()))
            .current()
            .unwrap()
            .identity(),
        invitation: InvitationId([7; 16]),
        address: address.clone(),
        verified_at: UnixTime(1_790_000_000),
        cancelled: false,
        attempt: AttemptId([5; 16]),
    };
    records
        .swap_pending(&lookup, &address, None, Some(&kept))
        .unwrap();
    let joiner = Joiner::new(records.clone());
    let mut resumed = joiner
        .caller
        .resume_direct(&joiner.setup, "laptop")
        .unwrap();
    let join = resumed.joins.remove(0);
    // Before the task has run at all.
    join.cancel().unwrap();
    wait_for("the cancel marked", || {
        records
            .load(&lookup, &address)
            .unwrap()
            .1
            .is_some_and(|p| p.cancelled)
    })
    .await;
    join.stop();
}

/// A record store that panics when it loads.
#[derive(Default)]
struct PanicsOnLoad(MemoryDirectRecords);

impl DirectRecords for PanicsOnLoad {
    fn hold(
        &self,
        lookup: &DirectLookup,
    ) -> Result<Option<mousse_net_io::store::FlowHold>, NetError> {
        self.0.hold(lookup)
    }

    fn load(
        &self,
        _lookup: &DirectLookup,
        _address: &DirectAddress,
    ) -> Result<
        (
            Option<mousse_net_core::pairing::DirectLedger>,
            Option<DirectPending>,
        ),
        NetError,
    > {
        panic!("the store failed to load");
    }

    fn swap_ledger(
        &self,
        expected: Option<&mousse_net_core::pairing::DirectLedger>,
        record: &mousse_net_core::pairing::DirectLedger,
    ) -> Result<(), NetError> {
        self.0.swap_ledger(expected, record)
    }

    fn swap_pending(
        &self,
        lookup: &DirectLookup,
        address: &DirectAddress,
        expected: Option<&DirectPending>,
        record: Option<&DirectPending>,
    ) -> Result<(), NetError> {
        self.0.swap_pending(lookup, address, expected, record)
    }

    fn pending_slots(&self) -> Result<mousse_net_io::PendingSlots, NetError> {
        self.0.pending_slots()
    }
}

/// The event stream ends even when the flow's task panics.
#[tokio::test]
async fn the_events_end_when_the_flow_panics() {
    let joiner = Joiner::new(Arc::new(PanicsOnLoad::default()));
    let mut join = joiner
        .caller
        .join_direct(&joiner.setup, "127.0.0.1:1", "K7QM-2XPA-9RTE", "laptop")
        .unwrap();
    assert_eq!(drain(&mut join).await, Vec::new());
    assert!(within("the panic", join.finish()).await.is_err());
}

/// A record store whose pending-record writes fail once `failing` is set:
/// a disk that stops taking writes.
struct FailPending {
    inner: Arc<dyn DirectRecords>,
    failing: AtomicBool,
    /// Holds and loads fail too (a store that no longer reads).
    reads_failing: AtomicBool,
}

impl FailPending {
    fn over(inner: Arc<dyn DirectRecords>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            failing: AtomicBool::new(false),
            reads_failing: AtomicBool::new(false),
        })
    }

    fn reads(&self) -> Result<(), NetError> {
        if self.reads_failing.load(Ordering::SeqCst) {
            return Err(NetError::Store("the record does not read".into()));
        }
        Ok(())
    }
}

impl DirectRecords for FailPending {
    fn hold(
        &self,
        lookup: &DirectLookup,
    ) -> Result<Option<mousse_net_io::store::FlowHold>, NetError> {
        self.reads()?;
        self.inner.hold(lookup)
    }

    fn load(
        &self,
        lookup: &DirectLookup,
        address: &DirectAddress,
    ) -> Result<
        (
            Option<mousse_net_core::pairing::DirectLedger>,
            Option<DirectPending>,
        ),
        NetError,
    > {
        self.reads()?;
        self.inner.load(lookup, address)
    }

    fn swap_ledger(
        &self,
        expected: Option<&mousse_net_core::pairing::DirectLedger>,
        record: &mousse_net_core::pairing::DirectLedger,
    ) -> Result<(), NetError> {
        self.inner.swap_ledger(expected, record)
    }

    fn swap_pending(
        &self,
        lookup: &DirectLookup,
        address: &DirectAddress,
        expected: Option<&DirectPending>,
        record: Option<&DirectPending>,
    ) -> Result<(), NetError> {
        if self.failing.load(Ordering::SeqCst) {
            return Err(NetError::Store("the disk is full".into()));
        }
        self.inner.swap_pending(lookup, address, expected, record)
    }

    fn pending_slots(&self) -> Result<mousse_net_io::PendingSlots, NetError> {
        self.inner.pending_slots()
    }
}

/// A cancel whose mark cannot be stored is not confirmed: the flow ends
/// with its record unmarked, and says so, so the person is never told the
/// join was cancelled when a crossing Allow could still pair it.
#[tokio::test]
async fn a_cancel_that_cannot_be_stored_is_not_confirmed() {
    let host = TestHost::start(new_signer(), None, mousse_net_core::PROTOCOL_MINOR_VERSION).await;
    let memory: Arc<dyn DirectRecords> = Arc::new(MemoryDirectRecords::default());
    let records = FailPending::over(memory.clone());
    let joiner = Joiner::new(records.clone());
    let mut join = joiner.join(&host, &host.code);
    assert_eq!(next(&mut join).await, DirectJoinEvent::CodePassed);
    records.failing.store(true, Ordering::SeqCst);
    let cancel = join.cancel().unwrap();
    assert_eq!(
        within("the cancel's outcome", cancel.confirmed()).await,
        Err(mousse_net_io::DirectCancelFailed::NotRecorded)
    );
    assert!(!pending_at(&*memory, &host).unwrap().cancelled);
    let joined = within("the end", join.finish()).await.unwrap();
    assert_eq!(
        joined.end,
        DirectEnd::Closed(Some(ErrorCode::InternalError))
    );
}

/// A cancel while away whose lookup another flow holds is kept, not
/// dropped: it is confirmed only once a later recovery has the hold and
/// stores the mark, and the host then hears it.
#[tokio::test]
async fn a_cancel_while_away_outlasts_a_busy_hold() {
    let host = TestHost::start(new_signer(), None, mousse_net_core::PROTOCOL_MINOR_VERSION).await;
    let records: Arc<dyn DirectRecords> = Arc::new(MemoryDirectRecords::default());
    let joiner = Joiner::new(records.clone());
    let mut join = joiner.join(&host, &host.code);
    assert_eq!(next(&mut join).await, DirectJoinEvent::CodePassed);
    wait_for("the request", || host.logged("approval:")).await;
    // Another flow takes the lookup as soon as this one gives it back.
    let lookup = DirectLookup::from_canonical(&host.code[..4]).unwrap();
    let held = Arc::new(Mutex::new(None));
    let taker = {
        let (records, lookup, held) = (records.clone(), lookup.clone(), held.clone());
        tokio::spawn(async move {
            loop {
                if let Ok(Some(hold)) = records.hold(&lookup) {
                    *held.lock().unwrap() = Some(hold);
                    return;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
    };
    host.break_all();
    assert_eq!(next(&mut join).await, DirectJoinEvent::Away);
    within("the other flow's hold", taker).await.unwrap();
    let cancel = join.cancel().unwrap();
    let outcome = tokio::spawn(cancel.confirmed());
    // Several recoveries are refused the hold meanwhile.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        !outcome.is_finished(),
        "confirmed while another flow held the lookup"
    );
    assert!(!pending_at(&*records, &host).unwrap().cancelled);
    held.lock().unwrap().take();
    assert_eq!(
        within("the cancel's outcome", outcome).await.unwrap(),
        Ok(())
    );
    let joined = within("the end", join.finish()).await.unwrap();
    assert_eq!(joined.end, DirectEnd::Closed(Some(ErrorCode::Cancelled)));
    assert!(host.logged("approval_ended:Cancelled"));
    assert!(joiner.pins.stored.lock().unwrap().is_empty());
}

/// Names resolve to what the test says, in that order; with no answer a
/// name does not resolve. It counts the lookups. While `parked`, a lookup
/// never answers.
#[derive(Default)]
struct StubResolver {
    answer: Mutex<Vec<SocketAddr>>,
    asked: AtomicUsize,
    parked: AtomicBool,
}

impl StubResolver {
    fn answering(addrs: &[SocketAddr]) -> Arc<Self> {
        let r = Arc::new(Self::default());
        *r.answer.lock().unwrap() = addrs.to_vec();
        r
    }
}

impl Resolver for StubResolver {
    fn resolve<'a>(&'a self, _name: &'a str, _port: u16) -> ResolveFuture<'a> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        let answer = self.answer.lock().unwrap().clone();
        let parked = self.parked.load(Ordering::SeqCst);
        Box::pin(async move {
            if parked {
                std::future::pending::<()>().await;
            }
            if answer.is_empty() {
                Err(NetError::Refused("no such name".into()))
            } else {
                Ok(answer)
            }
        })
    }
}

/// A loopback port nothing listens on: a dial there fails at TCP.
async fn closed_port() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    drop(l);
    addr
}

/// A loopback port that accepts and closes at once: TCP works, TLS does
/// not (not Mousse). It counts the connections it took.
struct NotMousse {
    addr: SocketAddr,
    taken: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for NotMousse {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn not_mousse() -> NotMousse {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let taken = Arc::new(AtomicUsize::new(0));
    let counted = taken.clone();
    let task = tokio::spawn(async move {
        while let Ok((sock, _)) = l.accept().await {
            counted.fetch_add(1, Ordering::SeqCst);
            drop(sock);
        }
    });
    NotMousse { addr, taken, task }
}

/// A loopback port where a build of the next major version answers: its
/// TLS offers and accepts only `mousse/2`.
#[cfg(debug_assertions)]
async fn next_major() -> NotMousse {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let taken = Arc::new(AtomicUsize::new(0));
    let counted = taken.clone();
    let clock = Arc::new(mousse_net_io::ManualClock::new());
    let cert = mousse_net_io::certs::CertManager::new(new_signer(), clock.clone())
        .current()
        .unwrap();
    let task = tokio::spawn(async move {
        while let Ok((sock, _)) = l.accept().await {
            counted.fetch_add(1, Ordering::SeqCst);
            let policy = mousse_net_io::TlsPolicy::default().with_alpn(b"mousse/2");
            let _ = mousse_net_io::tls::accept(sock, &cert, clock.clone(), policy).await;
        }
    });
    NotMousse { addr, taken, task }
}

/// A Mousse of another major version at an address the dial tried says
/// "needs update", over "not Mousse" and "unreachable" at others.
#[cfg(debug_assertions)]
#[tokio::test]
async fn another_major_at_an_address_tells_the_person_to_update() {
    let closed = closed_port().await;
    let junk = not_mousse().await;
    let next = next_major().await;
    for answer in [vec![next.addr], vec![junk.addr, next.addr, closed]] {
        let records: Arc<dyn DirectRecords> = Arc::new(MemoryDirectRecords::default());
        let joiner = Joiner::resolving(records.clone(), StubResolver::answering(&answer));
        let joined = within("the failure", join_name(&joiner, "ABCD-EFGH-JKMN").finish())
            .await
            .unwrap();
        assert_eq!(
            joined.dial,
            Some(mousse_net_io::DirectDialFailure::NeedsUpdate),
            "{answer:?}"
        );
        assert_eq!(ledger(records.as_ref(), "ABCD-EFGH-JKMN"), None);
    }
}

/// Join `name` (port 47100) with `code` through `joiner`'s resolver.
fn join_name(joiner: &Joiner, code: &str) -> DirectJoin {
    joiner
        .caller
        .join_direct(&joiner.setup, "desk.test:47100", code, "laptop")
        .unwrap()
}

/// A typed name is resolved, and what it resolves to is tried in order,
/// each address once: a TCP failure and a TLS failure move on to the next,
/// and the first that answers as Mousse runs the one attempt. The record
/// is kept at the name; the address kept as an owner route is the one the
/// verified connection reached.
#[tokio::test]
async fn a_name_tries_its_addresses_in_order_and_spends_one_attempt() {
    let host = TestHost::start(new_signer(), None, mousse_net_core::PROTOCOL_MINOR_VERSION).await;
    let closed = closed_port().await;
    let junk = not_mousse().await;
    let resolver = StubResolver::answering(&[closed, junk.addr, closed, junk.addr, host.addr]);
    let records: Arc<dyn DirectRecords> = Arc::new(MemoryDirectRecords::default());
    let joiner = Joiner::resolving(records.clone(), resolver.clone());
    let mut join = joiner
        .caller
        .join_direct(&joiner.setup, "Desk.Test:47100", &host.code, "laptop")
        .unwrap();
    assert_eq!(next(&mut join).await, DirectJoinEvent::CodePassed);
    let lookup = DirectLookup::from_canonical(&host.code[..4]).unwrap();
    let at_name = DirectAddress::parse("desk.test:47100").unwrap();
    assert!(records.load(&lookup, &at_name).unwrap().1.is_some());
    host.allow(joiner.identity()).await;
    let paired = until(&mut join, |e| matches!(e, DirectJoinEvent::Paired(_))).await;
    let DirectJoinEvent::Paired(paired) = paired else {
        unreachable!()
    };
    assert_eq!(paired.address, DirectAddress::from_socket(host.addr));
    assert_eq!(
        joiner.pins.stored.lock().unwrap()[0].address,
        DirectAddress::from_socket(host.addr)
    );
    let joined = within("the end", join.finish()).await.unwrap();
    assert_eq!(joined.end, DirectEnd::Paired);
    assert_eq!(ledger(records.as_ref(), &host.code), Some(4), "one attempt");
    assert_eq!(resolver.asked.load(Ordering::SeqCst), 1);
    // Each address once: listed twice before the host, the non-Mousse port
    // was dialled once.
    assert_eq!(junk.taken.load(Ordering::SeqCst), 1);
}

/// The one attempt is the first host whose TLS succeeds: when that host
/// refuses the code, the flow ends there, and another Mousse host the
/// name resolves to is never dialled.
#[tokio::test]
async fn a_name_whose_first_host_refuses_the_code_tries_no_other() {
    let code = "K7QM-2XPA-9RTE";
    let refuses = TestHost::start(
        new_signer(),
        Some(&wrong_secret(code)),
        mousse_net_core::PROTOCOL_MINOR_VERSION,
    )
    .await;
    let other = TestHost::start(
        new_signer(),
        Some(code),
        mousse_net_core::PROTOCOL_MINOR_VERSION,
    )
    .await;
    let records: Arc<dyn DirectRecords> = Arc::new(MemoryDirectRecords::default());
    let resolver = StubResolver::answering(&[refuses.addr, other.addr]);
    let joiner = Joiner::resolving(records.clone(), resolver);
    let joined = within("the refusal", join_name(&joiner, code).finish())
        .await
        .unwrap();
    assert_eq!(joined.end, DirectEnd::CodeFailed { attempts_left: 4 });
    assert_eq!(ledger(records.as_ref(), code), Some(4), "one attempt");
    let handshakes = other.state.lock().unwrap().handshakes;
    assert_eq!(handshakes, 0, "{:?}", other.log());
}

/// Addresses the policy refuses do not count toward a name's address cap:
/// a host after more refused addresses than the cap is still dialled.
#[tokio::test]
async fn refused_addresses_do_not_use_up_a_names_tries() {
    let host = TestHost::start(new_signer(), None, mousse_net_core::PROTOCOL_MINOR_VERSION).await;
    let cap = limits().io().direct_name_addresses() as u8;
    let mut answer: Vec<SocketAddr> = (1..=cap + 1)
        .map(|i| SocketAddr::from(([192, 0, 2, i], 7443)))
        .collect();
    answer.push(host.addr);
    let records: Arc<dyn DirectRecords> = Arc::new(MemoryDirectRecords::default());
    let joiner = Joiner::resolving(records, StubResolver::answering(&answer));
    let mut join = join_name(&joiner, &host.code);
    assert_eq!(next(&mut join).await, DirectJoinEvent::CodePassed);
    join.stop();
}

/// A failed name dial reports what happened at an address it tried: a
/// refused address after it does not turn "unreachable" or "not Mousse"
/// into "forbidden", and "not Mousse" tells more than "unreachable".
#[tokio::test]
async fn a_name_dial_reports_the_failure_of_an_address_it_tried() {
    let closed = closed_port().await;
    let junk = not_mousse().await;
    let refused: SocketAddr = "192.0.2.1:7443".parse().unwrap();
    for (answer, why) in [
        (
            vec![closed, refused],
            mousse_net_io::DirectDialFailure::Unreachable,
        ),
        (
            vec![junk.addr, closed, refused],
            mousse_net_io::DirectDialFailure::NotMousse,
        ),
    ] {
        let records: Arc<dyn DirectRecords> = Arc::new(MemoryDirectRecords::default());
        let joiner = Joiner::resolving(records.clone(), StubResolver::answering(&answer));
        let joined = within("the failure", join_name(&joiner, "ABCD-EFGH-JKMN").finish())
            .await
            .unwrap();
        assert_eq!(joined.dial, Some(why), "{answer:?}");
        assert_eq!(ledger(records.as_ref(), "ABCD-EFGH-JKMN"), None);
    }
}

/// A name reaches exactly what a typed IP address reaches: the address
/// policy decides both. IPv4 link-local (169.254/16, a direct cable with
/// no DHCP) is a local network address and dialled either way (nothing
/// answers there, so the dial ends "unreachable"); IPv6 link-local and a
/// documentation range are refused either way.
#[tokio::test]
async fn a_name_dials_what_a_typed_address_dials() {
    let quick = Limits::DEFAULT
        .with_overrides(&[("CONNECT_TIMEOUT_MS", 300), ("DIRECT_NAME_DIAL_MS", 1_000)])
        .unwrap();
    use mousse_net_io::DirectDialFailure::{Forbidden, Unreachable};
    for (typed, why) in [
        ("169.254.77.1:9", Unreachable),
        ("[fe80::1]:9", Forbidden),
        ("192.0.2.1:9", Forbidden),
    ] {
        let at: SocketAddr = typed.parse().unwrap();
        let mut ends = Vec::new();
        for name in [false, true] {
            let records: Arc<dyn DirectRecords> = Arc::new(MemoryDirectRecords::default());
            let joiner = Joiner::with_limits(
                new_signer(),
                records,
                Some(StubResolver::answering(&[at])),
                quick,
            );
            let address = if name { "desk.test:9" } else { typed };
            let join = joiner
                .caller
                .join_direct(&joiner.setup, address, "ABCD-EFGH-JKMN", "laptop")
                .unwrap();
            let joined = within("the dial", join.finish()).await.unwrap();
            ends.push(joined.dial);
        }
        assert_eq!(ends, vec![Some(why), Some(why)], "{typed}");
    }
}

/// A cancel while the name is still being looked up ends the flow at once
/// and lets its hold go: the same name and code can be tried again right
/// away, with the first lookup still outstanding.
#[tokio::test]
async fn a_cancel_during_a_slow_lookup_frees_the_lookup_at_once() {
    let host = TestHost::start(new_signer(), None, mousse_net_core::PROTOCOL_MINOR_VERSION).await;
    let resolver = StubResolver::answering(&[host.addr]);
    resolver.parked.store(true, Ordering::SeqCst);
    let records: Arc<dyn DirectRecords> = Arc::new(MemoryDirectRecords::default());
    let joiner = Joiner::resolving(records, resolver.clone());
    let join = join_name(&joiner, &host.code);
    wait_for("the lookup", || resolver.asked.load(Ordering::SeqCst) == 1).await;
    let cancel = join.cancel().unwrap();
    within("the cancel", cancel.confirmed()).await.unwrap();
    let joined = within("the end", join.finish()).await.unwrap();
    assert_ne!(joined.end, DirectEnd::Busy);
    resolver.parked.store(false, Ordering::SeqCst);
    let mut again = join_name(&joiner, &host.code);
    assert_eq!(next(&mut again).await, DirectJoinEvent::CodePassed);
    again.stop();
}

/// A cancel landing after the driver read "connecting" but before it
/// marked that state seen still ends the flow at once: no lookup starts,
/// and the same name and code can be tried again right away.
#[tokio::test]
async fn a_cancel_landing_before_the_dial_starts_ends_the_flow_at_once() {
    let host = TestHost::start(new_signer(), None, mousse_net_core::PROTOCOL_MINOR_VERSION).await;
    let resolver = StubResolver::answering(&[host.addr]);
    resolver.parked.store(true, Ordering::SeqCst);
    let pause = Arc::new(DirectDialPause::default());
    let records: Arc<dyn DirectRecords> = Arc::new(MemoryDirectRecords::default());
    let joiner = Joiner::pausing(records, resolver.clone(), pause.clone());
    let join = join_name(&joiner, &host.code);
    within("the driver about to dial", pause.reached.notified()).await;
    let cancel = join.cancel().unwrap();
    within("the cancel", cancel.confirmed()).await.unwrap();
    pause.go.notify_one();
    let joined = within("the end", join.finish()).await.unwrap();
    assert_ne!(joined.end, DirectEnd::Busy);
    assert_eq!(resolver.asked.load(Ordering::SeqCst), 0, "no lookup");
    resolver.parked.store(false, Ordering::SeqCst);
    let mut again = join_name(&joiner, &host.code);
    within("the retry about to dial", pause.reached.notified()).await;
    pause.go.notify_one();
    assert_eq!(next(&mut again).await, DirectJoinEvent::CodePassed);
    again.stop();
}

/// While networking is paused, a typed name is not even resolved: the
/// flow ends with an error before any lookup, and nothing is spent.
#[tokio::test]
async fn a_name_is_not_resolved_while_paused() {
    let resolver = StubResolver::answering(&["192.168.1.20:47100".parse().unwrap()]);
    let records: Arc<dyn DirectRecords> = Arc::new(MemoryDirectRecords::default());
    let mut joiner = Joiner::resolving(records.clone(), resolver.clone());
    joiner.setup.may_contact = Some(Arc::new(|| false));
    let ended = within("the end", join_name(&joiner, "ABCD-EFGH-JKMN").finish()).await;
    assert!(ended.is_err(), "{ended:?}");
    assert_eq!(resolver.asked.load(Ordering::SeqCst), 0, "no lookup");
    assert_eq!(ledger(records.as_ref(), "ABCD-EFGH-JKMN"), None);
}

/// A name none of whose addresses the policy dials sends nothing and
/// spends nothing; a name that does not resolve is "not found".
#[tokio::test]
async fn a_name_that_resolves_to_nothing_dialable_sends_nothing() {
    let forbidden: Vec<SocketAddr> = vec![
        "192.0.2.1:7443".parse().unwrap(),
        "0.0.0.0:7443".parse().unwrap(),
    ];
    for (answer, why) in [
        (forbidden, mousse_net_io::DirectDialFailure::Forbidden),
        (Vec::new(), mousse_net_io::DirectDialFailure::NotFound),
    ] {
        let records: Arc<dyn DirectRecords> = Arc::new(MemoryDirectRecords::default());
        let joiner = Joiner::resolving(records.clone(), StubResolver::answering(&answer));
        let join = joiner
            .caller
            .join_direct(&joiner.setup, "desk.test:7443", "ABCD-EFGH-JKMN", "laptop")
            .unwrap();
        let joined = within("the refusal", join.finish()).await.unwrap();
        assert_eq!(joined.end, DirectEnd::Closed(None));
        assert_eq!(joined.dial, Some(why));
        assert_eq!(ledger(records.as_ref(), "ABCD-EFGH-JKMN"), None);
    }
}

/// A recovery of a record kept at a name resolves the name again and stays
/// pinned to the host key the code authenticated: after the name moved,
/// another Mousse host at its first address is skipped at TLS, and the
/// real host at the next address answers the recovery with no code.
#[tokio::test]
async fn a_recovery_at_a_name_resolves_again_and_takes_only_the_pinned_key() {
    let host = TestHost::start(new_signer(), None, mousse_net_core::PROTOCOL_MINOR_VERSION).await;
    let (records, dir) = disk("direct-name-recovery");
    let joiner = Joiner::resolving(records.clone(), StubResolver::answering(&[host.addr]));
    let mut join = joiner
        .caller
        .join_direct(&joiner.setup, "desk.test:47100", &host.code, "laptop")
        .unwrap();
    assert_eq!(next(&mut join).await, DirectJoinEvent::CodePassed);
    host.state.lock().unwrap().lose_paired = true;
    host.allow(joiner.identity()).await;
    assert_eq!(next(&mut join).await, DirectJoinEvent::Away);
    join.stop();
    assert_eq!(ledger(records.as_ref(), &host.code), Some(4));

    // The name now answers with another Mousse host first.
    let impostor = TestHost::start(
        new_signer(),
        Some(&host.code),
        mousse_net_core::PROTOCOL_MINOR_VERSION,
    )
    .await;
    let moved = StubResolver::answering(&[impostor.addr, host.addr]);
    let again = joiner.restarted_with(moved.clone());
    let mut joins = again
        .caller
        .resume_direct(&again.setup, "laptop")
        .unwrap()
        .joins;
    assert_eq!(joins.len(), 1);
    let joined = within("recovery", joins.remove(0).finish()).await.unwrap();
    assert_eq!(joined.end, DirectEnd::Paired);
    assert!(moved.asked.load(Ordering::SeqCst) >= 1, "resolved again");
    assert!(!impostor.logged("approval:"), "{:?}", impostor.log());
    assert_eq!(
        ledger(records.as_ref(), &host.code),
        Some(4),
        "no new attempt"
    );
    assert_eq!(
        joiner.pins.stored.lock().unwrap()[0].address,
        DirectAddress::from_socket(host.addr)
    );
    std::fs::remove_dir_all(dir).ok();
}

/// The address policy is applied before every Pair with IP dial: an
/// address it never dials (here a documentation range) is refused with
/// nothing sent, also when the helper's own check was skipped.
#[tokio::test]
async fn a_dial_the_policy_forbids_sends_nothing() {
    let records: Arc<dyn DirectRecords> = Arc::new(MemoryDirectRecords::default());
    let joiner = Joiner::new(records);
    let join = joiner
        .caller
        .join_direct(&joiner.setup, "192.0.2.1:7443", "ABCD-EFGH-JKMN", "laptop")
        .unwrap();
    let joined = within("the refusal", join.finish()).await.unwrap();
    assert_eq!(joined.end, DirectEnd::Closed(None));
    assert_eq!(
        joined.dial,
        Some(mousse_net_io::DirectDialFailure::Forbidden)
    );
}

/// A cancel still waiting when its flow fails (here the store stops
/// reading while another flow holds the lookup) is answered, never left
/// waiting: not recorded.
#[tokio::test]
async fn a_waiting_cancel_is_answered_when_its_flow_fails() {
    let host = TestHost::start(new_signer(), None, mousse_net_core::PROTOCOL_MINOR_VERSION).await;
    let memory: Arc<dyn DirectRecords> = Arc::new(MemoryDirectRecords::default());
    let records = FailPending::over(memory.clone());
    let joiner = Joiner::new(records.clone());
    let mut join = joiner.join(&host, &host.code);
    assert_eq!(next(&mut join).await, DirectJoinEvent::CodePassed);
    wait_for("the request", || host.logged("approval:")).await;
    let lookup = DirectLookup::from_canonical(&host.code[..4]).unwrap();
    let held = Arc::new(Mutex::new(None));
    let taker = {
        let (memory, lookup, held) = (memory.clone(), lookup.clone(), held.clone());
        tokio::spawn(async move {
            loop {
                if let Ok(Some(hold)) = memory.hold(&lookup) {
                    *held.lock().unwrap() = Some(hold);
                    return;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
    };
    host.break_all();
    assert_eq!(next(&mut join).await, DirectJoinEvent::Away);
    within("the other flow's hold", taker).await.unwrap();
    let cancel = join.cancel().unwrap();
    let outcome = tokio::spawn(cancel.confirmed());
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!outcome.is_finished(), "answered while the hold was busy");
    records.reads_failing.store(true, Ordering::SeqCst);
    assert_eq!(
        within("the cancel's outcome", outcome).await.unwrap(),
        Err(mousse_net_io::DirectCancelFailed::NotRecorded)
    );
    held.lock().unwrap().take();
    assert!(joiner.pins.stored.lock().unwrap().is_empty());
}

/// A pause that lands after the dial was checked but before the host is
/// contacted stops it: the connection goes unused, no code attempt is
/// made and the host hears of no request.
#[tokio::test]
async fn a_pause_after_the_first_check_stops_the_dial_before_any_attempt() {
    let host = TestHost::start(new_signer(), None, mousse_net_core::PROTOCOL_MINOR_VERSION).await;
    let records: Arc<dyn DirectRecords> = Arc::new(MemoryDirectRecords::default());
    let mut joiner = Joiner::new(records);
    // Unpaused at the first check, paused from then on.
    let checks = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = checks.clone();
    joiner.setup.may_contact = Some(Arc::new(move || {
        counted.fetch_add(1, Ordering::SeqCst) == 0
    }));
    let mut join = joiner.join(&host, &host.code);
    let events = drain(&mut join).await;
    assert!(!events.contains(&DirectJoinEvent::CodePassed), "{events:?}");
    let _ = within("the end", join.finish()).await;
    assert!(checks.load(Ordering::SeqCst) >= 2, "checked again");
    assert!(!host.logged("attempts_left"), "{:?}", host.log());
    assert!(!host.logged("approval:"), "{:?}", host.log());
    assert!(joiner.pins.stored.lock().unwrap().is_empty());
}
