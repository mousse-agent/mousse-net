//! The ways a grant lets its device in on, at the helper: a device comes
//! in only on its grant's ways, and is refused on any other with
//! `route_not_allowed`; a dialing app skips that way and goes on with its
//! other routes; `grant.set_ways` closes only the connections on a way it
//! takes away; the own-relay allow-set lists only grants that allow the
//! relay; and the grant ops carry `ways`.
//!
//! Every test checks both sides of a boundary: the way the grant allows
//! goes live, and the one it leaves out is refused.

#[path = "common/account_device.rs"]
mod account_device;
mod common;
#[path = "common/relay.rs"]
mod relay_fixture;
#[path = "common/sshd.rs"]
mod sshd;
#[path = "common/tunnel.rs"]
mod tunnel;

use std::collections::HashMap;
use std::ffi::OsString;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use account_device::device;
use common::plus_standin::PlusStandIn;
use common::*;
use mousse_net_core::account::AccountKind;
use mousse_net_core::identity::{IdentityPublicKey, SoftwareKey};
use mousse_net_core::mux::PriorityClass;
use mousse_net_core::ErrorCode;
use mousse_net_io::caller::route_refused;
use mousse_net_io::pipe::ws::{self, WsTarget};
use mousse_net_io::rng::os_rng;
use mousse_net_io::store::{hex, unhex};
use mousse_net_io::{
    Caller, CloseReason, ConnStatus, Connection, Limits, MuxStream, NetError, SystemClock,
};
use relay_fixture::{caller_key_of, TestRelay as Relay};
use russh::keys::ssh_key::LineEnding;
use russh::keys::PublicKey;
use serde_json::{json, Value};
use sshd::{Config, Launcher, Shell, TestSshd};

// ---------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------

/// Fast redials, so a test sees the app keep trying.
const FAST: [(&str, &str); 2] = [("KEEP_RETRY_FIRST_MS", "100"), ("KEEP_RETRY_MAX_MS", "300")];

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// The identity key `app` presents, from its `hello`.
fn pin_of(app: &App) -> IdentityPublicKey {
    IdentityPublicKey::from_sec1(&unhex(&app.identity).unwrap()).unwrap()
}

/// `hello` at 1.2: the listener's port and the loopback ws port.
fn ports(app: &mut App) -> (u16, u16) {
    let hello = app.call("hello", json!({"proto": [1, 2]}));
    let port = hello["port"].as_u64().unwrap() as u16;
    let ws_port = hello["ws_port"].as_u64().expect("no ws_port") as u16;
    (port, ws_port)
}

/// A device that dials from the test itself, with a key of its own.
fn new_caller() -> Caller {
    Caller::new(
        Arc::new(SoftwareKey::generate(&mut os_rng())),
        Arc::new(SystemClock::new()),
        Limits::DEFAULT,
    )
}

/// `caller` dials the helper pinned as `host` over its LAN listener on
/// `port` (loopback is the LAN here).
async fn over_lan(
    caller: &Caller,
    port: u16,
    host: IdentityPublicKey,
) -> Result<Connection, NetError> {
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    tokio::time::timeout(WAIT, caller.dial(tcp, host))
        .await
        .expect("the helper answers over the LAN")
}

/// `caller` dials the helper pinned as `host` over its loopback ws
/// listener on `port`: the local hop of a tunnel.
async fn over_ws(
    caller: &Caller,
    port: u16,
    host: IdentityPublicKey,
) -> Result<Connection, NetError> {
    let target = WsTarget::parse(&format!("ws://127.0.0.1:{port}/mousse-net/1")).unwrap();
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    let pipe = ws::dial(&target, addr, Limits::DEFAULT.io()).await.unwrap();
    tokio::time::timeout(WAIT, caller.dial(pipe, host))
        .await
        .expect("the helper answers over ws")
}

/// The refusal of one way: the host closed with `ROUTE_NOT_ALLOWED`.
fn assert_route_refused(result: Result<Connection, NetError>, what: &str) {
    match result {
        Ok(conn) => panic!("{what}: let in ({:?})", conn.status()),
        Err(e) => assert!(route_refused(&e), "{what}: {e}"),
    }
}

/// The connection is up, and stays up for a moment.
fn assert_stays_live(conn: &Connection, what: &str) {
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(conn.status(), ConnStatus::Live, "{what}");
}

/// A stream a device opened on one of its connections and A's app
/// accepted: the device's end, and A's connection and handle.
struct Call {
    stream: MuxStream,
    conn: u64,
    handle: u32,
}

/// `conn`'s device opens a stream on it, which is A's `n`th incoming one;
/// A's app accepts it.
fn open_call(a: &mut App, rt: &tokio::runtime::Runtime, conn: &Connection, n: usize) -> Call {
    let stream = rt
        .block_on(conn.open_stream(PriorityClass::Interactive, "mousse.rpc"))
        .unwrap();
    rt.block_on(stream.writer.write(b"hi")).unwrap();
    let incoming = a.wait("the device's stream", WAIT, |st| {
        st.messages
            .iter()
            .filter(|m| m["ev"] == "stream.incoming")
            .nth(n)
            .cloned()
    });
    let handle = incoming["handle"].as_u64().unwrap() as u32;
    a.accept(handle);
    a.credit(handle, 1 << 20);
    let call = Call {
        stream,
        conn: incoming["conn"].as_u64().unwrap(),
        handle,
    };
    until("the stream's first bytes", || {
        (a.received(handle).0 == 2).then_some(())
    });
    call
}

/// The stream carries bytes both ways.
fn assert_carries(a: &App, rt: &tokio::runtime::Runtime, call: &mut Call, what: &str) {
    let before = a.received(call.handle).0;
    rt.block_on(call.stream.writer.write(b"more"))
        .unwrap_or_else(|e| panic!("{what}: {e}"));
    until(what, || {
        (a.received(call.handle).0 == before + 4).then_some(())
    });
    a.send(call.handle, b"back", false);
    let got = rt
        .block_on(async { tokio::time::timeout(WAIT, call.stream.reader.read()).await })
        .unwrap_or_else(|_| panic!("{what}: nothing came back"));
    assert_eq!(got.unwrap().as_deref(), Some(&b"back"[..]), "{what}");
}

/// How the stream ended for A's app, which it did before A answered `reply`:
/// with a reset of its own, or with its connection.
fn ended_before(a: &App, call: &Call, reply: &Value) -> Value {
    let st = a.st();
    let at = |pred: &dyn Fn(&Value) -> bool| st.messages.iter().position(pred);
    let ended = at(&|m| {
        (m["ev"] == "stream.reset" && m["handle"] == call.handle)
            || (m["ev"] == "conn.down" && m["conn"] == call.conn)
    })
    .expect("the stream ended");
    assert!(
        ended < at(&|m| m == reply).unwrap(),
        "ended after the reply"
    );
    st.messages[ended].clone()
}

/// `cond` until it gives something, for up to `WAIT`.
fn until<T>(what: &str, mut cond: impl FnMut() -> Option<T>) -> T {
    let start = Instant::now();
    loop {
        if let Some(found) = cond() {
            return found;
        }
        assert!(start.elapsed() < WAIT, "never: {what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// `app`'s grant row for `identity`, if any.
fn row_of(app: &mut App, identity: &str) -> Option<Value> {
    app.call("grants.list", json!({}))["grants"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["identity"] == identity)
        .cloned()
}

/// The lines of `end`'s log that say a device was refused on `way`.
fn refusals(end: &Endpoint, way: &str) -> usize {
    let needle = format!("way {way} not allowed for grant");
    end.log().lines().filter(|l| l.contains(&needle)).count()
}

// ---------------------------------------------------------------------
// 1. A Plus account grant: its ways only
// ---------------------------------------------------------------------

/// A computer with account access on, signed in to the stand-in.
fn account_computer(end: &Endpoint, standin: &PlusStandIn) -> App {
    let url = standin.url();
    let env = [
        ("PLUS_URL", url.as_str()),
        ("PLUS_RETRY_FIRST_MS", "100"),
        ("PLUS_ACCOUNT_POLL_SECS", "1"),
    ];
    let mut app = end.app("account", &env);
    app.hello();
    let link = app.call("plus.link.start", json!({}));
    standin
        .approve(
            link["browser_url"]
                .as_str()
                .or(link["user_code"].as_str())
                .unwrap(),
        )
        .unwrap();
    app.event("plus.link", |m| m["state"] == "approved");
    app
}

/// Allow every account phone waiting on `app` (account grants need one
/// explicit Allow; the approval itself is `account_approval.rs`'s).
fn allow_waiting(app: &mut App) {
    let pending = app.request("account.pending", json!({}));
    for p in pending["pending"].as_array().cloned().unwrap_or_default() {
        let _ = app.request(
            "approval.answer",
            json!({"request": p["request"], "yes": true, "role": "owner"}),
        );
    }
}

/// A phone on the computer's Plus account gets the phone default ways,
/// `lan`, `quic` and `relay`: it goes live over the LAN, and over the
/// tunnel's ws hop it is refused with `route_not_allowed`. (Its relay path
/// is `account_client.rs`'s, through the hosted relays.)
#[test]
fn an_account_phone_comes_in_on_the_lan_and_not_through_a_tunnel() {
    let standin = PlusStandIn::start();
    let end = Endpoint::init("gw-acct");
    let mut a = account_computer(&end, &standin);
    let (port, ws_port) = ports(&mut a);
    let phone = device(&standin, AccountKind::ClientApp);
    let row = until("the phone's account grant", || {
        allow_waiting(&mut a);
        row_of(&mut a, &phone.identity).filter(|g| g["source"] == "account")
    });
    assert_eq!(row["ways"], json!(["lan", "quic", "relay"]), "{row}");

    let caller = Caller::new(
        Arc::new(phone.identity_key.clone()),
        Arc::new(SystemClock::new()),
        Limits::DEFAULT,
    );
    let host = pin_of(&a);
    let rt = runtime();
    // In over the LAN, once the Allow landed.
    let lan = until("the phone in over the LAN", || {
        allow_waiting(&mut a);
        rt.block_on(over_lan(&caller, port, host)).ok()
    });
    assert_stays_live(&lan, "the phone's LAN connection");
    // Refused through the tunnel's hop, and only there.
    let before = refusals(&end, "tunnel");
    assert_route_refused(
        rt.block_on(over_ws(&caller, ws_port, host)),
        "the phone over ws",
    );
    until("the refusal logged", || {
        (refusals(&end, "tunnel") > before).then_some(())
    });
    assert_stays_live(&lan, "the phone's LAN connection after the refusal");
}

// ---------------------------------------------------------------------
// 2. A tunnel pairing: the tunnel only, and the app goes on past a refusal
// ---------------------------------------------------------------------

/// B pairs with A over A's tunnel (its managed tunnel, a TLS stand-in in
/// front of A's ws listener). B's grant is the tunnel alone: B is live
/// there; on A's LAN route it is refused with `route_not_allowed`, and B
/// takes that as a refusal of the way, not of the device: its search goes
/// on to the tunnel, and with the LAN alone it keeps trying.
#[test]
fn a_tunnel_pairing_is_live_on_the_tunnel_and_refused_on_the_lan() {
    let a_end = Endpoint::init("gw-tuna");
    let b_end = Endpoint::init("gw-tunb");
    let mut a = a_end.app("hostA", &[]);
    a.hello();
    let (port, ws_port) = ports(&mut a);
    let tunnels = tunnel::Tunnels::new();
    let pki = tunnel::Pki::new("gw-tun");
    let route = tunnel::route(tunnels.stand_in(&pki, ws_port));
    a.call("routes.managed_tunnel", json!({"route": route}));
    let root = pki.root_file(&b_end.dir);
    let raw = [("MOUSSE_NET_TEST_EXTRA_ROOT", root.as_path())];
    let mut b = b_end.app_raw("peerB", &FAST, 0, &raw);
    b.hello();

    let invite = a.call("invite.create", json!({"way": "tunnel"}));
    assert_eq!(invite["ways"], json!(["tunnel"]), "{invite}");
    assert_eq!(invite["routes"], json!([route]), "{invite}");
    let invitation = invite["invitation"].as_str().unwrap().to_owned();
    let join_id = b.start(
        "join",
        json!({"ticket": invite["uri"], "pinned": true, "approved": [route]}),
    );
    let approval = a.event("approval", |m| m["invitation"] == invitation.as_str());
    a.call(
        "approval.answer",
        json!({"request": approval["request"], "yes": true}),
    );
    let join = b.reply(join_id);
    assert!(join.get("error").is_none(), "join: {join}");
    let b_id = b.identity.clone();
    // Live through the tunnel: A served it on its ws listener.
    let up = a.event("conn.up", |m| {
        m["dir"] == "in" && m["identity"] == b_id.as_str()
    });
    assert_eq!(up["route"]["kind"], "ws", "{up}");
    let row = row_of(&mut a, &b_id).unwrap();
    assert_eq!(row["ways"], json!(["tunnel"]), "{row}");

    // B learns A's LAN address. After a restart, B's search takes the LAN
    // first: A refuses that way, and B goes on to the tunnel.
    let lan = format!("tcp://127.0.0.1:{port}");
    b.call(
        "peer.addresses.set",
        json!({"identity": a.identity, "routes": [lan]}),
    );
    b.kill();
    let before = refusals(&a_end, "lan");
    let mut b = b_end.app_raw("peerB", &FAST, 0, &raw);
    b.hello();
    let up = b.event("conn.up", |m| m["dir"] == "out");
    assert_eq!(up["route"]["kind"], "ws", "{up}");
    assert!(
        refusals(&a_end, "lan") > before,
        "B never tried the LAN: {}",
        a_end.log()
    );

    // With the tunnel removed and only the LAN left, the app's failure is
    // `route_not_allowed`, and it keeps trying (a host refusing the device
    // would park it: no retry).
    let removed = b.call(
        "peer.route.remove",
        json!({"identity": a.identity, "destination": route}),
    );
    assert!(removed.get("error").is_none(), "{removed}");
    b.kill();
    let mut b = b_end.app_raw("peerB", &FAST, 0, &raw);
    b.hello();
    let a_id = a.identity.clone();
    let failed = |b: &App| -> Vec<Value> {
        b.events("dial.failed")
            .into_iter()
            .filter(|m| m["identity"] == a_id.as_str())
            .collect()
    };
    until("B tries the LAN again and again", || {
        (failed(&b).len() >= 2).then_some(())
    });
    for f in failed(&b) {
        assert_eq!(f["why"], "route_not_allowed", "{f}");
        assert!(f["retry_ms"].is_u64(), "parked as refused: {f}");
    }
    let dial = b.request("dial", json!({"identity": a.identity}));
    assert_eq!(dial["why"], "route_not_allowed", "{dial}");
    assert!(
        b.events("conn.up").iter().all(|m| m["dir"] != "out"),
        "B got in over the LAN"
    );
}

// ---------------------------------------------------------------------
// 3. grant.set_ways closes only what it takes away
// ---------------------------------------------------------------------

/// Device X is live on the LAN and over ws, device Y over ws, each with a
/// stream open on each connection. Adding the relay to X's ways and taking
/// it away again touches no stream. Setting X to `["lan"]` closes X's ws
/// connection with `route_not_allowed` and its stream before the reply, and
/// only those: X's LAN connection and Y's ws connection stay live with
/// their streams, and the ws listener still takes Y's next connection.
/// Removing X's grant then ends the stream every ways edit left open. The
/// reply, a same-set edit, a stale revision and malformed requests.
#[test]
fn set_ways_closes_only_the_connection_on_the_way_taken_away() {
    let end = Endpoint::init("gw-set");
    let mut a = end.app("hostA", &[]);
    a.hello();
    let (port, ws_port) = ports(&mut a);
    let host = pin_of(&a);
    let (x, y) = (new_caller(), new_caller());
    let (x_id, y_id) = (hex(x.identity().as_bytes()), hex(y.identity().as_bytes()));
    let added = a.call(
        "grant.add",
        json!({"identity": x_id, "name": "X", "ways": ["lan", "tunnel"]}),
    );
    assert_eq!(added["ways"], json!(["lan", "tunnel"]), "{added}");
    a.call(
        "grant.add",
        json!({"identity": y_id, "name": "Y", "ways": ["tunnel"]}),
    );
    let rt = runtime();
    let x_lan = rt.block_on(over_lan(&x, port, host)).unwrap();
    let x_ws = rt.block_on(over_ws(&x, ws_port, host)).unwrap();
    let y_ws = rt.block_on(over_ws(&y, ws_port, host)).unwrap();
    for (conn, what) in [
        (&x_lan, "X on the LAN"),
        (&x_ws, "X over ws"),
        (&y_ws, "Y over ws"),
    ] {
        assert_eq!(conn.status(), ConnStatus::Live, "{what}");
    }
    let ins = |a: &App, id: &str| {
        a.events("conn.up")
            .iter()
            .filter(|m| m["dir"] == "in" && m["identity"] == id)
            .count()
    };
    until("A announced all three", || {
        (ins(&a, &x_id) == 2 && ins(&a, &y_id) == 1).then_some(())
    });
    let mut x_lan_call = open_call(&mut a, &rt, &x_lan, 0);
    let mut x_ws_call = open_call(&mut a, &rt, &x_ws, 1);
    let mut y_ws_call = open_call(&mut a, &rt, &y_ws, 2);
    for (ways, what) in [
        (&["lan", "tunnel", "relay"][..], "after a way was added"),
        (&["lan", "tunnel"][..], "after an unrelated way went"),
    ] {
        let reply = set_ways(&mut a, &x_id, ways);
        assert_eq!(reply["changed"], true, "{reply}");
        for call in [&mut x_lan_call, &mut x_ws_call, &mut y_ws_call] {
            assert_carries(&a, &rt, call, what);
        }
    }

    let row = row_of(&mut a, &x_id).unwrap();
    let (grant, revision) = (row["grant"].clone(), row["revision"].as_u64().unwrap());
    let reply = a.call(
        "grant.set_ways",
        json!({"grant": grant, "expected_revision": revision, "ways": ["lan"]}),
    );
    let now = reply["revision"].as_u64().unwrap();
    assert!(now > revision, "{reply}");
    assert_eq!(
        (&reply["grant"], &reply["ways"], &reply["changed"]),
        (&grant, &json!(["lan"]), &json!(true)),
        "{reply}"
    );
    let closed = rt
        .block_on(async { tokio::time::timeout(WAIT, x_ws.closed()).await })
        .expect("X's ws connection closes");
    assert_eq!(closed, CloseReason::Peer(ErrorCode::RouteNotAllowed));
    ended_before(&a, &x_ws_call, &reply);
    let down = a.event("conn.down", |m| m["identity"] == x_id.as_str());
    assert_eq!(down["reason"], "route_not_allowed", "{down}");
    assert_stays_live(&x_lan, "X on the LAN");
    assert_stays_live(&y_ws, "Y over ws");
    assert_carries(&a, &rt, &mut x_lan_call, "X's LAN stream");
    assert_carries(&a, &rt, &mut y_ws_call, "Y's ws stream");
    let y_again = rt.block_on(over_ws(&y, ws_port, host)).unwrap();
    assert_stays_live(&y_again, "Y's next ws connection");
    assert_eq!(
        a.events("conn.down").len(),
        1,
        "{:?}",
        a.events("conn.down")
    );
    // X is refused over ws from now on.
    assert_route_refused(rt.block_on(over_ws(&x, ws_port, host)), "X over ws");
    let row = row_of(&mut a, &x_id).unwrap();
    assert_eq!(
        (&row["ways"], &row["revision"]),
        (&json!(["lan"]), &json!(now))
    );

    // The same set at the new revision: no change.
    let same = a.call(
        "grant.set_ways",
        json!({"grant": grant, "expected_revision": now, "ways": ["lan"]}),
    );
    assert_eq!(same["changed"], false, "{same}");
    assert_eq!(same["ways"], json!(["lan"]), "{same}");
    // A stale revision.
    let stale = a.request(
        "grant.set_ways",
        json!({"grant": grant, "expected_revision": revision, "ways": ["lan", "tunnel"]}),
    );
    assert_eq!(stale["error"], "revision_conflict", "{stale}");
    // Malformed.
    let current = row_of(&mut a, &x_id).unwrap()["revision"].clone();
    for bad in [
        json!({"grant": grant, "expected_revision": current, "ways": []}),
        json!({"grant": grant, "expected_revision": current, "ways": ["wifi"]}),
        json!({"grant": grant, "expected_revision": current, "ways": ["lan", "lan"]}),
        json!({"grant": grant, "expected_revision": current, "ways": "lan"}),
        json!({"grant": grant, "expected_revision": current, "ways": ["lan"], "role": "owner"}),
        json!({"grant": grant, "expected_revision": current}),
    ] {
        let reply = a.request("grant.set_ways", bad.clone());
        assert_eq!(reply["error"], "bad_request", "{bad}: {reply}");
    }
    let unknown = a.request(
        "grant.set_ways",
        json!({"grant": 9999, "expected_revision": 1, "ways": ["lan"]}),
    );
    assert_eq!(unknown["error"], "no_grant", "{unknown}");
    // Nothing of that changed the grant.
    let row = row_of(&mut a, &x_id).unwrap();
    assert_eq!(
        (&row["ways"], &row["revision"]),
        (&json!(["lan"]), &current)
    );

    // The stream those edits left open ends with the grant.
    assert_carries(&a, &rt, &mut x_lan_call, "X's LAN stream, at the end");
    let removed = a.call("grant.remove", json!({"grant": grant}));
    let how = ended_before(&a, &x_lan_call, &removed);
    let code = if how["ev"] == "stream.reset" {
        &how["code"]
    } else {
        &how["reason"]
    };
    assert_eq!(code, "grant_revoked", "{how}");
}

// ---------------------------------------------------------------------
// 4. An SSH grant: the SSH pipe only
// ---------------------------------------------------------------------

/// A throwaway client key and the "user's" ssh config naming it, as
/// `app_ssh.rs` sets them up.
struct SshFx {
    root: PathBuf,
    key_path: PathBuf,
    client: PublicKey,
    user_config: PathBuf,
    user_known_hosts: PathBuf,
}

impl SshFx {
    fn new(tag: &str) -> Self {
        let root = temp_dir(&format!("ssh{tag}"));
        mousse_net_io::private::make_private_dir(&root).unwrap();
        let key = sshd::generate_key();
        let key_path = root.join("id_test");
        let text = key.to_openssh(LineEnding::LF).unwrap();
        std::fs::write(&key_path, text.as_bytes()).unwrap();
        mousse_net_io::private::restrict_file(&key_path).unwrap();
        Self {
            client: key.public_key().clone(),
            key_path,
            user_config: root.join("user_config"),
            user_known_hosts: root.join("user_known_hosts"),
            root,
        }
    }

    fn quoted(path: &Path) -> String {
        format!("\"{}\"", path.display().to_string().replace('%', "%%"))
    }

    /// The user config: `alias` is the test sshd on loopback `port`.
    fn host(&self, alias: &str, port: u16) {
        let text = format!(
            "Host {alias}\n  HostName 127.0.0.1\n  Port {port}\n  User tester\n  \
             IdentityFile {key}\n  IdentitiesOnly yes\n  IdentityAgent none\n  \
             UserKnownHostsFile {kh}\n",
            key = Self::quoted(&self.key_path),
            kh = Self::quoted(&self.user_known_hosts),
        );
        std::fs::write(&self.user_config, text).unwrap();
    }

    /// A helper in app mode whose `ssh -G` reads the test config.
    fn caller(&self, end: &Endpoint, name: &str) -> App {
        let mut app = end.app_raw(
            name,
            &FAST,
            0,
            &[("MOUSSE_NET_TEST_SSH_CONFIG", self.user_config.as_path())],
        );
        app.hello();
        app
    }

    /// A remote home with Mousse's launchers, served by a test sshd whose
    /// `endpoints.json` names `state` as profile `selector`.
    fn remote(&self, selector: &str, state: &Path) -> TestSshd {
        let home = self.root.join("home");
        let mousse_home = home.join(".mousse");
        let bin_dir = mousse_home.join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        std::fs::create_dir_all(mousse_home.join("net-engine")).unwrap();
        write_launchers(&bin_dir, &mousse_home);
        std::fs::write(
            mousse_home.join("net-engine").join("endpoints.json"),
            json!({"profiles": {selector: {"state": state, "networking": true}}}).to_string(),
        )
        .unwrap();
        let mut launchers = HashMap::new();
        launchers.insert(
            "mousse-helper".to_owned(),
            Launcher::Program {
                path: bin().to_path_buf(),
                env: vec![("MOUSSE_HOME".into(), mousse_home.clone().into_os_string())],
            },
        );
        launchers.insert("mousse-cli".to_owned(), Launcher::Echo);
        let mut env: Vec<(OsString, OsString)> = vec![
            ("HOME".into(), home.clone().into_os_string()),
            ("MOUSSE_HOME".into(), mousse_home.into_os_string()),
        ];
        if cfg!(windows) {
            env.push(("USERPROFILE".into(), home.clone().into_os_string()));
        }
        TestSshd::start(Config {
            host_key: sshd::generate_key(),
            client_key: self.client.clone(),
            shell: Shell::Default,
            env,
            cwd: Some(home),
            preamble: Vec::new(),
            launchers,
        })
    }
}

impl Drop for SshFx {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// Unix: real launcher scripts, run by the test sshd's `/bin/sh`.
fn write_launchers(bin_dir: &Path, mousse_home: &Path) {
    if !cfg!(unix) {
        return;
    }
    let helper = format!(
        "#!/bin/sh\nMOUSSE_HOME='{}'\nexport MOUSSE_HOME\nexec '{}' \"$@\"\n",
        mousse_home.display(),
        bin().display()
    );
    let cli = "#!/bin/sh\nprintf 'mousse-ssh/1\\n'\nexec cat\n";
    for (name, text) in [("mousse-helper", helper.as_str()), ("mousse-cli", cli)] {
        let path = bin_dir.join(name);
        std::fs::write(&path, text).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
    }
}

/// A selector: 26 characters of `[a-z2-7]`.
const SEL: &str = "abcdefghijklmnopqrstuvwx23";

/// A grant of `["ssh"]` (what an SSH add gives) lets its device in over the
/// SSH pipe and not over the LAN: the device's LAN dials fail with
/// `route_not_allowed`, and its SSH route goes live.
#[test]
fn an_ssh_grant_comes_in_over_the_pipe_and_not_over_the_lan() {
    let fx = SshFx::new("gway");
    let b_end = Endpoint::init("gw-sshb");
    let mut b = b_end.app("hostB", &[]);
    b.hello();
    let (b_port, _) = ports(&mut b);
    let sshd = fx.remote(SEL, &b_end.dir);
    fx.host("box", sshd.port());
    let a_end = Endpoint::init("gw-ssha");
    let mut a = fx.caller(&a_end, "peerA");
    let added = b.call(
        "grant.add",
        json!({"identity": a.identity, "name": "peerA", "ways": ["ssh"]}),
    );
    assert_eq!(added["ways"], json!(["ssh"]), "{added}");
    // A knows B at its LAN address: its dials there are refused.
    let lan = format!("tcp://127.0.0.1:{b_port}");
    a.call(
        "peer.add",
        json!({"identity": b.identity, "name": "hostB", "routes": [lan]}),
    );
    let b_id = b.identity.clone();
    let failed = a.event("dial.failed", |m| m["identity"] == b_id.as_str());
    assert_eq!(failed["why"], "route_not_allowed", "{failed}");
    until("B logged the LAN refusal", || {
        (refusals(&b_end, "lan") > 0).then_some(())
    });
    assert!(b.events("conn.up").is_empty(), "{:?}", b.events("conn.up"));

    // Over the SSH pipe: live.
    let route = a.call("ssh.resolve", json!({"target": "box"}))["route_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let probe = a.call("ssh.probe", json!({"route_id": route}));
    a.call(
        "ssh.trust",
        json!({"route_id": route, "sha256": probe["sha256"]}),
    );
    let reply = a.request(
        "test.ssh_dial",
        json!({"route_id": route, "selector": SEL, "identity": b_id}),
    );
    let conn = reply["conn"].as_u64().unwrap_or_else(|| panic!("{reply}"));
    let up = a.event("conn.up", |m| m["conn"] == conn);
    assert_eq!(up["route"]["kind"], "ssh", "{up}");
    let a_id = a.identity.clone();
    let inbound = b.event("conn.up", |m| {
        m["dir"] == "in" && m["identity"] == a_id.as_str()
    });
    assert_eq!(inbound["route"]["kind"], "ssh", "{inbound}");
    drop(sshd);
}

// ---------------------------------------------------------------------
// 5. The own-relay allow-set follows the ways
// ---------------------------------------------------------------------

/// A grant whose ways leave out `relay` is not in the own relay's
/// allow-set: its row says `way_off` and the relay does not take its
/// caller key; once `grant.set_ways` adds `relay` it is listed and the
/// relay takes the key, and taking `relay` away again lists it out.
#[test]
fn the_relay_allow_set_lists_only_grants_that_allow_the_relay() {
    let relay = Relay::start();
    let a_end = Endpoint::init("gw-rela");
    let b_end = Endpoint::init("gw-relb");
    let mut a = a_end.app("hostA", &[]);
    a.hello();
    let enrolled = a.call("relay.enroll", json!({"link": relay.link()}));
    assert_eq!(enrolled["relay"]["state"], "registered", "{enrolled}");
    let mut b = b_end.app("peerB", &[]);
    b.hello();
    pair_apps(&mut a, &mut b);
    let (a_id, b_id) = (a.identity.clone(), b.identity.clone());
    // B's caller key reached A: only the ways keep it off the relay.
    b.event("peer.keys", |m| m["identity"] == a_id.as_str());
    let row = row_of(&mut a, &b_id).unwrap();
    assert_eq!(row["ways"], json!(["lan"]), "{row}");
    assert_eq!(row["relay"], "way_off", "{row}");
    let handle = relay.handle_of(&a_end.dir);
    let key = caller_key_of(&b_end.dir, &a_id);
    assert_eq!(relay.call(handle, &key), Err("relay_refused"));

    let set = |a: &mut App, ways: &[&str]| {
        let row = row_of(a, &b_id).unwrap();
        a.call(
            "grant.set_ways",
            json!({"grant": row["grant"], "expected_revision": row["revision"], "ways": ways}),
        )
    };
    set(&mut a, &["lan", "relay"]);
    until("the relay takes B's key", || relay.call(handle, &key).ok());
    assert_eq!(row_of(&mut a, &b_id).unwrap()["relay"], "listed");

    set(&mut a, &["lan"]);
    until("the relay refuses B's key again", || {
        (relay.call(handle, &key) == Err("relay_refused")).then_some(())
    });
    assert_eq!(row_of(&mut a, &b_id).unwrap()["relay"], "way_off");
}

// ---------------------------------------------------------------------
// 6. The grant ops carry ways
// ---------------------------------------------------------------------

/// `grants.list` rows carry `ways`; `grant.add` needs `ways`;
/// `grant.add_connected` grants the connection's own way without `ways`,
/// and the ways given with them.
#[test]
fn the_grant_ops_carry_ways() {
    let mut p = pair_up("gw-ops", &[], &[]);
    let b_id = p.b.identity.clone();
    let row = row_of(&mut p.a, &b_id).unwrap();
    assert_eq!(row["ways"], json!(["lan"]), "{row}");

    let other = new_caller();
    let other_id = hex(other.identity().as_bytes());
    for bad in [
        json!({"identity": other_id, "name": "other"}),
        json!({"identity": other_id, "name": "other", "ways": []}),
        json!({"identity": other_id, "name": "other", "ways": ["wifi"]}),
    ] {
        let reply = p.a.request("grant.add", bad.clone());
        assert_eq!(reply["error"], "bad_request", "{bad}: {reply}");
    }
    assert!(row_of(&mut p.a, &other_id).is_none());
    let added = p.a.call(
        "grant.add",
        json!({"identity": other_id, "name": "other", "ways": ["ssh"]}),
    );
    assert_eq!(added["ways"], json!(["ssh"]), "{added}");
    assert_eq!(row_of(&mut p.a, &other_id).unwrap()["ways"], json!(["ssh"]));

    // B grants A on its outbound LAN connection: the LAN.
    let a_id = p.a.identity.clone();
    let own = p.b.call(
        "grant.add_connected",
        json!({"conn": p.b_conn, "name": "hostA", "role": "owner"}),
    );
    assert_eq!(own["ways"], json!(["lan"]), "{own}");
    assert_eq!(row_of(&mut p.b, &a_id).unwrap()["ways"], json!(["lan"]));

    // C, on its own outbound LAN connection, grants A the ways it names.
    let (_c_end, mut c, _, c_conn) = another_peer(&mut p.a, "gw-opsc", &[]);
    let named = c.call(
        "grant.add_connected",
        json!({"conn": c_conn, "name": "hostA", "role": "owner", "ways": ["lan", "relay"]}),
    );
    assert_eq!(named["ways"], json!(["lan", "relay"]), "{named}");
    assert_eq!(
        row_of(&mut c, &a_id).unwrap()["ways"],
        json!(["lan", "relay"])
    );
    let bad = c.request(
        "grant.add_connected",
        json!({"conn": c_conn, "name": "hostA", "role": "owner", "ways": ["wifi"]}),
    );
    assert_eq!(bad["error"], "bad_request", "{bad}");
}
